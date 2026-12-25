"""Main process: background scheduler + web GUI. Started by threatsieve.sh (which also runs Valkey and IntelMQ)."""

from __future__ import annotations

import logging
import logging.handlers
import threading
import time

import uvicorn

from . import aggregator, collectors, config, db, store
from .feeds import FEEDS

log = logging.getLogger("threatsieve")
_stop = threading.Event()


def setup_logging() -> None:
    config.ensure_dirs()
    h = logging.handlers.RotatingFileHandler(config.LOG_DIR / "threatsieve.log", maxBytes=5_000_000, backupCount=3)
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    root.addHandler(h)
    logging.getLogger("httpx").setLevel(logging.WARNING)


def scheduler() -> None:
    """One thread does all background writes, so SQLite never has two background writers."""
    last_rescore = time.monotonic()
    last_prune = 0.0
    # Reference data first: the GUI needs ASN data and allowlists early.
    order = ["iptoasn", "tranco", "umbrella", "cisa-kev", "tor-exits", "spamhaus-asndrop", "ipsum"]
    native = [f.id for f in FEEDS if f.kind == "native"]
    native = order + [f for f in native if f not in order]
    while not _stop.is_set():
        try:
            aggregator.run_once()
            with db.session() as con:
                due = [f for f in native if collectors.due(con, f)]
            for fid in due:
                if _stop.is_set():
                    break
                collectors.run(fid)
                aggregator.run_once()  # keep IntelMQ's queue moving between big downloads
            if time.monotonic() - last_rescore > 3600:
                with db.session() as con:
                    n = store.rescore(con)
                log.info("hourly rescore: %s indicators changed", n)
                last_rescore = time.monotonic()
            if time.monotonic() - last_prune > 6 * 3600:
                _prune()
                last_prune = time.monotonic()
        except Exception:
            log.exception("scheduler error")
        _stop.wait(15)


def _prune() -> None:
    """Drop data nobody will need: stale enrichment cache, indicators unseen for 90 days with score 0."""
    t = db.now()
    with db.session() as con:
        con.execute("DELETE FROM enrichment WHERE fetched_at < ?", (t - 30 * 86400,))
        con.execute("DELETE FROM quota WHERE day < ?", (time.strftime("%Y-%m-%d", time.gmtime(t - 62 * 86400)),))
        con.execute(
            """DELETE FROM indicator WHERE last_seen < ? AND id NOT IN
                       (SELECT indicator_id FROM sighting WHERE feed LIKE 'enrich:%')""",
            (t - 90 * 86400,),
        )
        store.prune_history(con)
    log.info("pruned old data")


def main() -> None:
    setup_logging()
    db.init()
    t = threading.Thread(target=scheduler, name="scheduler", daemon=True)
    from . import certwatch

    if config.DEMO:
        log.info("demo mode: data folder %s; feeds, lookups and the certificate watch are off", config.VAR)
    else:
        t.start()
        certwatch.start()  # idles until enabled on the Watchlist page
    log.info("starting web GUI on http://%s:%s", config.HOST, config.PORT)
    try:
        uvicorn.run("threatsieve.web:app", host=config.HOST, port=config.PORT, log_level="warning", access_log=False)
    finally:
        certwatch.stop()
        _stop.set()
        if t.is_alive():
            t.join(timeout=20)
        log.info("stopped")


if __name__ == "__main__":
    main()
