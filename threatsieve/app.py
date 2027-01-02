"""Main process: background scheduler + web GUI. Started by threatsieve.sh (which also runs Valkey and IntelMQ)."""

from __future__ import annotations

import logging
import logging.handlers
import threading
import time

import uvicorn

from . import aggregator, collectors, config, db, intelmq_fetch, maintenance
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
    started = time.monotonic()
    # Reference data first: the GUI needs ASN data and allowlists early.
    order = [
        "iptoasn",
        "tranco",
        "umbrella",
        "cisa-kev",
        "epss",
        "euvd",
        "nvd",
        "tor-exits",
        "spamhaus-asndrop",
        "ipsum",
    ]
    native = [f.id for f in FEEDS if f.kind == "native"]
    native = order + [f for f in native if f not in order]
    while not _stop.is_set():
        try:
            aggregator.run_once()
            if time.monotonic() - started > maintenance.START_DELAY:
                maintenance.run_due(_stop)
            intelmq_fetch.start_due(_stop)
            with db.session() as con:
                due = [f for f in native if collectors.due(con, f)]
            for fid in due:
                if _stop.is_set():
                    break
                collectors.run(fid)
                aggregator.run_once()  # keep IntelMQ's queue moving between big downloads
                if time.monotonic() - started > maintenance.START_DELAY:
                    maintenance.run_due(_stop)  # a first run downloads for minutes; do not wait for the end
        except Exception:
            log.exception("scheduler error")
        _stop.wait(15)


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
