"""Certificate watch: new TLS certificates whose names contain your keywords (look-alike / phishing
domains for your brand), from a CertStream-compatible websocket.

Message formats (CaliDog certstream-server README; certstream-server-go internal/models/certstream.go):
  full / lite stream:  {"message_type": "certificate_update", "data": {"leaf_cert": {"all_domains": [...]}}}
  domains-only stream: {"message_type": "dns_entries", "data": ["a.example", ...]}
Clients must ping at least every 60 s (certstream-server-go README); the websockets library pings every 20 s.

Off by default. As of 2026-12-21 the public server wss://certstream.calidog.io/ accepted no connections
in testing, so the Settings default is a local certstream-server-go at ws://127.0.0.1:8803/domains-only.
"""

from __future__ import annotations

import asyncio
import json
import logging
import subprocess
import threading
import time

from . import config, db, ioc, store

log = logging.getLogger("threatsieve.certwatch")
DEFAULT_URL = "ws://127.0.0.1:8803/domains-only"
FEED = "ct-watch"

status = {"state": "off", "detail": "", "since": None, "seen": 0, "matched": 0}

# Local certstream-server-go (installed by "./threatsieve.sh certstream"; v1.10.2, SHA-256 checked against the
# release's checksums.txt). Started only while the watch is on and points at the local address.
LOCAL_BIN = config.ROOT / ".local" / "bin" / "certstream-server-go"
LOCAL_DIR = config.VAR / "certstream"
LOCAL_CONFIG = """# written by threatsieve/certwatch.py
# config keys checked against certstream-server-go internal/config
webserver:
  listen_addr: "127.0.0.1"
  listen_port: 8803
  whitelist:
    - "127.0.0.1/32"
  full_url: "/full-stream"
  lite_url: "/"
  domains_only_url: "/domains-only"
  cert_path: ""
  cert_key_path: ""
  compression_enabled: false
prometheus:
  enabled: false
general:
  disable_default_logs: false
  drop_old_logs: true
  buffer_sizes:
    websocket: 300
    ctlog: 1000
    dispatcher: 10000
  recovery:
    enabled: false
"""
_server: subprocess.Popen | None = None


def _wants_local(url: str) -> bool:
    return url.startswith(("ws://127.0.0.1:8803", "ws://localhost:8803"))


def _ensure_local_server() -> str | None:
    """Start the bundled server if needed. Returns an error text, or None when it is (being) started."""
    global _server
    if _server and _server.poll() is None:
        return None
    if not LOCAL_BIN.exists():
        return (
            "The local CertStream server is not installed. "
            "Run ./threatsieve.sh certstream once, or enter another server address."
        )
    LOCAL_DIR.mkdir(parents=True, exist_ok=True)
    cfg = LOCAL_DIR / "config.yaml"
    cfg.write_text(LOCAL_CONFIG)
    with open(config.LOG_DIR / "certstream.log", "ab") as logf:  # the child keeps its own copy of the handle
        _server = subprocess.Popen(  # noqa: S603 - fixed argv, no shell
            [str(LOCAL_BIN), "--config", str(cfg)],
            cwd=LOCAL_DIR,
            stdout=logf,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
        )
    log.info("started local certstream-server-go (pid %s)", _server.pid)
    time.sleep(3)  # give it a moment to bind before the client connects
    return None


def _stop_local_server() -> None:
    global _server
    if _server and _server.poll() is None:
        _server.terminate()
        try:
            _server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            _server.kill()
        log.info("stopped local certstream-server-go")
    _server = None


_stop = threading.Event()
_thread: threading.Thread | None = None


def domains_in(message: dict) -> list[str]:
    kind = message.get("message_type")
    if kind == "dns_entries":
        names = message.get("data") or []
    elif kind == "certificate_update":
        names = ((message.get("data") or {}).get("leaf_cert") or {}).get("all_domains") or []
    else:
        return []
    out = []
    for n in names:
        if isinstance(n, str):
            d = ioc.norm_domain(n.removeprefix("*."))
            if d:
                out.append(d)
    return out


def matcher(keywords: list[str], allow_extra: list[str]):
    """Return f(domain) -> keyword or None. Skips the user's own domains (allowlist)."""
    kws = sorted({k.strip().lower() for k in keywords if len(k.strip()) >= 4})
    own = [a.strip().lower() for a in allow_extra if a.strip()]

    def match(domain: str) -> str | None:
        if any(domain == o or domain.endswith("." + o) for o in own):
            return None
        for k in kws:
            if k in domain:
                return k
        return None

    return match


_SHARED: set[str] | None = None


def shared_hosting() -> set[str]:
    """Public Suffix List private section: suffixes where anyone can get a subdomain (github.io, pages.dev…)."""
    global _SHARED
    if _SHARED is None:
        p = config.ROOT / "threatsieve" / "data" / "psl_private.txt"
        try:
            _SHARED = {l.strip().lower() for l in p.read_text().splitlines() if l.strip() and not l.startswith("#")}
        except OSError:
            _SHARED = set()
    return _SHARED


def brand_owned(con, domain: str) -> bool:
    """True when the name sits under a well-known site's own domain (zb0.fabric.microsoft.com → microsoft.com
    is a top-100k site), i.e. it is the brand itself, not a lookalike. Walks up the parents; a shared-hosting
    suffix (paypal-login.github.io) stops the walk, because its subdomains belong to whoever registered them."""
    labels = domain.lower().rstrip(".").split(".")
    for i in range(1, len(labels) - 1):
        parent = ".".join(labels[i:])
        if parent in shared_hosting():
            return False
        if store.allowlist_rank(con, parent) is not None:
            return True
    return False


def record(con, domain: str, keyword: str) -> bool:
    """Store a match. Top-list (Tranco/Umbrella) hosts and subdomains of them are ignored. Returns True if stored."""
    if store.allowlist_rank(con, domain) is not None or brand_owned(con, domain):
        return False
    t = db.now()
    with con:
        iid = store.upsert_indicator(con, "domain", domain, t)
        store.upsert_sighting(con, iid, FEED, "phishing", t, {"keyword": keyword})
        store.rescore(con, [iid])
    return True


async def _listen(url: str, match, stop: threading.Event) -> None:
    import websockets

    con = db.connect()
    try:
        async with websockets.connect(url, open_timeout=15, ping_interval=20, ping_timeout=20, max_size=2**23) as ws:
            status.update(state="connected", detail=url, since=db.now())
            log.info("cert watch connected to %s", url)
            settings_at = time.monotonic()
            while not stop.is_set():
                if time.monotonic() - settings_at > 10:
                    settings_at = time.monotonic()
                    s = config.load_settings()
                    if not s.get("certwatch_enabled") or (s.get("certwatch_url") or DEFAULT_URL) != url:
                        return
                    match = matcher(s.get("certwatch_keywords") or [], s.get("allowlist_extra") or [])
                try:
                    raw = await asyncio.wait_for(ws.recv(), timeout=5)
                except TimeoutError:
                    continue
                try:
                    msg = json.loads(raw)
                except ValueError:
                    continue
                for d in domains_in(msg):
                    status["seen"] += 1
                    k = match(d)
                    if k and record(con, d, k):
                        status["matched"] += 1
                        log.info("cert watch: %s matches '%s'", d, k)
    finally:
        con.close()


def _loop() -> None:
    backoff = 5
    while not _stop.is_set():
        s = config.load_settings()
        kws = s.get("certwatch_keywords") or []
        if not s.get("certwatch_enabled") or not kws:
            status.update(state="off", detail="Turned off" if not s.get("certwatch_enabled") else "No keywords")
            _stop_local_server()
            _stop.wait(10)
            continue
        url = s.get("certwatch_url") or DEFAULT_URL
        if _wants_local(url):
            err = _ensure_local_server()
            if err:
                status.update(state="error", detail=err, since=db.now())
                _stop.wait(30)
                continue
        else:
            _stop_local_server()
        try:
            asyncio.run(_listen(url, matcher(kws, s.get("allowlist_extra") or []), _stop))
            backoff = 5
        except Exception as exc:  # noqa: BLE001 - unreachable server, dropped connection…: retry with backoff
            status.update(state="error", detail=f"{url}: {type(exc).__name__}: {exc}"[:240], since=db.now())
            log.warning("cert watch: %s", status["detail"])
            _stop.wait(backoff)
            backoff = min(backoff * 2, 300)


def start() -> None:
    global _thread
    if _thread and _thread.is_alive():
        return
    _stop.clear()
    _thread = threading.Thread(target=_loop, name="certwatch", daemon=True)
    _thread.start()


def stop() -> None:
    _stop.set()
    if _thread and _thread.is_alive():
        _thread.join(timeout=10)
    _stop_local_server()


def recent(con, limit: int = 50) -> list[dict]:
    return [
        dict(r)
        for r in con.execute(
            """SELECT i.value, i.score, i.verdict, s.first_seen, s.detail
               FROM sighting s JOIN indicator i ON i.id=s.indicator_id
           WHERE s.feed=? ORDER BY s.first_seen DESC LIMIT ?""",
            (FEED, limit),
        )
    ]


if __name__ == "__main__":  # manual check: python -m threatsieve.certwatch
    logging.basicConfig(level=logging.INFO)
    start()
    try:
        while True:
            time.sleep(5)
            print(status)
    except KeyboardInterrupt:
        stop()
