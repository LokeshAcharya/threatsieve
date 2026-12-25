"""Paths and user settings. Everything lives inside the project folder."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VAR = Path(os.environ["THREATSIEVE_VAR"]) if os.environ.get("THREATSIEVE_VAR") else ROOT / "var"  # tests set it
LOG_DIR = VAR / "log"
DB_PATH = VAR / "threatsieve.db"  # the tool's own database
EVENTS_DB = VAR / "intelmq-events.db"  # IntelMQ writes raw events here
INTELMQ_ROOT = VAR / "intelmq"  # INTELMQ_ROOT_DIR
VALKEY_SOCKET = VAR / "valkey.sock"
CACHE_DIR = VAR / "cache"  # downloaded feed files
SETTINGS_FILE = VAR / "settings.json"


def _migrate_old_names() -> None:
    """The project was called ti-local: move var/ti.db (and its WAL files) and the log to the new names.
    Runs at import; only acts when the old file exists and the new one does not (the tool is stopped then)."""
    for old, new in (
        (VAR / "ti.db", DB_PATH),
        (VAR / "ti.db-wal", VAR / "threatsieve.db-wal"),
        (VAR / "ti.db-shm", VAR / "threatsieve.db-shm"),
        (LOG_DIR / "ti.log", LOG_DIR / "threatsieve.log"),
    ):
        if old.exists() and not new.exists():
            try:
                old.rename(new)
            except OSError:
                pass


_migrate_old_names()

HOST = "127.0.0.1"
# Demo mode (./threatsieve.sh demo): synthetic data in var/demo, no feeds, no lookups, no network.
DEMO = os.environ.get("THREATSIEVE_DEMO") == "1"
DEMO_OFF = "Turned off in demo mode: the demo uses made-up data and never contacts outside services."
PORT = int(os.environ.get("THREATSIEVE_PORT", "8800"))

# API providers that can take a key. Keys are entered in the GUI (Settings page).
PROVIDERS = {
    "abusech": "abuse.ch Auth-Key (URLhaus, ThreatFox, MalwareBazaar)",
    "abuseipdb": "AbuseIPDB API key",
    "otx": "AlienVault / LevelBlue OTX API key",
    "greynoise": "GreyNoise Community API key (optional)",
    "crowdsec": "CrowdSec CTI API key",
    "virustotal": "VirusTotal API key",
    "urlscan": "urlscan.io API key",
    "pulsedive": "Pulsedive API key",
}

# Sign-up pages (checked 2026-12-21) and what each key is for. Shown on the Settings page.
SERVICES = {
    "abusech": {
        "name": "abuse.ch",
        "signup": "https://auth.abuse.ch/",
        "about": "One free Auth-Key works for all three abuse.ch services: ThreatFox, URLhaus and MalwareBazaar.",
        "lookups": ["threatfox", "urlhaus", "malwarebazaar"],
    },
    "abuseipdb": {
        "name": "AbuseIPDB",
        "signup": "https://www.abuseipdb.com/register",
        "about": (
            "Crowd-sourced abuse reports for IPs. Free: 1,000 checks/day and the blacklist "
            "(IPs at 100 % confidence, up to 10,000) 5×/day."
        ),
        "lookups": ["abuseipdb"],
    },
    "otx": {
        "name": "AlienVault OTX",
        "signup": "https://otx.alienvault.com/",
        "about": "Community threat pulses. Lookups work without a key; the key adds your subscribed-pulse feed.",
        "lookups": ["otx"],
    },
    "greynoise": {
        "name": "GreyNoise",
        "signup": "https://viz.greynoise.io/",
        "about": (
            "Tells internet-wide scanners (often harmless) from targeted attackers. "
            "Without a key: about 10 lookups/day. A free key gives 50/week, but GreyNoise only gives keys "
            "to accounts with a work e-mail (not Gmail, Outlook, ProtonMail…)."
        ),
        "lookups": ["greynoise"],
    },
    "crowdsec": {
        "name": "CrowdSec CTI",
        "signup": "https://app.crowdsec.net/signup",
        "about": "IP reputation from the CrowdSec network: behaviours, attack types, scores. Free: 120 lookups/month.",
        "lookups": ["crowdsec"],
    },
    "virustotal": {
        "name": "VirusTotal",
        "signup": "https://www.virustotal.com/gui/join-us",
        "about": (
            "70+ antivirus engines for hashes, URLs, domains and IPs. "
            "Free: 4 lookups/minute, 500/day; non-commercial use."
        ),
        "lookups": ["virustotal"],
    },
    "urlscan": {
        "name": "urlscan.io",
        "signup": "https://urlscan.io/user/signup",
        "about": (
            "Past scans and screenshots of websites. Works without a key at lower limits; "
            "your account page shows your exact quota."
        ),
        "lookups": ["urlscan"],
    },
    "pulsedive": {
        "name": "Pulsedive",
        "signup": "https://pulsedive.com/register",
        "about": "Risk scores, linked threats and feeds. Without a key: about 10 lookups/day; with a free key: 50/day.",
        "lookups": ["pulsedive"],
    },
}

DEFAULT_SETTINGS = {
    "keys": {k: "" for k in PROVIDERS},
    "allowlist_extra": [],  # your own domains/IPs that must never be flagged
    "auto_enrich": True,  # run no-key enrichers (Shodan InternetDB) when opening an indicator
    "certwatch_enabled": False,  # certificate watch (needs a CertStream server, see threatsieve/certwatch.py)
    "certwatch_url": "ws://127.0.0.1:8803/domains-only",
    "certwatch_keywords": [],  # brand words to look for in new certificates
}

_lock = threading.Lock()


def ensure_dirs() -> None:
    for d in (VAR, LOG_DIR, CACHE_DIR, INTELMQ_ROOT):
        d.mkdir(parents=True, exist_ok=True)


def load_settings() -> dict:
    with _lock:
        data = json.loads(json.dumps(DEFAULT_SETTINGS))
        if SETTINGS_FILE.exists():
            try:
                saved = json.loads(SETTINGS_FILE.read_text())
            except (OSError, ValueError):
                saved = {}
            data["keys"].update({k: v for k, v in saved.get("keys", {}).items() if k in PROVIDERS})
            for k in ("allowlist_extra", "auto_enrich", "certwatch_enabled", "certwatch_url", "certwatch_keywords"):
                if k in saved:
                    data[k] = saved[k]
        return data


def save_settings(data: dict) -> None:
    with _lock:
        ensure_dirs()
        tmp = SETTINGS_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2))
        os.chmod(tmp, 0o600)  # API keys: readable by you only
        tmp.replace(SETTINGS_FILE)


def api_key(provider: str) -> str:
    return (load_settings()["keys"].get(provider) or "").strip()
