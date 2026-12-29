"""Generate IntelMQ's runtime.yaml from threatsieve/feeds.py and prepare its folders (no root needed).

IntelMQ facts this relies on (IntelMQ 3.5.0 source):
- INTELMQ_ROOT_DIR moves etc/, var/log, var/run, var/lib under that folder.
- A top-level `global:` block in runtime.yaml supplies defaults for every bot.
- Redis/Valkey host may be a Unix socket path.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

from ruamel.yaml import YAML

from . import config
from .db import EVENT_FIELDS
from .feeds import FEEDS, PARSERS

ETC = config.INTELMQ_ROOT / "etc"
RUNTIME = ETC / "runtime.yaml"
OUTPUT_BOT = "sqlite-output"
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) threatsieve/0.1"


def env() -> dict:
    """Environment for intelmqctl and the bots it starts (they are found on PATH)."""
    e = dict(os.environ)
    e["INTELMQ_ROOT_DIR"] = str(config.INTELMQ_ROOT) + "/"
    venv_bin = str(Path(sys.executable).parent)
    e["PATH"] = venv_bin + os.pathsep + e.get("PATH", "")
    e["PYTHONWARNINGS"] = "ignore::UserWarning"  # pkg_resources deprecation notice
    return e


def build_runtime() -> dict:
    sock = str(config.VALKEY_SOCKET)
    rt: dict = {
        "global": {
            "process_manager": "intelmq",
            "source_pipeline_broker": "redis",
            "destination_pipeline_broker": "redis",
            "source_pipeline_host": sock,
            "destination_pipeline_host": sock,
            "statistics_host": sock,
            "logging_handler": "file",
            "logging_level": "INFO",
            "error_procedure": "pass",
            "error_log_message": False,
            "error_dump_message": False,  # don't grow .dump files from odd feed lines
            "error_max_retries": 3,
            "http_user_agent": USER_AGENT,
            "http_timeout_sec": 60,
            "http_timeout_max_tries": 3,
            "log_processed_messages_count": 5000,
            "log_processed_messages_seconds": 900,
        }
    }
    used_parsers = set()
    for f in FEEDS:
        if f.kind != "intelmq" or not f.enabled:
            continue
        used_parsers.add(f.parser)
        rt[f"{f.id}-collector"] = {
            "bot_id": f"{f.id}-collector",
            "name": f.name,
            "description": f"Fetch {f.name}",
            "group": "Collector",
            "groupname": "collectors",
            "module": "intelmq.bots.collectors.http.collector_http",
            # Not started with the botnet but one by one when due (intelmq_fetch.py); exits when done.
            # For IntelMQ "enabled: false" only means that: an explicit "start" still works.
            "enabled": False,
            "run_mode": "scheduled",
            "parameters": {
                "http_url": f.url,
                "error_max_retries": 0,  # one failed try is enough; the scheduler asks again later
                "name": f.id,  # becomes feed.name → maps back to the catalog
                "provider": f.provider,
                "documentation": f.homepage,
                "destination_queues": {"_default": [f"{f.parser}-parser-queue"]},
            },
        }
    for key in sorted(used_parsers):
        p = PARSERS[key]
        rt[f"{key}-parser"] = {
            "bot_id": f"{key}-parser",
            "name": f"{key} parser",
            "description": f"Parse {key} feeds",
            "group": "Parser",
            "groupname": "parsers",
            "module": p["module"],
            "enabled": True,
            "run_mode": "continuous",
            "parameters": {**p["parameters"], "destination_queues": {"_default": [f"{OUTPUT_BOT}-queue"]}},
        }
    rt[OUTPUT_BOT] = {
        "bot_id": OUTPUT_BOT,
        "name": "SQLite output",
        "description": "Write events to the local SQLite events table",
        "group": "Output",
        "groupname": "outputs",
        "module": "intelmq.bots.outputs.sql.output",
        "enabled": True,
        "run_mode": "continuous",
        "parameters": {
            "engine": "sqlite",
            "database": str(config.EVENTS_DB),
            "table": "events",
            "fields": EVENT_FIELDS,
            "jsondict_as_string": True,
            "autocommit": True,
        },
    }
    return rt


BOT_ID_RE = re.compile(r"^[0-9a-zA-Z-]+$")  # IntelMQ rejects anything else at bot start


def write_runtime() -> Path:
    ETC.mkdir(parents=True, exist_ok=True)
    runtime = build_runtime()
    bad = [b for b in runtime if b != "global" and not BOT_ID_RE.match(b)]
    if bad:
        raise ValueError(f"Invalid IntelMQ bot ids (only letters, digits, '-'): {bad}")
    yaml = YAML()
    yaml.default_flow_style = False
    with RUNTIME.open("w") as fh:
        yaml.dump(runtime, fh)
    return RUNTIME


def setup() -> None:
    """Equivalent of `intelmqsetup --skip-ownership`, limited to what we need."""
    import intelmq

    for d in ("etc", "var/log", "var/run", "var/lib/bots"):
        (config.INTELMQ_ROOT / d).mkdir(parents=True, exist_ok=True)
    pkg_etc = Path(intelmq.__file__).parent / "etc"
    harm = ETC / "harmonization.conf"
    if not harm.exists():
        shutil.copy(pkg_etc / "harmonization.conf", harm)
    write_runtime()
    # Creates/updates the state file, exactly like intelmqsetup does.
    ctl("upgrade-config", "--no-backup", check=False)


def ctl(*args: str, check: bool = True, timeout: int = 300) -> subprocess.CompletedProcess:
    cmd = [str(Path(sys.executable).parent / "intelmqctl"), *args]
    return subprocess.run(cmd, env=env(), capture_output=True, text=True, timeout=timeout, check=check)  # noqa: S603 - fixed argv, no shell


def bot_ids_for_feed(feed_id: str) -> list[str]:
    return [f"{feed_id}-collector"]
