#!/usr/bin/env bash
# ti.sh: one command for the local threat-intelligence tool.
#
#   ./ti.sh             start everything (Valkey → IntelMQ bots → scheduler + GUI) and open the GUI.
#                       Ctrl+C (or "Shut down" in the GUI) stops everything again.
#   ./ti.sh install     one-time setup (also runs automatically on first start)
#   ./ti.sh stop        stop everything (when started with --background or from the app menu)
#   ./ti.sh status      show what is running
#   ./ti.sh logs        follow the logs
#   ./ti.sh lookup X    look up an IP/domain/URL/hash/CVE from the terminal
#   ./ti.sh update      fetch all feeds now
#   ./ti.sh desktop     add "Threat Intel" to your applications menu
#   ./ti.sh certstream  install the local CertStream server for the certificate watch (optional)
#   ./ti.sh test        run the unit tests (offline, uses a temporary data folder)
#   ./ti.sh --background   start without keeping the terminal (used by the menu entry)
set -euo pipefail

ROOT="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
cd "$ROOT"
VAR="$ROOT/var"
LOG="$VAR/log"
VENV="$ROOT/.venv"
PY="$VENV/bin/python"
LOCAL="$ROOT/.local"
SOCK="$VAR/valkey.sock"
PORT="${TI_PORT:-8800}"
URL="http://127.0.0.1:$PORT"
APP_PID_FILE="$VAR/ti.pid"
SUP_PID_FILE="$VAR/ti-supervisor.pid"
VALKEY_VERSION="9.2.2"            # latest stable on 2026-12-21 (same as Arch's package)
PY_VERSION="3.13"                 # IntelMQ 3.5.0 supports up to Python 3.13

export INTELMQ_ROOT_DIR="$VAR/intelmq/"
export PATH="$VENV/bin:$LOCAL/bin:$HOME/.local/bin:$PATH"
export PYTHONWARNINGS="ignore::UserWarning"
export TI_PORT="$PORT"

if [[ -t 1 ]]; then B=$'\e[1m'; G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; D=$'\e[2m'; N=$'\e[0m'; else B=; G=; Y=; R=; D=; N=; fi
say()  { printf '%s\n' "${B}▸${N} $*"; }
ok()   { printf '%s\n' "  ${G}✓${N} $*"; }
warn() { printf '%s\n' "  ${Y}!${N} $*" >&2; }
die()  { printf '%s\n' "${R}✗ $*${N}" >&2; exit 1; }
ask()  { # ask "question" default(y/n) → returns 0 for yes
  local def="${2:-n}" ans
  [[ -t 0 ]] || { [[ $def == y ]]; return; }
  read -r -p "  $1 [$( [[ $def == y ]] && echo Y/n || echo y/N )] " ans || true
  ans="${ans:-$def}"; [[ ${ans,,} == y* ]]
}

# ---------------------------------------------------------------- install
find_valkey() {
  local c
  for c in "$LOCAL/bin/valkey-server" "$(command -v valkey-server 2>/dev/null || true)" "$(command -v redis-server 2>/dev/null || true)"; do
    [[ -n "$c" && -x "$c" ]] && { echo "$c"; return 0; }
  done
  return 1
}
find_cli() {
  local srv; srv="$(find_valkey)" || return 1
  local dir; dir="$(dirname "$srv")"
  for c in "$dir/valkey-cli" "$dir/redis-cli" "$(command -v valkey-cli 2>/dev/null || true)" "$(command -v redis-cli 2>/dev/null || true)"; do
    [[ -n "$c" && -x "$c" ]] && { echo "$c"; return 0; }
  done
  return 1
}

install_uv() {
  command -v uv >/dev/null && return 0
  say "Installing uv (Python manager, user-level, no root)"
  if command -v pipx >/dev/null; then pipx install uv >/dev/null && ok "uv installed with pipx" && return 0; fi
  if command -v pacman >/dev/null && ask "Install uv with 'sudo pacman -S uv'?" y; then sudo pacman -S --needed --noconfirm uv && return 0; fi
  if command -v pip >/dev/null; then pip install --user --break-system-packages uv >/dev/null 2>&1 && return 0; fi
  die "Could not install uv. Install it (https://docs.astral.sh/uv/) and run ./ti.sh install again."
}

install_valkey() {
  if srv="$(find_valkey)"; then ok "Valkey/Redis server: $srv"; return 0; fi
  say "A Valkey (Redis-compatible) server is needed for IntelMQ's queues"
  if command -v pacman >/dev/null && ask "Install it system-wide with 'sudo pacman -S valkey'? (No = build privately in this folder, ~1 min)" n; then
    sudo pacman -S --needed --noconfirm valkey && find_valkey >/dev/null && { ok "Valkey installed"; return 0; }
    warn "pacman install failed; building from source instead"
  fi
  command -v make >/dev/null && command -v cc >/dev/null || die "Building Valkey needs 'make' and a C compiler (e.g. sudo pacman -S base-devel)."
  mkdir -p "$LOCAL/src"
  local tgz="$LOCAL/src/valkey-$VALKEY_VERSION.tar.gz"
  [[ -f $tgz ]] || curl -fsSL --retry 3 -o "$tgz" "https://github.com/valkey-io/valkey/archive/refs/tags/$VALKEY_VERSION.tar.gz"
  rm -rf "$LOCAL/src/valkey-$VALKEY_VERSION"; tar -xzf "$tgz" -C "$LOCAL/src"
  say "Building Valkey $VALKEY_VERSION (log: $LOCAL/src/valkey-build.log)"
  ( cd "$LOCAL/src/valkey-$VALKEY_VERSION" && make -j"$(nproc)" BUILD_TLS=no >"$LOCAL/src/valkey-build.log" 2>&1 \
      && make PREFIX="$LOCAL" install >>"$LOCAL/src/valkey-build.log" 2>&1 ) || die "Valkey build failed, see $LOCAL/src/valkey-build.log"
  ok "Valkey built into $LOCAL/bin"
}

cmd_install() {
  say "Installing into $ROOT"
  command -v curl >/dev/null || die "curl is required"
  install_uv
  say "Python $PY_VERSION environment"
  uv python install "$PY_VERSION" >/dev/null
  [[ -x $PY ]] || uv venv --python "$PY_VERSION" "$VENV" >/dev/null
  uv pip install --python "$PY" -q -r requirements.txt
  ok "Python packages installed ($("$PY" -c 'import intelmq;print("IntelMQ",intelmq.__version__)' 2>/dev/null))"
  install_valkey
  mkdir -p "$VAR" "$LOG"
  "$PY" -m ti.cli init >/dev/null && ok "Databases and IntelMQ configuration ready"
  if [[ ! -f "$HOME/.local/share/applications/threat-intel.desktop" ]] && [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]] \
     && ask "Add 'Threat Intel' to your applications menu?" y; then cmd_desktop; fi
  say "${G}Installed.${N} Start it with: ${B}./ti.sh${N}"
}

# certstream-server-go (for the optional certificate watch). Pinned release, SHA-256 checked
# against the release's own checksums file before it is installed.
CSG_VERSION="1.10.2"
cmd_certstream() {
  local arch
  case "$(uname -m)" in
    x86_64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; armv7l|armv6l) arch=arm ;; i?86) arch=i386 ;;
    *) die "No certstream-server-go build for $(uname -m)" ;;
  esac
  local name="certstream-server-go_${CSG_VERSION}_linux_${arch}"
  local base="https://github.com/d-Rickyy-b/certstream-server-go/releases/download/v${CSG_VERSION}"
  local tmp; tmp="$(mktemp -d)"
  say "Downloading certstream-server-go v$CSG_VERSION ($arch)"
  curl -fsSL --max-time 300 -o "$tmp/$name" "$base/$name" || { rm -rf "$tmp"; die "Download failed"; }
  curl -fsSL --max-time 60 -o "$tmp/sums.txt" "$base/certstream-server-go_${CSG_VERSION}_checksums.txt" \
    || { rm -rf "$tmp"; die "Could not download the checksums file"; }
  ( cd "$tmp" && grep " $name\$" sums.txt | sha256sum -c --quiet - ) || { rm -rf "$tmp"; die "Checksum mismatch: not installed"; }
  mkdir -p "$LOCAL/bin"
  install -m 755 "$tmp/$name" "$LOCAL/bin/certstream-server-go"
  rm -rf "$tmp"
  ok "Installed (checksum verified). Turn it on under Watchlist → Certificate watch; it runs only while the watch is on."
}

cmd_desktop() {
  local dir="$HOME/.local/share/applications"; mkdir -p "$dir"
  install -m 644 "$ROOT/ti/static/icon.svg" "$HOME/.local/share/icons/threat-intel.svg" 2>/dev/null \
    || { mkdir -p "$HOME/.local/share/icons" && cp "$ROOT/ti/static/icon.svg" "$HOME/.local/share/icons/threat-intel.svg"; }
  cat >"$dir/threat-intel.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Threat Intel
Comment=Local threat-intelligence aggregator
Exec="$ROOT/ti.sh" --background
Icon=$HOME/.local/share/icons/threat-intel.svg
Terminal=false
Categories=Network;Security;System;
Actions=stop;

[Desktop Action stop]
Name=Shut down Threat Intel
Exec="$ROOT/ti.sh" stop
EOF
  command -v update-desktop-database >/dev/null && update-desktop-database "$dir" >/dev/null 2>&1 || true
  ok "Added 'Threat Intel' to the applications menu"
}

# ---------------------------------------------------------------- services
valkey_up() { local cli; cli="$(find_cli)" || return 1; [[ -S $SOCK ]] && "$cli" -s "$SOCK" ping 2>/dev/null | grep -q PONG; }

start_valkey() {
  valkey_up && { ok "Valkey already running"; return 0; }
  local srv; srv="$(find_valkey)" || die "No Valkey/Redis server found; run ./ti.sh install"
  rm -f "$SOCK"
  cat >"$VAR/valkey.conf" <<EOF
# Private queue server for IntelMQ (Unix socket only, no network port, no disk persistence)
port 0
unixsocket $SOCK
unixsocketperm 700
daemonize yes
pidfile $VAR/valkey.pid
logfile $LOG/valkey.log
dir $VAR
save ""
appendonly no
maxmemory 2gb
maxmemory-policy noeviction
EOF
  "$srv" "$VAR/valkey.conf"
  for _ in $(seq 50); do valkey_up && { ok "Valkey started (socket $SOCK)"; return 0; }; sleep 0.1; done
  die "Valkey did not start; see $LOG/valkey.log"
}

stop_valkey() {
  local cli; cli="$(find_cli)" || return 0
  valkey_up && "$cli" -s "$SOCK" shutdown nosave >/dev/null 2>&1 || true
  rm -f "$SOCK"
}

start_intelmq() {
  "$PY" -c 'from ti import db, intelmq_conf as c; c.write_runtime(db.disabled_intelmq_feeds())'
  local out; out="$(intelmqctl start 2>&1 || true)"
  local n_run n_all
  n_run="$(grep -c ' is running' <<<"$out" || true)"; n_all="$(grep -c '^Starting ' <<<"$out" || true)"
  # "Starting Botnet..." is counted too
  ok "IntelMQ bots: $((n_run > 0 ? n_run - 1 : 0)) running"
  grep -iE 'failed|error|not running|stopped' <<<"$out" | sed 's/^/    /' >&2 || true
}

stop_intelmq() {
  intelmqctl stop >/dev/null 2>&1 || true
  # Wait until every bot from this project's venv has exited; force-stop stragglers after 15 s.
  local pat="$VENV/bin/intelmq\.bots"
  for _ in $(seq 75); do pgrep -f "$pat" >/dev/null || return 0; sleep 0.2; done
  pkill -TERM -f "$pat" 2>/dev/null || true; sleep 2; pkill -KILL -f "$pat" 2>/dev/null || true
}

app_alive() { [[ -f $APP_PID_FILE ]] && kill -0 "$(cat "$APP_PID_FILE")" 2>/dev/null; }
gui_up() { curl -fsS --max-time 2 "$URL/health" 2>/dev/null | grep -q '"ok":true'; }

open_gui() {
  [[ ${TI_NO_BROWSER:-0} == 1 ]] && return 0
  if [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]] && command -v xdg-open >/dev/null; then
    xdg-open "$URL" >/dev/null 2>&1 &
  else
    say "Open $URL in your browser"
  fi
}

CLEANED=0
cleanup() {
  [[ $CLEANED == 1 ]] && return; CLEANED=1
  trap - INT TERM HUP
  printf '\n'; say "Stopping all services"
  if app_alive; then kill -TERM "$(cat "$APP_PID_FILE")" 2>/dev/null || true
    for _ in $(seq 100); do app_alive || break; sleep 0.2; done
    app_alive && kill -KILL "$(cat "$APP_PID_FILE")" 2>/dev/null || true
  fi
  rm -f "$APP_PID_FILE"; ok "GUI and scheduler stopped"
  stop_intelmq; ok "IntelMQ bots stopped"
  stop_valkey; ok "Valkey stopped"
  rm -f "$SUP_PID_FILE"
  say "All stopped. Run ./ti.sh to start again."
}

cmd_run() {
  [[ -x $PY ]] && find_valkey >/dev/null || { say "First start: running the installer"; cmd_install; }
  mkdir -p "$VAR" "$LOG"
  if gui_up; then ok "Already running"; open_gui; exit 0; fi
  if curl -s --max-time 1 -o /dev/null "http://127.0.0.1:$PORT/" 2>/dev/null; then
    die "Port $PORT is used by another program. Start with a different port: TI_PORT=8810 ./ti.sh"
  fi
  echo $$ >"$SUP_PID_FILE"
  trap 'cleanup; exit 130' INT TERM HUP
  say "Starting Threat Intel"
  start_valkey
  start_intelmq
  "$PY" -m ti.app >>"$LOG/app.out" 2>&1 &
  echo $! >"$APP_PID_FILE"
  for i in $(seq 120); do
    gui_up && break
    app_alive || { cleanup; die "The GUI failed to start; see $LOG/app.out and $LOG/ti.log"; }
    sleep 0.25
  done
  gui_up || { cleanup; die "The GUI did not answer within 30 s; see $LOG/ti.log"; }
  ok "GUI ready at ${B}$URL${N}"
  open_gui
  say "Running. ${D}Press Ctrl+C here (or use “Shut down” in the GUI) to stop everything.${N}"
  # Wait for the app to exit (GUI shutdown button, crash) or for Ctrl+C.
  while app_alive; do sleep 1 & wait $! || true; done
  cleanup
}

cmd_background() {
  if gui_up; then open_gui; exit 0; fi
  mkdir -p "$LOG"
  setsid nohup "$ROOT/ti.sh" run >>"$LOG/supervisor.log" 2>&1 < /dev/null &
  disown || true
  say "Starting in the background (log: $LOG/supervisor.log). Stop with: ./ti.sh stop"
}

cmd_stop() {
  if [[ -f $SUP_PID_FILE ]] && kill -0 "$(cat "$SUP_PID_FILE")" 2>/dev/null; then
    kill -TERM "$(cat "$SUP_PID_FILE")"
    for _ in $(seq 150); do [[ -f $SUP_PID_FILE ]] || break; sleep 0.2; done
  fi
  # Make sure each part is down even if the supervisor had died.
  if app_alive; then kill -TERM "$(cat "$APP_PID_FILE")" 2>/dev/null || true; sleep 2; fi
  rm -f "$APP_PID_FILE" "$SUP_PID_FILE"
  stop_intelmq; stop_valkey
  pkill -TERM -x -f "$LOCAL/bin/certstream-server-go --config .*" 2>/dev/null || true
  ok "Stopped"
}

cmd_status() {
  gui_up && ok "GUI: $URL" || warn "GUI: not running"
  valkey_up && ok "Valkey: running" || warn "Valkey: not running"
  if valkey_up; then
    local st; st="$(intelmqctl --type json status 2>/dev/null || echo '{}')"
    "$PY" - "$st" <<'EOF'
import json, sys
d = json.loads(sys.argv[1] or "{}")
run = [k for k, v in d.items() if v == "running"]
print(f"  IntelMQ: {len(run)}/{len(d)} bots running")
for k, v in sorted(d.items()):
    if v != "running":
        print(f"    {k}: {v}")
EOF
  fi
  [[ -x $PY ]] && "$PY" -m ti.cli stats 2>/dev/null | head -5 || true
}

cmd_logs() { touch "$LOG/ti.log"; exec tail -n 40 -F "$LOG/ti.log" "$LOG/app.out" "$VAR"/intelmq/var/log/*.log; }

cmd_update() {
  [[ -x $PY ]] || die "Run ./ti.sh install first"
  "$PY" -m ti.cli collect
  if valkey_up; then
    local bot
    for bot in $("$PY" -c 'from ti import db; from ti.feeds import FEEDS; off=db.disabled_intelmq_feeds(); print(" ".join(f.id+"-collector" for f in FEEDS if f.kind=="intelmq" and f.id not in off))'); do
      intelmqctl restart "$bot" >/dev/null 2>&1 || warn "could not restart $bot"
    done
    ok "IntelMQ collectors restarted (each downloads its feed on start)"; fi
}

case "${1:-run}" in
  run|start) cmd_run ;;
  --background|background) cmd_background ;;
  install) cmd_install ;;
  stop) cmd_stop ;;
  status) cmd_status ;;
  logs) cmd_logs ;;
  lookup) shift; [[ $# -gt 0 ]] || die "Usage: ./ti.sh lookup <value>"; exec "$PY" -m ti.cli lookup "$@" ;;
  update) cmd_update ;;
  desktop) cmd_desktop ;;
  certstream) cmd_certstream ;;
  test) [[ -x $VENV/bin/python ]] || die "Not installed yet; run ./ti.sh install"; cd "$ROOT" && exec "$VENV/bin/python" -m unittest discover -s tests -v ;;
  -h|--help|help) sed -n '2,/^set -euo/{/^#/p}' "$0" | sed 's/^# \{0,1\}//' ;;
  *) die "Unknown command '$1'. Try ./ti.sh help" ;;
esac
