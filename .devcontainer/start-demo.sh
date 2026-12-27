#!/bin/bash
# ============================================================
# TCPDump_Project - start the real web dashboard in the sandbox
# Runs `src/logger.sh --web` in the background (loopback only) and waits
# until it answers. Idempotent: if the dashboard is already healthy on the
# port it exits 0 without starting a second copy.
# ============================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PORT="${TCDUMP_SANDBOX_PORT:-8080}"
HOST="127.0.0.1"
STATE_DIR="${TMPDIR:-/tmp}/tcpdump-sandbox"
LOG_FILE="$STATE_DIR/dashboard.log"
PID_FILE="$STATE_DIR/dashboard.pid"
URL="http://$HOST:$PORT/"
HEALTH_URL="${URL}api/state"

say() {
    printf '[sandbox-demo] %s\n' "$*"
}

mkdir -p "$STATE_DIR"

healthy() {
    python3 - "$HEALTH_URL" <<'PY' >/dev/null 2>&1
import json
import sys
import urllib.request

try:
    with urllib.request.urlopen(sys.argv[1], timeout=2) as resp:
        data = json.loads(resp.read().decode("utf-8"))
except Exception:
    raise SystemExit(1)
ok = isinstance(data, dict) and "sessions" in data and "captures" in data and "version" in data
raise SystemExit(0 if ok else 1)
PY
}

wait_healthy() {
    local attempts="$1"
    local i
    for ((i = 0; i < attempts; i++)); do
        if healthy; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

if healthy; then
    say "dashboard already running: $URL"
    exit 0
fi

# A previous start may still be booting (or may be a stale pid file).
if [ -f "$PID_FILE" ]; then
    old_pid="$(cat "$PID_FILE" 2>/dev/null || true)"
    if [ -n "$old_pid" ] && kill -0 "$old_pid" 2>/dev/null; then
        say "previous dashboard process $old_pid is still starting; waiting for it..."
        if wait_healthy 20; then
            say "dashboard ready: $URL"
            exit 0
        fi
        say "previous dashboard process $old_pid is not answering; restarting it"
        kill "$old_pid" 2>/dev/null || true
        sleep 0.5
    fi
    rm -f "$PID_FILE"
fi

if ! command -v python3 >/dev/null 2>&1; then
    say "error: python3 is missing; run 'bash .devcontainer/setup.sh' first"
    exit 1
fi

ARGS=(--host "$HOST" --port "$PORT" --capture-dir "$ROOT/captures")

# Codespaces reaches the loopback-bound dashboard through a forwarded domain
# (<codespace>-<port>.<domain>), so that Host header must be allow-listed.
if [ -n "${CODESPACE_NAME:-}" ]; then
    codespaces_domain="${GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN:-app.github.dev}"
    forwarded_host="${CODESPACE_NAME,,}-${PORT}.${codespaces_domain,,}"
    ARGS+=(--allowed-host "$forwarded_host")
    say "accepting forwarded host: $forwarded_host"
fi
if [ -n "${TCDUMP_SANDBOX_ALLOWED_HOST:-}" ]; then
    ARGS+=(--allowed-host "$TCDUMP_SANDBOX_ALLOWED_HOST")
fi

mkdir -p "$ROOT/captures"
cd "$ROOT"
: > "$LOG_FILE"

say "starting src/logger.sh --web on $URL"
nohup bash "$ROOT/src/logger.sh" --web "${ARGS[@]}" >>"$LOG_FILE" 2>&1 &
pid=$!
printf '%s\n' "$pid" > "$PID_FILE"

for ((i = 0; i < 40; i++)); do
    if healthy; then
        say "dashboard ready: $URL (pid $pid, log $LOG_FILE)"
        exit 0
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
        break
    fi
    sleep 0.5
done

say "error: the dashboard did not become healthy; last log lines:"
tail -n 30 "$LOG_FILE" 2>/dev/null || true
exit 1
