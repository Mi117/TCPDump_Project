#!/bin/bash
# ============================================================
# TCPDump_Project - Codespaces / dev container setup
# Installs tcpdump + python3 and prepares the repository so the real
# toolkit can capture traffic inside this disposable Linux sandbox.
# Idempotent: safe to run again on an existing container.
# ============================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

say() {
    printf '[sandbox-setup] %s\n' "$*"
}

as_root() {
    if [ "$(id -u)" -eq 0 ]; then
        "$@"
    else
        sudo "$@"
    fi
}

if [ "$(id -u)" -ne 0 ] && ! command -v sudo >/dev/null 2>&1; then
    say "error: sudo is required to install tcpdump and python3"
    exit 1
fi

# ---------------------------------------------------------------- packages
missing=()
if ! command -v tcpdump >/dev/null 2>&1; then
    missing+=(tcpdump)
fi
if ! command -v python3 >/dev/null 2>&1; then
    missing+=(python3)
fi

if [ "${#missing[@]}" -gt 0 ]; then
    say "installing packages: ${missing[*]}"
    as_root apt-get update -qq
    as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "${missing[@]}"
    hash -r || true
fi

if ! command -v tcpdump >/dev/null 2>&1; then
    say "error: tcpdump is not installed"
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1 ||
    ! python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)'; then
    say "error: Python 3.8+ is required for the web dashboard"
    exit 1
fi

say "tcpdump: $(command -v tcpdump)"
say "python3: $(python3 --version 2>&1)"

# ---------------------------------------------------------------- repository
chmod +x "$ROOT/src/logger.sh" "$ROOT/src/menu.sh"
for script in "$ROOT"/scripts/*.sh "$ROOT"/tests/*.sh; do
    [ -e "$script" ] || continue
    chmod +x "$script"
done

mkdir -p "$ROOT/captures"
chmod 755 "$ROOT/captures"

# The dashboard starts captures with `sudo tcpdump`; passwordless sudo is the
# default for the container user in GitHub Codespaces / devcontainers images.
if [ "$(id -u)" -eq 0 ] || sudo -n true 2>/dev/null; then
    say "sudo: non-interactive capture available"
else
    say "warning: passwordless sudo is not available, so real captures started by the"
    say "         dashboard may fail. Run 'sudo -v' once or configure sudoers for tcpdump."
fi

# ---------------------------------------------------------------- summary
say "ready."
say "  dashboard: starts automatically on port 8080 (bash .devcontainer/start-demo.sh)"
say "  CLI:       ./src/logger.sh --help"
say "  TUI:       ./src/logger.sh --menu"
say "  notes:     docs/SANDBOX.md"
