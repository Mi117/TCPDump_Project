#!/bin/bash
# ============================================================
# TCPDump_Project - script checks
# Validates shebangs and bash syntax for every project script.
# Uses only bash builtins for path resolution and file reading,
# so it also runs on minimal shells / Windows Git Bash.
# ============================================================
set -u

# Resolve the repository root without external tools (no dirname).
SCRIPT_DIR="${0%/*}"
if [ "$SCRIPT_DIR" = "$0" ]; then
    SCRIPT_DIR="."
fi
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

TMP_INPUT="$(mktemp)"
TMP_OUTPUT="$(mktemp)"
TMP_WEB="$(mktemp)"
TMP_FAKEBIN=""
trap 'rm -f "$TMP_INPUT" "$TMP_OUTPUT" "$TMP_WEB"; [ -z "$TMP_FAKEBIN" ] || rm -rf "$TMP_FAKEBIN"' EXIT

FAILED=0

echo "== shebang checks =="
for f in "$ROOT"/src/*.sh "$ROOT"/scripts/*.sh "$ROOT"/tests/*.sh "$ROOT"/.devcontainer/*.sh; do
    [ -e "$f" ] || continue
    first=""
    IFS= read -r first < "$f" || true
    if [ "$first" = "#!/bin/bash" ]; then
        echo "OK   $f"
    else
        echo "FAIL $f (missing or invalid #!/bin/bash)"
        FAILED=1
    fi
done

echo
echo "== bash -n syntax checks =="
for f in "$ROOT"/src/*.sh "$ROOT"/scripts/*.sh "$ROOT"/tests/*.sh "$ROOT"/.devcontainer/*.sh; do
    [ -e "$f" ] || continue
    if bash -n "$f"; then
        echo "OK   $f"
    else
        echo "FAIL $f"
        FAILED=1
    fi
done

if command -v shellcheck >/dev/null 2>&1; then
    echo
    echo "== shellcheck =="
    for f in "$ROOT"/src/*.sh "$ROOT"/scripts/*.sh "$ROOT"/tests/*.sh "$ROOT"/.devcontainer/*.sh; do
        [ -e "$f" ] || continue
        if shellcheck "$f"; then
            echo "OK   $f"
        else
            echo "FAIL $f"
            FAILED=1
        fi
    done
else
    echo
    echo "shellcheck not installed - skipped"
fi

echo
echo "== smoke checks =="
if bash "$ROOT/src/logger.sh" --help | grep -q -- "--preset"; then
    echo "OK   logger.sh --help mentions --preset"
else
    echo "FAIL logger.sh --help missing --preset"
    FAILED=1
fi

if bash "$ROOT/src/logger.sh" --preset invalid 2>/dev/null; then
    echo "FAIL logger.sh accepted invalid preset"
    FAILED=1
else
    echo "OK   logger.sh rejects invalid preset"
fi

if bash "$ROOT/src/logger.sh" --help | grep -q -- "--stats-interval"; then
    echo "OK   logger.sh --help mentions --stats-interval"
else
    echo "FAIL logger.sh --help missing --stats-interval"
    FAILED=1
fi

if bash "$ROOT/src/logger.sh" --help | grep -q -- "--summary"; then
    echo "OK   logger.sh --help mentions --summary"
else
    echo "FAIL logger.sh --help missing --summary"
    FAILED=1
fi

if bash "$ROOT/src/logger.sh" --stats-interval abc 2>/dev/null; then
    echo "FAIL logger.sh accepted invalid --stats-interval"
    FAILED=1
else
    echo "OK   logger.sh rejects invalid --stats-interval"
fi

if bash "$ROOT/src/logger.sh" --summary-format nope 2>/dev/null; then
    echo "FAIL logger.sh accepted invalid --summary-format"
    FAILED=1
else
    echo "OK   logger.sh rejects invalid --summary-format"
fi

if bash "$ROOT/src/logger.sh" --help | grep -q -- "--menu"; then
    echo "OK   logger.sh --help mentions --menu"
else
    echo "FAIL logger.sh --help missing --menu"
    FAILED=1
fi

if bash "$ROOT/src/logger.sh" --help | grep -q -- "--report-from"; then
    echo "OK   logger.sh --help mentions --report-from"
else
    echo "FAIL logger.sh --help missing --report-from"
    FAILED=1
fi

if bash "$ROOT/src/logger.sh" --help | grep -q -- "--dry-run"; then
    echo "OK   logger.sh --help mentions --dry-run"
else
    echo "FAIL logger.sh --help missing --dry-run"
    FAILED=1
fi

if bash "$ROOT/src/logger.sh" --dry-run --preset dns -o x.pcap 2>/dev/null | grep -q "dry-run"; then
    echo "OK   logger.sh --dry-run prints command"
else
    echo "FAIL logger.sh --dry-run missing output"
    FAILED=1
fi

if [ -f "$ROOT/src/menu.sh" ]; then
    echo "OK   src/menu.sh exists"
else
    echo "FAIL src/menu.sh missing"
    FAILED=1
fi

if bash -n "$ROOT/src/menu.sh" 2>/dev/null; then
    echo "OK   menu.sh bash -n passes"
else
    echo "FAIL menu.sh bash -n fails"
    FAILED=1
fi

if bash "$ROOT/src/menu.sh" --help 2>/dev/null | grep -q "Capture wizard"; then
    echo "OK   menu.sh --help works without a TTY"
else
    echo "FAIL menu.sh --help"
    FAILED=1
fi

menu_tty_out="$(printf '' | bash "$ROOT/src/menu.sh" 2>&1)"
menu_tty_rc=$?
if [ "$menu_tty_rc" -ne 0 ] && printf '%s' "$menu_tty_out" | grep -q "interactive terminal"; then
    echo "OK   menu.sh refuses non-TTY input"
else
    echo "FAIL menu.sh non-TTY handling (rc=$menu_tty_rc)"
    FAILED=1
fi

logger_menu_out="$(printf '' | bash "$ROOT/src/logger.sh" --menu 2>&1)"
logger_menu_rc=$?
if [ "$logger_menu_rc" -ne 0 ] && printf '%s' "$logger_menu_out" | grep -q "interactive terminal"; then
    echo "OK   logger.sh --menu refuses non-TTY input"
else
    echo "FAIL logger.sh --menu non-TTY handling (rc=$logger_menu_rc)"
    FAILED=1
fi

dry_out="$(bash "$ROOT/src/logger.sh" --dry-run --preset dns -f "host 8.8.8.8" -i eth0 -o dns.pcap 2>/dev/null)"
if printf '%s' "$dry_out" | grep -q "port 53" && printf '%s' "$dry_out" | grep -q "host 8.8.8.8"; then
    echo "OK   logger.sh --dry-run combines preset and filter"
else
    echo "FAIL logger.sh --dry-run preset/filter output"
    FAILED=1
fi

if bash "$ROOT/src/logger.sh" --report-from "$ROOT/no-such-file.pcap" >/dev/null 2>&1; then
    echo "FAIL logger.sh accepted a missing --report-from file"
    FAILED=1
else
    echo "OK   logger.sh rejects a missing --report-from file"
fi

printf 'abc' > "$TMP_INPUT"
report_json="$(bash "$ROOT/src/logger.sh" --report-from "$TMP_INPUT" --summary-format json 2>/dev/null)"
if printf '%s' "$report_json" | grep -q '"size_bytes":3' && printf '%s' "$report_json" | grep -q '"output":'; then
    echo "OK   logger.sh --report-from prints JSON summary"
else
    echo "FAIL logger.sh --report-from JSON summary"
    FAILED=1
fi

if bash "$ROOT/src/logger.sh" --report-from "$TMP_INPUT" --summary-format json --summary-file "$TMP_OUTPUT" >/dev/null 2>&1 \
    && grep -q '"size_bytes":3' "$TMP_OUTPUT"; then
    echo "OK   logger.sh --report-from writes summary file"
else
    echo "FAIL logger.sh --report-from summary file"
    FAILED=1
fi

# A failing tcpdump/tshark/capinfos on a non-pcap file must not abort the report
# (regression: set -e + pipefail aborted --report-from on Linux CI runners).
TMP_FAKEBIN="$(mktemp -d)"
cat > "$TMP_FAKEBIN/tcpdump" <<'FAKE'
#!/bin/sh
echo "tcpdump: invalid capture file" >&2
exit 1
FAKE
chmod +x "$TMP_FAKEBIN/tcpdump"
report_json_fail="$(PATH="$TMP_FAKEBIN:$PATH" bash "$ROOT/src/logger.sh" --report-from "$TMP_INPUT" --summary-format json 2>/dev/null)"
report_json_rc=$?
if [ "$report_json_rc" -eq 0 ] \
    && printf '%s' "$report_json_fail" | grep -q '"size_bytes":3' \
    && printf '%s' "$report_json_fail" | grep -q '"packets":"N/A"'; then
    echo "OK   logger.sh --report-from survives a failing tcpdump"
else
    echo "FAIL logger.sh --report-from with failing tcpdump (rc=$report_json_rc)"
    FAILED=1
fi
report_text_fail="$(PATH="$TMP_FAKEBIN:$PATH" bash "$ROOT/src/logger.sh" --report-from "$TMP_INPUT" 2>/dev/null)"
report_text_rc=$?
if [ "$report_text_rc" -eq 0 ] && printf '%s' "$report_text_fail" | grep -q "=== TCPDump Capture Summary ==="; then
    echo "OK   logger.sh text summary survives a failing tcpdump"
else
    echo "FAIL logger.sh text summary with failing tcpdump (rc=$report_text_rc)"
    FAILED=1
fi

if bash "$ROOT/src/logger.sh" -i >/dev/null 2>&1; then
    echo "FAIL logger.sh accepted an option without its argument"
    FAILED=1
else
    echo "OK   logger.sh rejects an option without its argument"
fi

if bash "$ROOT/src/logger.sh" --count nope >/dev/null 2>&1; then
    echo "FAIL logger.sh accepted invalid --count"
    FAILED=1
else
    echo "OK   logger.sh rejects invalid --count"
fi

if bash "$ROOT/src/logger.sh" --help | grep -q -- "--web"; then
    echo "OK   logger.sh --help mentions --web"
else
    echo "FAIL logger.sh --help missing --web"
    FAILED=1
fi

if [ -f "$ROOT/tests/test_menu.sh" ]; then
    echo
    echo "== menu library checks =="
    if bash "$ROOT/tests/test_menu.sh"; then
        echo "OK   menu library checks"
    else
        echo "FAIL menu library checks"
        FAILED=1
    fi
fi

echo
echo "== web dashboard checks =="
# Find a working Python 3.8+ (the python3 stub in Git Bash on Windows is not).
WEB_PYTHON=""
for candidate in "${PYTHON:-}" python3 python; do
    [ -n "$candidate" ] || continue
    if command -v "$candidate" >/dev/null 2>&1 &&
        "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then
        WEB_PYTHON="$candidate"
        break
    fi
done

if [ -f "$ROOT/src/web_dashboard.py" ] && [ -f "$ROOT/src/web/index.html" ]; then
    echo "OK   web dashboard files exist"
else
    echo "FAIL web dashboard files missing"
    FAILED=1
fi

if [ -n "$WEB_PYTHON" ]; then
    echo "OK   Python 3.8+ found ($WEB_PYTHON)"
    if "$WEB_PYTHON" -m py_compile "$ROOT/src/web_dashboard.py" "$ROOT/tests/fake_logger.py" "$ROOT/tests/test_web_dashboard.py"; then
        echo "OK   Python files compile"
    else
        echo "FAIL Python files failed to compile"
        FAILED=1
    fi
    if bash "$ROOT/src/logger.sh" --web --help 2>/dev/null | grep -q -- "--capture-dir"; then
        echo "OK   logger.sh --web launches the dashboard CLI"
    else
        echo "FAIL logger.sh --web --help"
        FAILED=1
    fi
    if bash "$ROOT/src/logger.sh" --web --version 2>/dev/null | grep -q "TCPDump Dashboard"; then
        echo "OK   logger.sh --web --version works"
    else
        echo "FAIL logger.sh --web --version"
        FAILED=1
    fi
    if "$WEB_PYTHON" "$ROOT/tests/test_web_dashboard.py" > "$TMP_WEB" 2>&1; then
        echo "OK   web dashboard integration tests"
    else
        echo "FAIL web dashboard integration tests"
        sed -n '1,200p' "$TMP_WEB"
        FAILED=1
    fi
else
    echo "FAIL Python 3.8+ not found - web dashboard checks skipped"
    FAILED=1
fi

echo
echo "== demo sandbox checks =="
for f in index.html styles.css sample-data.js pcap.js core.js cli.js tui.js app.js favicon.svg; do
    if [ -f "$ROOT/demo/$f" ]; then
        echo "OK   demo/$f exists"
    else
        echo "FAIL demo/$f missing"
        FAILED=1
    fi
done

if grep -q "connect-src 'none'" "$ROOT/demo/index.html" \
    && grep -q 'id="boot-lines"' "$ROOT/demo/index.html" \
    && grep -q 'id="btn-launch"' "$ROOT/demo/index.html" \
    && grep -q 'id="get-full-app"' "$ROOT/demo/index.html"; then
    echo "OK   demo/index.html sets a no-network CSP and has launch, boot and CTA hooks"
else
    echo "FAIL demo/index.html CSP/launch/boot/CTA hooks"
    FAILED=1
fi

# The demo must reference only local scripts/stylesheets (no CDNs).
if grep -Eq '(src|href)="https?://[^"]*\.(js|css)"' "$ROOT/demo/index.html"; then
    echo "FAIL demo/index.html loads remote scripts or styles"
    FAILED=1
else
    echo "OK   demo/index.html uses only local scripts and styles"
fi

network_ok=1
for js in "$ROOT"/demo/*.js; do
    if grep -Eq 'fetch\(|XMLHttpRequest|sendBeacon|WebSocket\(' "$js"; then
        echo "FAIL $js performs network requests"
        network_ok=0
        FAILED=1
    fi
done
if [ "$network_ok" -eq 1 ]; then
    echo "OK   demo scripts make no network requests"
fi

if command -v node >/dev/null 2>&1; then
    for js in "$ROOT"/demo/*.js; do
        if node --check "$js" >/dev/null 2>&1; then
            echo "OK   node --check $(basename "$js")"
        else
            echo "FAIL node --check $(basename "$js")"
            FAILED=1
        fi
    done
else
    echo "node not installed - demo syntax checks skipped"
fi

if [ -f "$ROOT/.github/workflows/pages.yml" ] && grep -q "path: demo" "$ROOT/.github/workflows/pages.yml"; then
    echo "OK   GitHub Pages workflow deploys demo/"
else
    echo "FAIL GitHub Pages workflow missing or not deploying demo/"
    FAILED=1
fi

if [ -n "$WEB_PYTHON" ]; then
    if "$WEB_PYTHON" -c '
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
assert 8080 in data["forwardPorts"]
attrs = data["portsAttributes"]["8080"]
assert attrs["onAutoForward"] == "openBrowser"
assert attrs.get("protocol") == "http"
assert "setup.sh" in data["postCreateCommand"]
assert "start-demo.sh" in data["postStartCommand"]
' "$ROOT/.devcontainer/devcontainer.json"; then
        echo "OK   devcontainer.json forwards port 8080 (openBrowser) and auto-starts the sandbox"
    else
        echo "FAIL devcontainer.json configuration"
        FAILED=1
    fi
else
    echo "python not available - devcontainer.json check skipped"
fi

exit "$FAILED"
