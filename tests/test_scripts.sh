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
TMP_ANALYZER="$(mktemp)"
TMP_STDERR="$(mktemp)"
TMP_STATE="$(mktemp -d)"
TMP_FAKEBIN=""
EXTRA_TMP_DIRS=()
# shellcheck disable=SC2329 # invoked indirectly through the EXIT trap below
cleanup() {
    rm -f "$TMP_INPUT" "$TMP_OUTPUT" "$TMP_WEB" "$TMP_ANALYZER" "$TMP_STDERR"
    [ -z "$TMP_FAKEBIN" ] || rm -rf "$TMP_FAKEBIN"
    [ -z "$TMP_STATE" ] || rm -rf "$TMP_STATE"
    if [ "${#EXTRA_TMP_DIRS[@]}" -gt 0 ]; then
        rm -rf "${EXTRA_TMP_DIRS[@]}"
    fi
}
trap cleanup EXIT
# Never let the test-suite write to the developer's real state directory
# (~/.local/state/tcpdump-toolkit): point everything at a temp state root.
export TCDUMP_STATE_DIR="$TMP_STATE"
unset TCDUMP_AUDIT_LOG TCDUMP_AUDIT_DISABLED TCDUMP_PROG_NAME || true

FAILED=0

# expect_rc EXPECTED LABEL COMMAND... - runs COMMAND and compares its exit code.
expect_rc() {
    local expected="$1" label="$2" rc=0 out=""
    shift 2
    out="$("$@" 2>&1)" || rc=$?
    if [ "$rc" -eq "$expected" ]; then
        echo "OK   $label (exit $rc)"
    else
        echo "FAIL $label (expected exit $expected, got $rc)"
        printf '%s\n' "$out" | sed -n '1,10p'
        FAILED=1
    fi
}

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
    if "$WEB_PYTHON" -m py_compile "$ROOT/src/web_dashboard.py" "$ROOT/src/analyzer.py" \
        "$ROOT/tests/fake_logger.py" "$ROOT/tests/test_web_dashboard.py" "$ROOT/tests/test_analyzer.py"; then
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
    if "$WEB_PYTHON" "$ROOT/tests/test_analyzer.py" > "$TMP_ANALYZER" 2>&1; then
        echo "OK   analyzer + evidence bundle tests"
    else
        echo "FAIL analyzer + evidence bundle tests"
        sed -n '1,200p' "$TMP_ANALYZER"
        FAILED=1
    fi
else
    echo "FAIL Python 3.8+ not found - web dashboard checks skipped"
    FAILED=1
fi

EXPECTED_VERSION="$(tr -d '[:space:]' < "$ROOT/VERSION")"

echo
echo "== installer checks =="
TMP_PREFIX="$(mktemp -d)"
TMP_WORKDIR="$(mktemp -d)"
EXTRA_TMP_DIRS+=("$TMP_PREFIX" "$TMP_WORKDIR")
INST_LIB="$TMP_PREFIX/lib/tcpdump-toolkit"

inst_help="$(bash "$ROOT/scripts/install.sh" --help 2>&1)"; inst_rc=$?
if [ "$inst_rc" -eq 0 ] && printf '%s' "$inst_help" | grep -q -- "--prefix"; then
    echo "OK   install.sh --help documents the options"
else
    echo "FAIL install.sh --help (rc=$inst_rc)"
    FAILED=1
fi
expect_rc 2 "install.sh rejects an unknown option" bash "$ROOT/scripts/install.sh" --bogus
expect_rc 2 "install.sh rejects --prefix without an argument" bash "$ROOT/scripts/install.sh" --prefix
expect_rc 2 "install.sh rejects an empty --prefix" bash "$ROOT/scripts/install.sh" --prefix=
expect_rc 2 "uninstall.sh rejects an unknown option" bash "$ROOT/scripts/uninstall.sh" --bogus
expect_rc 2 "uninstall.sh rejects --prefix without an argument" bash "$ROOT/scripts/uninstall.sh" --prefix
expect_rc 2 "uninstall.sh refuses --prefix /" bash "$ROOT/scripts/uninstall.sh" --prefix / --dry-run

inst_out="$(bash "$ROOT/scripts/install.sh" --prefix "$TMP_PREFIX" --dry-run 2>&1)"; inst_rc=$?
if [ "$inst_rc" -eq 0 ] && printf '%s' "$inst_out" | grep -q '^\[dry-run\]' && [ -z "$(ls -A "$TMP_PREFIX")" ]; then
    echo "OK   install.sh --dry-run changes nothing"
else
    echo "FAIL install.sh --dry-run (rc=$inst_rc)"
    printf '%s\n' "$inst_out" | sed -n '1,10p'
    FAILED=1
fi
inst_out="$(bash "$ROOT/scripts/install.sh" --prefix "$TMP_PREFIX" --with-tcpdump --dry-run 2>&1)"; inst_rc=$?
if [ "$inst_rc" -eq 0 ] && [ -z "$(ls -A "$TMP_PREFIX")" ]; then
    echo "OK   install.sh --with-tcpdump --dry-run succeeds without changes"
else
    echo "FAIL install.sh --with-tcpdump --dry-run (rc=$inst_rc)"
    FAILED=1
fi

inst_out="$(bash "$ROOT/scripts/install.sh" --prefix "$TMP_PREFIX" 2>&1)"; inst_rc=$?
if [ "$inst_rc" -eq 0 ] && printf '%s' "$inst_out" | grep -q "done (version $EXPECTED_VERSION)"; then
    echo "OK   install.sh installs into a temp prefix"
else
    echo "FAIL install.sh install (rc=$inst_rc)"
    printf '%s\n' "$inst_out" | sed -n '1,20p'
    FAILED=1
fi

inst_missing=""
for f in src/logger.sh src/analyzer.py src/web_dashboard.py src/menu.sh src/web/index.html src/web/app.js \
         VERSION config/logger.conf.example config/tcpdump-capture@.service.example \
         docs/USAGE.md docs/CLI_CONTRACT.md docs/tool-schema.json docs/ARCHITECTURE.md docs/SANDBOX.md \
         README.md CHANGELOG.md LICENSE; do
    [ -f "$INST_LIB/$f" ] || inst_missing="$inst_missing $f"
done
if [ -z "$inst_missing" ]; then
    echo "OK   installed copy contains all program, config and doc files"
else
    echo "FAIL installed copy is missing:$inst_missing"
    FAILED=1
fi
if [ -x "$TMP_PREFIX/bin/tcpdump-logger" ] && [ -x "$TMP_PREFIX/bin/tcpdump-logger-web" ] \
    && grep -qF "# tcpdump-toolkit wrapper (generated by scripts/install.sh)" "$TMP_PREFIX/bin/tcpdump-logger" \
    && grep -qF "exec '$INST_LIB/src/logger.sh'" "$TMP_PREFIX/bin/tcpdump-logger" \
    && grep -qF "TCDUMP_CAPTURE_DIR" "$TMP_PREFIX/bin/tcpdump-logger-web" \
    && grep -qF -- "--web" "$TMP_PREFIX/bin/tcpdump-logger-web"; then
    echo "OK   installer creates marked launcher wrappers"
else
    echo "FAIL installer wrappers"
    FAILED=1
fi

inst_ver="$(PATH="$TMP_PREFIX/bin:$PATH" TCDUMP_STATE_DIR="$TMP_STATE" tcpdump-logger --version 2>&1)"; inst_rc=$?
if [ "$inst_rc" -eq 0 ] && [ "$inst_ver" = "tcpdump-logger $EXPECTED_VERSION" ]; then
    echo "OK   installed tcpdump-logger --version reports the wrapper name and version"
else
    echo "FAIL installed tcpdump-logger --version (rc=$inst_rc, got: $inst_ver)"
    FAILED=1
fi
inst_help="$(PATH="$TMP_PREFIX/bin:$PATH" tcpdump-logger --help 2>&1)"; inst_rc=$?
if [ "$inst_rc" -eq 0 ] && printf '%s' "$inst_help" | grep -q -- "--session"; then
    echo "OK   installed tcpdump-logger --help mentions --session"
else
    echo "FAIL installed tcpdump-logger --help (rc=$inst_rc)"
    FAILED=1
fi
inst_plan="$(PATH="$TMP_PREFIX/bin:$PATH" TCDUMP_STATE_DIR="$TMP_STATE" tcpdump-logger --dry-run --preset dns --output-format json 2>/dev/null)"; inst_rc=$?
if [ "$inst_rc" -eq 0 ] && "$WEB_PYTHON" -c '
import json, sys
plan = json.load(sys.stdin)
assert plan["tool"] == "tcpdump-logger", plan
assert plan["version"] == sys.argv[1], plan
assert plan["preset"] == "dns" and plan["preset_expression"] == "port 53", plan
assert plan["dry_run"] is True and plan["will_execute"] is False, plan
' "$EXPECTED_VERSION" <<<"$inst_plan"; then
    echo "OK   installed tcpdump-logger --dry-run --output-format json is valid"
else
    echo "FAIL installed tcpdump-logger dry-run JSON (rc=$inst_rc): $inst_plan"
    FAILED=1
fi
inst_webver="$(PATH="$TMP_PREFIX/bin:$PATH" tcpdump-logger-web --version 2>&1)"; inst_rc=$?
if [ "$inst_rc" -eq 0 ] && [ "$inst_webver" = "TCPDump Dashboard $EXPECTED_VERSION" ]; then
    echo "OK   installed tcpdump-logger-web --version reports the dashboard version"
else
    echo "FAIL installed tcpdump-logger-web --version (rc=$inst_rc, got: $inst_webver)"
    FAILED=1
fi

inst_out="$(bash "$ROOT/scripts/install.sh" --prefix "$TMP_PREFIX" 2>&1)"; inst_rc=$?
inst_ver="$(PATH="$TMP_PREFIX/bin:$PATH" TCDUMP_STATE_DIR="$TMP_STATE" tcpdump-logger --version 2>&1)"; inst_ver_rc=$?
if [ "$inst_rc" -eq 0 ] && [ "$inst_ver_rc" -eq 0 ] && [ "$inst_ver" = "tcpdump-logger $EXPECTED_VERSION" ]; then
    echo "OK   re-running install.sh upgrades in place (idempotent)"
else
    echo "FAIL re-running install.sh (rc=$inst_rc, version rc=$inst_ver_rc)"
    FAILED=1
fi

# Install paths are data: $, backticks and quotes in PREFIX must never be
# evaluated when a generated wrapper runs.
TMP_WEIRD_BASE="$(mktemp -d)"
EXTRA_TMP_DIRS+=("$TMP_WEIRD_BASE")
TMP_WEIRD_PREFIX="$TMP_WEIRD_BASE/pfx\$(touch $TMP_WORKDIR/PWNED_BY_WRAPPER) it's"
bash "$ROOT/scripts/install.sh" --prefix "$TMP_WEIRD_PREFIX" >/dev/null 2>&1; weird_rc=$?
weird_ver="$(TCDUMP_STATE_DIR="$TMP_STATE" "$TMP_WEIRD_PREFIX/bin/tcpdump-logger" --version 2>&1)"; weird_vrc=$?
if [ "$weird_rc" -eq 0 ] && [ "$weird_vrc" -eq 0 ] \
    && [ "$weird_ver" = "tcpdump-logger $EXPECTED_VERSION" ] \
    && [ ! -e "$TMP_WORKDIR/PWNED_BY_WRAPPER" ]; then
    echo "OK   generated wrappers quote the install path literally (no command substitution)"
else
    echo "FAIL generated wrapper quoting (install rc=$weird_rc, run rc=$weird_vrc, got: $weird_ver)"
    FAILED=1
fi

mkdir -p "$TMP_WORKDIR/captures"
printf 'keep-me' > "$TMP_WORKDIR/captures/keep.pcap"
printf 'keep-root' > "$TMP_WORKDIR/keep-root.pcap"
inst_out="$(cd "$TMP_WORKDIR" && bash "$ROOT/scripts/uninstall.sh" --prefix "$TMP_PREFIX" --dry-run 2>&1)"; inst_rc=$?
if [ "$inst_rc" -eq 0 ] && printf '%s' "$inst_out" | grep -q '^\[dry-run\]' && [ -f "$INST_LIB/src/logger.sh" ] \
    && [ -x "$TMP_PREFIX/bin/tcpdump-logger" ]; then
    echo "OK   uninstall.sh --dry-run keeps the installation"
else
    echo "FAIL uninstall.sh --dry-run (rc=$inst_rc)"
    FAILED=1
fi
inst_out="$(cd "$TMP_WORKDIR" && bash "$ROOT/scripts/uninstall.sh" --prefix "$TMP_PREFIX" 2>&1)"; inst_rc=$?
if [ "$inst_rc" -eq 0 ] && [ ! -e "$TMP_PREFIX/bin/tcpdump-logger" ] \
    && [ ! -e "$TMP_PREFIX/bin/tcpdump-logger-web" ] && [ ! -e "$INST_LIB" ] \
    && [ -f "$TMP_WORKDIR/captures/keep.pcap" ] && [ -f "$TMP_WORKDIR/keep-root.pcap" ]; then
    echo "OK   uninstall.sh removes wrappers and program files but keeps captures"
else
    echo "FAIL uninstall.sh (rc=$inst_rc)"
    printf '%s\n' "$inst_out" | sed -n '1,20p'
    FAILED=1
fi
inst_out="$(cd "$TMP_WORKDIR" && bash "$ROOT/scripts/uninstall.sh" --prefix "$TMP_PREFIX" 2>&1)"; inst_rc=$?
if [ "$inst_rc" -eq 0 ] && printf '%s' "$inst_out" | grep -q "nothing to uninstall"; then
    echo "OK   uninstall.sh is safe to run twice"
else
    echo "FAIL second uninstall.sh run (rc=$inst_rc)"
    FAILED=1
fi

inst_out="$(cd "$TMP_WORKDIR" && TCDUMP_STATE_DIR=/ bash "$ROOT/scripts/uninstall.sh" --prefix "$TMP_PREFIX" --purge --dry-run 2>&1)"; inst_rc=$?
if [ "$inst_rc" -eq 2 ] && printf '%s' "$inst_out" | grep -q "refusing to purge" \
    && ! printf '%s' "$inst_out" | grep -q 'rm -rf /$'; then
    echo "OK   uninstall.sh --purge refuses STATE_DIR=/"
else
    echo "FAIL uninstall.sh --purge STATE_DIR=/ guard (rc=$inst_rc)"
    printf '%s\n' "$inst_out" | sed -n '1,10p'
    FAILED=1
fi
expect_rc 2 "uninstall.sh --purge refuses STATE_DIR=\$HOME" env TCDUMP_STATE_DIR="$HOME" bash "$ROOT/scripts/uninstall.sh" --prefix "$TMP_PREFIX" --purge --dry-run
# shellcheck disable=SC2016 # $1/$@ are expanded by the inner bash, not by the test shell
expect_rc 2 "uninstall.sh --purge refuses STATE_DIR equal to the working directory" env TCDUMP_STATE_DIR="$TMP_WORKDIR" bash -c 'cd "$1" && shift && bash "$@"' _ "$TMP_WORKDIR" "$ROOT/scripts/uninstall.sh" --prefix "$TMP_PREFIX" --purge --dry-run

TMP_PURGE_STATE="$(mktemp -d)"
EXTRA_TMP_DIRS+=("$TMP_PURGE_STATE")
bash "$ROOT/scripts/install.sh" --prefix "$TMP_PREFIX" >/dev/null 2>&1
# An unrelated user script with the same name must never be removed.
printf '#!/bin/sh\necho my-own-tool\n' > "$TMP_PREFIX/bin/tcpdump-logger"
chmod +x "$TMP_PREFIX/bin/tcpdump-logger"
mkdir -p "$TMP_PURGE_STATE/sessions/demo"
printf '1\n' > "$TMP_PURGE_STATE/sessions/demo/pid"
printf '{}\n' > "$TMP_PURGE_STATE/audit.jsonl"
inst_out="$(cd "$TMP_WORKDIR" && TCDUMP_STATE_DIR="$TMP_PURGE_STATE" bash "$ROOT/scripts/uninstall.sh" --prefix "$TMP_PREFIX" --purge 2>&1)"; inst_rc=$?
if [ "$inst_rc" -eq 0 ] && [ -x "$TMP_PREFIX/bin/tcpdump-logger" ] \
    && grep -q "my-own-tool" "$TMP_PREFIX/bin/tcpdump-logger" \
    && [ ! -e "$TMP_PREFIX/bin/tcpdump-logger-web" ] && [ ! -e "$INST_LIB" ] \
    && [ ! -e "$TMP_PURGE_STATE" ] && [ -f "$TMP_WORKDIR/captures/keep.pcap" ]; then
    echo "OK   uninstall.sh --purge removes state, keeps unmarked scripts and captures"
else
    echo "FAIL uninstall.sh --purge (rc=$inst_rc)"
    printf '%s\n' "$inst_out" | sed -n '1,20p'
    FAILED=1
fi
rm -f "$TMP_PREFIX/bin/tcpdump-logger"

echo
echo "== CLI contract checks =="
ver_out="$(bash "$ROOT/src/logger.sh" --version 2>&1)"; ver_rc=$?
if [ "$ver_rc" -eq 0 ] && [ "$ver_out" = "logger.sh $EXPECTED_VERSION" ]; then
    echo "OK   logger.sh --version matches VERSION"
else
    echo "FAIL logger.sh --version (rc=$ver_rc, got: $ver_out)"
    FAILED=1
fi
ver_out="$(TCDUMP_PROG_NAME=custom-name bash "$ROOT/src/logger.sh" --version 2>&1)"; ver_rc=$?
if [ "$ver_rc" -eq 0 ] && [ "$ver_out" = "custom-name $EXPECTED_VERSION" ]; then
    echo "OK   TCDUMP_PROG_NAME overrides the --version program name"
else
    echo "FAIL TCDUMP_PROG_NAME --version (rc=$ver_rc, got: $ver_out)"
    FAILED=1
fi
if bash "$ROOT/src/logger.sh" --help | grep -q -- "--session" \
    && bash "$ROOT/src/logger.sh" --help | grep -q -- "--analyze" \
    && bash "$ROOT/src/logger.sh" --help | grep -q -- "--evidence-bundle" \
    && bash "$ROOT/src/logger.sh" --help | grep -q -- "--no-audit"; then
    echo "OK   logger.sh --help documents sessions, analysis, evidence and audit"
else
    echo "FAIL logger.sh --help is missing v1.2.x options"
    FAILED=1
fi

expect_rc 2 "unknown option exits 2" bash "$ROOT/src/logger.sh" --bogus-option
expect_rc 2 "unknown preset exits 2" bash "$ROOT/src/logger.sh" --preset nope
expect_rc 2 "invalid --count exits 2" bash "$ROOT/src/logger.sh" --count nope
expect_rc 2 "invalid --rotate-time exits 2" bash "$ROOT/src/logger.sh" --rotate-time -1
expect_rc 2 "invalid --output-format exits 2" bash "$ROOT/src/logger.sh" --dry-run --output-format xml
expect_rc 2 "--output-format json without --dry-run exits 2" bash "$ROOT/src/logger.sh" --output-format json -o x.pcap
expect_rc 2 "--output-format jsonl without --analyze exits 2" bash "$ROOT/src/logger.sh" --dry-run --output-format jsonl
expect_rc 2 "--analyze with --output-format json exits 2" bash "$ROOT/src/logger.sh" --analyze "$TMP_INPUT" --output-format json
expect_rc 2 "missing option argument exits 2" bash "$ROOT/src/logger.sh" --output-format
expect_rc 2 "invalid --summary-format exits 2" bash "$ROOT/src/logger.sh" --summary-format nope
expect_rc 2 "--alerts-file without --analyze exits 2" bash "$ROOT/src/logger.sh" --alerts-file "$TMP_OUTPUT"
expect_rc 2 "--evidence-bundle without --evidence-dir exits 2" bash "$ROOT/src/logger.sh" --evidence-bundle "$TMP_INPUT"
expect_rc 2 "--evidence-dir without --evidence-bundle exits 2" bash "$ROOT/src/logger.sh" --evidence-dir "$TMP_WORKDIR"
expect_rc 2 "unknown --session action exits 2" bash "$ROOT/src/logger.sh" --session bogus
expect_rc 2 "path-like --session-name exits 2" bash "$ROOT/src/logger.sh" --session status --session-name ../evil
expect_rc 2 "filter starting with a tcpdump option exits 2" bash "$ROOT/src/logger.sh" --dry-run --no-audit -f '-Z root'
expect_rc 2 "filter containing a tcpdump option exits 2" env TCDUMP_AUDIT_DISABLED=1 bash "$ROOT/src/logger.sh" --dry-run -f 'port 80 -z sh'
expect_rc 2 "filter option token is rejected with a preset" env TCDUMP_AUDIT_DISABLED=1 bash "$ROOT/src/logger.sh" --dry-run --preset dns -f '-r /etc/passwd'
expect_rc 2 "filter option token is rejected before --session start" env TCDUMP_AUDIT_DISABLED=1 bash "$ROOT/src/logger.sh" --session start --session-name badfilter -f '-Z root'
if [ ! -d "$TMP_STATE/sessions/badfilter" ]; then
    echo "OK   rejected filter creates no session directory"
else
    echo "FAIL rejected filter created a session directory"
    FAILED=1
fi

# A '*' in the filter must stay a literal tcpdump token, never a cwd glob.
TMP_GLOBDIR="$(mktemp -d)"
EXTRA_TMP_DIRS+=("$TMP_GLOBDIR")
touch "$TMP_GLOBDIR/glob-a.pcap" "$TMP_GLOBDIR/glob-b.pcap"
glob_plan="$(cd "$TMP_GLOBDIR" && env TCDUMP_AUDIT_DISABLED=1 bash "$ROOT/src/logger.sh" --dry-run --output-format json -f 'port 80 *' 2>/dev/null)"; glob_rc=$?
if [ "$glob_rc" -eq 0 ] && "$WEB_PYTHON" -c '
import json, sys
plan = json.load(sys.stdin)
argv = plan["argv"]
assert argv[-3:] == ["port", "80", "*"], argv
assert not any("glob-a" in a or "glob-b" in a for a in argv), argv
' <<<"$glob_plan"; then
    echo "OK   --filter does not pathname-expand '*'"
else
    echo "FAIL filter glob expansion (rc=$glob_rc): $glob_plan"
    FAILED=1
fi

expect_rc 4 "missing --report-from file exits 4" bash "$ROOT/src/logger.sh" --report-from "$TMP_WORKDIR/missing.pcap"
expect_rc 4 "unknown session status exits 4" bash "$ROOT/src/logger.sh" --session status --session-name ghost
expect_rc 4 "unknown session tail exits 4" bash "$ROOT/src/logger.sh" --session tail --session-name ghost
expect_rc 4 "unknown session stop exits 4" bash "$ROOT/src/logger.sh" --session stop --session-name ghost
expect_rc 4 "missing --analyze file exits 4" bash "$ROOT/src/logger.sh" --analyze "$TMP_WORKDIR/missing.pcap"
expect_rc 4 "missing --evidence-bundle file exits 4" bash "$ROOT/src/logger.sh" --evidence-bundle "$TMP_WORKDIR/missing.pcap" --evidence-dir "$TMP_WORKDIR/ev"

# --- exit code 3: missing dependencies (PATH with only the coreutils wrappers logger.sh needs) ---
TMP_NOBIN="$(mktemp -d)"
EXTRA_TMP_DIRS+=("$TMP_NOBIN")
for tool in dirname basename cat tr; do
    tool_path="$(command -v "$tool")"
    printf '#!/bin/sh\nexec "%s" "$@"\n' "$tool_path" > "$TMP_NOBIN/$tool"
    chmod +x "$TMP_NOBIN/$tool"
done
# env resolves the command with the *new* PATH, so call bash by absolute path.
BASH_BIN="$(command -v bash)"
expect_rc 3 "capture without tcpdump exits 3" env PATH="$TMP_NOBIN" TCDUMP_AUDIT_DISABLED=1 "$BASH_BIN" "$ROOT/src/logger.sh" -o "$TMP_WORKDIR/nodep.pcap"
expect_rc 3 "-D without tcpdump exits 3" env PATH="$TMP_NOBIN" TCDUMP_AUDIT_DISABLED=1 "$BASH_BIN" "$ROOT/src/logger.sh" -D
printf 'not really a pcap' > "$TMP_WORKDIR/analyze-target.pcap"
expect_rc 3 "--analyze without python exits 3" env PATH="$TMP_NOBIN" PYTHON= TCDUMP_AUDIT_DISABLED=1 "$BASH_BIN" "$ROOT/src/logger.sh" --analyze "$TMP_WORKDIR/analyze-target.pcap"
expect_rc 3 "--evidence-bundle without python exits 3" env PATH="$TMP_NOBIN" PYTHON= TCDUMP_AUDIT_DISABLED=1 "$BASH_BIN" "$ROOT/src/logger.sh" --evidence-bundle "$TMP_WORKDIR/analyze-target.pcap" --evidence-dir "$TMP_WORKDIR/ev-nopy"
expect_rc 3 "--session start without tcpdump exits 3" env PATH="$TMP_NOBIN" TCDUMP_STATE_DIR="$TMP_STATE" TCDUMP_AUDIT_DISABLED=1 "$BASH_BIN" "$ROOT/src/logger.sh" --session start --session-name nodep -o "$TMP_WORKDIR/nodep.pcap"

# --- fake sudo + tcpdump (never touch the real thing in tests) ---
cat > "$TMP_FAKEBIN/sudo" <<'FAKE'
#!/bin/sh
exec "$@"
FAKE
chmod +x "$TMP_FAKEBIN/sudo"
TMP_OKBIN="$(mktemp -d)"
EXTRA_TMP_DIRS+=("$TMP_OKBIN")
cat > "$TMP_OKBIN/sudo" <<'FAKE'
#!/bin/sh
exec "$@"
FAKE
cat > "$TMP_OKBIN/tcpdump" <<'FAKE'
#!/bin/sh
echo "fake tcpdump ok: $*" >&2
exit 0
FAKE
chmod +x "$TMP_OKBIN/sudo" "$TMP_OKBIN/tcpdump"

expect_rc 5 "tcpdump failure exits 5" env PATH="$TMP_FAKEBIN:$PATH" TCDUMP_AUDIT_DISABLED=1 bash "$ROOT/src/logger.sh" -o "$TMP_WORKDIR/fail.pcap"
expect_rc 5 "tcpdump failure with --summary exits 5" env PATH="$TMP_FAKEBIN:$PATH" TCDUMP_AUDIT_DISABLED=1 bash "$ROOT/src/logger.sh" --summary -o "$TMP_WORKDIR/fail-summary.pcap"
expect_rc 5 "tcpdump failure with --stats-interval exits 5" env PATH="$TMP_FAKEBIN:$PATH" TCDUMP_AUDIT_DISABLED=1 bash "$ROOT/src/logger.sh" --stats-interval 1 -o "$TMP_WORKDIR/fail-stats.pcap"
okcap_out="$(env PATH="$TMP_OKBIN:$PATH" TCDUMP_AUDIT_DISABLED=1 bash "$ROOT/src/logger.sh" --summary --summary-format json -o "$TMP_WORKDIR/okcap.pcap" 2>&1)"; okcap_rc=$?
if [ "$okcap_rc" -eq 0 ] && printf '%s' "$okcap_out" | grep -q '"size_bytes"'; then
    echo "OK   successful capture with --summary exits 0 and prints JSON summary"
else
    echo "FAIL fake ok capture (rc=$okcap_rc)"
    printf '%s\n' "$okcap_out" | sed -n '1,20p'
    FAILED=1
fi

# --- dry-run JSON plan (schema + exact fields) ---
cat > "$TMP_STATE/validate_plan.py" <<'PY'
import json
import re
import sys

schema = json.load(open(sys.argv[1], encoding="utf-8"))
plan = json.load(sys.stdin)


def check(value, sch, where):
    errors = []
    if "const" in sch and value != sch["const"]:
        errors.append(f"{where}: expected const {sch['const']!r}, got {value!r}")
    if "enum" in sch and value not in sch["enum"]:
        errors.append(f"{where}: {value!r} not in enum {sch['enum']!r}")
    expected = sch.get("type")
    if expected is not None:
        allowed = expected if isinstance(expected, list) else [expected]
        ok = False
        for kind in allowed:
            if kind == "object":
                ok = ok or isinstance(value, dict)
            elif kind == "array":
                ok = ok or isinstance(value, list)
            elif kind == "string":
                ok = ok or isinstance(value, str)
            elif kind == "integer":
                ok = ok or (isinstance(value, int) and not isinstance(value, bool))
            elif kind == "number":
                ok = ok or (isinstance(value, (int, float)) and not isinstance(value, bool))
            elif kind == "boolean":
                ok = ok or isinstance(value, bool)
            elif kind == "null":
                ok = ok or value is None
        if not ok:
            return errors + [f"{where}: {value!r} is not of type {expected!r}"]
    if "pattern" in sch and isinstance(value, str) and not re.search(sch["pattern"], value):
        errors.append(f"{where}: {value!r} does not match {sch['pattern']!r}")
    if "minimum" in sch and isinstance(value, (int, float)) and not isinstance(value, bool) and value < sch["minimum"]:
        errors.append(f"{where}: {value} < minimum {sch['minimum']}")
    if isinstance(value, dict):
        props = sch.get("properties", {})
        for name in sch.get("required", []):
            if name not in value:
                errors.append(f"{where}: missing required property {name!r}")
        if sch.get("additionalProperties") is False:
            for name in value:
                if name not in props:
                    errors.append(f"{where}: unexpected property {name!r}")
        for name, item in value.items():
            if name in props:
                errors.extend(check(item, props[name], f"{where}.{name}"))
    if isinstance(value, list):
        if "minItems" in sch and len(value) < sch["minItems"]:
            errors.append(f"{where}: fewer than {sch['minItems']} items")
        if "items" in sch:
            for index, item in enumerate(value):
                errors.extend(check(item, sch["items"], f"{where}[{index}]"))
    return errors


if not str(schema.get("$schema", "")).startswith("https://json-schema.org/"):
    print("schema has no JSON Schema $schema declaration")
    sys.exit(1)
defs = schema.get("$defs", {})
for name in ("alert", "audit_event", "session"):
    if name not in defs:
        print(f"schema is missing $defs.{name}")
        sys.exit(1)
problems = check(plan, schema, "plan")
if problems:
    print("\n".join(problems))
    sys.exit(1)
PY
validate_plan_json() {
    printf '%s' "$1" | "$WEB_PYTHON" "$TMP_STATE/validate_plan.py" "$ROOT/docs/tool-schema.json"
}

PLAN_AUDIT="$TMP_STATE/plan-audit.jsonl"
plan_out="$(PATH="$TMP_OKBIN:$PATH" bash "$ROOT/src/logger.sh" --dry-run --preset dns -f "host 8.8.8.8" -i eth0 -o dns.pcap \
    -c 5 -t 60 -s 3 -k /tmp/keys.log --stats-interval 7 --summary --summary-format json \
    --output-format json --audit-log "$PLAN_AUDIT" 2>"$TMP_STDERR")"; plan_rc=$?
if [ "$plan_rc" -eq 0 ] && [ ! -s "$TMP_STDERR" ] && printf '%s' "$plan_out" | "$WEB_PYTHON" -c '
import json, sys
plan = json.load(sys.stdin)
assert plan["tool"] == "logger.sh", plan
assert plan["version"] == sys.argv[1], plan
assert plan["dry_run"] is True and plan["will_execute"] is False and plan["requires_sudo"] is True, plan
assert plan["argv"] == ["sudo", "tcpdump", "-i", "eth0", "-w", "dns.pcap", "-c", "5", "-G", "60", "-C", "3",
                        "(port", "53)", "and", "(host", "8.8.8.8)"], plan["argv"]
assert plan["display"] == " ".join(plan["argv"]), plan
assert plan["interface"] == "eth0" and plan["output"] == "dns.pcap", plan
assert plan["preset"] == "dns" and plan["preset_expression"] == "port 53", plan
assert plan["filter"] == "(port 53) and (host 8.8.8.8)" and plan["user_filter"] == "host 8.8.8.8", plan
assert plan["count"] == 5 and plan["rotate_time"] == 60 and plan["rotate_size"] == 3, plan
assert plan["stats_interval"] == 7 and plan["summary"] is True and plan["summary_format"] == "json", plan
assert plan["ssl_keys"] == "/tmp/keys.log" and plan["tcpdump_available"] is True, plan
assert "session" not in plan, plan
' "$EXPECTED_VERSION"; then
    echo "OK   --dry-run --output-format json prints the documented plan fields"
else
    echo "FAIL --dry-run JSON plan (rc=$plan_rc)"
    printf '%s\n' "$plan_out"
    sed -n '1,10p' "$TMP_STDERR"
    FAILED=1
fi
if vout="$(validate_plan_json "$plan_out" 2>&1)"; then
    echo "OK   dry-run JSON plan validates against docs/tool-schema.json"
else
    echo "FAIL dry-run JSON plan does not match docs/tool-schema.json: $vout"
    FAILED=1
fi
printf '%s\n' "$plan_out" > "$TMP_STATE/plan.json"

ses_plan="$(TCDUMP_STATE_DIR="$TMP_STATE" bash "$ROOT/src/logger.sh" --dry-run --session start --session-name planned --preset ssh \
    --output-format json --no-audit 2>"$TMP_STDERR")"; plan_rc=$?
if [ "$plan_rc" -eq 0 ] && [ ! -s "$TMP_STDERR" ] && [ ! -d "$TMP_STATE/sessions/planned" ] \
    && printf '%s' "$ses_plan" | "$WEB_PYTHON" -c '
import json, sys
plan = json.load(sys.stdin)
assert plan["session"] == "planned", plan
assert plan["preset"] == "ssh" and plan["preset_expression"] == "port 22", plan
assert plan["will_execute"] is False and plan["dry_run"] is True, plan
' && vout="$(validate_plan_json "$ses_plan" 2>&1)"; then
    echo "OK   --dry-run --session start --output-format json includes session and creates nothing"
else
    echo "FAIL session dry-run JSON (rc=$plan_rc): $ses_plan $vout"
    FAILED=1
fi
def_plan="$(TCDUMP_STATE_DIR="$TMP_STATE" bash "$ROOT/src/logger.sh" --dry-run --session start --output-format json --no-audit 2>/dev/null)"
if printf '%s' "$def_plan" | "$WEB_PYTHON" -c '
import json, sys
plan = json.load(sys.stdin)
assert plan["session"] == "default", plan
'; then
    echo "OK   --dry-run --session start uses the default session name"
else
    echo "FAIL default session name in dry-run plan: $def_plan"
    FAILED=1
fi

echo
echo "== audit log checks =="
AUDIT_DIR="$(mktemp -d)"
TMP_XDG="$(mktemp -d)"
EXTRA_TMP_DIRS+=("$AUDIT_DIR" "$TMP_XDG")

if "$WEB_PYTHON" -c '
import json, sys
events = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
plan = json.load(open(sys.argv[2], encoding="utf-8"))
assert len(events) == 1, events
ev = events[0]
assert ev["tool"] == "logger.sh", ev
assert ev["version"] == sys.argv[3], ev
assert ev["action"] == "preview" and ev["result"] == "ok", ev
assert ev["output"] == "dns.pcap" and ev["interface"] == "eth0" and ev["preset"] == "dns", ev
assert ev["filter"] == "(port 53) and (host 8.8.8.8)", ev
assert ev["argv"] == plan["argv"], ev
assert ev["will_execute"] is False, ev
assert isinstance(ev["args"], list) and "--dry-run" in ev["args"] and "--audit-log" in ev["args"], ev
assert isinstance(ev["ts"], str) and ev["ts"].endswith("Z"), ev
assert isinstance(ev["user"], str), ev
' "$PLAN_AUDIT" "$TMP_STATE/plan.json" "$EXPECTED_VERSION"; then
    echo "OK   --dry-run --audit-log appends a preview event matching the printed plan"
else
    echo "FAIL preview audit event"
    sed -n '1,5p' "$PLAN_AUDIT" 2>/dev/null
    FAILED=1
fi
if "$WEB_PYTHON" -c '
import os, stat, sys
if os.name == "posix":
    mode = stat.S_IMODE(os.stat(sys.argv[1]).st_mode)
    assert mode == 0o600, oct(mode)
' "$PLAN_AUDIT"; then
    echo "OK   audit log file is created with mode 0600"
else
    echo "FAIL audit log permissions"
    FAILED=1
fi

# Control characters (ESC, VT, ...) in user input must be JSON-escaped in
# both the dry-run plan and the audit log.
CTRL_AUDIT="$AUDIT_DIR/control.jsonl"
ctrl_plan="$(env TCDUMP_AUDIT_DISABLED=0 bash "$ROOT/src/logger.sh" --dry-run --output-format json --audit-log "$CTRL_AUDIT" \
    -i $'eth0\x1b[31m' -f $'port 22\tand host 1.2.3.4\x0b' 2>/dev/null)"; ctrl_rc=$?
if [ "$ctrl_rc" -eq 0 ] && "$WEB_PYTHON" -c '
import json, sys
plan = json.load(sys.stdin)
assert plan["interface"] == "eth0\x1b[31m", repr(plan["interface"])
assert plan["filter"] == "port 22\tand host 1.2.3.4\x0b", repr(plan["filter"])
events = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
assert events[-1]["interface"] == plan["interface"], events[-1]
assert events[-1]["filter"] == plan["filter"], events[-1]
' "$CTRL_AUDIT" <<<"$ctrl_plan"; then
    echo "OK   control characters in plan and audit log are JSON-escaped"
else
    echo "FAIL control-char JSON escaping (rc=$ctrl_rc)"
    FAILED=1
fi

bash "$ROOT/src/logger.sh" --report-from "$TMP_INPUT" --summary-format json --audit-log "$PLAN_AUDIT" >/dev/null 2>&1; aud_rc=$?
if [ "$aud_rc" -eq 0 ] && "$WEB_PYTHON" -c '
import json, sys
events = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
import os
ev = events[-1]
assert ev["action"] == "report" and ev["result"] == "ok", ev
# Compare basenames: Windows Python sees argv paths converted to C:/... form.
assert os.path.basename(ev["output"]) == os.path.basename(sys.argv[2]), ev
assert ev["summary_format"] == "json" and ev["summary_file"] == "", ev
' "$PLAN_AUDIT" "$TMP_INPUT"; then
    echo "OK   --report-from appends a report event"
else
    echo "FAIL report audit event (rc=$aud_rc)"
    FAILED=1
fi

NOAUDIT_FILE="$AUDIT_DIR/noaudit.jsonl"
bash "$ROOT/src/logger.sh" --dry-run --no-audit --audit-log "$NOAUDIT_FILE" >/dev/null 2>&1; aud_rc=$?
if [ "$aud_rc" -eq 0 ] && [ ! -e "$NOAUDIT_FILE" ]; then
    echo "OK   --no-audit writes no audit log"
else
    echo "FAIL --no-audit (rc=$aud_rc)"
    FAILED=1
fi
NOAUDIT_FILE2="$AUDIT_DIR/disabled.jsonl"
env TCDUMP_AUDIT_DISABLED=1 TCDUMP_AUDIT_LOG="$NOAUDIT_FILE2" bash "$ROOT/src/logger.sh" --dry-run >/dev/null 2>&1; aud_rc=$?
if [ "$aud_rc" -eq 0 ] && [ ! -e "$NOAUDIT_FILE2" ]; then
    echo "OK   TCDUMP_AUDIT_DISABLED=1 writes no audit log"
else
    echo "FAIL TCDUMP_AUDIT_DISABLED=1 (rc=$aud_rc)"
    FAILED=1
fi
env -u TCDUMP_STATE_DIR -u TCDUMP_AUDIT_LOG -u TCDUMP_AUDIT_DISABLED XDG_STATE_HOME="$TMP_XDG" \
    bash "$ROOT/src/logger.sh" --dry-run --preset ssh >/dev/null 2>&1; aud_rc=$?
if [ "$aud_rc" -eq 0 ] && [ -f "$TMP_XDG/tcpdump-toolkit/audit.jsonl" ] \
    && grep -q '"action":"preview"' "$TMP_XDG/tcpdump-toolkit/audit.jsonl"; then
    echo "OK   default audit path honours XDG_STATE_HOME"
else
    echo "FAIL XDG_STATE_HOME default audit path (rc=$aud_rc)"
    FAILED=1
fi

OK_AUDIT="$AUDIT_DIR/capture-ok.jsonl"
env PATH="$TMP_OKBIN:$PATH" TCDUMP_AUDIT_LOG="$OK_AUDIT" bash "$ROOT/src/logger.sh" --summary -o "$TMP_WORKDIR/ok.pcap" >/dev/null 2>&1; aud_rc=$?
if [ "$aud_rc" -eq 0 ] && "$WEB_PYTHON" -c '
import json, sys
events = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
assert [e["action"] for e in events] == ["capture_start", "capture_end"], events
assert all(e["result"] == "ok" for e in events), events
assert events[0]["output"].endswith("ok.pcap"), events[0]
assert events[1]["exit_code"] == 0 and isinstance(events[1]["duration_seconds"], int), events[1]
' "$OK_AUDIT"; then
    echo "OK   successful capture audits capture_start and capture_end"
else
    echo "FAIL successful capture audit (rc=$aud_rc)"
    sed -n '1,5p' "$OK_AUDIT" 2>/dev/null
    FAILED=1
fi
FAIL_AUDIT="$AUDIT_DIR/capture-fail.jsonl"
env PATH="$TMP_FAKEBIN:$PATH" TCDUMP_AUDIT_LOG="$FAIL_AUDIT" bash "$ROOT/src/logger.sh" -o "$TMP_WORKDIR/fail.pcap" >/dev/null 2>&1; aud_rc=$?
if [ "$aud_rc" -eq 5 ] && "$WEB_PYTHON" -c '
import json, sys
events = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
assert events[0]["action"] == "capture_start" and events[0]["result"] == "ok", events
assert events[-1]["action"] == "capture_end" and events[-1]["result"] == "failed", events
assert events[-1]["exit_code"] == 1, events[-1]
' "$FAIL_AUDIT"; then
    echo "OK   failed capture audits capture_end with result failed and exit code"
else
    echo "FAIL failed capture audit (rc=$aud_rc)"
    sed -n '1,5p' "$FAIL_AUDIT" 2>/dev/null
    FAILED=1
fi

echo
echo "== background session checks =="
TMP_SESSTATE="$(mktemp -d)"
TMP_SESBIN="$(mktemp -d)"
EXTRA_TMP_DIRS+=("$TMP_SESSTATE" "$TMP_SESBIN")
cat > "$TMP_SESBIN/sudo" <<'FAKE'
#!/bin/sh
exec "$@"
FAKE
cat > "$TMP_SESBIN/tcpdump" <<'FAKE'
#!/bin/sh
if [ -n "${FAKE_TCPDUMP_DELAY:-}" ]; then
    sleep "$FAKE_TCPDUMP_DELAY"
    echo "fake tcpdump finished: $*"
    exit 0
fi
trap 'exit 0' TERM
echo "fake tcpdump started: $*"
while :; do sleep 1; done
FAKE
chmod +x "$TMP_SESBIN/sudo" "$TMP_SESBIN/tcpdump"
ses_run() {
    env PATH="$TMP_SESBIN:$PATH" TCDUMP_STATE_DIR="$TMP_SESSTATE" \
        TCDUMP_AUDIT_LOG="$TMP_SESSTATE/audit.jsonl" bash "$ROOT/src/logger.sh" "$@"
}
ses_fast_start() {
    env PATH="$TMP_SESBIN:$PATH" FAKE_TCPDUMP_DELAY=3 TCDUMP_STATE_DIR="$TMP_SESSTATE" \
        TCDUMP_AUDIT_LOG="$TMP_SESSTATE/audit.jsonl" bash "$ROOT/src/logger.sh" --session start "$@"
}
SES_ROOT="$TMP_SESSTATE/sessions"

sl_out="$(ses_run --session list --output-format json 2>/dev/null)"; sl_rc=$?
if [ "$sl_rc" -eq 0 ] && [ "$sl_out" = "[]" ]; then
    echo "OK   --session list --output-format json is [] without sessions"
else
    echo "FAIL empty session list JSON (rc=$sl_rc): $sl_out"
    FAILED=1
fi
sl_out="$(ses_run --session list 2>&1)"; sl_rc=$?
if [ "$sl_rc" -eq 0 ] && printf '%s' "$sl_out" | grep -q "No sessions."; then
    echo "OK   --session list prints No sessions. when empty"
else
    echo "FAIL empty session list text (rc=$sl_rc): $sl_out"
    FAILED=1
fi
expect_rc 2 "session tail rejects non-numeric --lines" ses_run --session tail --session-name test1 --lines nope
expect_rc 2 "session prune rejects non-numeric --older-than" ses_run --session prune --older-than nope
expect_rc 2 "session start rejects a path-like name" ses_run --session start --session-name ../evil -o "$TMP_WORKDIR/evil.pcap"

# A session child that dies right after spawn makes start fail with exit 5 and
# is recorded as failed. BASH_ENV makes the spawned child exit at startup
# deterministically (independent of how fast the host forks processes).
cat > "$TMP_SESSTATE/fail-env.sh" <<'ENVEOF'
# Sourced via BASH_ENV by every new bash; only the spawned session child has
# TCDUMP_SESSION_DIR set, so the parent logger keeps running normally.
if [ -n "${TCDUMP_SESSION_DIR:-}" ]; then
    printf '5\n' > "$TCDUMP_SESSION_DIR/exit_code"
    printf '%s\n' "$(date +%s)" > "$TCDUMP_SESSION_DIR/ended_at"
    exit 5
fi
ENVEOF
expect_rc 5 "session start that dies immediately exits 5" env PATH="$TMP_SESBIN:$PATH" \
    BASH_ENV="$TMP_SESSTATE/fail-env.sh" TCDUMP_STATE_DIR="$TMP_SESSTATE" \
    TCDUMP_AUDIT_LOG="$TMP_SESSTATE/audit.jsonl" \
    "$BASH_BIN" "$ROOT/src/logger.sh" --session start --session-name immediate -o "$TMP_WORKDIR/immediate.pcap"
if [ "$(cat "$SES_ROOT/immediate/exit_code" 2>/dev/null)" = "5" ] \
    && [ -f "$SES_ROOT/immediate/ended_at" ] && [ ! -d "$SES_ROOT/evil" ] && [ ! -d "$SES_ROOT/nodep" ]; then
    echo "OK   failed session keeps exit_code 5 metadata; rejected starts create nothing"
else
    echo "FAIL failed session metadata"
    FAILED=1
fi

st_out="$(ses_run --session start --session-name test1 --preset dns -o "$TMP_WORKDIR/test1.pcap" 2>&1)"; st_rc=$?
if [ "$st_rc" -eq 0 ] && printf '%s' "$st_out" | grep -q "\[session\] started 'test1'"; then
    echo "OK   --session start launches a background capture"
else
    echo "FAIL --session start (rc=$st_rc)"
    printf '%s\n' "$st_out" | sed -n '1,20p'
    FAILED=1
fi
ses_meta_missing=""
for f in pid started_at output argv.json session.log; do
    [ -f "$SES_ROOT/test1/$f" ] || ses_meta_missing="$ses_meta_missing $f"
done
if [ -z "$ses_meta_missing" ] && grep -q '"dns"' "$SES_ROOT/test1/argv.json" \
    && grep -q "test1.pcap" "$SES_ROOT/test1/output"; then
    echo "OK   session state files (pid, started_at, output, argv.json, session.log) exist"
else
    echo "FAIL session state files missing:$ses_meta_missing"
    FAILED=1
fi
i=0
while ! grep -q "fake tcpdump started" "$SES_ROOT/test1/session.log" 2>/dev/null && [ "$i" -lt 100 ]; do
    sleep 0.1
    i=$((i + 1))
done

status_json="$(ses_run --session status --session-name test1 --output-format json 2>/dev/null)"; st_rc=$?
if [ "$st_rc" -eq 0 ] && "$WEB_PYTHON" -c '
import json, sys
d = json.load(sys.stdin)
assert d["name"] == "test1" and d["status"] == "running", d
assert isinstance(d["pid"], int) and d["pid"] > 0, d
assert d["output"].replace("\\", "/").endswith("test1.pcap"), d
assert isinstance(d["started_at"], int) and d["ended_at"] is None and d["exit_code"] is None, d
assert d["log"].replace("\\", "/").endswith("/sessions/test1/session.log"), d
assert isinstance(d["argv"], list) and "dns" in d["argv"], d
' <<<"$status_json"; then
    echo "OK   --session status --output-format json describes the running session"
else
    echo "FAIL session status JSON (rc=$st_rc): $status_json"
    FAILED=1
fi
status_text="$(ses_run --session status --session-name test1 2>&1)"; st_rc=$?
if [ "$st_rc" -eq 0 ] && printf '%s' "$status_text" | grep -q "Session:   test1" \
    && printf '%s' "$status_text" | grep -q "Status:    running"; then
    echo "OK   --session status prints a readable record"
else
    echo "FAIL session status text (rc=$st_rc): $status_text"
    FAILED=1
fi
expect_rc 5 "duplicate start of a running session exits 5" ses_run --session start --session-name test1 -o "$TMP_WORKDIR/dup.pcap"

tail_out="$(ses_run --session tail --session-name test1 --lines 5 2>&1)"; st_rc=$?
tail_count="$(printf '%s\n' "$tail_out" | wc -l | tr -d '[:space:]')"
if [ "$st_rc" -eq 0 ] && printf '%s' "$tail_out" | grep -q "fake tcpdump started" && [ "$tail_count" -le 5 ]; then
    echo "OK   --session tail --lines 5 returns the log tail"
else
    echo "FAIL session tail (rc=$st_rc, lines=$tail_count): $tail_out"
    FAILED=1
fi

list_json="$(ses_run --session list --output-format json 2>/dev/null)"; st_rc=$?
if [ "$st_rc" -eq 0 ] && "$WEB_PYTHON" -c '
import json, sys
items = {d["name"]: d for d in json.load(sys.stdin)}
assert set(items) == {"test1", "immediate"}, sorted(items)
assert items["test1"]["status"] == "running", items["test1"]
assert items["immediate"]["status"] == "failed" and items["immediate"]["exit_code"] == 5, items["immediate"]
' <<<"$list_json"; then
    echo "OK   --session list --output-format json lists running and failed sessions"
else
    echo "FAIL session list JSON (rc=$st_rc): $list_json"
    FAILED=1
fi
list_text="$(ses_run --session list 2>&1)"; st_rc=$?
if [ "$st_rc" -eq 0 ] && printf '%s' "$list_text" | grep -q "NAME" \
    && printf '%s' "$list_text" | grep -q "test1" && printf '%s' "$list_text" | grep -q "running"; then
    echo "OK   --session list prints a table"
else
    echo "FAIL session list text (rc=$st_rc): $list_text"
    FAILED=1
fi

stop_out="$(ses_run --session stop --session-name test1 2>&1)"; st_rc=$?
if [ "$st_rc" -eq 0 ] && printf '%s' "$stop_out" | grep -q "Status:    stopped" \
    && [ "$(cat "$SES_ROOT/test1/exit_code" 2>/dev/null)" = "0" ] \
    && [ -f "$SES_ROOT/test1/ended_at" ] && [ -f "$SES_ROOT/test1/stop_requested" ] \
    && grep -q "=== TCPDump Capture Summary ===" "$SES_ROOT/test1/session.log"; then
    echo "OK   --session stop stops the capture, flushes the summary and records exit code 0"
else
    echo "FAIL --session stop (rc=$st_rc)"
    printf '%s\n' "$stop_out" | sed -n '1,20p'
    tail -n 15 "$SES_ROOT/test1/session.log" 2>/dev/null
    FAILED=1
fi
# exit_code is written just before the child emits its capture_end audit event,
# so allow a moment for that final append to land.
i=0
while ! { grep '"action":"capture_end"' "$TMP_SESSTATE/audit.jsonl" 2>/dev/null | grep -q "test1.pcap"; } && [ "$i" -lt 100 ]; do
    sleep 0.1
    i=$((i + 1))
done
if "$WEB_PYTHON" -c '
import json, sys
events = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
starts = [e for e in events if e["action"] == "session_start" and e.get("session") == "test1"]
assert starts and starts[-1]["result"] == "ok" and isinstance(starts[-1]["pid"], int), starts
stops = [e for e in events if e["action"] == "session_stop" and e.get("session") == "test1"]
assert stops and stops[-1]["result"] == "ok", stops
cap_starts = [e for e in events if e["action"] == "capture_start" and e.get("output", "").endswith("test1.pcap")]
assert cap_starts, events
cap_ends = [e for e in events if e["action"] == "capture_end" and e.get("output", "").endswith("test1.pcap")]
assert cap_ends and cap_ends[-1]["result"] == "ok" and cap_ends[-1]["exit_code"] == 0, cap_ends
failed = [e for e in events if e["action"] == "session_start" and e.get("session") == "immediate"]
assert failed and failed[-1]["result"] == "failed" and failed[-1]["exit_code"] == "5", failed
' "$TMP_SESSTATE/audit.jsonl"; then
    echo "OK   session lifecycle and child captures audit into the same log"
else
    echo "FAIL session audit events"
    sed -n '1,12p' "$TMP_SESSTATE/audit.jsonl" 2>/dev/null
    FAILED=1
fi
stopped_json="$(ses_run --session status --session-name test1 --output-format json 2>/dev/null)"
if printf '%s' "$stopped_json" | "$WEB_PYTHON" -c '
import json, sys
d = json.load(sys.stdin)
assert d["status"] == "stopped" and d["exit_code"] == 0 and isinstance(d["ended_at"], int), d
'; then
    echo "OK   stopped session status JSON has status stopped, exit_code 0 and ended_at"
else
    echo "FAIL stopped session status JSON: $stopped_json"
    FAILED=1
fi
stop_out="$(ses_run --session stop --session-name test1 2>&1)"; st_rc=$?
if [ "$st_rc" -eq 0 ] && printf '%s' "$stop_out" | grep -q "Status:    stopped" \
    && "$WEB_PYTHON" -c '
import json, sys
events = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
stops = [e for e in events if e["action"] == "session_stop" and e.get("session") == "test1"]
assert stops[-1]["result"] == "already_stopped", stops[-1]
' "$TMP_SESSTATE/audit.jsonl"; then
    echo "OK   stopping an already stopped session succeeds and audits already_stopped"
else
    echo "FAIL second --session stop (rc=$st_rc): $stop_out"
    FAILED=1
fi

# A capture that finishes on its own becomes "exited"; a finished session name can be reused.
ses_fast_start --session-name fast1 --preset ssh -o "$TMP_WORKDIR/fast1.pcap" >/dev/null 2>&1; st_rc=$?
i=0
while [ ! -f "$SES_ROOT/fast1/exit_code" ] && [ "$i" -lt 150 ]; do
    sleep 0.1
    i=$((i + 1))
done
fast_status="$(ses_run --session status --session-name fast1 --output-format json 2>/dev/null)"
if [ "$st_rc" -eq 0 ] && printf '%s' "$fast_status" | "$WEB_PYTHON" -c '
import json, sys
d = json.load(sys.stdin)
assert d["name"] == "fast1" and d["status"] == "exited" and d["exit_code"] == 0, d
assert isinstance(d["started_at"], int) and isinstance(d["ended_at"], int), d
'; then
    echo "OK   a naturally finished capture is reported as exited"
else
    echo "FAIL natural session exit (start rc=$st_rc): $fast_status"
    tail -n 10 "$SES_ROOT/fast1/session.log" 2>/dev/null
    FAILED=1
fi
ses_fast_start --session-name fast1 --preset ssh -o "$TMP_WORKDIR/fast1.pcap" >/dev/null 2>&1; st_rc=$?
i=0
while [ ! -f "$SES_ROOT/fast1/exit_code" ] && [ "$i" -lt 150 ]; do
    sleep 0.1
    i=$((i + 1))
done
if [ "$st_rc" -eq 0 ] && [ "$(cat "$SES_ROOT/fast1/exit_code" 2>/dev/null)" = "0" ] \
    && [ "$(cat "$SES_ROOT/fast1/stop_requested" 2>/dev/null)" = "" ]; then
    echo "OK   starting a finished session name again replaces it"
else
    echo "FAIL reusing a finished session name (rc=$st_rc)"
    FAILED=1
fi

printf '1000\n' > "$SES_ROOT/test1/ended_at"
prune_out="$(ses_run --session prune --older-than 1 2>&1)"; st_rc=$?
if [ "$st_rc" -eq 0 ] && printf '%s' "$prune_out" | grep -q "pruned session: test1" \
    && [ ! -d "$SES_ROOT/test1" ] && [ -d "$SES_ROOT/immediate" ] && [ -d "$SES_ROOT/fast1" ] \
    && "$WEB_PYTHON" -c '
import json, sys
events = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
last = events[-1]
assert last["action"] == "session_prune" and last["result"] == "ok", last
assert last["removed"] == 1 and last["older_than_days"] == 1, last
' "$TMP_SESSTATE/audit.jsonl"; then
    echo "OK   --session prune removes only old finished sessions and audits the count"
else
    echo "FAIL --session prune (rc=$st_rc): $prune_out"
    FAILED=1
fi
list_json="$(ses_run --session list --output-format json 2>/dev/null)"
if printf '%s' "$list_json" | "$WEB_PYTHON" -c '
import json, sys
names = sorted(d["name"] for d in json.load(sys.stdin))
assert names == ["fast1", "immediate"], names
'; then
    echo "OK   pruned session is gone from --session list"
else
    echo "FAIL session list after prune: $list_json"
    FAILED=1
fi

# Tampered/corrupt session metadata must never break the JSON contract.
mkdir -p "$SES_ROOT/tampered"
printf 'not-a-pid\n' > "$SES_ROOT/tampered/pid"
printf 'abc\n' > "$SES_ROOT/tampered/started_at"
printf '{"injected":true,"argv":[]}\n' > "$SES_ROOT/tampered/argv.json"
tampered_json="$(ses_run --session status --session-name tampered --output-format json 2>/dev/null)"; st_rc=$?
if [ "$st_rc" -eq 0 ] && printf '%s' "$tampered_json" | "$WEB_PYTHON" -c '
import json, sys
d = json.load(sys.stdin)
assert d["name"] == "tampered" and d["status"] == "unknown", d
assert d["argv"] == [], d
assert d["pid"] is None and d["started_at"] is None, d
'; then
    echo "OK   tampered argv.json/numeric metadata fall back to [] and null in session JSON"
else
    echo "FAIL tampered session status JSON (rc=$st_rc): $tampered_json"
    FAILED=1
fi
printf '[not json]\n' > "$SES_ROOT/tampered/argv.json"
tampered_json="$(ses_run --session status --session-name tampered --output-format json 2>/dev/null)"; st_rc=$?
if [ "$st_rc" -eq 0 ] && printf '%s' "$tampered_json" | "$WEB_PYTHON" -c '
import json, sys
d = json.load(sys.stdin)
assert d["argv"] == [], d
'; then
    echo "OK   invalid argv.json falls back to [] in session JSON"
else
    echo "FAIL invalid argv.json in session status (rc=$st_rc): $tampered_json"
    FAILED=1
fi
rm -rf "$SES_ROOT/tampered"

# State and session directories contain sensitive capture metadata and must
# be private even when created under the default umask (022).
TMP_PERMSTATE="$(mktemp -d)"
rmdir "$TMP_PERMSTATE"
EXTRA_TMP_DIRS+=("$TMP_PERMSTATE")
perm_out="$(env PATH="$TMP_SESBIN:$PATH" FAKE_TCPDUMP_DELAY=3 TCDUMP_STATE_DIR="$TMP_PERMSTATE" \
    TCDUMP_AUDIT_LOG="$TMP_PERMSTATE/audit.jsonl" bash "$ROOT/src/logger.sh" --session start \
    --session-name perm1 -o "$TMP_WORKDIR/perm1.pcap" 2>&1)"; perm_rc=$?
i=0
while ! grep -q "fake tcpdump started" "$TMP_PERMSTATE/sessions/perm1/session.log" 2>/dev/null && [ "$i" -lt 100 ]; do
    sleep 0.1
    i=$((i + 1))
done
perm_ok=1
if [ "$perm_rc" -ne 0 ] || [ ! -f "$TMP_PERMSTATE/audit.jsonl" ]; then
    perm_ok=0
elif ! "$WEB_PYTHON" -c '
import os, stat, sys
if os.name == "posix":
    for path in sys.argv[1:]:
        mode = stat.S_IMODE(os.stat(path).st_mode)
        assert mode == 0o700, (path, oct(mode))
' "$TMP_PERMSTATE" "$TMP_PERMSTATE/sessions" "$TMP_PERMSTATE/sessions/perm1"; then
    perm_ok=0
fi
env PATH="$TMP_SESBIN:$PATH" TCDUMP_STATE_DIR="$TMP_PERMSTATE" TCDUMP_AUDIT_LOG="$TMP_PERMSTATE/audit.jsonl" \
    bash "$ROOT/src/logger.sh" --session stop --session-name perm1 >/dev/null 2>&1 || true
if [ "$perm_ok" -eq 1 ]; then
    echo "OK   state, sessions and session directories are created with mode 0700"
else
    echo "FAIL state/session directory permissions (rc=$perm_rc): $perm_out"
    FAILED=1
fi
rm -rf "$TMP_PERMSTATE"
tail_after="$(ses_run --session tail --session-name test1 2>&1)"; st_rc=$?
if [ "$st_rc" -eq 4 ] && [ -f "$ROOT/src/logger.sh" ]; then
    echo "OK   --session tail on a pruned session exits 4"
else
    echo "FAIL tail on pruned session (rc=$st_rc): $tail_after"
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

# Every vX.Y.Z string in the landing page (and the demo's JS VERSION) must match VERSION.
demo_versions="$(grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' "$ROOT/demo/index.html" | sort -u | tr '\n' ' ' | sed 's/ $//')"
if [ "$demo_versions" = "v$EXPECTED_VERSION" ] \
    && grep -qF "const VERSION = '$EXPECTED_VERSION'" "$ROOT/demo/sample-data.js"; then
    echo "OK   demo version strings match VERSION ($EXPECTED_VERSION)"
else
    echo "FAIL demo version strings (found: '$demo_versions') do not match VERSION ($EXPECTED_VERSION)"
    FAILED=1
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
