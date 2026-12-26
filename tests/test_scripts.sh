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
trap 'rm -f "$TMP_INPUT" "$TMP_OUTPUT"' EXIT

FAILED=0

echo "== shebang checks =="
for f in "$ROOT"/src/*.sh "$ROOT"/scripts/*.sh "$ROOT"/tests/*.sh; do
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
for f in "$ROOT"/src/*.sh "$ROOT"/scripts/*.sh "$ROOT"/tests/*.sh; do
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
    for f in "$ROOT"/src/*.sh "$ROOT"/scripts/*.sh "$ROOT"/tests/*.sh; do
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

exit "$FAILED"
