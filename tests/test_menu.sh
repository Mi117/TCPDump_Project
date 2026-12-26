#!/bin/bash
# ============================================================
# TCPDump_Project - menu library checks
# Tests TUI navigation, editing, command building and config
# parsing without requiring a real terminal. Screen output goes
# to a temporary fd 3 and keyboard input is simulated.
# ============================================================
set -u

# Deterministic output for width assertions: plain ASCII, no colors.
# shellcheck disable=SC2034 # read by sourced menu.sh
NO_COLOR=1
export NO_COLOR
# shellcheck disable=SC2034 # read by sourced menu.sh
TCDUMP_ASCII=1
export TCDUMP_ASCII

SCRIPT_DIR="${0%/*}"
if [ "$SCRIPT_DIR" = "$0" ]; then
    SCRIPT_DIR="."
fi
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

TMP_OUT="$(mktemp)"
TMP_CFG="$(mktemp)"
TMP_BOX="$(mktemp)"
SENTINEL="$(mktemp)"
rm -f "$SENTINEL"
trap 'rm -f "$TMP_OUT" "$TMP_CFG" "$TMP_BOX" "$SENTINEL"' EXIT

# shellcheck disable=SC1091
source "$ROOT/src/menu.sh"

exec 3>"$TMP_OUT"

QUEUE=()
# KEY is read by menu.sh functions after read_key returns.
# shellcheck disable=SC2034
KEY=""
# This stub is invoked indirectly by the sourced menu.sh functions.
# shellcheck disable=SC2329
read_key() {
    if [ "${#QUEUE[@]}" -eq 0 ]; then
        KEY=$'\x1b'
        return 1
    fi
    # shellcheck disable=SC2034
    KEY="${QUEUE[0]}"
    QUEUE=("${QUEUE[@]:1}")
    return 0
}
push() { QUEUE+=("$@"); }

FAILED=0
pass() { echo "OK   menu $1"; }
fail() { echo "FAIL menu $1"; FAILED=1; }

# --- list selection -------------------------------------------------
push "3"
ui_select "Title" "Subtitle" 0 "hint" "A|a" "B|b" "C|c"
if [ "$UI_RESULT" = "2" ]; then pass "digit quick-select"; else fail "digit quick-select ($UI_RESULT)"; fi

push $'\x1b[B' $'\x1b[B' $'\x1b[A' ''
ui_select "Title" "Subtitle" 0 "hint" "A|a" "B|b" "C|c"
if [ "$UI_RESULT" = "1" ]; then pass "arrow navigation"; else fail "arrow navigation ($UI_RESULT)"; fi

push "q"
if ui_select "Title" "Subtitle" 0 "hint" "A|a" "B|b"; then
    fail "cancel with q"
elif [ "$UI_RESULT" = "-1" ]; then
    pass "cancel with q"
else
    fail "cancel result ($UI_RESULT)"
fi

# --- text input -----------------------------------------------------
push "h" "o" "s" "t" ""
if ui_input "Title" "Subtitle" "Prompt" "" text && [ "$UI_RESULT" = "host" ]; then
    pass "text input"
else
    fail "text input ($UI_RESULT)"
fi

push "a" "" $'\x7f' "4" "2" ""
if ui_input "Title" "Subtitle" "Prompt" "" uint && [ "$UI_RESULT" = "42" ]; then
    pass "uint validation"
else
    fail "uint validation ($UI_RESULT)"
fi

push "x" $'\x15' "9" ""
if ui_input "Title" "Subtitle" "Prompt" "" uint && [ "$UI_RESULT" = "9" ]; then
    pass "ctrl+u clear"
else
    fail "ctrl+u clear ($UI_RESULT)"
fi

push $'\x1b'
if ui_input "Title" "Subtitle" "Prompt" "" text; then
    fail "input cancel with Esc"
else
    pass "input cancel with Esc"
fi

# --- text helpers ---------------------------------------------------
truncate_text "abcdefgh" 6
if [ "$TRUNCATED" = "abc..." ]; then pass "text truncation adds ellipsis"; else fail "text truncation ($TRUNCATED)"; fi
truncate_text "abc" 5
if [ "$TRUNCATED" = "abc" ]; then pass "text truncation keeps short text"; else fail "short text truncation ($TRUNCATED)"; fi
truncate_text "abcdef" 2
if [ "$TRUNCATED" = "ab" ]; then pass "text truncation without ellipsis"; else fail "tiny truncation ($TRUNCATED)"; fi

( COLUMNS=80 LINES=24; ui_preview_box "Command" "01234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789" 3 ) 3>"$TMP_BOX"
box_bad=0
box_lines=0
while IFS= read -r line || [ -n "$line" ]; do
    box_lines=$((box_lines + 1))
    if [ "${#line}" -ne 78 ]; then
        box_bad=1
    fi
done < "$TMP_BOX"
if [ "$box_bad" -eq 0 ] && [ "$box_lines" -eq 6 ]; then
    pass "preview box lines match frame width"
else
    fail "preview box width/lines ($box_lines lines, bad=$box_bad)"
fi

# --- wizard field editing ------------------------------------------
wizard_reset
push $'\x15' "e" "t" "h" "0" ""
wizard_edit_field 0
if [ "$W_IFACE" = "eth0" ]; then pass "wizard edit interface"; else fail "wizard edit interface ($W_IFACE)"; fi

push "6"
wizard_edit_field 1
if [ "$W_PRESET" = "dns" ]; then pass "wizard preset picker"; else fail "wizard preset picker ($W_PRESET)"; fi

push "2"
wizard_edit_field 9
if [ "$W_SUMMARY_FORMAT" = "json" ]; then pass "wizard summary format picker"; else fail "wizard summary format picker ($W_SUMMARY_FORMAT)"; fi

wizard_reset
wizard_edit_field 12
wizard_edit_field 12
if [ "$W_DRY_RUN" = "0" ]; then pass "dry-run toggle"; else fail "dry-run toggle ($W_DRY_RUN)"; fi
wizard_edit_field 8
if [ "$W_SUMMARY" = "1" ]; then pass "summary toggle"; else fail "summary toggle ($W_SUMMARY)"; fi

# --- command builder ------------------------------------------------
wizard_reset
W_IFACE="eth0"
W_FILTER="host 1.2.3.4"
W_PRESET="dns"
W_OUTPUT="out file.pcap"
W_COUNT=5
W_ROTATE_TIME=600
W_ROTATE_SIZE=2
W_STATS_INTERVAL=3
W_SUMMARY=1
# W_SUMMARY_FILE is consumed by wizard_build_args() in menu.sh.
# shellcheck disable=SC2034
W_SUMMARY_FILE="sum report.txt"
W_SSL_KEYS="/tmp/keys.log"
W_DRY_RUN=1
wizard_build_args
EXPECTED=(
    "$ROOT/src/logger.sh" -i eth0 -f "host 1.2.3.4" --preset dns
    -o "out file.pcap" -c 5 -t 600 -s 2 --stats-interval 3
    --summary --summary-format text --summary-file "sum report.txt"
    -k /tmp/keys.log --dry-run
)
# shellcheck disable=SC2054 # intentional visual grouping in EXPECTED
if [ "${WIZARD_ARGS[*]}" = "${EXPECTED[*]}" ]; then
    pass "wizard argv array"
else
    fail "wizard argv array"
fi
if [ "$(format_command "${WIZARD_ARGS[@]}")" = "$(format_command "${EXPECTED[@]}")" ]; then
    pass "command preview formatting"
else
    fail "command preview formatting"
fi

# --- config loading (allowlisted, never sourced) -------------------
cat > "$TMP_CFG" <<'EOF'
# comment
INTERFACE=eth0
FILTER="port 22"
PRESET=dns
OUTPUT="out.pcap"
ROTATE_TIME=15
ROTATE_SIZE=3
COUNT=10
STATS_INTERVAL=2
SUMMARY=1
SUMMARY_FILE=""
SUMMARY_FORMAT=json
SSL_KEYS="/tmp/k.log"
EOF
{
    # shellcheck disable=SC2016 # intentional literal shell syntax in the config
    printf 'EVIL=$(touch "%s")\n' "$SENTINEL"
    printf 'NOT_ALLOWED=1\n'
    printf 'ROTATE_TIME=abc\n'
} >> "$TMP_CFG"

wizard_reset
load_config_file "$TMP_CFG"
if [ "$W_IFACE" = "eth0" ] && [ "$W_FILTER" = "port 22" ] && [ "$W_PRESET" = "dns" ] \
    && [ "$W_OUTPUT" = "out.pcap" ] && [ "$W_ROTATE_TIME" = "15" ] && [ "$W_ROTATE_SIZE" = "3" ] \
    && [ "$W_COUNT" = "10" ] && [ "$W_STATS_INTERVAL" = "2" ] && [ "$W_SUMMARY" = "1" ] \
    && [ "$W_SUMMARY_FORMAT" = "json" ] && [ "$W_SSL_KEYS" = "/tmp/k.log" ]; then
    pass "config allowlisted values"
else
    fail "config allowlisted values"
fi
if [ "$CONFIG_LOADED" = "12" ] && [ "$CONFIG_SKIPPED" = "3" ]; then
    pass "config loaded/skipped counts"
else
    fail "config loaded/skipped counts ($CONFIG_LOADED/$CONFIG_SKIPPED)"
fi
if [ ! -e "$SENTINEL" ]; then
    pass "config is never sourced"
else
    fail "config executed a command"
fi

# Edge cases: single quote char, empty required value, unknown preset.
cat > "$TMP_CFG" <<'EOF'
FILTER="unterminated
INTERFACE=
PRESET=nope
OUTPUT=ok.pcap
EOF
wizard_reset
load_config_file "$TMP_CFG"
if [ "$W_FILTER" = '"unterminated' ] && [ "$W_OUTPUT" = "ok.pcap" ]; then
    pass "config keeps unmatched quote and valid output"
else
    fail "config unmatched quote ($W_FILTER / $W_OUTPUT)"
fi
if [ "$CONFIG_LOADED" = "2" ] && [ "$CONFIG_SKIPPED" = "2" ] && [ "$W_IFACE" = "any" ] && [ "$W_PRESET" = "" ]; then
    pass "config skips empty interface and unknown preset"
else
    fail "config edge cases ($CONFIG_LOADED/$CONFIG_SKIPPED)"
fi

# --- settings pager, help and main menu (simulated keys) ------------
push "1" " " "b" "4"
screen_settings
if [ "${#QUEUE[@]}" -eq 0 ]; then
    pass "settings pager pages and returns to settings"
else
    fail "settings pager left unread keys"
fi

push ""
screen_help
if [ "${#QUEUE[@]}" -eq 0 ]; then
    pass "help screen pauses then returns"
else
    fail "help screen left unread keys"
fi

# --- full main menu navigation (simulated keys) --------------------
wizard_reset
push "1" "b" "8"
main_menu
if [ "${#QUEUE[@]}" -eq 0 ]; then
    pass "main menu wizard -> back -> exit"
else
    fail "main menu left unread keys"
fi

exec 3>&-

if grep -q "TCPDump Logger" "$TMP_OUT"; then
    pass "rendered header output"
else
    fail "rendered header output"
fi
if grep -q "Capture Wizard" "$TMP_OUT"; then
    pass "rendered wizard screen"
else
    fail "rendered wizard screen"
fi
if grep -q "SSL_KEYS=/home/kali" "$TMP_OUT" && grep -q "Help & About" "$TMP_OUT"; then
    pass "rendered config pager and help screens"
else
    fail "rendered config pager/help screens"
fi

exit "$FAILED"
