#!/bin/bash
# ============================================================
# TCPDump_Project - Interactive CLI Menu (TUI)
# ------------------------------------------------------------
# Modern, clean, keyboard-driven terminal UI for the unified
# TCPDump Logger. Pure bash + ANSI escape codes: no external
# UI dependency beyond bash and tcpdump.
#
# Navigation:
#   Up/Down or k/j    Move
#   Enter / Space     Select / edit / toggle
#   b / Esc           Back
#   q                 Quit (from main menu) or cancel
#   1-9               Quick jump to an item
#
# Requires: bash >= 4, an interactive terminal (TTY)
# ============================================================
set -euo pipefail

SELF="${BASH_SOURCE[0]}"
PROG="$(basename "$SELF")"
SCRIPT_DIR="$(cd "$(dirname "$SELF")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
LOGGER="$ROOT/src/logger.sh"

# ------------------------------------------------------------------
# Color palette (256-color with safe fallbacks; NO_COLOR respected)
# ------------------------------------------------------------------
if [ -n "${NO_COLOR:-}" ] || [ "${TERM:-}" = "dumb" ]; then
    C_RESET=""
    C_BOLD=""
    C_TEXT=""
    C_PRIMARY=""
    C_SECONDARY=""
    C_MUTED=""
    C_SUCCESS=""
    C_WARN=""
    C_ERROR=""
    C_SEL_BG=""
    C_SEL_FG=""
else
    C_RESET=$'\033[0m'
    C_BOLD=$'\033[1m'
    C_TEXT=$'\033[38;5;255m'       # near-white
    C_PRIMARY=$'\033[38;5;44m'     # teal accent
    C_SECONDARY=$'\033[38;5;111m'  # soft blue-indigo
    C_MUTED=$'\033[38;5;245m'      # gray
    C_SUCCESS=$'\033[38;5;78m'     # green
    C_WARN=$'\033[38;5;220m'       # amber
    C_ERROR=$'\033[38;5;203m'      # soft red
    C_SEL_BG=$'\033[48;5;24m'      # deep teal highlight
    C_SEL_FG=$'\033[38;5;255m'     # white on highlight
fi

# ------------------------------------------------------------------
# Box drawing glyphs (ASCII fallback for limited terminals)
# Set TCDUMP_ASCII=1 to force plain ASCII glyphs.
# ------------------------------------------------------------------
LOCALE_NAME="${LC_ALL:-${LC_CTYPE:-${LANG:-}}}"
USE_UNICODE=1
if [ "${TCDUMP_ASCII:-0}" = "1" ] || [ "${TERM:-dumb}" = "dumb" ]; then
    USE_UNICODE=0
fi
case "$LOCALE_NAME" in
    C|POSIX) USE_UNICODE=0 ;;
esac
if [ "$USE_UNICODE" -eq 1 ]; then
    B_TL="╭" B_TR="╮" B_BL="╰" B_BR="╯"
    B_H="─" B_V="│"
    G_DOT="●" G_SEL="▸" G_OK="✓" G_WARN="!" G_CHEV="›"
else
    B_TL="+" B_TR="+" B_BL="+" B_BR="+"
    B_H="-" B_V="|"
    G_DOT="*" G_SEL=">" G_OK="+" G_WARN="!" G_CHEV=">"
fi

# ------------------------------------------------------------------
# State
# ------------------------------------------------------------------
UI_WIDTH=78
UI_INNER=76
UI_ROWS=24
UI_RESULT=""
KEY=""
CONFIG_LOADED=0
CONFIG_SKIPPED=0

W_IFACE="any"
W_FILTER=""
W_PRESET=""
W_OUTPUT="capture.pcap"
W_COUNT=0
W_ROTATE_TIME=600
W_ROTATE_SIZE=2
W_STATS_INTERVAL=0
W_SUMMARY=0
W_SUMMARY_FORMAT="text"
W_SUMMARY_FILE=""
W_SSL_KEYS=""
W_DRY_RUN=0
WIZARD_ARGS=()

PRESET_VALUES=("" "ssh" "http" "https" "http-https" "dns")
PRESET_ITEMS=(
    "None|No preset filter"
    "SSH|port 22"
    "HTTP|port 80"
    "HTTPS|port 443"
    "HTTP + HTTPS|ports 80 / 443 (alias: web)"
    "DNS|port 53"
)
FMT_VALUES=("text" "json")
FMT_ITEMS=("text|Human-readable report" "json|Machine-readable report")

wizard_reset() {
    W_IFACE="any"
    W_FILTER=""
    W_PRESET=""
    W_OUTPUT="capture.pcap"
    W_COUNT=0
    W_ROTATE_TIME=600
    W_ROTATE_SIZE=2
    W_STATS_INTERVAL=0
    W_SUMMARY=0
    W_SUMMARY_FORMAT="text"
    W_SUMMARY_FILE=""
    W_SSL_KEYS=""
    W_DRY_RUN=0
    WIZARD_ARGS=()
}
wizard_reset

# ------------------------------------------------------------------
# Usage / help (works without a TTY)
# ------------------------------------------------------------------
usage() {
    cat <<EOF
Usage: $PROG [--help]

Interactive terminal menu (TUI) for TCPDump Logger.

Screens:
  Capture wizard       Configure every logger.sh option with a live preview
  Quick preset         SSH / HTTP+HTTPS / DNS captures in a few keys
  Live monitor         Live stats every 2s + summary on stop
  Summary from PCAP    Generate a report from an existing .pcap file
  TLS helper           Guided SSLKEYLOGFILE / Wireshark setup
  Settings             View config example, load config, reset defaults
  Help                 Keybindings and safety notes

Navigation:
  Up/Down or k/j       Move
  Enter or Space       Select / edit / toggle
  b or Esc             Back / cancel
  q                    Quit from the main menu
  1-9                  Quick jump to a numbered item

Examples:
  ./src/logger.sh --menu
  ./src/menu.sh
EOF
}

# ------------------------------------------------------------------
# Pure helpers (unit-testable without a TTY)
# ------------------------------------------------------------------
repeat_char() {
    local ch="$1"
    local n="$2"
    local out
    printf -v out '%*s' "$n" ''
    printf '%s' "${out// /$ch}"
}

format_command() {
    local out="" arg quoted
    for arg in "$@"; do
        printf -v quoted '%q' "$arg"
        if [ -z "$out" ]; then
            out="$quoted"
        else
            out+=" $quoted"
        fi
    done
    printf '%s' "$out"
}

trim() {
    local s="$1"
    s="${s#"${s%%[![:space:]]*}"}"
    s="${s%"${s##*[![:space:]]}"}"
    TRIMMED="$s"
}

# Truncate TEXT to at most MAX visible characters. Sets TRUNCATED.
truncate_text() {
    local text="$1"
    local max="$2"
    if [ "$max" -le 0 ]; then
        TRUNCATED=""
    elif [ "${#text}" -le "$max" ]; then
        TRUNCATED="$text"
    elif [ "$max" -le 3 ]; then
        TRUNCATED="${text:0:$max}"
    else
        TRUNCATED="${text:0:$((max - 3))}..."
    fi
}

wizard_build_args() {
    WIZARD_ARGS=("$LOGGER")

    if [ -n "$W_IFACE" ] && [ "$W_IFACE" != "any" ]; then
        WIZARD_ARGS+=(-i "$W_IFACE")
    fi
    if [ -n "$W_FILTER" ]; then
        WIZARD_ARGS+=(-f "$W_FILTER")
    fi
    if [ -n "$W_PRESET" ]; then
        WIZARD_ARGS+=(--preset "$W_PRESET")
    fi
    if [ -n "$W_OUTPUT" ]; then
        WIZARD_ARGS+=(-o "$W_OUTPUT")
    fi
    if [[ "$W_COUNT" =~ ^[0-9]+$ ]] && [ "$W_COUNT" -gt 0 ]; then
        WIZARD_ARGS+=(-c "$W_COUNT")
    fi
    if [[ "$W_ROTATE_TIME" =~ ^[0-9]+$ ]] && [ "$W_ROTATE_TIME" -gt 0 ]; then
        WIZARD_ARGS+=(-t "$W_ROTATE_TIME")
    fi
    if [[ "$W_ROTATE_SIZE" =~ ^[0-9]+$ ]] && [ "$W_ROTATE_SIZE" -gt 0 ]; then
        WIZARD_ARGS+=(-s "$W_ROTATE_SIZE")
    fi
    if [[ "$W_STATS_INTERVAL" =~ ^[0-9]+$ ]] && [ "$W_STATS_INTERVAL" -gt 0 ]; then
        WIZARD_ARGS+=(--stats-interval "$W_STATS_INTERVAL")
    fi
    if [ "$W_SUMMARY" -eq 1 ]; then
        WIZARD_ARGS+=(--summary --summary-format "$W_SUMMARY_FORMAT")
        if [ -n "$W_SUMMARY_FILE" ]; then
            WIZARD_ARGS+=(--summary-file "$W_SUMMARY_FILE")
        fi
    fi
    if [ -n "$W_SSL_KEYS" ]; then
        WIZARD_ARGS+=(-k "$W_SSL_KEYS")
    fi
    if [ "$W_DRY_RUN" -eq 1 ]; then
        WIZARD_ARGS+=(--dry-run)
    fi
}

# Parse an allowlisted key=value config file without sourcing it.
load_config_file() {
    local file="$1"
    local line key val loaded=0 skipped=0

    CONFIG_LOADED=0
    CONFIG_SKIPPED=0
    [ -f "$file" ] || return 1

    while IFS= read -r line || [ -n "$line" ]; do
        line="${line%$'\r'}"
        trim "$line"
        line="$TRIMMED"
        [ -z "$line" ] && continue
        case "$line" in
            \#*) continue ;;
        esac
        if [[ "$line" != *=* ]]; then
            skipped=$((skipped + 1))
            continue
        fi
        key="${line%%=*}"
        val="${line#*=}"
        trim "$key"
        key="$TRIMMED"
        trim "$val"
        val="$TRIMMED"
        if [ "${#val}" -ge 2 ]; then
            case "$val" in
                \"*\") val="${val:1:${#val}-2}" ;;
                \'*\') val="${val:1:${#val}-2}" ;;
            esac
        fi

        case "$key" in
            INTERFACE)
                if [ -n "$val" ]; then W_IFACE="$val"; loaded=$((loaded + 1)); else skipped=$((skipped + 1)); fi
                ;;
            FILTER)
                W_FILTER="$val"; loaded=$((loaded + 1))
                ;;
            PRESET)
                case "$val" in
                    ""|ssh|http|https|http-https|web|dns)
                        [ "$val" = "web" ] && val="http-https"
                        W_PRESET="$val"; loaded=$((loaded + 1))
                        ;;
                    *) skipped=$((skipped + 1)) ;;
                esac
                ;;
            OUTPUT)
                if [ -n "$val" ]; then W_OUTPUT="$val"; loaded=$((loaded + 1)); else skipped=$((skipped + 1)); fi
                ;;
            ROTATE_TIME)
                if [[ "$val" =~ ^[0-9]+$ ]]; then W_ROTATE_TIME="$val"; loaded=$((loaded + 1)); else skipped=$((skipped + 1)); fi
                ;;
            ROTATE_SIZE)
                if [[ "$val" =~ ^[0-9]+$ ]]; then W_ROTATE_SIZE="$val"; loaded=$((loaded + 1)); else skipped=$((skipped + 1)); fi
                ;;
            COUNT)
                if [[ "$val" =~ ^[0-9]+$ ]]; then W_COUNT="$val"; loaded=$((loaded + 1)); else skipped=$((skipped + 1)); fi
                ;;
            STATS_INTERVAL)
                if [[ "$val" =~ ^[0-9]+$ ]]; then W_STATS_INTERVAL="$val"; loaded=$((loaded + 1)); else skipped=$((skipped + 1)); fi
                ;;
            SUMMARY)
                case "$val" in
                    1|true|TRUE|yes|YES|on|ON) W_SUMMARY=1; loaded=$((loaded + 1)) ;;
                    0|false|FALSE|no|NO|off|OFF) W_SUMMARY=0; loaded=$((loaded + 1)) ;;
                    *) skipped=$((skipped + 1)) ;;
                esac
                ;;
            SUMMARY_FILE)
                W_SUMMARY_FILE="$val"; loaded=$((loaded + 1))
                ;;
            SUMMARY_FORMAT)
                case "$val" in
                    text|json) W_SUMMARY_FORMAT="$val"; loaded=$((loaded + 1)) ;;
                    *) skipped=$((skipped + 1)) ;;
                esac
                ;;
            SSL_KEYS)
                W_SSL_KEYS="$val"; loaded=$((loaded + 1))
                ;;
            *)
                skipped=$((skipped + 1))
                ;;
        esac
    done < "$file"

    CONFIG_LOADED="$loaded"
    CONFIG_SKIPPED="$skipped"
    return 0
}

# ------------------------------------------------------------------
# Terminal / rendering primitives (all screen output goes to fd 3)
# ------------------------------------------------------------------
update_ui_width() {
    local rows="${LINES:-24}"
    local cols="${COLUMNS:-80}"
    local size
    size="$(stty size <&3 2>/dev/null || true)"
    if [[ "$size" =~ ^([0-9]+)[[:space:]]+([0-9]+)$ ]]; then
        rows="${BASH_REMATCH[1]}"
        cols="${BASH_REMATCH[2]}"
    fi
    case "$rows" in
        ''|*[!0-9]*) rows=24 ;;
    esac
    case "$cols" in
        ''|*[!0-9]*) cols=80 ;;
    esac
    [ "$rows" -lt 10 ] && rows=10
    UI_ROWS="$rows"
    if [ "$cols" -gt 82 ]; then
        UI_WIDTH=78
    elif [ "$cols" -ge 60 ]; then
        UI_WIDTH=$((cols - 2))
    else
        UI_WIDTH=58
    fi
    UI_INNER=$((UI_WIDTH - 2))
}

ui_clear() { printf '\033[2J\033[H' >&3; }
ui_hide_cursor() { printf '\033[?25l' >&3; }
ui_show_cursor() { printf '\033[?25h' >&3; }

ui_header() {
    local subtitle="${1:-}"
    local inner plain_len pad max_sub bar
    update_ui_width
    inner="$UI_INNER"
    plain_len=18
    if [ -n "$subtitle" ]; then
        max_sub=$((inner - 23))
        [ "$max_sub" -lt 0 ] && max_sub=0
        if [ "${#subtitle}" -gt "$max_sub" ]; then
            subtitle="${subtitle:0:$max_sub}"
        fi
        plain_len=$((23 + ${#subtitle}))
    fi
    pad=$((inner - plain_len))
    [ "$pad" -lt 0 ] && pad=0
    bar="$(repeat_char "$B_H" "$inner")"

    printf '%s%s%s%s%s\n' "$C_PRIMARY" "$B_TL" "$bar" "$B_TR" "$C_RESET" >&3
    printf '%s%s%s' "$C_PRIMARY" "$B_V" "$C_RESET" >&3
    printf '  %s%s%s %sTCPDump Logger%s' "$C_PRIMARY" "$G_DOT" "$C_RESET" "$C_BOLD$C_TEXT" "$C_RESET" >&3
    if [ -n "$subtitle" ]; then
        printf '%s  %s  %s%s%s%s' "$C_MUTED" "$G_CHEV" "$C_RESET" "$C_SECONDARY" "$subtitle" "$C_RESET" >&3
    fi
    printf '%*s' "$pad" '' >&3
    printf '%s%s%s\n' "$C_PRIMARY" "$B_V" "$C_RESET" >&3
    printf '%s%s%s%s%s\n' "$C_PRIMARY" "$B_BL" "$bar" "$B_BR" "$C_RESET" >&3
}

ui_footer() {
    local hint="$1"
    printf '  %s%s%s\n' "$C_MUTED" "$hint" "$C_RESET" >&3
}

ui_section() {
    local text="$1"
    printf '\n  %s%s%s\n' "$C_SECONDARY$C_BOLD" "$text" "$C_RESET" >&3
}

ui_pause() {
    local msg="${1:-Press Enter to continue.}"
    printf '\n  %s%s%s\n' "$C_MUTED" "$msg" "$C_RESET" >&3
    ui_show_cursor
    read_key || true
    ui_hide_cursor
}

ui_confirm() {
    local msg="$1"
    printf '\n  %s?%s %s %s[y/N]%s ' "$C_PRIMARY" "$C_RESET" "$msg" "$C_MUTED" "$C_RESET" >&3
    ui_show_cursor
    if read_key; then :; else KEY="n"; fi
    ui_hide_cursor
    case "$KEY" in
        y|Y)
            printf 'yes\n' >&3
            return 0
            ;;
        *)
            printf 'no\n' >&3
            return 1
            ;;
    esac
}

# Wrap text into at most max_lines inside a compact preview box.
ui_preview_box() {
    local label="$1"
    local text="$2"
    local max_lines="${3:-2}"
    local inner avail remaining segment pad label_pad lines=0 bar
    update_ui_width
    inner="$UI_INNER"
    avail=$((inner - 2))
    [ "$avail" -lt 10 ] && avail=10
    bar="$(repeat_char "$B_H" "$inner")"

    printf '%s%s%s%s%s\n' "$C_PRIMARY" "$B_TL" "$bar" "$B_TR" "$C_RESET" >&3
    label_pad=$((inner - 2 - ${#label}))
    [ "$label_pad" -lt 0 ] && label_pad=0
    printf '%s%s%s  %s%s%s%*s%s%s%s\n' "$C_PRIMARY" "$B_V" "$C_RESET" "$C_BOLD" "$label" "$C_RESET" "$label_pad" "" "$C_PRIMARY" "$B_V" "$C_RESET" >&3

    remaining="$text"
    if [ -z "$remaining" ]; then
        pad=$avail
        printf '%s%s%s  %*s%s%s%s\n' "$C_PRIMARY" "$B_V" "$C_RESET" "$pad" "" "$C_PRIMARY" "$B_V" "$C_RESET" >&3
    fi
    while [ -n "$remaining" ] && [ "$lines" -lt "$max_lines" ]; do
        if [ "$lines" -eq $((max_lines - 1)) ] && [ "${#remaining}" -gt "$avail" ]; then
            segment="${remaining:0:$((avail - 3))}..."
            remaining=""
        else
            segment="${remaining:0:$avail}"
            remaining="${remaining:$avail}"
        fi
        pad=$((avail - ${#segment}))
        [ "$pad" -lt 0 ] && pad=0
        printf '%s%s%s  %s%s%s%*s%s%s%s\n' "$C_PRIMARY" "$B_V" "$C_RESET" "$C_MUTED" "$segment" "$C_RESET" "$pad" "" "$C_PRIMARY" "$B_V" "$C_RESET" >&3
        lines=$((lines + 1))
    done
    printf '%s%s%s%s%s\n' "$C_PRIMARY" "$B_BL" "$bar" "$B_BR" "$C_RESET" >&3
}

# Print TEXT word-wrapped at the current screen width (fd 3).
# At most MAX_LINES are printed; overflow is replaced by a "..."
# line. INDENT is the left margin and COLOR the text color.
ui_wrapped_text() {
    local text="$1"
    local max_lines="$2"
    local indent="${3:-2}"
    local color="${4:-$C_MUTED}"
    local width=$((UI_WIDTH - indent - 2))
    local line limit i
    local -a out=()

    [ "$width" -lt 8 ] && width=8
    while IFS= read -r line || [ -n "$line" ]; do
        [ -z "$line" ] && line=" "
        while [ "${#line}" -gt "$width" ]; do
            out+=("${line:0:$width}")
            line="${line:$width}"
        done
        out+=("$line")
    done <<< "$text"

    limit=${#out[@]}
    if [ "$limit" -gt "$max_lines" ]; then
        limit=$((max_lines - 1))
    fi
    for (( i = 0; i < limit; i++ )); do
        printf '%*s%s%s%s\n' "$indent" '' "$color" "${out[$i]}" "$C_RESET" >&3
    done
    if [ "${#out[@]}" -gt "$max_lines" ]; then
        printf '%*s%s...%s\n' "$indent" '' "$color" "$C_RESET" >&3
    fi
}

# ------------------------------------------------------------------
# Keyboard input
# ------------------------------------------------------------------
read_key() {
    local key rest
    IFS= read -rsn1 -u 3 key 2>/dev/null || {
        KEY=""
        return 1
    }
    if [ "$key" = $'\x1b' ]; then
        rest=""
        IFS= read -rsn2 -u 3 -t 0.08 rest 2>/dev/null || true
        key="${key}${rest}"
    fi
    KEY="$key"
    return 0
}

# ------------------------------------------------------------------
# Generic list menu
# ------------------------------------------------------------------
# ui_select TITLE SUBTITLE DEFAULT_INDEX HINT ITEM [ITEM...]
# ITEM may be "label|description". Sets UI_RESULT to the chosen index.
ui_select() {
    local title="$1"
    local subtitle="$2"
    local default_idx="$3"
    local hint="$4"
    shift 4
    local items=("$@")
    local count=${#items[@]}
    local sel="$default_idx"
    local hl_width desc_max i item label desc num prefix gap gap_str plain pad
    local -a descs=()

    [ "$sel" -lt 0 ] && sel=0
    if [ "$count" -gt 0 ] && [ "$sel" -ge "$count" ]; then
        sel=$((count - 1))
    fi
    for i in "${!items[@]}"; do
        item="${items[$i]}"
        if [[ "$item" == *"|"* ]]; then
            label="${item%%|*}"
            desc="${item#*|}"
        else
            label="$item"
            desc=""
        fi
        descs[i]="$desc"
    done

    ui_hide_cursor
    while true; do
        update_ui_width
        hl_width=$((UI_WIDTH - 4))
        desc_max=$((UI_WIDTH - 36))
        [ "$desc_max" -lt 0 ] && desc_max=0
        ui_clear
        ui_header "$subtitle"
        if [ -n "$title" ]; then
            printf '\n  %s%s%s\n' "$C_SECONDARY$C_BOLD" "$title" "$C_RESET" >&3
        fi
        printf '\n' >&3

        for i in "${!items[@]}"; do
            item="${items[$i]}"
            label="${item%%|*}"
            desc="${descs[$i]:-}"
            truncate_text "$desc" "$desc_max"
            desc="$TRUNCATED"
            num=$((i + 1))
            prefix="$(printf '%2d' "$num")  $G_SEL $label"
            gap=$((32 - ${#prefix}))
            [ "$gap" -lt 1 ] && gap=1
            printf -v gap_str '%*s' "$gap" ''
            if [ "$i" -eq "$sel" ]; then
                plain="${prefix}${gap_str}${desc}"
                pad=$((hl_width - ${#plain}))
                [ "$pad" -lt 0 ] && pad=0
                printf '  %s%s%s%s%*s%s\n' "$C_SEL_BG" "$C_BOLD$C_SEL_FG" "$plain" "$C_RESET" "$pad" "" "$C_RESET" >&3
            else
                printf '  %s%2d%s    %s%s%s%s%s%s%s\n' "$C_PRIMARY" "$num" "$C_RESET" "$C_TEXT" "$label" "$C_RESET" "$gap_str" "$C_MUTED" "$desc" "$C_RESET" >&3
            fi
        done
        if [ "$count" -eq 0 ]; then
            printf '  %sNo items available.%s\n' "$C_MUTED" "$C_RESET" >&3
        fi
        printf '\n' >&3
        ui_footer "$hint"

        if ! read_key; then
            UI_RESULT=-1
            ui_show_cursor
            return 1
        fi
        case "$KEY" in
            $'\x1b[A'|$'\x1bOA'|$'k'|$'K')
                if [ "$sel" -gt 0 ]; then sel=$((sel - 1)); fi
                ;;
            $'\x1b[B'|$'\x1bOB'|$'j'|$'J')
                if [ "$sel" -lt $((count - 1)) ]; then sel=$((sel + 1)); fi
                ;;
            ''|$'\n'|$'\r'|' ')
                if [ "$count" -gt 0 ]; then
                    UI_RESULT="$sel"
                    ui_show_cursor
                    return 0
                fi
                ;;
            q|Q|$'\x1b')
                UI_RESULT=-1
                ui_show_cursor
                return 1
                ;;
            [1-9])
                i=$((KEY - 1))
                if [ "$i" -lt "$count" ]; then
                    UI_RESULT="$i"
                    ui_show_cursor
                    return 0
                fi
                ;;
        esac
    done
}

# ------------------------------------------------------------------
# Single-line input screen
# ------------------------------------------------------------------
# ui_input TITLE SUBTITLE PROMPT CURRENT MODE
# MODE: text (anything), nonempty, uint (non-negative integer)
# Sets UI_RESULT on success. Returns 1 on Esc/cancel.
ui_input() {
    local title="$1"
    local subtitle="$2"
    local prompt="$3"
    local current="$4"
    local mode="${5:-text}"
    local input="$current"
    local err=""
    local key shown max_text hl_width pad pad_width

    ui_hide_cursor
    while true; do
        update_ui_width
        hl_width=$((UI_WIDTH - 4))
        max_text=$((hl_width - 1))
        [ "$max_text" -lt 1 ] && max_text=1

        ui_clear
        ui_header "$subtitle"
        printf '\n  %s%s%s\n' "$C_SECONDARY$C_BOLD" "$title" "$C_RESET" >&3
        printf '  %s%s%s\n\n' "$C_MUTED" "$prompt" "$C_RESET" >&3

        shown="$input"
        if [ "${#shown}" -gt "$max_text" ]; then
            shown="...${shown:$(( ${#shown} - max_text + 3 ))}"
        fi
        pad_width=$((hl_width - ${#shown}))
        [ "$pad_width" -lt 0 ] && pad_width=0
        printf '  %s%s%s%s%*s%s\n' "$C_SEL_BG" "$C_BOLD$C_SEL_FG" "$shown" "$C_RESET" "$pad_width" "" "$C_RESET" >&3

        printf '\n' >&3
        if [ -n "$err" ]; then
            printf '  %s%s %s%s\n' "$C_ERROR" "$G_WARN" "$err" "$C_RESET" >&3
        else
            printf '\n' >&3
        fi
        printf '\n' >&3
        ui_footer "Type to edit   •   Enter Confirm   •   Esc Cancel   •   Ctrl+U Clear"

        if ! read_key; then
            ui_show_cursor
            return 1
        fi
        key="$KEY"
        case "$key" in
            ''|$'\n'|$'\r')
                case "$mode" in
                    uint)
                        if ! [[ "$input" =~ ^[0-9]+$ ]]; then
                            err="Please enter a non-negative whole number."
                            continue
                        fi
                        ;;
                    nonempty)
                        if [ -z "$input" ]; then
                            err="A value is required."
                            continue
                        fi
                        ;;
                esac
                UI_RESULT="$input"
                ui_show_cursor
                return 0
                ;;
            $'\x1b')
                ui_show_cursor
                return 1
                ;;
            $'\x7f'|$'\x08')
                input="${input%?}"
                err=""
                ;;
            $'\x15')
                input=""
                err=""
                ;;
            *)
                if [ "${#key}" -eq 1 ]; then
                    case "$key" in
                        [[:cntrl:]]) ;;
                        *)
                            input="${input}${key}"
                            err=""
                            ;;
                    esac
                fi
                ;;
        esac
    done
}

# ------------------------------------------------------------------
# Logger execution helper (argv array, never eval)
# ------------------------------------------------------------------
run_logger_args() {
    local title="$1"
    shift
    local args=("$@")
    local cmd_str rc=0

    cmd_str="$(format_command "${args[@]}")"
    ui_clear
    ui_header "$title"
    printf '\n' >&3
    ui_preview_box "Command" "$cmd_str" 3
    printf '\n  %s%s%s\n\n' "$C_WARN" "Press Ctrl+C to stop. Output and summary appear below." "$C_RESET" >&3
    ui_show_cursor

    bash "${args[@]}" || rc=$?
    ui_hide_cursor
    printf '\n' >&3
    if [ "$rc" -eq 0 ]; then
        printf '  %s%s Command finished successfully.%s\n' "$C_SUCCESS" "$G_OK" "$C_RESET" >&3
    elif [ "$rc" -eq 130 ] || [ "$rc" -eq 143 ]; then
        printf '  %s%s Capture stopped.%s\n' "$C_WARN" "$G_WARN" "$C_RESET" >&3
    else
        printf '  %s%s Command exited with status %s.%s\n' "$C_ERROR" "$G_WARN" "$rc" "$C_RESET" >&3
    fi
    ui_pause "Press Enter to return to the menu."
}

# ------------------------------------------------------------------
# Screen: Command preview (with logger --dry-run)
# ------------------------------------------------------------------
screen_command_preview() {
    local args=("$@")
    local cmd_str dry_out rc=0

    update_ui_width
    cmd_str="$(format_command "${args[@]}")"
    rc=0
    dry_out="$(bash "$LOGGER" "${args[@]:1}" --dry-run 2>&1)" || rc=$?

    ui_clear
    ui_header "Command Preview"
    printf '\n' >&3
    ui_preview_box "Shell command" "$cmd_str" 3
    ui_section "logger.sh --dry-run"
    if [ "$rc" -ne 0 ]; then
        printf '  %s%s Dry-run validation failed (status %s).%s\n' "$C_ERROR" "$G_WARN" "$rc" "$C_RESET" >&3
    fi
    ui_wrapped_text "$dry_out" 8 2 "$C_MUTED"
    ui_pause "Press Enter to return to the wizard."
}

# ------------------------------------------------------------------
# Screen: Capture Wizard
# ------------------------------------------------------------------
wizard_field_value() {
    local idx="$1"
    case "$idx" in
        0) printf '%s' "$W_IFACE" ;;
        1) printf '%s' "${W_PRESET:-<none>}" ;;
        2) printf '%s' "${W_FILTER:-<none>}" ;;
        3) printf '%s' "$W_OUTPUT" ;;
        4) if [ "$W_COUNT" -gt 0 ]; then printf '%s' "$W_COUNT"; else printf '0 (unlimited)'; fi ;;
        5) printf '%s' "$W_ROTATE_TIME" ;;
        6) printf '%s' "$W_ROTATE_SIZE" ;;
        7) if [ "$W_STATS_INTERVAL" -gt 0 ]; then printf '%s' "$W_STATS_INTERVAL"; else printf '0 (off)'; fi ;;
        8) if [ "$W_SUMMARY" -eq 1 ]; then printf 'on'; else printf 'off'; fi ;;
        9) printf '%s' "$W_SUMMARY_FORMAT" ;;
        10) printf '%s' "${W_SUMMARY_FILE:-<stdout>}" ;;
        11) printf '%s' "${W_SSL_KEYS:-<none>}" ;;
        12) if [ "$W_DRY_RUN" -eq 1 ]; then printf 'on'; else printf 'off'; fi ;;
    esac
}

wizard_pick_preset() {
    local def=0 i
    for i in "${!PRESET_VALUES[@]}"; do
        if [ "${PRESET_VALUES[$i]}" = "$W_PRESET" ]; then
            def="$i"
            break
        fi
    done
    if ui_select "Select preset" "Capture Wizard" "$def" "↑/↓ Move   •   Enter Select   •   Esc Cancel" "${PRESET_ITEMS[@]}"; then
        W_PRESET="${PRESET_VALUES[$UI_RESULT]}"
    fi
}

wizard_pick_format() {
    local def=0
    [ "$W_SUMMARY_FORMAT" = "json" ] && def=1
    if ui_select "Summary format" "Capture Wizard" "$def" "↑/↓ Move   •   Enter Select   •   Esc Cancel" "${FMT_ITEMS[@]}"; then
        W_SUMMARY_FORMAT="${FMT_VALUES[$UI_RESULT]}"
    fi
}

wizard_edit_field() {
    local idx="$1"
    case "$idx" in
        0)
            if ui_input "Interface" "Capture Wizard" "Interface to capture on (e.g. any, eth0, lo)" "$W_IFACE" nonempty; then
                W_IFACE="$UI_RESULT"
            fi
            ;;
        1) wizard_pick_preset ;;
        2)
            if ui_input "Custom filter" "Capture Wizard" "tcpdump/BPF filter expression (empty = none)" "$W_FILTER" text; then
                W_FILTER="$UI_RESULT"
            fi
            ;;
        3)
            if ui_input "Output file" "Capture Wizard" "Output pcap filename" "$W_OUTPUT" nonempty; then
                W_OUTPUT="$UI_RESULT"
            fi
            ;;
        4)
            if ui_input "Packet count" "Capture Wizard" "Stop after N packets (0 = unlimited)" "$W_COUNT" uint; then
                W_COUNT="$UI_RESULT"
            fi
            ;;
        5)
            if ui_input "Rotate time" "Capture Wizard" "Rotate every N seconds (0 = off)" "$W_ROTATE_TIME" uint; then
                W_ROTATE_TIME="$UI_RESULT"
            fi
            ;;
        6)
            if ui_input "Rotate size" "Capture Wizard" "Rotate after N megabytes (0 = off)" "$W_ROTATE_SIZE" uint; then
                W_ROTATE_SIZE="$UI_RESULT"
            fi
            ;;
        7)
            if ui_input "Stats interval" "Capture Wizard" "Print live stats every N seconds (0 = off)" "$W_STATS_INTERVAL" uint; then
                W_STATS_INTERVAL="$UI_RESULT"
            fi
            ;;
        8)
            if [ "$W_SUMMARY" -eq 1 ]; then W_SUMMARY=0; else W_SUMMARY=1; fi
            ;;
        9) wizard_pick_format ;;
        10)
            if ui_input "Summary file" "Capture Wizard" "Write summary to PATH (empty = stdout)" "$W_SUMMARY_FILE" text; then
                W_SUMMARY_FILE="$UI_RESULT"
                if [ -n "$W_SUMMARY_FILE" ]; then W_SUMMARY=1; fi
            fi
            ;;
        11)
            if ui_input "SSL keys path" "Capture Wizard" "SSLKEYLOGFILE path for TLS decryption (empty = off)" "$W_SSL_KEYS" text; then
                W_SSL_KEYS="$UI_RESULT"
            fi
            ;;
        12)
            if [ "$W_DRY_RUN" -eq 1 ]; then W_DRY_RUN=0; else W_DRY_RUN=1; fi
            ;;
    esac
}

screen_capture_wizard() {
    local field_idx=0 key i label value plain pad hl_width max_val
    local field_num
    local -a labels=(
        "Interface"
        "Preset"
        "Custom filter"
        "Output file"
        "Packet count"
        "Rotate time (s)"
        "Rotate size (MB)"
        "Stats interval (s)"
        "Summary report"
        "Summary format"
        "Summary file"
        "SSL keys path"
        "Dry-run mode"
    )

    ui_hide_cursor
    while true; do
        update_ui_width
        hl_width=$((UI_WIDTH - 4))
        max_val=$((UI_WIDTH - 25))
        ui_clear
        ui_header "Capture Wizard"
        printf '\n' >&3

        for i in "${!labels[@]}"; do
            label="${labels[$i]}"
            value="$(wizard_field_value "$i")"
            truncate_text "$value" "$max_val"
            value="$TRUNCATED"
            field_num="$(printf '%-18s' "$label")"
            if [ "$i" -eq "$field_idx" ]; then
                plain="$G_SEL ${field_num} ${value}"
                if [ "${#plain}" -gt "$hl_width" ]; then
                    plain="${plain:0:$((hl_width - 3))}..."
                fi
                pad=$((hl_width - ${#plain}))
                [ "$pad" -lt 0 ] && pad=0
                printf '  %s%s%s%s%*s%s\n' "$C_SEL_BG" "$C_BOLD$C_SEL_FG" "$plain" "$C_RESET" "$pad" "" "$C_RESET" >&3
            else
                printf '  %s %s%s%s %s%s%s\n' "$C_PRIMARY" "$C_MUTED" "$field_num" "$C_RESET" "$C_TEXT" "$value" "$C_RESET" >&3
            fi
        done

        wizard_build_args
        ui_preview_box "Command preview" "$(format_command "${WIZARD_ARGS[@]}")" 2
        ui_footer "↑/↓ • Enter Edit • r Run • c Preview • x Reset • b Back"

        if ! read_key; then
            ui_show_cursor
            return 0
        fi
        key="$KEY"
        case "$key" in
            $'\x1b[A'|$'\x1bOA'|$'k'|$'K')
                if [ "$field_idx" -gt 0 ]; then field_idx=$((field_idx - 1)); fi
                ;;
            $'\x1b[B'|$'\x1bOB'|$'j'|$'J')
                if [ "$field_idx" -lt $(( ${#labels[@]} - 1 )) ]; then field_idx=$((field_idx + 1)); fi
                ;;
            ''|$'\n'|$'\r'|' ')
                wizard_edit_field "$field_idx"
                ;;
            r|R)
                wizard_build_args
                printf '\n' >&3
                if ui_confirm "Run this capture now?"; then
                    run_logger_args "Capture in Progress" "${WIZARD_ARGS[@]}"
                fi
                ;;
            c|C)
                wizard_build_args
                screen_command_preview "${WIZARD_ARGS[@]}"
                ;;
            x|X)
                wizard_reset
                field_idx=0
                ;;
            b|B|$'\x1b'|q|Q)
                ui_show_cursor
                return 0
                ;;
        esac
    done
}

# ------------------------------------------------------------------
# Screen: Quick Preset Capture
# ------------------------------------------------------------------
screen_quick_run() {
    local label="$1"
    local cmd_str

    wizard_build_args
    cmd_str="$(format_command "${WIZARD_ARGS[@]}")"
    ui_clear
    ui_header "Quick Preset Capture"
    ui_section "Preset: $label"
    printf '  %sInterface: any   •   Rotation: 600s / 2MB   •   Output: %s%s\n\n' "$C_MUTED" "$W_OUTPUT" "$C_RESET" >&3
    ui_preview_box "Command preview" "$cmd_str" 3
    if ui_confirm "Run this capture now?"; then
        run_logger_args "Capture in Progress" "${WIZARD_ARGS[@]}"
    fi
}

screen_quick_preset() {
    local default_idx=0 i value output label
    local -a values=("ssh" "http-https" "dns" "http" "https" "custom")
    local -a outputs=("ssh-capture.pcap" "web-capture.pcap" "dns-capture.pcap" "http-capture.pcap" "https-capture.pcap" "")
    local -a items=(
        "SSH|port 22"
        "HTTP + HTTPS|ports 80 / 443 (web)"
        "DNS|port 53"
        "HTTP|port 80"
        "HTTPS|port 443"
        "Custom in wizard|Configure every option"
    )

    if ! ui_select "Quick preset capture" "Quick Preset" "$default_idx" "↑/↓ Move   •   Enter Select   •   Esc Cancel" "${items[@]}"; then
        return 0
    fi
    i="$UI_RESULT"
    value="${values[$i]}"
    output="${outputs[$i]}"
    label="${items[$i]%%|*}"

    wizard_reset
    if [ "$value" = "custom" ]; then
        screen_capture_wizard
        return 0
    fi
    W_PRESET="$value"
    W_OUTPUT="$output"

    screen_quick_run "$label"
}

# ------------------------------------------------------------------
# Screen: Live Monitor
# ------------------------------------------------------------------
screen_live_monitor() {
    local i choice
    local -a values=("dns" "http-https" "ssh" "custom")
    local -a items=(
        "DNS|port 53"
        "HTTP + HTTPS|ports 80 / 443"
        "SSH|port 22"
        "Custom filter|Enter a BPF expression"
    )

    if ! ui_select "Live monitor" "Live Stats" 0 "↑/↓ Move   •   Enter Select   •   Esc Cancel" "${items[@]}"; then
        return 0
    fi
    i="$UI_RESULT"
    choice="${values[$i]}"

    wizard_reset
    W_OUTPUT="live-monitor.pcap"
    W_ROTATE_TIME=0
    W_ROTATE_SIZE=0
    W_STATS_INTERVAL=2
    W_SUMMARY=1
    W_SUMMARY_FORMAT="text"

    case "$choice" in
        custom)
            if ! ui_input "Custom filter" "Live Stats" "tcpdump/BPF filter expression" "" nonempty; then
                return 0
            fi
            W_FILTER="$UI_RESULT"
            ;;
        *)
            W_PRESET="$choice"
            ;;
    esac

    wizard_build_args
    ui_clear
    ui_header "Live Monitor"
    ui_section "Live capture statistics"
    printf '  %sStats every 2s   •   Summary printed on stop   •   Output: live-monitor.pcap%s\n\n' "$C_MUTED" "$C_RESET" >&3
    ui_preview_box "Command preview" "$(format_command "${WIZARD_ARGS[@]}")" 3
    if ui_confirm "Start live monitoring now?"; then
        run_logger_args "Live Monitor Running" "${WIZARD_ARGS[@]}"
    fi
}

# ------------------------------------------------------------------
# Screen: Generate Summary from PCAP
# ------------------------------------------------------------------
screen_summary_from_pcap() {
    local pcap_file fmt out_file rc=0
    local -a args

    if ! ui_input "Summary from PCAP" "Summary Report" "Path to an existing .pcap file" "" nonempty; then
        return 0
    fi
    pcap_file="$UI_RESULT"
    if [ ! -f "$pcap_file" ]; then
        ui_clear
        ui_header "Summary Report"
        printf '\n  %s%s File not found: %s%s\n' "$C_ERROR" "$G_WARN" "$pcap_file" "$C_RESET" >&3
        ui_pause "Press Enter to return to the menu."
        return 0
    fi

    if ! ui_select "Report format" "Summary Report" 0 "↑/↓ Move   •   Enter Select   •   Esc Cancel" "${FMT_ITEMS[@]}"; then
        return 0
    fi
    fmt="${FMT_VALUES[$UI_RESULT]}"

    if ! ui_input "Output file" "Summary Report" "Write report to PATH (empty = print to screen)" "" text; then
        return 0
    fi
    out_file="$UI_RESULT"

    args=("$LOGGER" --report-from "$pcap_file" --summary-format "$fmt")
    if [ -n "$out_file" ]; then
        args+=(--summary-file "$out_file")
    fi

    ui_clear
    ui_header "Summary Report"
    printf '\n' >&3
    ui_preview_box "Command preview" "$(format_command "${args[@]}")" 3
    if ui_confirm "Generate this summary now?"; then
        ui_show_cursor
        bash "${args[@]}" || rc=$?
        ui_hide_cursor
        printf '\n' >&3
        if [ "$rc" -eq 0 ]; then
            printf '  %s%s Summary generated successfully.%s\n' "$C_SUCCESS" "$G_OK" "$C_RESET" >&3
        else
            printf '  %s%s Summary failed with status %s.%s\n' "$C_ERROR" "$G_WARN" "$rc" "$C_RESET" >&3
        fi
        ui_pause "Press Enter to return to the menu."
    fi
}

# ------------------------------------------------------------------
# Screen: TLS / Wireshark Helper
# ------------------------------------------------------------------
screen_tls_helper() {
    ui_clear
    ui_header "TLS / Wireshark Helper"
    ui_section "Decrypt TLS traffic in Wireshark"
    printf '  1. %sStart a capture with SSL key logging:%s\n' "$C_PRIMARY" "$C_RESET" >&3
    printf '     %s./src/logger.sh -k /path/to/sslkeys.log -f "host example.com"%s\n' "$C_MUTED" "$C_RESET" >&3
    printf '  2. %sExport the same key log before starting the browser:%s\n' "$C_PRIMARY" "$C_RESET" >&3
    printf '     %sexport SSLKEYLOGFILE=/path/to/sslkeys.log%s\n' "$C_MUTED" "$C_RESET" >&3
    printf '  3. %sIn Wireshark: Edit → Preferences → Protocols → TLS%s\n' "$C_PRIMARY" "$C_RESET" >&3
    printf '     %sSet "Pre-Master-Secret log filename" to the key log.%s\n' "$C_MUTED" "$C_RESET" >&3
    printf '  4. %sOpen the captured .pcap and inspect decrypted data.%s\n\n' "$C_PRIMARY" "$C_RESET" >&3
    printf '  %s%s Capture files and key logs are sensitive - never commit them to git.%s\n' "$C_WARN" "$G_WARN" "$C_RESET" >&3
    ui_pause "Press Enter to return to the menu."
}

# ------------------------------------------------------------------
# Screen: Settings / Defaults
# ------------------------------------------------------------------
screen_config_example() {
    local file="$ROOT/config/logger.conf.example"
    local line offset=0 total=0 height max_offset end footer key i
    local -a lines=()

    if [ ! -f "$file" ]; then
        ui_clear
        ui_header "Config Example"
        printf '\n  %sconfig/logger.conf.example not found.%s\n' "$C_ERROR" "$C_RESET" >&3
        ui_pause "Press Enter to return."
        return 0
    fi

    while IFS= read -r line || [ -n "$line" ]; do
        line="${line%$'\r'}"
        lines+=("$line")
    done < "$file"
    total=${#lines[@]}

    ui_hide_cursor
    while true; do
        update_ui_width
        height=$((UI_ROWS - 7))
        [ "$height" -lt 5 ] && height=5
        max_offset=$((total - height))
        [ "$max_offset" -lt 0 ] && max_offset=0
        [ "$offset" -gt "$max_offset" ] && offset="$max_offset"

        ui_clear
        ui_header "Config Example"
        printf '\n  %sconfig/logger.conf.example%s\n' "$C_MUTED" "$C_RESET" >&3
        if [ "$total" -eq 0 ]; then
            printf '  %s(empty file)%s\n' "$C_MUTED" "$C_RESET" >&3
            footer="↑/↓ Scroll • b Back"
        else
            for (( i = offset; i < offset + height && i < total; i++ )); do
                truncate_text "${lines[$i]}" "$((UI_WIDTH - 4))"
                printf '  %s%s%s\n' "$C_TEXT" "$TRUNCATED" "$C_RESET" >&3
            done
            end=$((offset + height))
            [ "$end" -gt "$total" ] && end="$total"
            footer="↑/↓ Scroll • Space/u Page • b Back • $((offset + 1))-$end/$total"
        fi
        ui_footer "$footer"

        if ! read_key; then
            ui_show_cursor
            return 0
        fi
        case "$KEY" in
            $'\x1b[A'|$'\x1bOA'|$'k'|$'K')
                [ "$offset" -gt 0 ] && offset=$((offset - 1))
                ;;
            $'\x1b[B'|$'\x1bOB'|$'j'|$'J')
                [ "$offset" -lt "$max_offset" ] && offset=$((offset + 1))
                ;;
            ' ')
                offset=$((offset + height))
                [ "$offset" -gt "$max_offset" ] && offset="$max_offset"
                ;;
            u|U)
                offset=$((offset - height))
                [ "$offset" -lt 0 ] && offset=0
                ;;
            ''|$'\n'|$'\r'|b|B|q|Q|$'\x1b')
                ui_show_cursor
                return 0
                ;;
        esac
    done
}

screen_settings() {
    local choice
    local -a items=(
        "View config example|Show config/logger.conf.example"
        "Load config/logger.conf|Load allowlisted defaults into this session"
        "Reset wizard defaults|Restore built-in capture defaults"
        "Back|Return to main menu"
    )

    ui_hide_cursor
    while true; do
        if ! ui_select "Settings" "Settings" 0 "↑/↓ Move   •   Enter Select   •   Esc Cancel" "${items[@]}"; then
            return 0
        fi
        choice="$UI_RESULT"
        case "$choice" in
            0) screen_config_example ;;
            1)
                if [ ! -f "$ROOT/config/logger.conf" ]; then
                    ui_clear
                    ui_header "Settings"
                    printf '\n  %s%s config/logger.conf not found.%s\n' "$C_WARN" "$G_WARN" "$C_RESET" >&3
                    printf '  %sCopy config/logger.conf.example to config/logger.conf first.%s\n' "$C_MUTED" "$C_RESET" >&3
                    ui_pause "Press Enter to return."
                else
                    wizard_reset
                    load_config_file "$ROOT/config/logger.conf" || true
                    ui_clear
                    ui_header "Settings"
                    printf '\n  %s%s Loaded %s setting(s) from config/logger.conf into the wizard session.%s\n' "$C_SUCCESS" "$G_OK" "$CONFIG_LOADED" "$C_RESET" >&3
                    if [ "$CONFIG_SKIPPED" -gt 0 ]; then
                        printf '  %s%s Skipped %s unknown or invalid line(s).%s\n' "$C_WARN" "$G_WARN" "$CONFIG_SKIPPED" "$C_RESET" >&3
                    fi
                    ui_pause "Press Enter to return."
                fi
                ;;
            2)
                wizard_reset
                ui_clear
                ui_header "Settings"
                printf '\n  %s%s Wizard defaults restored.%s\n' "$C_SUCCESS" "$G_OK" "$C_RESET" >&3
                ui_pause "Press Enter to return."
                ;;
            *) return 0 ;;
        esac
    done
}

# ------------------------------------------------------------------
# Screen: Help / About
# ------------------------------------------------------------------
screen_help() {
    ui_clear
    ui_header "Help & About"
    ui_section "Navigation"
    printf '    ↑/↓ or k/j   Move\n' >&3
    printf '    Enter/Space  Select, edit or toggle\n' >&3
    printf '    b / q / Esc  Back, quit or cancel\n' >&3
    printf '    1-9          Quick jump to an item\n' >&3
    ui_section "Screens"
    printf '    %s%s%s Capture wizard - configure and preview\n' "$C_PRIMARY" "$G_SEL" "$C_RESET" >&3
    printf '    %s%s%s Quick preset - SSH / web / DNS\n' "$C_PRIMARY" "$G_SEL" "$C_RESET" >&3
    printf '    %s%s%s Live monitor - stats + summary on stop\n' "$C_PRIMARY" "$G_SEL" "$C_RESET" >&3
    printf '    %s%s%s Summary from PCAP - report a capture\n' "$C_PRIMARY" "$G_SEL" "$C_RESET" >&3
    printf '    %s%s%s TLS helper - Wireshark decryption setup\n' "$C_PRIMARY" "$G_SEL" "$C_RESET" >&3
    ui_section "Safety"
    printf '    • Commands are previewed before running\n' >&3
    printf '    • Arguments are passed as an argv array (no eval)\n' >&3
    printf '    • Captures and TLS key logs are git-ignored\n' >&3
    ui_pause "Press Enter to return to the menu."
}

# ------------------------------------------------------------------
# Main menu
# ------------------------------------------------------------------
menu_cleanup() {
    ui_show_cursor 2>/dev/null || true
    printf '%s' "$C_RESET" >&3 2>/dev/null || true
}

main_menu() {
    local idx
    local -a items=(
        "Start capture wizard|Guided setup with a live command preview"
        "Quick preset capture|SSH / web / DNS in a few keystrokes"
        "Live monitor|Live stats every 2s + summary on stop"
        "Summary from PCAP|Report from an existing capture file"
        "TLS / Wireshark helper|Guided SSLKEYLOGFILE setup"
        "Settings|Config example, load config, reset defaults"
        "Help & about|Keys, screens and safety notes"
        "Exit|Close TCPDump Logger"
    )

    ui_hide_cursor
    while true; do
        if ! ui_select "Main menu" "Network capture & observability toolkit" 0 \
            "↑/↓ or j/k Move   •   Enter Select   •   1-8 Quick jump   •   q Quit" \
            "${items[@]}"; then
            break
        fi
        idx="$UI_RESULT"
        case "$idx" in
            0) screen_capture_wizard ;;
            1) screen_quick_preset ;;
            2) screen_live_monitor ;;
            3) screen_summary_from_pcap ;;
            4) screen_tls_helper ;;
            5) screen_settings ;;
            6) screen_help ;;
            7) break ;;
        esac
    done
    ui_show_cursor
    ui_clear
    printf '  %s%s TCPDump Logger closed.%s\n' "$C_SUCCESS" "$G_OK" "$C_RESET" >&3
}

main() {
    case "${1:-}" in
        -h|--help)
            usage
            exit 0
            ;;
        "")
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
    if [ "$#" -gt 1 ]; then
        echo "error: too many arguments" >&2
        usage >&2
        exit 1
    fi

    if [ ! -t 0 ] || [ ! -t 1 ]; then
        echo "error: $PROG requires an interactive terminal (TTY)." >&2
        echo "       Run it directly in a terminal, not piped or redirected." >&2
        exit 1
    fi
    if ! exec 3<>/dev/tty 2>/dev/null; then
        echo "error: $PROG could not open the controlling terminal (/dev/tty)." >&2
        exit 1
    fi

    trap menu_cleanup EXIT
    trap ':' INT
    trap 'menu_cleanup; exit 143' TERM

    main_menu
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    main "$@"
fi
