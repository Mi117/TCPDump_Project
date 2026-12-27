#!/bin/bash
# ============================================================
# TCPDump_Project - unified logging tool
# ------------------------------------------------------------
# Builds a single, well-behaved wrapper around tcpdump so that
# capture, filtering, rotation and TLS-key logging can be used
# from one place (and later from a UI).
#
# Requires: tcpdump (Linux), sudo privileges, bash >= 4.
# Optional: Python 3.8+ for --web, --analyze and --evidence-bundle.
#
# Exit codes (stable contract, see docs/CLI_CONTRACT.md):
#   0  success
#   2  usage / validation error
#   3  missing dependency (tcpdump, python3, ...)
#   4  not found (report/analyze/evidence file, session)
#   5  runtime / capture failure
# ============================================================
set -euo pipefail

LOGGER_DIR="$(cd "$(dirname "$0")" && pwd)"
SELF_ABS="$LOGGER_DIR/$(basename "$0")"
PROG="${TCDUMP_PROG_NAME:-$(basename "$0")}"
VERSION="$(cat "$LOGGER_DIR/../VERSION" 2>/dev/null || true)"
VERSION="${VERSION//[[:space:]]/}"
[ -n "$VERSION" ] || VERSION="1.2.1"

EX_OK=0
EX_USAGE=2
EX_DEP=3
EX_NOTFOUND=4
EX_RUNTIME=5

usage() {
    cat <<EOF
Usage: $PROG [OPTIONS]

Capture network traffic with tcpdump. Version $VERSION.

Options:
  -i, --interface IFACE      Interface to capture on (default: any)
  -f, --filter EXPR          tcpdump filter (e.g. "port 22", "host 1.2.3.4")
  -p, --preset NAME          Filter preset: ssh | http | https | http-https | dns
  --stats-interval SEC       Print live capture stats every SEC seconds (0 = off, default: 0)
  --summary                  Print a capture summary report at the end
  --summary-file PATH        Write summary report to PATH (implies --summary)
  --summary-format FORMAT    Summary format: text | json (default: text)
  --report-from FILE         Generate summary report from an existing .pcap (no capture)
  -m, --menu                 Launch interactive CLI menu (TUI)
  --web [OPTS...]            Launch the local web dashboard (remaining options go to
                             src/web_dashboard.py, e.g. --port 8080 --host 127.0.0.1)
  --dry-run                  Build and print the tcpdump command without executing it
  --output-format FORMAT     Machine-readable output: text | json (--dry-run, --session
                             start|list|status) or jsonl | text (--analyze)
  --version                  Print the version ($PROG $VERSION) and exit
  -o, --output FILE          Output pcap file (default: capture.pcap)
  -t, --rotate-time SEC      Rotate output every SEC seconds (default: 600, 0 = off)
  -s, --rotate-size MB       Rotate output after MB megabytes (default: 2, 0 = off)
  -c, --count N              Stop after N packets (default: 0 = unlimited)
  -k, --ssl-keys PATH        Export SSLKEYLOGFILE=PATH (TLS key capture)
  -D, --list-interfaces      List available interfaces and exit
  -h, --help                 Show this help

Background sessions (state dir: \${TCDUMP_STATE_DIR:-\${XDG_STATE_HOME:-~/.local/state}/tcpdump-toolkit}):
  --session ACTION           start | stop | status | tail | list | prune
  --session-name NAME        Session name for start/stop/status/tail (default: default)
  --lines N                  Lines shown by --session tail (default: 20)
  --older-than DAYS          --session prune removes finished sessions older than DAYS (default: 7)

Detection & evidence (needs Python 3.8+, standard library only):
  --analyze FILE             Rule-based alerts on a .pcap: JSONL alerts on stdout
                             (ssh-bruteforce, port-scan, dns-anomaly)
  --alerts-file PATH         Write alerts to PATH instead of stdout
  --evidence-bundle FILE     Build an evidence bundle (pcap + summary + alerts + manifest)
  --evidence-dir DIR         Output directory for --evidence-bundle

Audit log (JSONL; default: \${TCDUMP_AUDIT_LOG:-\${XDG_STATE_HOME:-~/.local/state}/tcpdump-toolkit/audit.jsonl}):
  --audit-log PATH           Append audit events to PATH
  --no-audit                 Do not write audit events for this run

Exit codes:
  0 success | 2 usage/validation error | 3 missing dependency | 4 not found | 5 runtime/capture failure

Presets:
  ssh        SSH traffic          (port 22)
  http       HTTP traffic         (port 80)
  https      HTTPS traffic        (port 443)
  http-https HTTP + HTTPS traffic (port 80 or port 443)  [alias: web]
  dns        DNS traffic          (port 53)

Examples:
  $PROG -i eth0 -f "port 443" -o https.pcap
  $PROG -c 10 -f "host 10.0.2.15" -o watchdog.pcap
  $PROG -f "port 22" -t 600 -s 2 -o proof.pcap
  $PROG -k /home/kali/tcpdump_project/sslkeys.log -f "host example.com"
  $PROG --preset ssh -o ssh.pcap
  $PROG --preset http-https -i eth0 -o web.pcap
  $PROG --preset dns -f "host 8.8.8.8" -o dns.pcap
  $PROG --preset dns --stats-interval 5 -o dns.pcap
  $PROG --preset ssh --summary -o ssh.pcap
  $PROG -i eth0 -f "port 443" --stats-interval 2 --summary-file report.txt -o https.pcap
  $PROG --report-from capture.pcap --summary-file summary.txt
  $PROG --dry-run --preset dns -i eth0
  $PROG --dry-run --preset dns -i eth0 --output-format json
  $PROG --session start --session-name dns --preset dns -o dns.pcap
  $PROG --session list --output-format json
  $PROG --analyze capture.pcap
  $PROG --evidence-bundle capture.pcap --evidence-dir evidence
  $PROG --menu
  $PROG --web --port 8080
EOF
}

INTERFACE="any"
FILTER=""
USER_FILTER=""
OUTPUT="capture.pcap"
ROTATE_TIME=600
ROTATE_SIZE=2
COUNT=0
SSL_KEYS=""
PRESET=""
STATS_INTERVAL=0
SUMMARY=0
SUMMARY_FILE=""
SUMMARY_FORMAT="text"
REPORT_FROM=""
MENU=0
DRY_RUN=0
LIST_INTERFACES=0
START_TS=""
PCAP_PID=""
MON_PID=""
CAP_RC=0
FINALIZED=0
PCAP_REAPED=0
SUMMARY_DONE=0
OUTPUT_FORMAT="text"
OUTPUT_FORMAT_SET=0
AUDIT_LOG=""
AUDIT_DISABLED=0
SESSION_ACTION=""
SESSION_NAME="default"
TAIL_LINES=20
PRUNE_DAYS=7
ANALYZE_FILE=""
ALERTS_FILE=""
EVIDENCE_FILE=""
EVIDENCE_DIR=""
VERSION_ONLY=0
filter_words=()
ORIG_ARGS=("$@")

die() {
    local code="$1"
    shift
    echo "error: $*" >&2
    exit "$code"
}

require_arg() {
    if [ "$2" -lt 2 ]; then
        die "$EX_USAGE" "option $1 requires an argument"
    fi
}

validate_uint() {
    local name="$1"
    local value="$2"
    if ! [[ "$value" =~ ^[0-9]+$ ]]; then
        die "$EX_USAGE" "${name} must be a non-negative integer"
    fi
}

json_escape() {
    local s="$1" out="" ch esc code i
    local LC_ALL=C
    for ((i = 0; i < ${#s}; i++)); do
        ch="${s:i:1}"
        case "$ch" in
            "\\") out+="\\\\" ;;
            '"') out+='\"' ;;
            $'\b') out+='\b' ;;
            $'\f') out+='\f' ;;
            $'\n') out+='\n' ;;
            $'\r') out+='\r' ;;
            $'\t') out+='\t' ;;
            *)
                printf -v code '%d' "'$ch"
                if (( code < 32 || code == 127 )); then
                    printf -v esc '\\u%04x' "$code"
                    out+="$esc"
                else
                    out+="$ch"
                fi
                ;;
        esac
    done
    printf '%s' "$out"
}

json_string_array() {
    local first=1 item out="["
    for item in "$@"; do
        if (( first == 0 )); then
            out+=","
        fi
        out+="\"$(json_escape "$item")\""
        first=0
    done
    printf '%s]' "$out"
}

# Reject filter words that tcpdump would parse as options. GNU getopt_long
# permutes options past positional arguments, so a word such as -Z, -r, -w or
# -z anywhere in the BPF expression would be interpreted by tcpdump (under
# sudo) instead of being passed to the filter compiler.
validate_filter() {
    local expr="$1" word
    local -a words=()
    set -f
    # shellcheck disable=SC2206 # filter is intentionally word-split (BPF syntax)
    words=($expr)
    set +f
    (( ${#words[@]} > 0 )) || return 0
    for word in "${words[@]}"; do
        if [[ "$word" == -* ]]; then
            die "$EX_USAGE" "filter must not contain tcpdump options (token starting with '-'): $word"
        fi
    done
}

preset_filter() {
    case "$1" in
        ssh)            echo "port 22" ;;
        http)           echo "port 80" ;;
        https)          echo "port 443" ;;
        http-https|web) echo "port 80 or port 443" ;;
        dns)            echo "port 53" ;;
        *)              return 1 ;;
    esac
}

require_preset() {
    if ! preset_filter "$PRESET" >/dev/null; then
        die "$EX_USAGE" "unknown preset '$PRESET' (available: ssh, http, https, http-https, dns)"
    fi
}

now_epoch() {
    date +%s
}

iso_utc_now() {
    date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date +%s
}

iso_from_epoch() {
    local e="$1"
    if [ -z "$e" ]; then
        echo "-"
        return 0
    fi
    date -u -d "@$e" "+%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || echo "$e"
}

find_python() {
    local candidate
    for candidate in "${PYTHON:-}" python3 python; do
        [ -n "$candidate" ] || continue
        if command -v "$candidate" >/dev/null 2>&1 &&
            "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then
            printf '%s' "$candidate"
            return 0
        fi
    done
    return 1
}

# ---------------------------------------------------------------------------
# State / audit log
# ---------------------------------------------------------------------------
state_root() {
    if [ -n "${TCDUMP_STATE_DIR:-}" ]; then
        printf '%s' "$TCDUMP_STATE_DIR"
    elif [ -n "${XDG_STATE_HOME:-}" ]; then
        printf '%s/tcpdump-toolkit' "$XDG_STATE_HOME"
    else
        printf '%s/.local/state/tcpdump-toolkit' "${HOME:-/tmp}"
    fi
}

audit_path() {
    if [ -n "$AUDIT_LOG" ]; then
        printf '%s' "$AUDIT_LOG"
    elif [ -n "${TCDUMP_AUDIT_LOG:-}" ]; then
        printf '%s' "$TCDUMP_AUDIT_LOG"
    else
        printf '%s/audit.jsonl' "$(state_root)"
    fi
}

audit_write() {
    # audit_write ACTION RESULT [EXTRA_JSON_FIELDS_NO_LEADING_COMMA]
    local action="$1" result="$2" extra="${3:-}" path dir ts user line
    if (( AUDIT_DISABLED == 1 )) || [ "${TCDUMP_AUDIT_DISABLED:-0}" = "1" ]; then
        return 0
    fi
    path="$(audit_path)"
    dir="$(dirname "$path")"
    ( umask 077; mkdir -p "$dir" ) 2>/dev/null || return 0
    ts="$(iso_utc_now)"
    user="${USER:-${LOGNAME:-}}"
    line="{\"ts\":\"$(json_escape "$ts")\",\"tool\":\"logger.sh\",\"version\":\"$(json_escape "$VERSION")\",\"action\":\"$(json_escape "$action")\",\"result\":\"$(json_escape "$result")\",\"user\":\"$(json_escape "$user")\""
    if [ -n "$extra" ]; then
        line+=",${extra}"
    fi
    line+="}"
    (
        umask 077
        printf '%s\n' "$line" >> "$path"
    ) 2>/dev/null || true
}

audit_context_fields() {
    printf '"output":"%s","interface":"%s","preset":"%s","filter":"%s"' \
        "$(json_escape "$OUTPUT")" "$(json_escape "$INTERFACE")" \
        "$(json_escape "$PRESET")" "$(json_escape "$FILTER")"
}

session_child_record() {
    local rc="$1"
    [ -n "${TCDUMP_SESSION_DIR:-}" ] || return 0
    [ -d "$TCDUMP_SESSION_DIR" ] || return 0
    if ! [ -f "$TCDUMP_SESSION_DIR/exit_code" ]; then
        printf '%s\n' "$rc" > "$TCDUMP_SESSION_DIR/exit_code.tmp" 2>/dev/null &&
            mv -f "$TCDUMP_SESSION_DIR/exit_code.tmp" "$TCDUMP_SESSION_DIR/exit_code" 2>/dev/null || true
        printf '%s\n' "$(now_epoch)" > "$TCDUMP_SESSION_DIR/ended_at.tmp" 2>/dev/null &&
            mv -f "$TCDUMP_SESSION_DIR/ended_at.tmp" "$TCDUMP_SESSION_DIR/ended_at" 2>/dev/null || true
    fi
    return 0
}

# shellcheck disable=SC2329 # invoked indirectly through the EXIT trap below
_session_child_exit() {
    local rc=$?
    session_child_record "$rc"
    return "$rc"
}

if [ -n "${TCDUMP_SESSION_DIR:-}" ]; then
    trap '_session_child_exit' EXIT
fi

# ---------------------------------------------------------------------------
# Capture helpers
# ---------------------------------------------------------------------------
file_size_bytes() {
    local f="$1" bytes=""
    [ -f "$f" ] || { echo 0; return 0; }
    # Never let an unreadable file abort the caller (set -e + pipefail).
    bytes="$(wc -c < "$f" 2>/dev/null | tr -d '[:space:]' || true)"
    if [[ "${bytes:-}" =~ ^[0-9]+$ ]]; then
        echo "$bytes"
    else
        echo 0
    fi
}

human_bytes() {
    local b="$1"
    awk -v b="$b" 'BEGIN{
        split("B KB MB GB TB", u); i=1;
        while (b>=1024 && i<5){b/=1024;i++}
        printf (i==1)?"%d%s":"%.1f%s", b, u[i]
    }'
}

packet_count_best_effort() {
    local f="$1" count=""
    [ -f "$f" ] || { echo "N/A"; return 0; }
    # The external tools may fail on truncated/foreign capture files; under
    # set -e + pipefail an unguarded pipeline would abort the whole report.
    if command -v capinfos >/dev/null 2>&1; then
        count="$( { capinfos -c "$f" 2>/dev/null || true; } | awk -F: '/Number of packets/{gsub(/ /,"",$2); print $2; exit}' )"
    elif command -v tshark >/dev/null 2>&1; then
        count="$( { tshark -r "$f" -T fields -e frame.number 2>/dev/null || true; } | awk 'END{print (NR?NR:"N/A")}' )"
    elif command -v tcpdump >/dev/null 2>&1; then
        count="$( { tcpdump -nn -r "$f" 2>/dev/null || true; } | awk 'END{print (NR?NR:"N/A")}' )"
    fi
    if [[ "$count" =~ ^[0-9]+$ ]]; then
        echo "$count"
    else
        echo "N/A"
    fi
}

generate_summary_report() {
    local src_file="$1"
    local end_ts elapsed size packets report nl=$'\n'
    local started_str top_ips top_ports tshark_out
    local json json_duration out_src out_iface out_filter out_preset

    OUTPUT="$src_file"

    if [ -z "$START_TS" ]; then
        START_TS="$(now_epoch)"
    fi
    end_ts="$(now_epoch)"
    elapsed=$(( end_ts - START_TS ))
    size="$(file_size_bytes "$src_file")"
    packets="$(packet_count_best_effort "$src_file")"
    if [ -n "$REPORT_FROM" ]; then
        started_str="$(date -r "$src_file" "+%Y-%m-%d %H:%M:%S" 2>/dev/null || echo "N/A")"
        json_duration="null"
    else
        started_str="$(date -d "@${START_TS}" "+%Y-%m-%d %H:%M:%S" 2>/dev/null || echo "${START_TS}")"
        json_duration="$elapsed"
    fi

    report="=== TCPDump Capture Summary ===${nl}"
    report+="Output:    ${src_file}${nl}"
    report+="Interface: ${INTERFACE:-<any>}${nl}"
    report+="Filter:    ${FILTER:-<none>}${nl}"
    report+="Preset:    ${PRESET:-<none>}${nl}"
    if [ -n "$REPORT_FROM" ]; then
        report+="Modified:  ${started_str} (file mtime)${nl}"
        report+="Duration:  N/A (report from existing pcap)${nl}"
    else
        report+="Started:   ${started_str}${nl}"
        report+="Duration:  ${elapsed}s${nl}"
    fi
    report+="Size:      $(human_bytes "$size") (${size} bytes)${nl}"
    report+="Packets:   ${packets}${nl}"

    if command -v tcpdump >/dev/null 2>&1 && [ -f "$src_file" ]; then
        top_ips="$(tcpdump -nn -r "$src_file" 2>/dev/null | awk '{print $3}' | awk -F. 'NF>=4{print $1"."$2"."$3"."$4}' | sort | uniq -c | sort -nr | head -10 || true)"
        top_ports="$(tcpdump -nn -r "$src_file" 2>/dev/null | awk '{print $5}' | awk -F. '{print $NF}' | sed 's/://g' | grep -E '^[0-9]+$' | sort | uniq -c | sort -nr | head -10 || true)"
        report+="${nl}-- Top source IPs (best effort) --${nl}${top_ips}${nl}"
        report+="${nl}-- Top destination ports (best effort) --${nl}${top_ports}${nl}"
    fi

    if command -v tshark >/dev/null 2>&1 && [ -f "$src_file" ]; then
        tshark_out="$(tshark -r "$src_file" -q -z io,phs 2>/dev/null | sed -n '1,60p' || true)"
        report+="${nl}-- Protocol hierarchy (tshark) --${nl}${tshark_out}${nl}"
    fi

    if [ "$SUMMARY_FORMAT" = "json" ]; then
        out_src="$(json_escape "$src_file")"
        out_iface="$(json_escape "${INTERFACE:-}")"
        out_filter="$(json_escape "${FILTER:-}")"
        out_preset="$(json_escape "${PRESET:-}")"
        json="{"
        json+="\"output\":\"${out_src}\","
        json+="\"interface\":\"${out_iface}\","
        json+="\"filter\":\"${out_filter}\","
        json+="\"preset\":\"${out_preset}\","
        json+="\"duration_seconds\":${json_duration},"
        json+="\"size_bytes\":${size},"
        json+="\"packets\":\"${packets}\""
        json+="}"
        if [ -n "$SUMMARY_FILE" ]; then
            printf '%s\n' "$json" > "$SUMMARY_FILE"
            echo "[*] Summary written to: ${SUMMARY_FILE}" >&2
        else
            printf '%s\n' "$json"
        fi
    else
        if [ -n "$SUMMARY_FILE" ]; then
            printf '%s' "$report" > "$SUMMARY_FILE"
            echo "[*] Summary written to: ${SUMMARY_FILE}" >&2
        else
            printf '%s' "$report"
        fi
    fi
}

print_dry_run_plan() {
    local argv_json display
    argv_json="$(json_string_array "${cmd[@]}")"
    display="${cmd[*]}"
    if [ "$OUTPUT_FORMAT" = "json" ]; then
        local json
        json="{"
        json+="\"tool\":\"$(json_escape "$PROG")\","
        json+="\"version\":\"$(json_escape "$VERSION")\","
        json+="\"dry_run\":true,"
        json+="\"argv\":${argv_json},"
        json+="\"display\":\"$(json_escape "$display")\","
        json+="\"interface\":\"$(json_escape "$INTERFACE")\","
        json+="\"output\":\"$(json_escape "$OUTPUT")\","
        json+="\"preset\":\"$(json_escape "$PRESET")\","
        json+="\"preset_expression\":\"$(json_escape "${PRESET_EXPR:-}")\","
        json+="\"filter\":\"$(json_escape "$FILTER")\","
        json+="\"user_filter\":\"$(json_escape "$USER_FILTER")\","
        json+="\"count\":${COUNT},"
        json+="\"rotate_time\":${ROTATE_TIME},"
        json+="\"rotate_size\":${ROTATE_SIZE},"
        json+="\"stats_interval\":${STATS_INTERVAL},"
        json+="\"summary\":$([ "$SUMMARY" -eq 1 ] && echo true || echo false),"
        json+="\"summary_format\":\"$(json_escape "$SUMMARY_FORMAT")\","
        json+="\"ssl_keys\":\"$(json_escape "$SSL_KEYS")\","
        json+="\"requires_sudo\":true,"
        json+="\"tcpdump_available\":$([ "$TCPDUMP_AVAILABLE" -eq 1 ] && echo true || echo false),"
        json+="\"will_execute\":false"
        if [ "$SESSION_ACTION" = "start" ]; then
            json+=",\"session\":\"$(json_escape "$SESSION_NAME")\""
        fi
        json+="}"
        printf '%s\n' "$json"
    else
        echo "[dry-run] Would execute: ${cmd[*]}"
    fi
}

# ---------------------------------------------------------------------------
# Background sessions
# ---------------------------------------------------------------------------
session_root_dir() {
    printf '%s/sessions' "$(state_root)"
}

session_dir_path() {
    printf '%s/%s' "$(session_root_dir)" "$1"
}

session_running() {
    local dir="$1" pid
    [ -f "$dir/pid" ] || return 1
    [ -f "$dir/exit_code" ] && return 1
    pid="$(cat "$dir/pid" 2>/dev/null || true)"
    [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null
}

session_status_name() {
    local dir="$1" rc
    if session_running "$dir"; then
        echo "running"
        return 0
    fi
    if [ -f "$dir/exit_code" ]; then
        rc="$(cat "$dir/exit_code" 2>/dev/null || echo 1)"
        if [ -f "$dir/stop_requested" ]; then
            echo "stopped"
        elif [ "$rc" = "0" ]; then
            echo "exited"
        else
            echo "failed"
        fi
    else
        echo "unknown"
    fi
}

session_json_uint() {
    if [[ "$1" =~ ^[0-9]+$ ]]; then
        printf '%s' "$1"
    else
        printf 'null'
    fi
}

# Return the session argv JSON only when argv.json holds a JSON array of
# strings; a missing, tampered or corrupt file becomes [] so --output-format
# json always emits a valid document with an "argv" array.
session_argv_json() {
    local file="$1" content="" py
    local json_array_re='^\[("([^"\\]|\\.)*"(,"([^"\\]|\\.)*")*)?\]$'
    content="$(cat "$file" 2>/dev/null || true)"
    content="${content#"${content%%[![:space:]]*}"}"
    content="${content%"${content##*[![:space:]]}"}"
    if [[ ! "$content" =~ $json_array_re ]]; then
        printf '[]'
        return 0
    fi
    if py="$(find_python 2>/dev/null)" &&
        ! printf '%s' "$content" | "$py" -c 'import json, sys; raise SystemExit(0 if isinstance(json.load(sys.stdin), list) else 1)' >/dev/null 2>&1; then
        printf '[]'
        return 0
    fi
    printf '%s' "$content"
}

session_describe_json() {
    local dir="$1" name status pid started ended rc output log argv_json
    name="$(basename "$dir")"
    status="$(session_status_name "$dir")"
    pid="$(cat "$dir/pid" 2>/dev/null || true)"
    started="$(cat "$dir/started_at" 2>/dev/null || true)"
    ended="$(cat "$dir/ended_at" 2>/dev/null || true)"
    rc="$(cat "$dir/exit_code" 2>/dev/null || true)"
    output="$(cat "$dir/output" 2>/dev/null || true)"
    log="$dir/session.log"
    argv_json="$(session_argv_json "$dir/argv.json")"
    printf '{"name":"%s","status":"%s","pid":%s,"output":"%s","started_at":%s,"ended_at":%s,"exit_code":%s,"log":"%s","argv":%s}' \
        "$(json_escape "$name")" "$status" "$(session_json_uint "$pid")" "$(json_escape "$output")" \
        "$(session_json_uint "$started")" "$(session_json_uint "$ended")" "$(session_json_uint "$rc")" \
        "$(json_escape "$log")" "$argv_json"
}

session_describe_text() {
    local dir="$1" name status pid started ended rc output log
    name="$(basename "$dir")"
    status="$(session_status_name "$dir")"
    pid="$(cat "$dir/pid" 2>/dev/null || true)"
    started="$(cat "$dir/started_at" 2>/dev/null || true)"
    ended="$(cat "$dir/ended_at" 2>/dev/null || true)"
    rc="$(cat "$dir/exit_code" 2>/dev/null || true)"
    output="$(cat "$dir/output" 2>/dev/null || true)"
    log="$dir/session.log"
    printf 'Session:   %s\n' "$name"
    printf 'Status:    %s\n' "$status"
    printf 'PID:       %s\n' "${pid:--}"
    printf 'Output:    %s\n' "${output:--}"
    printf 'Started:   %s\n' "$(iso_from_epoch "$started")"
    printf 'Ended:     %s\n' "$(iso_from_epoch "$ended")"
    printf 'Exit code: %s\n' "${rc:--}"
    printf 'Log:       %s\n' "$log"
}

session_print() {
    local dir="$1"
    if [ "$OUTPUT_FORMAT" = "json" ]; then
        session_describe_json "$dir"
        printf '\n'
    else
        session_describe_text "$dir"
    fi
}

session_start_cmd() {
    local dir log pid output_abs i child_args audit_args
    dir="$(session_dir_path "$SESSION_NAME")"
    log="$dir/session.log"
    if [ -f "$dir/pid" ]; then
        local old_pid=""
        old_pid="$(cat "$dir/pid" 2>/dev/null || true)"
        if [ -n "$old_pid" ] && kill -0 "$old_pid" 2>/dev/null && [ ! -f "$dir/exit_code" ]; then
            die "$EX_RUNTIME" "session '$SESSION_NAME' is already running (pid $old_pid)"
        fi
        rm -rf "$dir"
    fi
    if ! command -v tcpdump >/dev/null 2>&1; then
        die "$EX_DEP" "tcpdump is not installed"
    fi
    output_abs="$OUTPUT"
    case "$output_abs" in
        /*) ;;
        *) output_abs="$PWD/$output_abs" ;;
    esac

    child_args=(-i "$INTERFACE" -o "$OUTPUT" -t "$ROTATE_TIME" -s "$ROTATE_SIZE"
        -c "$COUNT" --stats-interval "$STATS_INTERVAL" --summary --summary-format "$SUMMARY_FORMAT")
    if [ -n "$PRESET" ]; then
        child_args+=(--preset "$PRESET")
    fi
    if [ -n "$USER_FILTER" ]; then
        child_args+=(-f "$USER_FILTER")
    fi
    if [ -n "$SSL_KEYS" ]; then
        child_args+=(-k "$SSL_KEYS")
    fi
    if (( AUDIT_DISABLED == 1 )) || [ "${TCDUMP_AUDIT_DISABLED:-0}" = "1" ]; then
        audit_args=(--no-audit)
    else
        audit_args=(--audit-log "$(audit_path)")
    fi

    ( umask 077; mkdir -p "$dir" )
    chmod 700 "$(session_root_dir)" "$dir" 2>/dev/null || true
    printf '%s\n' "$(now_epoch)" > "$dir/started_at"
    printf '%s\n' "$output_abs" > "$dir/output"
    json_string_array "${child_args[@]}" > "$dir/argv.json"
    : > "$log"

    # setsid gives the capture its own process group so --session stop can
    # signal logger.sh and tcpdump together (same approach as the web backend).
    if command -v setsid >/dev/null 2>&1; then
        TCDUMP_SESSION_DIR="$dir" setsid bash "$SELF_ABS" "${child_args[@]}" "${audit_args[@]}" \
            >>"$log" 2>&1 </dev/null &
    else
        TCDUMP_SESSION_DIR="$dir" bash "$SELF_ABS" "${child_args[@]}" "${audit_args[@]}" \
            >>"$log" 2>&1 </dev/null &
    fi
    pid=$!
    printf '%s\n' "$pid" > "$dir/pid"

    sleep 0.3 2>/dev/null || sleep 1
    if ! session_running "$dir"; then
        local rc="unknown"
        [ -f "$dir/exit_code" ] && rc="$(cat "$dir/exit_code" 2>/dev/null || echo unknown)"
        echo "error: session '$SESSION_NAME' exited immediately (exit code $rc); log:" >&2
        tail -n 20 "$log" >&2 2>/dev/null || true
        audit_write "session_start" "failed" "\"session\":\"$(json_escape "$SESSION_NAME")\",\"exit_code\":\"$(json_escape "$rc")\""
        exit "$EX_RUNTIME"
    fi
    audit_write "session_start" "ok" "\"session\":\"$(json_escape "$SESSION_NAME")\",\"pid\":${pid},\"output\":\"$(json_escape "$output_abs")\""
    if [ "$OUTPUT_FORMAT" = "json" ]; then
        session_describe_json "$dir"
        printf '\n'
    else
        echo "[session] started '$SESSION_NAME' (pid $pid)"
        echo "[session] log: $log"
        echo "[session] status: bash $SELF_ABS --session status --session-name $SESSION_NAME"
    fi
}

session_stop_cmd() {
    local dir pid i
    dir="$(session_dir_path "$SESSION_NAME")"
    [ -d "$dir" ] || die "$EX_NOTFOUND" "session not found: $SESSION_NAME"
    if session_running "$dir"; then
        pid="$(cat "$dir/pid")"
        : > "$dir/stop_requested"
        # SIGINT first so logger.sh can flush its summary report.
        if command -v setsid >/dev/null 2>&1; then
            kill -INT -"$pid" 2>/dev/null || kill -INT "$pid" 2>/dev/null || true
        else
            kill -INT "$pid" 2>/dev/null || true
        fi
        for ((i = 0; i < 60; i++)); do
            session_running "$dir" || break
            sleep 0.1 2>/dev/null || sleep 1
        done
        if session_running "$dir"; then
            if command -v setsid >/dev/null 2>&1; then
                kill -TERM -"$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
            else
                kill -TERM "$pid" 2>/dev/null || true
            fi
            for ((i = 0; i < 30; i++)); do
                session_running "$dir" || break
                sleep 0.1 2>/dev/null || sleep 1
            done
        fi
        if session_running "$dir"; then
            if command -v setsid >/dev/null 2>&1; then
                kill -KILL -"$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || true
            else
                kill -KILL "$pid" 2>/dev/null || true
            fi
            sleep 0.2 2>/dev/null || true
        fi
        audit_write "session_stop" "ok" "\"session\":\"$(json_escape "$SESSION_NAME")\""
    else
        audit_write "session_stop" "already_stopped" "\"session\":\"$(json_escape "$SESSION_NAME")\""
    fi
    session_print "$dir"
}

session_status_cmd() {
    local dir
    dir="$(session_dir_path "$SESSION_NAME")"
    [ -d "$dir" ] || die "$EX_NOTFOUND" "session not found: $SESSION_NAME"
    session_print "$dir"
}

session_tail_cmd() {
    local dir log
    dir="$(session_dir_path "$SESSION_NAME")"
    [ -d "$dir" ] || die "$EX_NOTFOUND" "session not found: $SESSION_NAME"
    log="$dir/session.log"
    [ -f "$log" ] || die "$EX_NOTFOUND" "session log not found: $log"
    tail -n "$TAIL_LINES" "$log"
}

session_list_cmd() {
    local root dir first=1
    local dirs=()
    root="$(session_root_dir)"
    if [ -d "$root" ]; then
        for dir in "$root"/*; do
            [ -d "$dir" ] && dirs+=("$dir")
        done
    fi
    if [ "$OUTPUT_FORMAT" = "json" ]; then
        printf '['
        for dir in "${dirs[@]}"; do
            [ "$first" -eq 1 ] || printf ','
            printf '%s' "$(session_describe_json "$dir")"
            first=0
        done
        printf ']\n'
        return 0
    fi
    if [ "${#dirs[@]}" -eq 0 ]; then
        echo "No sessions."
        return 0
    fi
    printf '%-20s %-8s %-8s %-21s %s\n' "NAME" "STATUS" "PID" "STARTED" "OUTPUT"
    for dir in "${dirs[@]}"; do
        local name status pid started kept
        name="$(basename "$dir")"
        status="$(session_status_name "$dir")"
        pid="$(cat "$dir/pid" 2>/dev/null || true)"
        started="$(cat "$dir/started_at" 2>/dev/null || true)"
        kept="$(cat "$dir/output" 2>/dev/null || true)"
        printf '%-20s %-8s %-8s %-21s %s\n' "$name" "$status" "${pid:--}" "$(iso_from_epoch "$started")" "${kept:--}"
    done
}

session_prune_cmd() {
    local root dir ended now cutoff removed=0 name
    root="$(session_root_dir)"
    if [ ! -d "$root" ]; then
        echo "No sessions to prune."
        return 0
    fi
    now="$(now_epoch)"
    cutoff=$(( now - PRUNE_DAYS * 86400 ))
    for dir in "$root"/*; do
        [ -d "$dir" ] || continue
        session_running "$dir" && continue
        ended="$(cat "$dir/ended_at" 2>/dev/null || cat "$dir/started_at" 2>/dev/null || true)"
        [[ "$ended" =~ ^[0-9]+$ ]] || continue
        if (( ended < cutoff )); then
            name="$(basename "$dir")"
            rm -rf "$dir"
            echo "pruned session: $name"
            removed=$((removed + 1))
        fi
    done
    echo "[session] pruned $removed session(s) older than ${PRUNE_DAYS} day(s)"
    audit_write "session_prune" "ok" "\"removed\":${removed},\"older_than_days\":${PRUNE_DAYS}"
}

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
while [[ $# -gt 0 ]]; do
    case "$1" in
        -i|--interface)       require_arg "$1" "$#"; INTERFACE="$2"; shift 2 ;;
        -f|--filter)          require_arg "$1" "$#"; FILTER="$2"; shift 2 ;;
        -p|--preset)          require_arg "$1" "$#"; PRESET="$2"; shift 2 ;;
        --stats-interval)     require_arg "$1" "$#"; STATS_INTERVAL="$2"; shift 2 ;;
        --summary)            SUMMARY=1; shift ;;
        --summary-file)       require_arg "$1" "$#"; SUMMARY_FILE="$2"; SUMMARY=1; shift 2 ;;
        --summary-format)     require_arg "$1" "$#"; SUMMARY_FORMAT="$2"; shift 2 ;;
        --report-from)        require_arg "$1" "$#"; REPORT_FROM="$2"; SUMMARY=1; shift 2 ;;
        -m|--menu)            MENU=1; shift ;;
        --web)
            # Everything after --web belongs to the dashboard (it has its own --help).
            shift
            PYTHON_BIN="$(find_python)" || die "$EX_DEP" "Python 3.8+ is required for the web dashboard"
            exec "$PYTHON_BIN" "$LOGGER_DIR/web_dashboard.py" "$@"
            ;;
        --dry-run)            DRY_RUN=1; shift ;;
        --output-format)      require_arg "$1" "$#"; OUTPUT_FORMAT="$2"; OUTPUT_FORMAT_SET=1; shift 2 ;;
        --version)            VERSION_ONLY=1; shift ;;
        --no-audit)           AUDIT_DISABLED=1; shift ;;
        --audit-log)          require_arg "$1" "$#"; AUDIT_LOG="$2"; shift 2 ;;
        --session)            require_arg "$1" "$#"; SESSION_ACTION="$2"; shift 2 ;;
        --session-name)       require_arg "$1" "$#"; SESSION_NAME="$2"; shift 2 ;;
        --lines)              require_arg "$1" "$#"; TAIL_LINES="$2"; shift 2 ;;
        --older-than)         require_arg "$1" "$#"; PRUNE_DAYS="$2"; shift 2 ;;
        --analyze)            require_arg "$1" "$#"; ANALYZE_FILE="$2"; shift 2 ;;
        --alerts-file)        require_arg "$1" "$#"; ALERTS_FILE="$2"; shift 2 ;;
        --evidence-bundle)    require_arg "$1" "$#"; EVIDENCE_FILE="$2"; shift 2 ;;
        --evidence-dir)       require_arg "$1" "$#"; EVIDENCE_DIR="$2"; shift 2 ;;
        -o|--output)          require_arg "$1" "$#"; OUTPUT="$2"; shift 2 ;;
        -t|--rotate-time)     require_arg "$1" "$#"; ROTATE_TIME="$2"; shift 2 ;;
        -s|--rotate-size)     require_arg "$1" "$#"; ROTATE_SIZE="$2"; shift 2 ;;
        -c|--count)           require_arg "$1" "$#"; COUNT="$2"; shift 2 ;;
        -k|--ssl-keys)        require_arg "$1" "$#"; SSL_KEYS="$2"; shift 2 ;;
        -D|--list-interfaces) LIST_INTERFACES=1; shift ;;
        -h|--help)            usage; exit "$EX_OK" ;;
        *) echo "error: unknown option: $1" >&2; usage >&2; exit "$EX_USAGE" ;;
    esac
done

USER_FILTER="$FILTER"

if (( VERSION_ONLY == 1 )); then
    printf '%s %s\n' "$PROG" "$VERSION"
    exit "$EX_OK"
fi

validate_uint "--stats-interval" "$STATS_INTERVAL"
validate_uint "--count" "$COUNT"
validate_uint "--rotate-time" "$ROTATE_TIME"
validate_uint "--rotate-size" "$ROTATE_SIZE"
validate_uint "--lines" "$TAIL_LINES"
validate_uint "--older-than" "$PRUNE_DAYS"
case "$SUMMARY_FORMAT" in
    text|json) ;;
    *) die "$EX_USAGE" "--summary-format must be text or json" ;;
esac

if [ -n "$ANALYZE_FILE" ] && (( OUTPUT_FORMAT_SET == 0 )); then
    OUTPUT_FORMAT="jsonl"
fi
case "$OUTPUT_FORMAT" in
    text) ;;
    json)
        if [ -n "$ANALYZE_FILE" ]; then
            die "$EX_USAGE" "--analyze supports --output-format jsonl or text"
        fi
        if (( DRY_RUN == 0 )) && [ "$SESSION_ACTION" != "list" ] &&
            [ "$SESSION_ACTION" != "status" ] && [ "$SESSION_ACTION" != "start" ]; then
            die "$EX_USAGE" "--output-format json is supported with --dry-run and --session start|list|status"
        fi
        ;;
    jsonl)
        [ -n "$ANALYZE_FILE" ] || die "$EX_USAGE" "--output-format jsonl is only valid with --analyze"
        ;;
    *) die "$EX_USAGE" "--output-format must be text, json or jsonl" ;;
esac

case "$SESSION_ACTION" in
    ""|start|stop|status|tail|list|prune) ;;
    *) die "$EX_USAGE" "unknown --session action '$SESSION_ACTION' (start, stop, status, tail, list, prune)" ;;
esac
if [ -n "$SESSION_ACTION" ]; then
    if ! [[ "$SESSION_NAME" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$ ]]; then
        die "$EX_USAGE" "--session-name must start with a letter or digit and contain only letters, digits, '.', '_' or '-' (max 32)"
    fi
fi
if [ -n "$ALERTS_FILE" ] && [ -z "$ANALYZE_FILE" ]; then
    die "$EX_USAGE" "--alerts-file requires --analyze FILE"
fi
if [ -n "$ANALYZE_FILE" ] && [ -n "$EVIDENCE_FILE" ]; then
    die "$EX_USAGE" "use either --analyze or --evidence-bundle, not both"
fi
if [ -n "$EVIDENCE_FILE" ] && [ -z "$EVIDENCE_DIR" ]; then
    die "$EX_USAGE" "--evidence-bundle requires --evidence-dir DIR"
fi
if [ -n "$EVIDENCE_DIR" ] && [ -z "$EVIDENCE_FILE" ]; then
    die "$EX_USAGE" "--evidence-dir requires --evidence-bundle FILE"
fi
if [ -n "$FILTER" ]; then
    validate_filter "$FILTER"
fi

# ---------------------------------------------------------------------------
# Detection / evidence (Python helper)
# ---------------------------------------------------------------------------
if [ -n "$ANALYZE_FILE" ]; then
    if [ ! -f "$ANALYZE_FILE" ]; then
        die "$EX_NOTFOUND" "analyze file not found: $ANALYZE_FILE"
    fi
    PY_BIN="$(find_python)" || die "$EX_DEP" "Python 3.8+ is required for --analyze"
    py_cmd=("$PY_BIN" "$LOGGER_DIR/analyzer.py" analyze "$ANALYZE_FILE" --format "$OUTPUT_FORMAT")
    if [ -n "$ALERTS_FILE" ]; then
        py_cmd+=(--output "$ALERTS_FILE")
    fi
    py_rc=0
    "${py_cmd[@]}" || py_rc=$?
    if (( py_rc != 0 )); then
        audit_write "analyze" "failed" "\"output\":\"$(json_escape "$ANALYZE_FILE")\",\"exit_code\":${py_rc}"
        if (( py_rc == EX_USAGE || py_rc == EX_NOTFOUND || py_rc == EX_DEP )); then
            exit "$py_rc"
        fi
        exit "$EX_RUNTIME"
    fi
    audit_write "analyze" "ok" "\"output\":\"$(json_escape "$ANALYZE_FILE")\",\"alerts_file\":\"$(json_escape "$ALERTS_FILE")\""
    exit "$EX_OK"
fi

if [ -n "$EVIDENCE_FILE" ]; then
    if [ ! -f "$EVIDENCE_FILE" ]; then
        die "$EX_NOTFOUND" "evidence file not found: $EVIDENCE_FILE"
    fi
    PY_BIN="$(find_python)" || die "$EX_DEP" "Python 3.8+ is required for --evidence-bundle"
    ev_cmd=("$PY_BIN" "$LOGGER_DIR/analyzer.py" bundle "$EVIDENCE_FILE" --out-dir "$EVIDENCE_DIR"
        --logger "$SELF_ABS" --version "$VERSION")
    if (( AUDIT_DISABLED == 1 )) || [ "${TCDUMP_AUDIT_DISABLED:-0}" = "1" ]; then
        ev_cmd+=(--no-audit)
    else
        ev_cmd+=(--audit-log "$(audit_path)")
    fi
    bundle_path=""
    if ! bundle_path="$("${ev_cmd[@]}")"; then
        audit_write "evidence" "failed" "\"output\":\"$(json_escape "$EVIDENCE_FILE")\""
        exit "$EX_RUNTIME"
    fi
    printf '%s\n' "$bundle_path"
    audit_write "evidence" "ok" "\"output\":\"$(json_escape "$EVIDENCE_FILE")\",\"bundle\":\"$(json_escape "$bundle_path")\""
    exit "$EX_OK"
fi

# ---------------------------------------------------------------------------
# Session management (non-capture actions, and start)
# ---------------------------------------------------------------------------
if [ -n "$SESSION_ACTION" ]; then
    case "$SESSION_ACTION" in
        list)   session_list_cmd; exit "$EX_OK" ;;
        prune)  session_prune_cmd; exit "$EX_OK" ;;
        status) session_status_cmd; exit "$EX_OK" ;;
        tail)   session_tail_cmd; exit "$EX_OK" ;;
        stop)   session_stop_cmd; exit "$EX_OK" ;;
        start)  : ;;
    esac
fi

if [ "$SESSION_ACTION" = "start" ] && (( DRY_RUN == 0 )); then
    if [ -n "$PRESET" ]; then
        require_preset
    fi
    session_start_cmd
    exit "$EX_OK"
fi

if (( MENU == 1 )); then
    if ! command -v bash >/dev/null 2>&1; then
        die "$EX_DEP" "bash is required for the interactive menu"
    fi
    exec bash "$LOGGER_DIR/menu.sh"
fi

if (( LIST_INTERFACES == 1 )); then
    if ! command -v tcpdump >/dev/null 2>&1; then
        die "$EX_DEP" "tcpdump is not installed"
    fi
    exec tcpdump -D
fi

if [ -n "$REPORT_FROM" ]; then
    if [ ! -f "$REPORT_FROM" ]; then
        die "$EX_NOTFOUND" "report-from file not found: $REPORT_FROM"
    fi
    SUMMARY=1
    report_rc=0
    generate_summary_report "$REPORT_FROM" || report_rc=$?
    if (( report_rc != 0 )); then
        audit_write "report" "failed" "\"output\":\"$(json_escape "$REPORT_FROM")\""
        exit "$EX_RUNTIME"
    fi
    audit_write "report" "ok" "\"output\":\"$(json_escape "$REPORT_FROM")\",\"summary_format\":\"$(json_escape "$SUMMARY_FORMAT")\",\"summary_file\":\"$(json_escape "$SUMMARY_FILE")\""
    exit "$EX_OK"
fi

if [ -n "$PRESET" ]; then
    require_preset
    PRESET_EXPR="$(preset_filter "$PRESET")"
    if [[ -n "$FILTER" ]]; then
        FILTER="($PRESET_EXPR) and ($FILTER)"
    else
        FILTER="$PRESET_EXPR"
    fi
    validate_filter "$FILTER"
    if (( DRY_RUN == 0 )) || [ "$OUTPUT_FORMAT" = "text" ]; then
        echo "[*] Preset: $PRESET -> $PRESET_EXPR"
    fi
fi

TCPDUMP_AVAILABLE=0
if command -v tcpdump >/dev/null 2>&1; then
    TCPDUMP_AVAILABLE=1
fi
# --dry-run does not execute tcpdump, so it must not require it to be installed.
if (( DRY_RUN == 0 )) && [ "$TCPDUMP_AVAILABLE" -eq 0 ]; then
    die "$EX_DEP" "tcpdump is not installed"
fi

if [[ -n "$SSL_KEYS" ]]; then
    export SSLKEYLOGFILE="$SSL_KEYS"
    if (( DRY_RUN == 0 )) || [ "$OUTPUT_FORMAT" = "text" ]; then
        echo "[*] SSLKEYLOGFILE=$SSLKEYLOGFILE"
    fi
fi

cmd=(sudo tcpdump -i "$INTERFACE" -w "$OUTPUT")

if (( COUNT > 0 )); then
    cmd+=(-c "$COUNT")
fi
if (( ROTATE_TIME > 0 )); then
    cmd+=(-G "$ROTATE_TIME")
fi
if (( ROTATE_SIZE > 0 )); then
    cmd+=(-C "$ROTATE_SIZE")
fi
if [[ -n "$FILTER" ]]; then
    filter_words=()
    set -f
    # shellcheck disable=SC2206 # filter is intentionally word-split (BPF syntax), never globbed
    filter_words=($FILTER)
    set +f
    if (( ${#filter_words[@]} > 0 )); then
        cmd+=("${filter_words[@]}")
    fi
fi

if (( DRY_RUN == 1 )); then
    print_dry_run_plan
    audit_write "preview" "ok" "$(audit_context_fields),\"args\":$(json_string_array "${ORIG_ARGS[@]}"),\"argv\":$(json_string_array "${cmd[@]}"),\"will_execute\":false"
    exit "$EX_OK"
fi

START_TS="$(now_epoch)"
echo "[*] Running: ${cmd[*]}"
capture_audit_extra="$(audit_context_fields),\"args\":$(json_string_array "${ORIG_ARGS[@]}")"
audit_write "capture_start" "ok" "${capture_audit_extra}"

if (( STATS_INTERVAL > 0 )) || (( SUMMARY == 1 )); then
    CAP_RC=0
    FINALIZED=0
    SUMMARY_DONE=0
    PCAP_REAPED=0
    PCAP_PID=""
    MON_PID=""

    finalize_capture() {
        if [ "$FINALIZED" -eq 1 ]; then
            return 0
        fi
        FINALIZED=1
        trap - INT TERM EXIT
        if [ "$PCAP_REAPED" -eq 0 ] && [ -n "$PCAP_PID" ]; then
            # SIGINT lets tcpdump flush its ring buffer cleanly. Escalate to
            # TERM/KILL if it does not stop (some shells ignore INT for
            # background children), so a session stop can never hang forever.
            local grace=0
            if kill -0 "$PCAP_PID" 2>/dev/null; then
                kill -INT "$PCAP_PID" 2>/dev/null || true
                while kill -0 "$PCAP_PID" 2>/dev/null && [ "$grace" -lt 25 ]; do
                    sleep 0.1 2>/dev/null || sleep 1
                    grace=$((grace + 1))
                done
            fi
            if kill -0 "$PCAP_PID" 2>/dev/null; then
                kill -TERM "$PCAP_PID" 2>/dev/null || true
                grace=0
                while kill -0 "$PCAP_PID" 2>/dev/null && [ "$grace" -lt 15 ]; do
                    sleep 0.1 2>/dev/null || sleep 1
                    grace=$((grace + 1))
                done
            fi
            if kill -0 "$PCAP_PID" 2>/dev/null; then
                kill -KILL "$PCAP_PID" 2>/dev/null || true
            fi
            wait "$PCAP_PID" 2>/dev/null || CAP_RC=$?
            PCAP_REAPED=1
        fi
        if [ -n "$MON_PID" ]; then
            kill "$MON_PID" 2>/dev/null || true
            wait "$MON_PID" 2>/dev/null || true
            MON_PID=""
        fi
        if (( SUMMARY == 1 )) && [ "$SUMMARY_DONE" -eq 0 ]; then
            SUMMARY_DONE=1
            generate_summary_report "$OUTPUT" || true
        fi
        session_child_record "$CAP_RC"
        return 0
    }
    trap 'finalize_capture' INT TERM EXIT

    "${cmd[@]}" &
    PCAP_PID=$!

    if (( STATS_INTERVAL > 0 )); then
        (
            while kill -0 "$PCAP_PID" 2>/dev/null; do
                sleep "$STATS_INTERVAL"
                kill -0 "$PCAP_PID" 2>/dev/null || break
                echo "[stats] elapsed=$(( $(now_epoch) - START_TS ))s size=$(human_bytes "$(file_size_bytes "$OUTPUT")") file=$OUTPUT" >&2
            done
        ) &
        MON_PID=$!
    fi

    wait_rc=0
    wait "$PCAP_PID" 2>/dev/null || wait_rc=$?
    PCAP_REAPED=1
    if [ "$FINALIZED" -eq 0 ]; then
        CAP_RC="$wait_rc"
    fi
    finalize_capture

    if (( CAP_RC != 0 )); then
        audit_write "capture_end" "failed" "${capture_audit_extra},\"exit_code\":${CAP_RC},\"duration_seconds\":$(( $(now_epoch) - START_TS ))"
        exit "$EX_RUNTIME"
    fi
    audit_write "capture_end" "ok" "${capture_audit_extra},\"exit_code\":0,\"duration_seconds\":$(( $(now_epoch) - START_TS ))"
    exit "$EX_OK"
fi

run_rc=0
"${cmd[@]}" || run_rc=$?
if (( run_rc != 0 )); then
    audit_write "capture_end" "failed" "${capture_audit_extra},\"exit_code\":${run_rc},\"duration_seconds\":$(( $(now_epoch) - START_TS ))"
    exit "$EX_RUNTIME"
fi
audit_write "capture_end" "ok" "${capture_audit_extra},\"exit_code\":0,\"duration_seconds\":$(( $(now_epoch) - START_TS ))"
exit "$EX_OK"
