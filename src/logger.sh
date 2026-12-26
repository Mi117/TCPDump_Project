#!/bin/bash
# ============================================================
# TCPDump_Project - unified logging tool
# ------------------------------------------------------------
# Builds a single, well-behaved wrapper around tcpdump so that
# capture, filtering, rotation and TLS-key logging can be used
# from one place (and later from a UI).
#
# Requires: tcpdump (Linux), sudo privileges, bash >= 4.
# ============================================================
set -euo pipefail

PROG="$(basename "$0")"

usage() {
    cat <<EOF
Usage: $PROG [OPTIONS]

Capture network traffic with tcpdump.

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
  -o, --output FILE          Output pcap file (default: capture.pcap)
  -t, --rotate-time SEC      Rotate output every SEC seconds (default: 600, 0 = off)
  -s, --rotate-size MB       Rotate output after MB megabytes (default: 2, 0 = off)
  -c, --count N              Stop after N packets (default: 0 = unlimited)
  -k, --ssl-keys PATH        Export SSLKEYLOGFILE=PATH (TLS key capture)
  -D, --list-interfaces      List available interfaces and exit
  -h, --help                 Show this help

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
  $PROG --menu
  $PROG --web --port 8080
EOF
}

INTERFACE="any"
FILTER=""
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

die() {
    echo "error: $*" >&2
    exit 1
}

require_arg() {
    if [ "$2" -lt 2 ]; then
        die "option $1 requires an argument"
    fi
}

validate_uint() {
    local name="$1"
    local value="$2"
    if ! [[ "$value" =~ ^[0-9]+$ ]]; then
        die "${name} must be a non-negative integer"
    fi
}

json_escape() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\b'/\\b}"
    s="${s//$'\f'/\\f}"
    s="${s//$'\t'/\\t}"
    s="${s//$'\r'/\\r}"
    s="${s//$'\n'/\\n}"
    printf '%s' "$s"
}

preset_filter() {
    case "$1" in
        ssh)            echo "port 22" ;;
        http)           echo "port 80" ;;
        https)          echo "port 443" ;;
        http-https|web) echo "port 80 or port 443" ;;
        dns)            echo "port 53" ;;
        *)
            echo "error: unknown preset '$1' (available: ssh, http, https, http-https, dns)" >&2
            return 1
            ;;
    esac
}

now_epoch() {
    date +%s
}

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
            LOGGER_DIR="$(cd "$(dirname "$0")" && pwd)"
            PYTHON_BIN=""
            for candidate in "${PYTHON:-}" python3 python; do
                [ -n "$candidate" ] || continue
                if command -v "$candidate" >/dev/null 2>&1 &&
                    "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then
                    PYTHON_BIN="$candidate"
                    break
                fi
            done
            if [ -z "$PYTHON_BIN" ]; then
                die "Python 3.8+ is required for the web dashboard"
            fi
            exec "$PYTHON_BIN" "$LOGGER_DIR/web_dashboard.py" "$@"
            ;;
        --dry-run)            DRY_RUN=1; shift ;;
        -o|--output)          require_arg "$1" "$#"; OUTPUT="$2"; shift 2 ;;
        -t|--rotate-time)     require_arg "$1" "$#"; ROTATE_TIME="$2"; shift 2 ;;
        -s|--rotate-size)     require_arg "$1" "$#"; ROTATE_SIZE="$2"; shift 2 ;;
        -c|--count)           require_arg "$1" "$#"; COUNT="$2"; shift 2 ;;
        -k|--ssl-keys)        require_arg "$1" "$#"; SSL_KEYS="$2"; shift 2 ;;
        -D|--list-interfaces) LIST_INTERFACES=1; shift ;;
        -h|--help)            usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
    esac
done

validate_uint "--stats-interval" "$STATS_INTERVAL"
validate_uint "--count" "$COUNT"
validate_uint "--rotate-time" "$ROTATE_TIME"
validate_uint "--rotate-size" "$ROTATE_SIZE"
case "$SUMMARY_FORMAT" in
    text|json) ;;
    *) die "--summary-format must be text or json" ;;
esac

if (( MENU == 1 )); then
    if ! command -v bash >/dev/null 2>&1; then
        die "bash is required for the interactive menu"
    fi
    LOGGER_DIR="$(cd "$(dirname "$0")" && pwd)"
    exec bash "$LOGGER_DIR/menu.sh"
fi

if (( LIST_INTERFACES == 1 )); then
    if ! command -v tcpdump >/dev/null 2>&1; then
        die "tcpdump is not installed"
    fi
    exec tcpdump -D
fi

if [ -n "$REPORT_FROM" ]; then
    if [ ! -f "$REPORT_FROM" ]; then
        die "report-from file not found: $REPORT_FROM"
    fi
    SUMMARY=1
    generate_summary_report "$REPORT_FROM"
    exit 0
fi

if [[ -n "$PRESET" ]]; then
    PRESET_EXPR="$(preset_filter "$PRESET")" || exit 1
    if [[ -n "$FILTER" ]]; then
        FILTER="($PRESET_EXPR) and ($FILTER)"
    else
        FILTER="$PRESET_EXPR"
    fi
    echo "[*] Preset: $PRESET -> $PRESET_EXPR"
fi

# --dry-run does not execute tcpdump, so it must not require it to be installed.
if (( DRY_RUN == 0 )) && ! command -v tcpdump >/dev/null 2>&1; then
    die "tcpdump is not installed"
fi

if [[ -n "$SSL_KEYS" ]]; then
    export SSLKEYLOGFILE="$SSL_KEYS"
    echo "[*] SSLKEYLOGFILE=$SSLKEYLOGFILE"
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
    # shellcheck disable=SC2206 # filter is intentionally word-split
    cmd+=($FILTER)
fi

if (( DRY_RUN == 1 )); then
    echo "[dry-run] Would execute: ${cmd[*]}"
    exit 0
fi

START_TS="$(now_epoch)"
echo "[*] Running: ${cmd[*]}"

if (( STATS_INTERVAL > 0 )) || (( SUMMARY == 1 )); then
    "${cmd[@]}" &
    PCAP_PID=$!

    cleanup() {
        local rc=0
        if kill -0 "$PCAP_PID" 2>/dev/null; then
            kill -INT "$PCAP_PID" 2>/dev/null || true
            wait "$PCAP_PID" 2>/dev/null || rc=$?
        fi
        trap - INT TERM EXIT
        if (( SUMMARY == 1 )); then
            generate_summary_report
        fi
        return $rc
    }
    trap cleanup INT TERM EXIT

    if (( STATS_INTERVAL > 0 )); then
        while kill -0 "$PCAP_PID" 2>/dev/null; do
            sleep "$STATS_INTERVAL"
            kill -0 "$PCAP_PID" 2>/dev/null || break
            echo "[stats] elapsed=$(( $(now_epoch) - START_TS ))s size=$(human_bytes "$(file_size_bytes "$OUTPUT")") file=$OUTPUT" >&2
        done &
        MON_PID=$!
    fi

    wait "$PCAP_PID" || true
    if [[ -n "${MON_PID:-}" ]]; then
        kill "$MON_PID" 2>/dev/null || true
        wait "$MON_PID" 2>/dev/null || true
    fi

    trap - INT TERM EXIT
    if (( SUMMARY == 1 )); then
        generate_summary_report
    fi
else
    "${cmd[@]}"
fi
