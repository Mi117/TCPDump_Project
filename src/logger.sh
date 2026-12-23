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
START_TS=""
PCAP_PID=""
LAST_SIZE=""
MON_PID=""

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
    local f="$1"
    [ -f "$f" ] || { echo 0; return; }
    wc -c < "$f" | tr -d ' '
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
    local f="$1"
    [ -f "$f" ] || { echo "N/A"; return; }
    if command -v capinfos >/dev/null 2>&1; then
        capinfos -c "$f" 2>/dev/null | awk -F: '/Number of packets/{gsub(/ /,"",$2); print $2; exit}'
        return
    fi
    if command -v tshark >/dev/null 2>&1; then
        tshark -r "$f" -T fields -e frame.number 2>/dev/null | awk 'END{print (NR?NR:"N/A")}'
        return
    fi
    if command -v tcpdump >/dev/null 2>&1; then
        tcpdump -nn -r "$f" 2>/dev/null | awk 'END{print (NR?NR:"N/A")}'
        return
    fi
    echo "N/A"
}

generate_summary_report() {
    local end_ts elapsed size packets report
    end_ts="$(now_epoch)"
    elapsed=$(( end_ts - START_TS ))
    size="$(file_size_bytes "$OUTPUT")"
    packets="$(packet_count_best_effort "$OUTPUT")"

    report="=== TCPDump Capture Summary ===\n"
    report+="Output:    ${OUTPUT}\n"
    report+="Interface: ${INTERFACE}\n"
    report+="Filter:    ${FILTER:-<none>}\n"
    report+="Preset:    ${PRESET:-<none>}\n"
    report+="Started:   $(date -d "@${START_TS}" "+%Y-%m-%d %H:%M:%S" 2>/dev/null || echo "${START_TS}")\n"
    report+="Duration:  ${elapsed}s\n"
    report+="Size:      $(human_bytes "$size") (${size} bytes)\n"
    report+="Packets:   ${packets}\n"

    if command -v tcpdump >/dev/null 2>&1 && [ -f "$OUTPUT" ]; then
        report+="\n-- Top source IPs (best effort) --\n"
        report+="$(tcpdump -nn -r "$OUTPUT" 2>/dev/null | awk '{print $3}' | awk -F. 'NF>=4{print $1"."$2"."$3"."$4}' | sort | uniq -c | sort -nr | head -10 || true)\n"
        report+="\n-- Top destination ports (best effort) --\n"
        report+="$(tcpdump -nn -r "$OUTPUT" 2>/dev/null | awk '{print $5}' | awk -F. '{print $NF}' | sed 's/://g' | grep -E '^[0-9]+$' | sort | uniq -c | sort -nr | head -10 || true)\n"
    fi

    if command -v tshark >/dev/null 2>&1 && [ -f "$OUTPUT" ]; then
        report+="\n-- Protocol hierarchy (tshark) --\n"
        report+="$(tshark -r "$OUTPUT" -q -z io,phs 2>/dev/null | sed -n '1,60p' || true)\n"
    fi

    if [ -n "$SUMMARY_FILE" ]; then
        printf "%b" "$report" > "$SUMMARY_FILE"
        echo "[*] Summary written to: ${SUMMARY_FILE}" >&2
    fi

    if [ "$SUMMARY_FORMAT" = "json" ]; then
        local json
        json="{"
        json+="\"output\":\"${OUTPUT}\","
        json+="\"interface\":\"${INTERFACE}\","
        json+="\"filter\":\"${FILTER:-}\","
        json+="\"preset\":\"${PRESET:-}\","
        json+="\"duration_seconds\":${elapsed},"
        json+="\"size_bytes\":${size},"
        json+="\"packets\":\"${packets}\""
        json+="}"
        if [ -n "$SUMMARY_FILE" ]; then
            printf "%s\n" "$json" > "$SUMMARY_FILE"
        else
            printf "%s\n" "$json"
        fi
    elif [ -z "$SUMMARY_FILE" ]; then
        printf "%b" "$report"
    fi
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -i|--interface)      INTERFACE="$2"; shift 2 ;;
        -f|--filter)         FILTER="$2"; shift 2 ;;
        -p|--preset)         PRESET="$2"; shift 2 ;;
        --stats-interval)    STATS_INTERVAL="$2"; shift 2 ;;
        --summary)           SUMMARY=1; shift ;;
        --summary-file)      SUMMARY_FILE="$2"; SUMMARY=1; shift 2 ;;
        --summary-format)    SUMMARY_FORMAT="$2"; shift 2 ;;
        -o|--output)         OUTPUT="$2"; shift 2 ;;
        -t|--rotate-time)    ROTATE_TIME="$2"; shift 2 ;;
        -s|--rotate-size)    ROTATE_SIZE="$2"; shift 2 ;;
        -c|--count)          COUNT="$2"; shift 2 ;;
        -k|--ssl-keys)       SSL_KEYS="$2"; shift 2 ;;
        -D|--list-interfaces) exec tcpdump -D ;;
        -h|--help)           usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
    esac
done

if [[ -n "$PRESET" ]]; then
    PRESET_EXPR="$(preset_filter "$PRESET")" || exit 1
    if [[ -n "$FILTER" ]]; then
        FILTER="($PRESET_EXPR) and ($FILTER)"
    else
        FILTER="$PRESET_EXPR"
    fi
    echo "[*] Preset: $PRESET -> $PRESET_EXPR"
fi

if ! [[ "$STATS_INTERVAL" =~ ^[0-9]+$ ]]; then
    echo "error: --stats-interval must be a non-negative integer" >&2
    exit 1
fi
case "$SUMMARY_FORMAT" in
    text|json) ;;
    *) echo "error: --summary-format must be text or json" >&2; exit 1 ;;
esac

if ! command -v tcpdump >/dev/null 2>&1; then
    echo "error: tcpdump is not installed" >&2
    exit 1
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
        LAST_SIZE="$(file_size_bytes "$OUTPUT")"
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
