#!/usr/bin/env python3
"""Deterministic stand-in for src/logger.sh used by tests/test_web_dashboard.py.

Understands only the subset of logger.sh behaviour the dashboard relies on:
  -D / --list-interfaces, --dry-run, --report-from FILE (--summary-format),
  and a long-running capture that writes the output file, prints stats lines
  and stops gracefully on SIGINT/SIGTERM (natural exit when -c N is given).
"""

import json
import os
import signal
import sys
import time
from pathlib import Path


def option(args, *names, default=None):
    for i, arg in enumerate(args):
        if arg in names and i + 1 < len(args):
            return args[i + 1]
    return default


def main(argv):
    if "-D" in argv or "--list-interfaces" in argv:
        print("1.lo [Up, Loopback]")
        print("2.eth0 [Up, Running]")
        print("3.wlan0 [Up]")
        return 0

    if "--dry-run" in argv:
        print("[dry-run] Would execute: fake-tcpdump " + " ".join(argv))
        return 0

    report_from = option(argv, "--report-from")
    if report_from:
        path = Path(report_from)
        if not path.is_file():
            print(f"error: report-from file not found: {path}", file=sys.stderr)
            return 1
        fmt = option(argv, "--summary-format", default="text")
        if fmt == "json":
            print(json.dumps({
                "output": str(path),
                "interface": "",
                "filter": "",
                "preset": "",
                "duration_seconds": None,
                "size_bytes": path.stat().st_size,
                "packets": "N/A",
            }))
        else:
            print("=== TCPDump Capture Summary ===")
            print(f"Output:    {path}")
            print(f"Size:      {path.stat().st_size} bytes")
            print("Packets:   N/A")
        return 0

    output = option(argv, "-o", "--output", default="capture.pcap")
    iface = option(argv, "-i", "--interface", default="any")
    count = int(option(argv, "-c", "--count", default="0") or "0")
    stats = int(option(argv, "--stats-interval", default="0") or "0")
    out_path = Path(output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = b"\xd4\xc3\xb2\xa1fake-capture\n"  # pcap magic + fake payload
    out_path.write_bytes(payload)

    stop = {"flag": False}

    def handler(_signum, _frame):
        stop["flag"] = True

    signal.signal(signal.SIGINT, handler)
    try:
        signal.signal(signal.SIGTERM, handler)
    except (AttributeError, ValueError):
        pass

    print(f"[*] Running: fake-tcpdump -i {iface} -w {output}", flush=True)
    print("[fake] capture started", flush=True)
    started = time.time()
    ticks = 0
    # With -c N the fake capture exits by itself after ~0.35 s (natural exit);
    # with -c 0 it runs until the dashboard stops it.
    while not stop["flag"] and (count == 0 or time.time() - started < 0.35):
        if stats > 0:
            ticks += 1
            print(f"[stats] elapsed={ticks * stats}s size={len(payload)}B file={output}", flush=True)
            time.sleep(min(0.15, stats))
        else:
            time.sleep(0.05)

    print("[fake] capture ending", flush=True)
    print("=== TCPDump Capture Summary ===", flush=True)
    print(f"Output:    {output}", flush=True)
    print(f"Packets:   {count if count else 3}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
