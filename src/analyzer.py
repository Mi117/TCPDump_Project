#!/usr/bin/env python3
"""TCPDump_Project - rule-based detector and evidence bundle builder.

Standard library only (Python 3.8+). Parses classic libpcap files (Ethernet,
Linux cooked SLL, raw IP, BSD loopback) and applies a small set of deliberately
conservative heuristics:

* ``ssh-bruteforce`` - many TCP SYN attempts to port 22 from one source to one
  destination within 60 seconds.
* ``port-scan``      - one source touching many distinct TCP destination ports
  on one host within 10 seconds.
* ``dns-anomaly``    - high query volume for one name, unusually long query
  names, or many distinct names under one base domain (tunnelling / DGA hint).

Alerts are JSON Lines by default. ``bundle`` collects the capture, text/JSON
summaries, alerts and a manifest with SHA-256 hashes into an evidence folder.

Exit codes (same contract as logger.sh): 0 ok, 2 usage, 3 dependency,
4 not found, 5 runtime/parse failure.

Usage:
    python3 src/analyzer.py analyze FILE [--format jsonl|text] [--output PATH]
    python3 src/analyzer.py bundle FILE --out-dir DIR [--logger PATH]
                                 [--version X] [--audit-log PATH|--no-audit]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path

EX_OK = 0
EX_USAGE = 2
EX_DEP = 3
EX_NOTFOUND = 4
EX_RUNTIME = 5

MAX_PACKETS = 200_000
MAX_ALERTS_PER_RULE = 50

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}

LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LOOP = 108
LINKTYPE_LINUX_SLL = 113

SSH_WINDOW = 60.0
SSH_SYN_THRESHOLD = 8
SCAN_WINDOW = 10.0
SCAN_PORT_THRESHOLD = 10
DNS_WINDOW = 60.0
DNS_VOLUME_THRESHOLD = 20
DNS_LONG_NAME = 60
DNS_SUBDOMAIN_THRESHOLD = 15


class AnalyzerError(Exception):
    """Runtime error mapped to exit code 5."""


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Classic libpcap reader
# ---------------------------------------------------------------------------
def iter_packets(path: Path):
    """Yield (ts_seconds, linktype, frame_bytes) from a classic libpcap file."""
    try:
        handle = open(path, "rb")
    except FileNotFoundError as exc:
        raise FileNotFoundError(str(path)) from exc
    except OSError as exc:
        raise AnalyzerError(f"cannot read {path}: {exc}") from exc
    with handle:
        header = handle.read(24)
        if len(header) < 24:
            raise AnalyzerError(f"not a classic libpcap file (too short): {path}")
        magic = header[:4]
        if magic not in PCAP_MAGICS:
            raise AnalyzerError(
                f"not a classic libpcap file (unknown magic {magic.hex()}): {path} "
                "(pcapng is not supported)"
            )
        endian, frac = PCAP_MAGICS[magic]
        _vmaj, _vmin, _thiszone, _sigfigs, _snaplen, network = struct.unpack(
            endian + "HHIIII", header[4:24]
        )
        count = 0
        while count < MAX_PACKETS:
            rec = handle.read(16)
            if len(rec) < 16:
                break  # clean EOF or truncated tail
            ts_sec, ts_frac, incl_len, _orig_len = struct.unpack(endian + "IIII", rec)
            if incl_len > 64 * 1024 * 1024:
                raise AnalyzerError("invalid record length in pcap file")
            data = handle.read(incl_len)
            if len(data) < incl_len:
                break
            count += 1
            yield ts_sec + ts_frac * frac, network, data


# ---------------------------------------------------------------------------
# Packet decoding
# ---------------------------------------------------------------------------
def _decode_dns(payload: bytes):
    if len(payload) < 12:
        return None
    _txid, flags, qdcount, _an, _ns, _ar = struct.unpack("!HHHHHH", payload[:12])
    qr = (flags >> 15) & 1
    rcode = flags & 0x0F
    offset = 12
    questions = []
    for _ in range(min(qdcount, 8)):
        labels = []
        jumped = False
        end_offset = offset
        cursor = offset
        steps = 0
        while steps < 128:
            steps += 1
            if cursor >= len(payload):
                return {"qr": qr, "rcode": rcode, "questions": questions}
            length = payload[cursor]
            if length == 0:
                if not jumped:
                    end_offset = cursor + 1
                break
            if length & 0xC0 == 0xC0:
                if cursor + 1 >= len(payload):
                    break
                pointer = ((length & 0x3F) << 8) | payload[cursor + 1]
                if not jumped:
                    end_offset = cursor + 2
                    jumped = True
                cursor = pointer
                continue
            label = payload[cursor + 1:cursor + 1 + length]
            if len(label) < length:
                break
            labels.append(label.decode("ascii", "replace"))
            cursor += 1 + length
        offset = end_offset
        if offset + 4 > len(payload):
            break
        qtype, _qclass = struct.unpack("!HH", payload[offset:offset + 4])
        offset += 4
        name = ".".join(labels).lower()
        if name:
            questions.append((name, qtype))
    return {"qr": qr, "rcode": rcode, "questions": questions}


def _decode_l3(data: bytes, first_nibble_offset: int = 0):
    """Return (ip_version, proto, src, dst, l4_bytes) or None."""
    import ipaddress

    if len(data) <= first_nibble_offset:
        return None
    nibble = data[first_nibble_offset] >> 4
    if nibble == 4:
        if len(data) < 20:
            return None
        ihl = (data[0] & 0x0F) * 4
        if ihl < 20 or len(data) < ihl:
            return None
        proto = data[9]
        src = str(ipaddress.IPv4Address(data[12:16]))
        dst = str(ipaddress.IPv4Address(data[16:20]))
        return 4, proto, src, dst, data[ihl:]
    if nibble == 6:
        if len(data) < 40:
            return None
        proto = data[6]
        src = str(ipaddress.IPv6Address(data[8:24]))
        dst = str(ipaddress.IPv6Address(data[24:40]))
        l4 = data[40:]
        # Skip common extension headers (hop-by-hop, routing, destination opts, fragment).
        guard = 0
        while proto in (0, 43, 44, 60) and guard < 8:
            guard += 1
            if len(l4) < 8:
                return None
            next_proto = l4[0]
            if proto == 44:
                l4 = l4[8:]
            else:
                ext_len = (l4[1] + 1) * 8
                if len(l4) < ext_len:
                    return None
                l4 = l4[ext_len:]
            proto = next_proto
        return 6, proto, src, dst, l4
    return None


def decode_packet(linktype: int, frame: bytes):
    """Decode a frame into a small dict (or None when not IP/TCP/UDP)."""
    l3 = None
    if linktype == LINKTYPE_ETHERNET:
        if len(frame) < 14:
            return None
        ethertype = struct.unpack("!H", frame[12:14])[0]
        offset = 14
        while ethertype in (0x8100, 0x88A8):  # VLAN tags
            if len(frame) < offset + 4:
                return None
            ethertype = struct.unpack("!H", frame[offset + 2:offset + 4])[0]
            offset += 4
        if ethertype == 0x0800:
            l3 = _decode_l3(frame[offset:])
        elif ethertype == 0x86DD:
            l3 = _decode_l3(frame[offset:])
    elif linktype == LINKTYPE_LINUX_SLL:
        if len(frame) < 16:
            return None
        proto = struct.unpack("!H", frame[14:16])[0]
        if proto in (0x0800, 0x86DD):
            l3 = _decode_l3(frame[16:])
    elif linktype in (LINKTYPE_RAW, LINKTYPE_LOOP):
        l3 = _decode_l3(frame if linktype == LINKTYPE_RAW else frame[4:])
    elif linktype == LINKTYPE_NULL:
        if len(frame) < 4:
            return None
        family = struct.unpack("<I", frame[:4])[0]
        if family in (2, 24, 28, 30):
            l3 = _decode_l3(frame[4:])
    if l3 is None:
        return None
    _ver, proto, src, dst, l4 = l3
    pkt = {"src": src, "dst": dst, "proto": proto}
    if proto == 6 and len(l4) >= 20:
        sport, dport = struct.unpack("!HH", l4[:4])
        data_offset = (l4[12] >> 4) * 4
        if data_offset < 20:
            data_offset = 20
        pkt.update({
            "l4": "tcp",
            "sport": sport,
            "dport": dport,
            "tcp_flags": l4[13],
            "payload": l4[data_offset:],
        })
        return pkt
    if proto == 17 and len(l4) >= 8:
        sport, dport, udp_len = struct.unpack("!HHH", l4[:6])
        payload = l4[8:max(8, min(len(l4), udp_len or len(l4)))]
        pkt.update({"l4": "udp", "sport": sport, "dport": dport, "payload": payload})
        return pkt
    return None


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------
class RuleEngine:
    def __init__(self) -> None:
        self.alerts: list[dict] = []
        self.packets = 0
        self._rule_counts: dict[str, int] = defaultdict(int)
        self._ssh: dict[tuple, deque] = defaultdict(deque)
        self._ssh_last: dict[tuple, float] = {}
        self._scan: dict[tuple, deque] = defaultdict(deque)
        self._scan_last: dict[tuple, float] = {}
        self._scan_high: set[tuple] = set()
        self._dns_q: dict[tuple, deque] = defaultdict(deque)
        self._dns_q_last: dict[tuple, float] = {}
        self._dns_base: dict[tuple, deque] = defaultdict(deque)
        self._dns_base_last: dict[tuple, float] = {}
        self._dns_long_seen: set[tuple] = set()

    def _emit(self, rule: str, severity: str, message: str, ts: float, src: str,
              dst: str | None = None, count: int | None = None,
              window: float | None = None, details: dict | None = None) -> None:
        if self._rule_counts[rule] >= MAX_ALERTS_PER_RULE:
            return
        self._rule_counts[rule] += 1
        alert = {
            "ts": _iso(ts),
            "rule": rule,
            "severity": severity,
            "message": message,
            "src": src,
        }
        if dst:
            alert["dst"] = dst
        if count is not None:
            alert["count"] = count
        if window is not None:
            alert["window_seconds"] = window
        if details:
            alert["details"] = details
        self.alerts.append(alert)

    def feed(self, ts: float, pkt: dict) -> None:
        self.packets += 1
        if pkt["l4"] == "tcp":
            flags = pkt["tcp_flags"]
            syn = bool(flags & 0x02) and not (flags & 0x10)
            if not syn:
                return
            src, dst, dport = pkt["src"], pkt["dst"], pkt["dport"]
            if dport == 22:
                key = (src, dst)
                queue = self._ssh[key]
                queue.append(ts)
                while queue and queue[0] < ts - SSH_WINDOW:
                    queue.popleft()
                if len(queue) >= SSH_SYN_THRESHOLD and ts - self._ssh_last.get(key, -1e9) >= SSH_WINDOW:
                    self._ssh_last[key] = ts
                    self._emit(
                        "ssh-bruteforce", "high",
                        f"{len(queue)} SSH SYN attempts within {int(SSH_WINDOW)}s",
                        ts, src, dst, len(queue), SSH_WINDOW, {"dst_port": 22},
                    )
            key = (src, dst)
            scan = self._scan[key]
            scan.append((ts, dport))
            while scan and scan[0][0] < ts - SCAN_WINDOW:
                scan.popleft()
            ports = {port for _t, port in scan}
            if len(ports) >= SCAN_PORT_THRESHOLD:
                high = len(ports) >= 20
                first = ts - self._scan_last.get(key, -1e9) >= 30.0
                # One alert per 30 s cooldown; escalate once to "high" when a
                # scan keeps widening past 20 distinct ports in the same window.
                if first or (high and key not in self._scan_high):
                    if first:
                        self._scan_last[key] = ts
                    if high:
                        self._scan_high.add(key)
                    self._emit(
                        "port-scan", "high" if high else "medium",
                        f"{len(ports)} distinct TCP ports contacted within {int(SCAN_WINDOW)}s",
                        ts, src, dst, len(ports), SCAN_WINDOW,
                        {"ports": sorted(ports)[:32]},
                    )
            return
        if pkt["l4"] == "udp" and (pkt["sport"] == 53 or pkt["dport"] == 53):
            dns = _decode_dns(pkt["payload"])
            if not dns or dns["qr"] != 0:
                return
            src = pkt["src"]
            for qname, qtype in dns["questions"]:
                key = (src, qname)
                queue = self._dns_q[key]
                queue.append(ts)
                while queue and queue[0] < ts - DNS_WINDOW:
                    queue.popleft()
                if len(queue) >= DNS_VOLUME_THRESHOLD and ts - self._dns_q_last.get(key, -1e9) >= DNS_WINDOW:
                    self._dns_q_last[key] = ts
                    self._emit(
                        "dns-anomaly", "medium",
                        f"{len(queue)} DNS queries for {qname} within {int(DNS_WINDOW)}s",
                        ts, src, pkt["dst"], len(queue), DNS_WINDOW,
                        {"kind": "high-volume", "qname": qname, "qtype": qtype},
                    )
                if len(qname) >= DNS_LONG_NAME:
                    long_key = (src, qname)
                    if long_key not in self._dns_long_seen:
                        self._dns_long_seen.add(long_key)
                        self._emit(
                            "dns-anomaly", "low",
                            f"unusually long DNS query name ({len(qname)} chars) for {qname[:48]}...",
                            ts, src, pkt["dst"], 1, None,
                            {"kind": "long-qname", "qname": qname, "length": len(qname), "qtype": qtype},
                        )
                labels = qname.split(".")
                if len(labels) >= 3:
                    base = ".".join(labels[-2:])
                    bkey = (src, base)
                    bq = self._dns_base[bkey]
                    bq.append((ts, qname))
                    while bq and bq[0][0] < ts - DNS_WINDOW:
                        bq.popleft()
                    names = {name for _t, name in bq}
                    if len(names) >= DNS_SUBDOMAIN_THRESHOLD and ts - self._dns_base_last.get(bkey, -1e9) >= DNS_WINDOW:
                        self._dns_base_last[bkey] = ts
                        self._emit(
                            "dns-anomaly", "high",
                            f"{len(names)} distinct subdomains under {base} within {int(DNS_WINDOW)}s",
                            ts, src, pkt["dst"], len(names), DNS_WINDOW,
                            {"kind": "many-subdomains", "base": base, "examples": sorted(names)[:5]},
                        )

    def finish(self) -> list[dict]:
        return sorted(self.alerts, key=lambda a: (a["ts"], a["rule"]))


def analyze_file(path: Path) -> tuple[list[dict], int]:
    engine = RuleEngine()
    for ts, linktype, frame in iter_packets(path):
        pkt = decode_packet(linktype, frame)
        if pkt is not None:
            engine.feed(ts, pkt)
    return engine.finish(), engine.packets


def format_alert_text(alert: dict) -> str:
    target = alert["src"] + (f" -> {alert['dst']}" if alert.get("dst") else "")
    return f"[{alert['severity']}] {alert['rule']} {target}: {alert['message']}"


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------
def cmd_analyze(args: argparse.Namespace) -> int:
    path = Path(args.file).expanduser()
    if not path.is_file():
        print(f"error: analyze file not found: {args.file}", file=sys.stderr)
        return EX_NOTFOUND
    try:
        alerts, packet_count = analyze_file(path)
    except AnalyzerError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EX_RUNTIME
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EX_RUNTIME
    if args.format == "jsonl":
        text = "".join(json.dumps(alert, ensure_ascii=False) + "\n" for alert in alerts)
    else:
        lines = [format_alert_text(alert) for alert in alerts] or ["No alerts."]
        text = "\n".join(lines) + "\n"
    if args.output:
        try:
            out_path = Path(args.output).expanduser()
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(text, encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot write alerts file: {exc}", file=sys.stderr)
            return EX_RUNTIME
        print(f"[analyze] {len(alerts)} alert(s) from {packet_count} packet(s) -> {args.output}",
              file=sys.stderr)
    else:
        sys.stdout.write(text)
    return EX_OK


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _logger_command(logger: Path) -> list[str]:
    if os.name != "nt" and os.access(logger, os.X_OK):
        return [str(logger)]
    bash = shutil.which("bash")
    if not bash:
        raise AnalyzerError("bash is required to run logger.sh for summaries")
    return [bash, str(logger)]


def _read_audit_tail(path: str | None, limit: int = 20) -> list[dict]:
    if not path:
        return []
    audit = Path(path)
    if not audit.is_file():
        return []
    try:
        lines = audit.read_text(encoding="utf-8", errors="replace").splitlines()[-limit:]
    except OSError:
        return []
    events = []
    for line in lines:
        try:
            events.append(json.loads(line))
        except ValueError:
            continue
    return events


def cmd_bundle(args: argparse.Namespace) -> int:
    source = Path(args.file).expanduser()
    if not source.is_file():
        print(f"error: evidence file not found: {args.file}", file=sys.stderr)
        return EX_NOTFOUND
    logger = Path(args.logger).expanduser()
    if not logger.is_file():
        print(f"error: logger not found: {logger}", file=sys.stderr)
        return EX_RUNTIME
    try:
        alerts, packet_count = analyze_file(source)
    except AnalyzerError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EX_RUNTIME
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EX_RUNTIME

    out_root = Path(args.out_dir).expanduser()
    stem = source.stem or "capture"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    base_name = f"evidence-{stem}-{stamp}"
    bundle_dir = out_root / base_name
    suffix = 2
    while bundle_dir.exists():
        bundle_dir = out_root / f"{base_name}-{suffix}"
        suffix += 1

    try:
        bundle_dir.mkdir(parents=True, exist_ok=False)
        capture = bundle_dir / source.name
        shutil.copy2(source, capture)

        logger_cmd = _logger_command(logger)
        env = os.environ.copy()
        env["TCDUMP_AUDIT_DISABLED"] = "1"
        for fmt, filename in (("text", "summary.txt"), ("json", "summary.json")):
            result = subprocess.run(
                logger_cmd + ["--report-from", str(source.resolve()), "--summary-format", fmt,
                              "--no-audit"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace",
                timeout=60, env=env, check=False,
            )
            if result.returncode != 0:
                raise AnalyzerError(
                    f"logger.sh --report-from failed ({result.returncode}): {result.stderr.strip()}"
                )
            (bundle_dir / filename).write_text(result.stdout, encoding="utf-8")

        alerts_text = "".join(json.dumps(alert, ensure_ascii=False) + "\n" for alert in alerts)
        (bundle_dir / "alerts.jsonl").write_text(alerts_text, encoding="utf-8")

        by_rule: dict[str, int] = defaultdict(int)
        for alert in alerts:
            by_rule[alert["rule"]] += 1
        files = []
        for entry in sorted(bundle_dir.iterdir()):
            if entry.is_file() and entry.name != "manifest.json":
                files.append({
                    "name": entry.name,
                    "size": entry.stat().st_size,
                    "sha256": _sha256(entry),
                })
        manifest = {
            "tool": "TCPDump_Project",
            "version": args.version,
            "created_at": _utc_now(),
            "source": str(source.resolve()),
            "source_file": source.name,
            "packets_analyzed": packet_count,
            "alerts": {
                "total": len(alerts),
                "by_rule": dict(sorted(by_rule.items())),
                "file": "alerts.jsonl",
            },
            "summary": {"text": "summary.txt", "json": "summary.json"},
            "command": {
                "argv": ["--evidence-bundle", args.file, "--evidence-dir", args.out_dir],
            },
            "audit": {
                "path": None if args.no_audit else args.audit_log,
                "tail": [] if args.no_audit else _read_audit_tail(args.audit_log),
            },
            "files": files,
        }
        (bundle_dir / "manifest.json").write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
    except AnalyzerError as exc:
        shutil.rmtree(bundle_dir, ignore_errors=True)
        print(f"error: {exc}", file=sys.stderr)
        return EX_RUNTIME
    except (OSError, subprocess.SubprocessError) as exc:
        shutil.rmtree(bundle_dir, ignore_errors=True)
        print(f"error: could not build evidence bundle: {exc}", file=sys.stderr)
        return EX_RUNTIME

    print(str(bundle_dir.resolve()))
    return EX_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="analyzer.py",
        description="Rule-based detector and evidence bundle builder for TCPDump_Project.",
    )
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    analyze = sub.add_parser("analyze", help="run detection rules on a classic libpcap file")
    analyze.add_argument("file", help="path to a .pcap file")
    analyze.add_argument("--format", choices=("jsonl", "text"), default="jsonl",
                         help="output format (default: jsonl)")
    analyze.add_argument("--output", metavar="PATH", help="write alerts to PATH instead of stdout")
    analyze.set_defaults(func=cmd_analyze)

    bundle = sub.add_parser("bundle", help="build an evidence bundle directory")
    bundle.add_argument("file", help="path to a .pcap file")
    bundle.add_argument("--out-dir", required=True, metavar="DIR",
                        help="directory that receives evidence-<name>-<timestamp>/")
    bundle.add_argument("--logger", default=str(Path(__file__).resolve().with_name("logger.sh")),
                        help="path to logger.sh (default: sibling of analyzer.py)")
    bundle.add_argument("--version", default="0.0.0", help="project version recorded in the manifest")
    bundle.add_argument("--audit-log", default=None, help="audit log file whose tail is attached")
    bundle.add_argument("--no-audit", action="store_true", help="do not attach audit events")
    bundle.set_defaults(func=cmd_bundle)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help(sys.stderr)
        return EX_USAGE
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
