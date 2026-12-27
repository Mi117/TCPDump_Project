#!/usr/bin/env python3
"""Tests for src/analyzer.py and its logger.sh integration.

Builds synthetic classic libpcap files in a temp directory (no tcpdump, root
or network needed). Standard library only (Python 3.8+):

    python3 tests/test_analyzer.py
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
ANALYZER = SRC / "analyzer.py"
LOGGER = SRC / "logger.sh"
VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip()

sys.path.insert(0, str(SRC))
import analyzer  # noqa: E402

BASH = shutil.which("bash")
if not BASH and os.name == "nt":
    candidate = Path(r"C:\Program Files\Git\bin\bash.exe")
    if candidate.is_file():
        BASH = str(candidate)

SYN = 0x02
ACK = 0x10
SYN_ACK = 0x12
PSH_ACK = 0x18

MAGICS = {
    ("<", False): 0xA1B2C3D4,
    (">", False): 0xA1B2C3D4,
    ("<", True): 0xA1B23C4D,
    (">", True): 0xA1B23C4D,
}


# ---------------------------------------------------------------------------
# Synthetic packet builders
# ---------------------------------------------------------------------------
def _ip4(addr: str) -> bytes:
    return bytes(int(part) for part in addr.split("."))


def _ip6(addr: str) -> bytes:
    import ipaddress

    return ipaddress.IPv6Address(addr).packed


def ipv4(proto: int, src: str, dst: str, l4: bytes, ihl_words: int = 5) -> bytes:
    options = b"\x00" * ((ihl_words - 5) * 4)
    total = ihl_words * 4 + len(l4)
    header = struct.pack(
        "!BBHHHBBH4s4s", 0x40 | ihl_words, 0, total, 1, 0, 64, proto, 0, _ip4(src), _ip4(dst)
    )
    return header + options + l4


def ipv6(proto: int, src: str, dst: str, l4: bytes) -> bytes:
    header = struct.pack("!IHBB16s16s", 6 << 28, len(l4), proto, 64, _ip6(src), _ip6(dst))
    return header + l4


def tcp_segment(sport: int, dport: int, flags: int, payload: bytes = b"", data_offset_words: int = 5) -> bytes:
    options = b"\x01" * ((data_offset_words - 5) * 4)
    header = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, data_offset_words << 4, flags, 8192, 0, 0)
    return header + options + payload


def udp_datagram(sport: int, dport: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def dns_name(qname: str) -> bytes:
    out = b""
    for label in qname.split("."):
        raw = label.encode("ascii")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def dns_query(qname: str, qtype: int = 1, txid: int = 0x1234) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)  # QR=0, RD=1
    return header + dns_name(qname) + struct.pack("!HH", qtype, 1)


def dns_response(qname: str, txid: int = 0x1234) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)  # QR=1
    return header + dns_name(qname) + struct.pack("!HH", 1, 1) + struct.pack("!HHIH", 0xC00C, 1, 60, 4) + b"\x01\x02\x03\x04"


def ethernet(eth_type: int, payload: bytes, vlan: int | None = None) -> bytes:
    head = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01"
    if vlan is not None:
        head += struct.pack("!H", 0x8100) + struct.pack("!HH", vlan, eth_type)
    else:
        head += struct.pack("!H", eth_type)
    return head + payload


def tcp4(src: str, dst: str, sport: int, dport: int, flags: int, payload: bytes = b"",
         vlan: int | None = None, data_offset_words: int = 5) -> bytes:
    seg = tcp_segment(sport, dport, flags, payload, data_offset_words)
    return ethernet(0x0800, ipv4(6, src, dst, seg), vlan=vlan)


def udp4(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    return ethernet(0x0800, ipv4(17, src, dst, udp_datagram(sport, dport, payload)))


def raw_tcp4(src: str, dst: str, sport: int, dport: int, flags: int) -> bytes:
    return ipv4(6, src, dst, tcp_segment(sport, dport, flags))


def sll_wrap(ip_packet: bytes) -> bytes:
    return b"\x00" * 14 + struct.pack("!H", 0x0800) + ip_packet


def write_pcap(path: Path, records, linktype: int = 1, endian: str = "<", nano: bool = False) -> Path:
    """records: iterable of (timestamp_float, frame_bytes) or raw bytes for a truncated tail."""
    us_per_s = 1_000_000_000 if nano else 1_000_000
    header = struct.pack(endian + "IHHiIII", MAGICS[(endian, nano)], 2, 4, 0, 0, 65535, linktype)
    body = bytearray(header)
    for item in records:
        if isinstance(item, (bytes, bytearray)):
            body += item  # raw tail bytes (for truncation tests)
            continue
        ts, frame = item
        sec = int(ts)
        frac = int(round((ts - sec) * us_per_s))
        body += struct.pack(endian + "IIII", sec, frac, len(frame), len(frame)) + frame
    path.write_bytes(bytes(body))
    return path


def ssh_burst(count: int = 9, start: float = 1_700_000_000.0, step: float = 3.0,
              src: str = "203.0.113.9", dst: str = "192.0.2.10", vlan: int | None = None):
    return [
        (start + i * step, tcp4(src, dst, 40000 + i, 22, SYN, vlan=vlan))
        for i in range(count)
    ]


# ---------------------------------------------------------------------------
# Unit / rule tests
# ---------------------------------------------------------------------------
class RuleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="tcpdump-analyzer-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_pcap(self, name, records, **kwargs):
        path = write_pcap(self.tmp / name, records, **kwargs)
        alerts, packets = analyzer.analyze_file(path)
        return alerts, packets, path

    def test_ssh_bruteforce_detected(self):
        alerts, packets, _ = self.run_pcap("ssh.pcap", ssh_burst(9))
        self.assertEqual(packets, 9)
        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual(alert["rule"], "ssh-bruteforce")
        self.assertEqual(alert["severity"], "high")
        self.assertEqual(alert["src"], "203.0.113.9")
        self.assertEqual(alert["dst"], "192.0.2.10")
        # Fires on the 8th SYN (threshold) with that packet's timestamp.
        self.assertEqual(alert["count"], 8)
        self.assertEqual(alert["window_seconds"], 60.0)
        self.assertEqual(alert["details"], {"dst_port": 22})
        self.assertEqual(alert["ts"], "2023-11-14T22:13:41Z")

    def test_ssh_below_threshold_is_quiet(self):
        alerts, packets, _ = self.run_pcap("ssh-low.pcap", ssh_burst(7))
        self.assertEqual(packets, 7)
        self.assertEqual(alerts, [])

    def test_ssh_syn_ack_is_not_counted(self):
        records = [(1_700_000_000.0 + i, tcp4("192.0.2.10", "203.0.113.9", 22, 40000 + i, SYN_ACK)) for i in range(12)]
        alerts, _, _ = self.run_pcap("synack.pcap", records)
        self.assertEqual(alerts, [])

    def test_ssh_outside_window_is_quiet(self):
        # 10 SYNs but 20 s apart: only 4 fit in the 60 s window.
        alerts, _, _ = self.run_pcap("ssh-slow.pcap", ssh_burst(10, step=20.0))
        self.assertEqual(alerts, [])

    def test_ssh_alert_fires_once_per_window_and_recovers(self):
        # 9 SYNs in window 1, then 9 more 120 s later in window 2.
        records = ssh_burst(9) + ssh_burst(9, start=1_700_000_120.0)
        alerts, _, _ = self.run_pcap("ssh-repeat.pcap", records)
        self.assertEqual(len(alerts), 2)
        self.assertTrue(all(a["rule"] == "ssh-bruteforce" for a in alerts))

    def test_port_scan_detected(self):
        records = [
            (1_700_000_000.0 + i * 0.2, tcp4("198.51.100.7", "192.0.2.20", 50000 + i, 20 + i, SYN))
            for i in range(12)
        ]
        alerts, _, _ = self.run_pcap("scan.pcap", records)
        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual(alert["rule"], "port-scan")
        self.assertEqual(alert["severity"], "medium")
        # Fires on the 10th distinct port (threshold) with that packet's timestamp.
        self.assertEqual(alert["count"], 10)
        self.assertEqual(alert["details"]["ports"], list(range(20, 30)))
        self.assertEqual(alert["src"], "198.51.100.7")
        self.assertEqual(alert["dst"], "192.0.2.20")

    def test_port_scan_escalates_to_high_for_many_ports(self):
        records = [
            (1_700_000_000.0 + i * 0.05, tcp4("198.51.100.8", "192.0.2.21", 51000 + i, 1000 + i, SYN))
            for i in range(22)
        ]
        alerts, _, _ = self.run_pcap("scan-high.pcap", records)
        self.assertEqual([a["rule"] for a in alerts], ["port-scan", "port-scan"])
        self.assertEqual(alerts[0]["severity"], "medium")
        self.assertEqual(alerts[0]["count"], 10)
        self.assertEqual(alerts[1]["severity"], "high")
        self.assertEqual(alerts[1]["count"], 20)
        self.assertEqual(alerts[1]["details"]["ports"], list(range(1000, 1020)))

    def test_port_scan_cooldown_suppresses_repeat_alerts(self):
        # 30 distinct ports spread over 30 s (1/s). Within the 10 s window at
        # most 11 ports are visible; the medium alert fires at the 10th port
        # and the 30 s cooldown suppresses every repeat.
        records = [
            (1_700_000_000.0 + i * 1.0, tcp4("198.51.100.9", "192.0.2.22", 52000 + i, 2000 + i, SYN))
            for i in range(30)
        ]
        alerts, _, _ = self.run_pcap("scan-cooldown.pcap", records)
        self.assertEqual([(a["severity"], a["count"]) for a in alerts], [("medium", 10)])

    def test_port_scan_below_threshold_is_quiet(self):
        records = [
            (1_700_000_000.0 + i * 0.2, tcp4("198.51.100.7", "192.0.2.20", 50000 + i, 20 + i, SYN))
            for i in range(9)
        ]
        alerts, _, _ = self.run_pcap("scan-low.pcap", records)
        self.assertEqual(alerts, [])

    def test_port_scan_ignores_established_ack_packets(self):
        records = [
            (1_700_000_000.0 + i * 0.1, tcp4("198.51.100.7", "192.0.2.20", 50000 + i, 20 + i, ACK))
            for i in range(20)
        ]
        alerts, _, _ = self.run_pcap("ack-only.pcap", records)
        self.assertEqual(alerts, [])

    def test_dns_high_volume_detected(self):
        records = [
            (1_700_000_000.0 + i * 1.5, udp4("192.0.2.50", "198.51.100.53", 53000 + i, 53,
                                             dns_query("tunnel.example.com", txid=i)))
            for i in range(20)
        ]
        alerts, packets, _ = self.run_pcap("dns-volume.pcap", records)
        self.assertEqual(packets, 20)
        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual(alert["rule"], "dns-anomaly")
        self.assertEqual(alert["severity"], "medium")
        self.assertEqual(alert["count"], 20)
        self.assertEqual(alert["details"]["kind"], "high-volume")
        self.assertEqual(alert["details"]["qname"], "tunnel.example.com")
        self.assertEqual(alert["details"]["qtype"], 1)
        self.assertEqual(alert["dst"], "198.51.100.53")

    def test_dns_below_volume_threshold_is_quiet(self):
        records = [
            (1_700_000_000.0 + i * 1.5, udp4("192.0.2.50", "198.51.100.53", 53000 + i, 53,
                                             dns_query("example.com", txid=i)))
            for i in range(19)
        ]
        alerts, _, _ = self.run_pcap("dns-low.pcap", records)
        self.assertEqual(alerts, [])

    def test_dns_responses_are_ignored(self):
        records = [
            (1_700_000_000.0 + i, udp4("198.51.100.53", "192.0.2.50", 53, 53000 + i, dns_response("tunnel.example.com")))
            for i in range(30)
        ]
        alerts, _, _ = self.run_pcap("dns-answers.pcap", records)
        self.assertEqual(alerts, [])

    def test_dns_long_qname_detected(self):
        long_name = "a" * 50 + "." + "b" * 20 + ".example.com"
        self.assertGreaterEqual(len(long_name), 60)
        records = [(1_700_000_000.0, udp4("192.0.2.50", "198.51.100.53", 53000, 53, dns_query(long_name)))]
        alerts, _, _ = self.run_pcap("dns-long.pcap", records)
        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual(alert["rule"], "dns-anomaly")
        self.assertEqual(alert["severity"], "low")
        self.assertEqual(alert["details"]["kind"], "long-qname")
        self.assertEqual(alert["details"]["length"], len(long_name))
        self.assertEqual(alert["details"]["qname"], long_name)

    def test_dns_many_subdomains_detected(self):
        records = [
            (1_700_000_000.0 + i * 1.0, udp4("192.0.2.50", "198.51.100.53", 53000 + i, 53,
                                             dns_query(f"host{i}.evil.example", txid=i)))
            for i in range(15)
        ]
        alerts, _, _ = self.run_pcap("dns-subdomains.pcap", records)
        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual(alert["rule"], "dns-anomaly")
        self.assertEqual(alert["severity"], "high")
        self.assertEqual(alert["count"], 15)
        self.assertEqual(alert["details"]["kind"], "many-subdomains")
        self.assertEqual(alert["details"]["base"], "evil.example")
        self.assertEqual(len(alert["details"]["examples"]), 5)

    def test_dns_query_with_compression_pointer_is_parsed(self):
        # Two questions; the second name is a pointer (0xC00C) to the first
        # name at offset 12 of the DNS payload.
        payload = struct.pack("!HHHHHH", 7, 0x0100, 2, 0, 0, 0)
        payload += dns_name("a.example.com") + struct.pack("!HH", 1, 1)
        payload += b"\xc0\x0c" + struct.pack("!HH", 28, 1)
        dns = analyzer._decode_dns(payload)
        self.assertEqual(dns["questions"], [("a.example.com", 1), ("a.example.com", 28)])

    def test_dns_malformed_payloads_return_safely(self):
        self.assertIsNone(analyzer._decode_dns(b"\x00" * 5))
        # qdcount=1 but the name is truncated before the terminator.
        payload = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x07abc"
        dns = analyzer._decode_dns(payload)
        self.assertEqual(dns["questions"], [])

    def test_malformed_packets_are_skipped(self):
        records = [
            (1_700_000_000.0, b"\x00" * 10),  # runt ethernet
            (1_700_000_001.0, ethernet(0x0806, b"\x00" * 28)),  # ARP: not IP
            (1_700_000_002.0, ethernet(0x0800, b"\x45" + b"\x00" * 10)),  # truncated IPv4
            (1_700_000_003.0, udp4("192.0.2.50", "198.51.100.53", 53000, 53, b"\x00" * 5)),  # runt DNS
            (1_700_000_004.0, tcp4("192.0.2.50", "198.51.100.80", 50000, 80, SYN)),  # benign TCP
        ]
        alerts, packets, _ = self.run_pcap("junk.pcap", records)
        self.assertEqual(alerts, [])
        # packets counts decoded IP packets: the runt DNS datagram + benign TCP.
        self.assertEqual(packets, 2)

    def test_vlan_tagged_frames_are_decoded(self):
        alerts, _, _ = self.run_pcap("vlan.pcap", ssh_burst(9, vlan=100))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule"], "ssh-bruteforce")

    def test_ipv6_ssh_bruteforce(self):
        records = [
            (1_700_000_000.0 + i, ethernet(0x86DD, ipv6(6, "2001:db8::1", "2001:db8::2",
                                                        tcp_segment(40000 + i, 22, SYN))))
            for i in range(9)
        ]
        alerts, _, _ = self.run_pcap("v6.pcap", records)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule"], "ssh-bruteforce")
        self.assertEqual(alerts[0]["src"], "2001:db8::1")
        self.assertEqual(alerts[0]["dst"], "2001:db8::2")

    def test_tcp_options_and_payload_are_handled(self):
        records = [
            (1_700_000_000.0, tcp4("192.0.2.1", "192.0.2.2", 50000, 80, PSH_ACK, b"GET / HTTP/1.0\r\n\r\n",
                                   data_offset_words=8)),
        ]
        path = write_pcap(self.tmp / "opts.pcap", records)
        decoded = []
        for ts, linktype, frame in analyzer.iter_packets(path):
            decoded.append(analyzer.decode_packet(linktype, frame))
        self.assertEqual(len(decoded), 1)
        pkt = decoded[0]
        self.assertEqual(pkt["l4"], "tcp")
        self.assertEqual(pkt["sport"], 50000)
        self.assertEqual(pkt["dport"], 80)
        self.assertEqual(pkt["payload"], b"GET / HTTP/1.0\r\n\r\n")

    def test_linktypes_endianness_and_precision(self):
        base = ssh_burst(9)
        ips = [raw_tcp4("203.0.113.9", "192.0.2.10", 40000 + i, 22, SYN) for i in range(9)]
        cases = {
            "raw.pcap": ([((ts, ips[i])) for i, (ts, _f) in enumerate(base)], 101),
            "sll.pcap": ([((ts, sll_wrap(ips[i]))) for i, (ts, _f) in enumerate(base)], 113),
            "null.pcap": ([((ts, struct.pack("<I", 2) + ips[i])) for i, (ts, _f) in enumerate(base)], 0),
            "loop.pcap": ([((ts, struct.pack(">I", 2) + ips[i])) for i, (ts, _f) in enumerate(base)], 108),
        }
        for name, (records, linktype) in cases.items():
            alerts, packets, _ = self.run_pcap(name, records, linktype=linktype)
            self.assertEqual(packets, 9, name)
            self.assertEqual([a["rule"] for a in alerts], ["ssh-bruteforce"], name)
        # Same frames, 4 pcap header variants.
        for endian in ("<", ">"):
            for nano in (False, True):
                name = f"variant-{'le' if endian == '<' else 'be'}-{'ns' if nano else 'us'}.pcap"
                alerts, packets, _ = self.run_pcap(name, list(base), endian=endian, nano=nano)
                self.assertEqual(packets, 9, name)
                self.assertEqual([a["rule"] for a in alerts], ["ssh-bruteforce"], name)

    def test_truncated_tail_is_tolerated(self):
        records = ssh_burst(9) + [b"\x01\x02\x03\x04\x05"]  # partial record header
        alerts, packets, _ = self.run_pcap("trunc.pcap", records)
        self.assertEqual(packets, 9)
        self.assertEqual(len(alerts), 1)

    def test_bad_files_raise_analyzer_error(self):
        pcapng = self.tmp / "ng.pcap"
        pcapng.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 40)
        with self.assertRaises(analyzer.AnalyzerError):
            analyzer.analyze_file(pcapng)
        too_short = self.tmp / "short.pcap"
        too_short.write_bytes(b"\xd4\xc3\xb2\xa1")
        with self.assertRaises(analyzer.AnalyzerError):
            analyzer.analyze_file(too_short)
        with self.assertRaises(FileNotFoundError):
            analyzer.analyze_file(self.tmp / "missing.pcap")

    def test_alert_cap_per_rule(self):
        # 60 independent bursts across different sources: capped at MAX_ALERTS_PER_RULE.
        records = []
        for n in range(60):
            records += ssh_burst(9, start=1_700_000_000.0 + n * 200.0, src=f"203.0.113.{n + 1}")
        alerts, _, _ = self.run_pcap("cap.pcap", records)
        self.assertEqual(len(alerts), analyzer.MAX_ALERTS_PER_RULE)


# ---------------------------------------------------------------------------
# analyzer.py CLI
# ---------------------------------------------------------------------------
class AnalyzerCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="tcpdump-analyzer-cli-"))
        self.scan = write_pcap(self.tmp / "scan.pcap", [
            (1_700_000_000.0 + i * 0.2, tcp4("198.51.100.7", "192.0.2.20", 50000 + i, 20 + i, SYN))
            for i in range(12)
        ])
        self.ssh = write_pcap(self.tmp / "ssh.pcap", ssh_burst(9))
        self.benign = write_pcap(self.tmp / "benign.pcap", [
            (1_700_000_000.0, tcp4("192.0.2.1", "192.0.2.2", 50000, 443, SYN)),
        ])
        self.bad = self.tmp / "bad.pcap"
        self.bad.write_bytes(b"not a pcap file at all")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_analyzer(self, *args):
        return subprocess.run(
            [sys.executable, str(ANALYZER), *args],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace",
            timeout=60, check=False,
        )

    def test_analyze_jsonl_default(self):
        result = self.run_analyzer("analyze", str(self.scan))
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0]["rule"], "port-scan")

    def test_analyze_text_format(self):
        result = self.run_analyzer("analyze", str(self.ssh), "--format", "text")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("[high] ssh-bruteforce 203.0.113.9 -> 192.0.2.10: 8 SSH SYN attempts", result.stdout)

    def test_analyze_text_no_alerts(self):
        result = self.run_analyzer("analyze", str(self.benign), "--format", "text")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "No alerts.")

    def test_analyze_jsonl_no_alerts_is_empty(self):
        result = self.run_analyzer("analyze", str(self.benign))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")

    def test_analyze_output_file(self):
        out = self.tmp / "nested" / "alerts.jsonl"
        result = self.run_analyzer("analyze", str(self.scan), "--output", str(out))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("[analyze] 1 alert(s)", result.stderr)
        lines = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(lines[0]["rule"], "port-scan")

    def test_analyze_missing_file_exit_4(self):
        result = self.run_analyzer("analyze", str(self.tmp / "missing.pcap"))
        self.assertEqual(result.returncode, 4)
        self.assertIn("analyze file not found", result.stderr)

    def test_analyze_bad_pcap_exit_5(self):
        result = self.run_analyzer("analyze", str(self.bad))
        self.assertEqual(result.returncode, 5)
        self.assertIn("not a classic libpcap file", result.stderr)

    def test_analyze_unwritable_output_exit_5(self):
        result = self.run_analyzer("analyze", str(self.scan), "--output", str(self.tmp))
        self.assertEqual(result.returncode, 5)
        self.assertIn("cannot write alerts file", result.stderr)

    def test_no_subcommand_exit_2(self):
        result = self.run_analyzer()
        self.assertEqual(result.returncode, 2)

    def test_help_exit_0(self):
        result = self.run_analyzer("--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn("analyze", result.stdout)
        self.assertIn("bundle", result.stdout)

    def test_output_format_helpers(self):
        alert = {"ts": "2023-11-14T22:13:20Z", "rule": "port-scan", "severity": "medium",
                 "message": "m", "src": "1.2.3.4", "dst": "5.6.7.8"}
        self.assertEqual(analyzer.format_alert_text(alert), "[medium] port-scan 1.2.3.4 -> 5.6.7.8: m")
        alert_no_dst = {"ts": "t", "rule": "r", "severity": "low", "message": "m", "src": "1.2.3.4"}
        self.assertEqual(analyzer.format_alert_text(alert_no_dst), "[low] r 1.2.3.4: m")


# ---------------------------------------------------------------------------
# logger.sh integration (--analyze / --evidence-bundle)
# ---------------------------------------------------------------------------
@unittest.skipUnless(BASH, "bash is required for logger.sh integration tests")
class LoggerIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="tcpdump-analyzer-logger-"))
        self.audit = self.tmp / "audit.jsonl"
        self.env = os.environ.copy()
        self.env["TCDUMP_AUDIT_LOG"] = str(self.audit)
        self.env["TCDUMP_STATE_DIR"] = str(self.tmp / "state")
        self.env.pop("TCDUMP_AUDIT_DISABLED", None)
        self.env.pop("TCDUMP_WEB_TOKEN", None)
        self.scan = write_pcap(self.tmp / "scan.pcap", [
            (1_700_000_000.0 + i * 0.2, tcp4("198.51.100.7", "192.0.2.20", 50000 + i, 20 + i, SYN))
            for i in range(12)
        ])
        self.ssh = write_pcap(self.tmp / "ssh.pcap", ssh_burst(9))
        self.bad = self.tmp / "bad.pcap"
        self.bad.write_bytes(b"definitely not a pcap")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def logger(self, *args, env=None):
        run_env = dict(self.env)
        if env:
            run_env.update(env)
        return subprocess.run(
            [BASH, str(LOGGER), *args],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace",
            timeout=90, check=False, env=run_env, cwd=str(ROOT),
        )

    def audit_events(self):
        if not self.audit.is_file():
            return []
        return [json.loads(line) for line in self.audit.read_text(encoding="utf-8").splitlines() if line.strip()]

    def test_analyze_defaults_to_jsonl_and_audits(self):
        result = self.logger("--analyze", str(self.scan))
        self.assertEqual(result.returncode, 0, result.stderr)
        alerts = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
        self.assertEqual([a["rule"] for a in alerts], ["port-scan"])
        events = self.audit_events()
        self.assertEqual(events[-1]["action"], "analyze")
        self.assertEqual(events[-1]["result"], "ok")
        self.assertEqual(events[-1]["output"], str(self.scan))

    def test_analyze_text_output_format(self):
        result = self.logger("--analyze", str(self.ssh), "--output-format", "text")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("[high] ssh-bruteforce", result.stdout)

    def test_analyze_alerts_file(self):
        out = self.tmp / "alerts.jsonl"
        result = self.logger("--analyze", str(self.scan), "--alerts-file", str(out))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("[analyze] 1 alert(s)", result.stderr)
        alerts = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(alerts[0]["rule"], "port-scan")

    def test_analyze_missing_file_exit_4(self):
        result = self.logger("--analyze", str(self.tmp / "nope.pcap"))
        self.assertEqual(result.returncode, 4)
        self.assertIn("analyze file not found", result.stderr)

    def test_analyze_bad_pcap_exit_5_and_audit_failed(self):
        result = self.logger("--analyze", str(self.bad))
        self.assertEqual(result.returncode, 5)
        self.assertIn("not a classic libpcap file", result.stderr)
        events = self.audit_events()
        self.assertEqual(events[-1]["action"], "analyze")
        self.assertEqual(events[-1]["result"], "failed")
        self.assertEqual(events[-1]["exit_code"], 5)

    def test_analyze_option_validation(self):
        self.assertEqual(self.logger("--alerts-file", str(self.tmp / "a.jsonl")).returncode, 2)
        self.assertEqual(
            self.logger("--analyze", str(self.scan), "--evidence-bundle", str(self.scan),
                        "--evidence-dir", str(self.tmp)).returncode, 2)
        self.assertEqual(self.logger("--analyze", str(self.scan), "--output-format", "json").returncode, 2)
        self.assertEqual(self.logger("--evidence-bundle", str(self.scan)).returncode, 2)
        self.assertEqual(self.logger("--evidence-dir", str(self.tmp)).returncode, 2)

    def test_evidence_bundle_contents_and_manifest(self):
        # Seed the audit log so the manifest can attach its tail.
        self.assertEqual(self.logger("--dry-run", "--preset", "dns").returncode, 0)
        outdir = self.tmp / "evidence"
        result = self.logger("--evidence-bundle", str(self.ssh), "--evidence-dir", str(outdir))
        self.assertEqual(result.returncode, 0, result.stderr)
        bundle = Path(result.stdout.strip())
        self.assertTrue(bundle.is_dir(), result.stdout)
        self.assertTrue(bundle.name.startswith("evidence-ssh-"))
        self.assertEqual(bundle.parent, outdir.resolve())

        names = {p.name for p in bundle.iterdir()}
        self.assertEqual(names, {"ssh.pcap", "summary.txt", "summary.json", "alerts.jsonl", "manifest.json"})
        self.assertEqual((bundle / "ssh.pcap").read_bytes(), self.ssh.read_bytes())

        summary_txt = (bundle / "summary.txt").read_text(encoding="utf-8")
        self.assertIn("=== TCPDump Capture Summary ===", summary_txt)
        summary_json = json.loads((bundle / "summary.json").read_text(encoding="utf-8"))
        self.assertEqual(summary_json["size_bytes"], self.ssh.stat().st_size)
        self.assertIn("output", summary_json)
        self.assertIn("packets", summary_json)

        alerts = [json.loads(line) for line in (bundle / "alerts.jsonl").read_text(encoding="utf-8").splitlines()]
        self.assertEqual([a["rule"] for a in alerts], ["ssh-bruteforce"])

        manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["tool"], "TCPDump_Project")
        self.assertEqual(manifest["version"], VERSION)
        self.assertEqual(manifest["source_file"], "ssh.pcap")
        self.assertEqual(manifest["packets_analyzed"], 9)
        self.assertEqual(manifest["alerts"]["total"], 1)
        self.assertEqual(manifest["alerts"]["by_rule"], {"ssh-bruteforce": 1})
        self.assertEqual(manifest["alerts"]["file"], "alerts.jsonl")
        self.assertEqual(manifest["command"]["argv"], ["--evidence-bundle", str(self.ssh), "--evidence-dir", str(outdir)])
        self.assertEqual(manifest["audit"]["path"], str(self.audit))
        self.assertTrue(manifest["audit"]["tail"], "expected audit events in the manifest")
        self.assertEqual(manifest["audit"]["tail"][-1]["action"], "preview")

        by_name = {entry["name"]: entry for entry in manifest["files"]}
        self.assertEqual(set(by_name), {"ssh.pcap", "summary.txt", "summary.json", "alerts.jsonl"})
        for name, entry in by_name.items():
            data = (bundle / name).read_bytes()
            self.assertEqual(entry["size"], len(data), name)
            self.assertEqual(entry["sha256"], hashlib.sha256(data).hexdigest(), name)

        events = self.audit_events()
        self.assertEqual(events[-1]["action"], "evidence")
        self.assertEqual(events[-1]["result"], "ok")
        self.assertEqual(events[-1]["bundle"], str(bundle.resolve()))

        # A second bundle gets a distinct directory (timestamp suffix -2).
        result2 = self.logger("--evidence-bundle", str(self.ssh), "--evidence-dir", str(outdir))
        self.assertEqual(result2.returncode, 0, result2.stderr)
        bundle2 = Path(result2.stdout.strip())
        self.assertNotEqual(bundle, bundle2)
        self.assertTrue(bundle2.is_dir())

    def test_evidence_bundle_no_audit(self):
        outdir = self.tmp / "evidence"
        result = self.logger("--evidence-bundle", str(self.scan), "--evidence-dir", str(outdir), "--no-audit")
        self.assertEqual(result.returncode, 0, result.stderr)
        bundle = Path(result.stdout.strip())
        manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
        self.assertIsNone(manifest["audit"]["path"])
        self.assertEqual(manifest["audit"]["tail"], [])
        self.assertEqual(manifest["alerts"]["by_rule"], {"port-scan": 1})
        self.assertEqual(self.audit_events(), [])

    def test_evidence_bundle_errors(self):
        missing = self.logger("--evidence-bundle", str(self.tmp / "missing.pcap"), "--evidence-dir", str(self.tmp / "ev"))
        self.assertEqual(missing.returncode, 4)
        outdir = self.tmp / "evidence-bad"
        bad = self.logger("--evidence-bundle", str(self.bad), "--evidence-dir", str(outdir))
        self.assertEqual(bad.returncode, 5)
        self.assertIn("not a classic libpcap file", bad.stderr)
        leftover = list(outdir.glob("evidence-*")) if outdir.exists() else []
        self.assertEqual(leftover, [])
        events = self.audit_events()
        self.assertEqual(events[-1]["action"], "evidence")
        self.assertEqual(events[-1]["result"], "failed")

    def test_evidence_bundle_without_alerts_is_valid(self):
        benign = write_pcap(self.tmp / "benign.pcap", [
            (1_700_000_000.0, tcp4("192.0.2.1", "192.0.2.2", 50000, 443, SYN)),
        ])
        outdir = self.tmp / "evidence-benign"
        result = self.logger("--evidence-bundle", str(benign), "--evidence-dir", str(outdir))
        self.assertEqual(result.returncode, 0, result.stderr)
        bundle = Path(result.stdout.strip())
        manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["alerts"]["total"], 0)
        self.assertEqual(manifest["alerts"]["by_rule"], {})
        self.assertEqual((bundle / "alerts.jsonl").read_text(encoding="utf-8"), "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
