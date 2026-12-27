#!/usr/bin/env python3
"""Integration tests for src/web_dashboard.py (Iteration 4).

Runs the real HTTP server on an ephemeral loopback port with a fake
logger (tests/fake_logger.py), so it needs no tcpdump / root / network.
Standard library only (Python 3.8+):  python3 tests/test_web_dashboard.py
"""

from __future__ import annotations

import json
import os
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.client import HTTPConnection
from pathlib import Path
from urllib.parse import quote, urlparse

ROOT = Path(__file__).resolve().parent.parent
DASHBOARD = ROOT / "src" / "web_dashboard.py"
FAKE_LOGGER = ROOT / "tests" / "fake_logger.py"


def http(url, method="GET", path="/", body=None, headers=None, csrf=None, token=None, timeout=20):
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        if isinstance(body, (bytes, bytearray)):
            data = bytes(body)
        elif isinstance(body, str):
            data = body.encode("utf-8")
        else:
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
    if csrf:
        hdrs["X-CSRF-Token"] = csrf
    if token:
        hdrs["X-Auth-Token"] = token
    req = urllib.request.Request(url + path, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, dict(exc.headers), exc.read()
        finally:
            exc.close()


def as_json(raw):
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None


def wait_until(predicate, timeout=10.0, interval=0.08, label="condition"):
    end = time.time() + timeout
    last = None
    while time.time() < end:
        try:
            last = predicate()
            if last:
                return last
        except Exception as exc:  # noqa: BLE001 - surfaced on timeout
            last = exc
        time.sleep(interval)
    raise AssertionError(f"timed out waiting for {label} (last={last!r})")


class DashboardProcess:
    """Starts web_dashboard.py on port 0 and waits for its Ready URL."""

    def __init__(self, capture_dir, extra_args=None, env=None):
        self.capture_dir = Path(capture_dir)
        cmd = [
            sys.executable, "-u", str(DASHBOARD),
            "--port", "0",
            "--capture-dir", str(self.capture_dir),
            "--logger", str(FAKE_LOGGER),
            "--quiet",
        ] + list(extra_args or [])
        run_env = os.environ.copy()
        run_env.pop("TCDUMP_WEB_TOKEN", None)
        if env:
            run_env.update(env)
        # Keep tests from writing to the developer's real state directory
        # unless a test explicitly configures an audit log.
        configured = bool(env and ("TCDUMP_AUDIT_LOG" in env or "TCDUMP_AUDIT_DISABLED" in env))
        if configured and "TCDUMP_AUDIT_DISABLED" not in (env or {}):
            run_env.pop("TCDUMP_AUDIT_DISABLED", None)
        elif not configured and not any(a in ("--audit-log", "--no-audit") for a in (extra_args or [])):
            run_env["TCDUMP_AUDIT_DISABLED"] = "1"
        self.proc = subprocess.Popen(
            cmd, cwd=str(ROOT), env=run_env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="replace",
        )
        self.url = None
        self.lines = []
        self._queue: queue.Queue = queue.Queue()
        self._stderr_lines = []
        reader = threading.Thread(target=self._pump_stdout, daemon=True)
        reader.start()
        err_reader = threading.Thread(target=self._pump_stderr, daemon=True)
        err_reader.start()
        deadline = time.time() + 10.0
        while time.time() < deadline:
            try:
                line = self._queue.get(timeout=0.1)
            except queue.Empty:
                if self.proc.poll() is not None:
                    break
                continue
            if line is None:
                break
            self.lines.append(line)
            match = re.search(r"Ready:\s+(http://\S+)", line)
            if match:
                self.url = match.group(1).rstrip("/")
                break
        if not self.url:
            self.stop()
            raise RuntimeError(
                "dashboard did not start:\n" + "".join(self.lines) + "".join(self._stderr_lines)
            )

    def _pump_stdout(self):
        try:
            for line in self.proc.stdout:
                self._queue.put(line)
        finally:
            self._queue.put(None)

    def _pump_stderr(self):
        try:
            for line in self.proc.stderr:
                self._stderr_lines.append(line)
        except Exception:  # pragma: no cover - defensive
            pass

    def csrf_token(self, token=None):
        status, _headers, raw = http(self.url, path="/", token=token)
        if status != 200:
            raise AssertionError(f"GET / returned {status}")
        match = re.search(r'name="csrf-token" content="([0-9a-f]+)"', raw.decode("utf-8"))
        if not match:
            raise AssertionError("CSRF meta tag not found in index.html")
        return match.group(1)

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        for stream in (self.proc.stdout, self.proc.stderr):
            try:
                if stream is not None:
                    stream.close()
            except OSError:
                pass


class DashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="tcpdump-web-test-")
        cls.capture_dir = Path(cls.tmp) / "captures"
        cls.dash = DashboardProcess(cls.capture_dir)
        cls.url = cls.dash.url
        cls.csrf = cls.dash.csrf_token()

    @classmethod
    def tearDownClass(cls):
        cls.dash.stop()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    # -- helpers ----------------------------------------------------------
    def post(self, path, payload, csrf=True, token=None):
        return http(self.url, method="POST", path=path, body=payload,
                    csrf=self.csrf if csrf else None, token=token)

    def delete(self, path, csrf=True):
        return http(self.url, method="DELETE", path=path, csrf=self.csrf if csrf else None)

    def state(self):
        status, _headers, raw = http(self.url, path="/api/state")
        self.assertEqual(status, 200)
        return as_json(raw)

    def get_session(self, session_id):
        for session in self.state()["sessions"]:
            if session["id"] == session_id:
                return session
        return None

    def cleanup_capture(self, name):
        return self.delete(f"/api/captures/{quote(name)}")

    # -- tests ------------------------------------------------------------
    def test_01_index_assets_headers_and_state(self):
        status, headers, raw = http(self.url, path="/")
        self.assertEqual(status, 200)
        html = raw.decode("utf-8")
        self.assertIn("TCPDump Dashboard", html)
        self.assertNotIn("{{", html)
        self.assertIn("default-src 'self'", headers.get("Content-Security-Policy", ""))
        self.assertIn("frame-ancestors 'none'", headers.get("Content-Security-Policy", ""))
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertIn("no-store", headers.get("Cache-Control", ""))

        status, headers, raw = http(self.url, path="/app.css")
        self.assertEqual(status, 200)
        self.assertIn("text/css", headers.get("Content-Type", ""))
        self.assertIn("--primary", raw.decode("utf-8"))

        status, headers, raw = http(self.url, path="/app.js")
        self.assertEqual(status, 200)
        self.assertIn("javascript", headers.get("Content-Type", ""))
        self.assertIn("'use strict'", raw.decode("utf-8"))
        self.assertNotIn("innerHTML", raw.decode("utf-8"))

        status, headers, raw = http(self.url, path="/favicon.svg")
        self.assertEqual(status, 200)
        self.assertIn("image/svg+xml", headers.get("Content-Type", ""))

        status, _headers, _raw = http(self.url, path="/favicon.ico")
        self.assertEqual(status, 204)

        status, _headers, raw = http(self.url, path="/definitely-not-here")
        self.assertEqual(status, 404)
        status, _headers, raw = http(self.url, path="/api/definitely-not-here")
        self.assertEqual(status, 404)
        self.assertIn("error", as_json(raw))

        state = self.state()
        self.assertIn("version", state)
        self.assertIsInstance(state["sessions"], list)
        self.assertIsInstance(state["captures"], list)
        self.assertEqual(Path(state["capture_dir"]), self.capture_dir.resolve())
        for preset in ("ssh", "http", "https", "http-https", "web", "dns"):
            self.assertIn(preset, state["presets"])
        self.assertEqual(state["defaults"]["interface"], "any")
        self.assertEqual(state["defaults"]["output"], "capture.pcap")
        self.assertFalse(state["auth_required"])

    def test_02_host_header_allowlist(self):
        parsed = urlparse(self.url)
        conn = HTTPConnection(parsed.hostname, parsed.port, timeout=5)
        try:
            conn.request("GET", "/api/state", headers={"Host": "evil.example"})
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 403)
        finally:
            conn.close()

        conn = HTTPConnection(parsed.hostname, parsed.port, timeout=5)
        try:
            conn.request("GET", "/api/state", headers={"Host": f"localhost:{parsed.port}"})
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 200)
        finally:
            conn.close()

    def test_03_csrf_required_for_mutations(self):
        payload = {"output": "csrf-test.pcap"}
        status, headers, raw = self.post("/api/captures/start", payload, csrf=False)
        self.assertEqual(status, 403)
        self.assertIn("CSRF", as_json(raw)["error"])
        # Rejected requests close the connection so the unread body is discarded.
        self.assertEqual(headers.get("Connection"), "close")

        status, _h, _raw = http(
            self.url, method="POST", path="/api/captures/start", body=payload,
            headers={"Content-Type": "application/json", "X-CSRF-Token": "wrong-token"},
        )
        self.assertEqual(status, 403)

        status, _h, _raw = self.delete("/api/captures/whatever.pcap", csrf=False)
        self.assertEqual(status, 403)
        status, _h, _raw = self.delete("/api/sessions/deadbeef", csrf=False)
        self.assertEqual(status, 403)

        status, _h, raw = self.delete("/api/sessions/deadbeef")
        self.assertEqual(status, 404)
        self.assertIn("not found", as_json(raw)["error"])

    def test_04_input_validation(self):
        bad_payloads = [
            ({"preset": "evil"}, "preset"),
            ({"output": "../evil.pcap"}, "plain file name"),
            ({"output": "sub/evil.pcap"}, "plain file name"),
            ({"output": ".hidden.pcap"}, "output file"),
            ({"output": ""}, "required"),
            ({"interface": "eth0; rm -rf /"}, "interface"),
            ({"interface": "-i"}, "interface"),
            ({"count": -1}, "count"),
            ({"count": "abc"}, "count"),
            ({"count": True}, "count"),
            ({"rotate_time": 999999}, "rotate_time"),
            ({"rotate_size": "1.5"}, "rotate_size"),
            ({"stats_interval": "x"}, "stats_interval"),
            ({"filter": "a" * 301}, "filter"),
            ({"filter": "host 1.2.3.4\nrm -rf /"}, "control"),
            ({"filter": "-Z root -r /etc/hosts"}, "tcpdump options"),
            ({"filter": "port 80 -z sh"}, "tcpdump options"),
            ({"ssl_keys": "/tmp/k\nrm"}, "control"),
            ({"overwrite": "yes"}, "overwrite"),
            ({"filter": 123}, "string"),
        ]
        for payload, needle in bad_payloads:
            with self.subTest(payload=payload):
                status, _h, raw = self.post("/api/captures/start", payload)
                self.assertEqual(status, 400, raw)
                error = as_json(raw)["error"].lower()
                self.assertIn(needle.lower(), error)

        status, _h, raw = http(
            self.url, method="POST", path="/api/captures/start", body="{not json",
            headers={"Content-Type": "application/json"}, csrf=self.csrf,
        )
        self.assertEqual(status, 400)
        self.assertIn("JSON", as_json(raw)["error"])

        status, _h, _raw = self.post("/api/captures/start", [1, 2, 3])
        self.assertEqual(status, 400)

        # Body larger than the 64 KiB limit is rejected before parsing.
        big = json.dumps({"filter": "x" * 70000})
        status, _h, raw = http(self.url, method="POST", path="/api/captures/preview", body=big,
                               headers={"Content-Type": "application/json"}, csrf=self.csrf)
        self.assertEqual(status, 413)

        # Nothing in the capture directory was created by rejected requests.
        self.assertFalse((self.capture_dir / "evil.pcap").exists())

    def test_05_interfaces_preview_and_no_shell(self):
        status, _h, raw = http(self.url, path="/api/interfaces")
        self.assertEqual(status, 200)
        interfaces = as_json(raw)["interfaces"]
        self.assertIn("any", interfaces)
        self.assertIn("eth0", interfaces)
        self.assertIn("lo", interfaces)

        payload = {
            "interface": "eth0", "preset": "dns", "filter": "host 8.8.8.8",
            "output": "preview-test.pcap", "count": 5, "rotate_time": 60,
            "rotate_size": 1, "stats_interval": 2,
        }
        status, _h, raw = self.post("/api/captures/preview", payload)
        self.assertEqual(status, 200, raw)
        data = as_json(raw)
        self.assertTrue(data["ok"])
        self.assertIn("[dry-run] Would execute:", data["output"])
        self.assertIn("-i eth0", data["output"])
        self.assertIn("--preset dns", data["output"])
        self.assertIn("host 8.8.8.8", data["output"])
        self.assertIn("--summary", data["argv"])
        self.assertIn(str(self.capture_dir.resolve() / "preview-test.pcap"), data["argv"])
        self.assertFalse((self.capture_dir / "preview-test.pcap").exists())

        # Output gets a .pcap suffix automatically when omitted.
        for requested, expected in (("auto-name", "auto-name.pcap"), ("notes.txt", "notes.txt.pcap")):
            status, _h, raw = self.post("/api/captures/preview", {"output": requested})
            self.assertEqual(status, 200)
            argv = as_json(raw)["argv"]
            self.assertEqual(argv[argv.index("-o") + 1],
                             str(self.capture_dir.resolve() / expected))

        # Shell metacharacters stay data: they are never executed by the dashboard.
        sentinel = Path(self.tmp) / "pwned-sentinel"
        status, _h, raw = self.post(
            "/api/captures/preview",
            {"filter": f"host 1.1.1.1; touch '{sentinel}'; echo '"},
        )
        self.assertEqual(status, 200, raw)
        self.assertIn("touch", as_json(raw)["output"])
        self.assertFalse(sentinel.exists(), "filter was interpreted by a shell")

    def test_06_live_capture_start_stats_stop_remove(self):
        output = "web-live.pcap"
        payload = {
            "interface": "eth0", "preset": "ssh", "filter": "host 10.0.2.15",
            "output": output, "count": 0, "rotate_time": 60, "rotate_size": 1,
            "stats_interval": 1, "overwrite": True,
        }
        status, _h, raw = self.post("/api/captures/start", payload)
        self.assertEqual(status, 201, raw)
        session = as_json(raw)["session"]
        sid = session["id"]
        self.assertEqual(session["status"], "running")
        self.assertEqual(session["output"], output)
        self.assertIsInstance(session["pid"], int)
        self.assertIn("src/logger.sh", session["command"])
        self.assertIn("--summary", session["argv"])

        ready = wait_until(lambda: (lambda s: s if s and "[fake] capture started" in "\n".join(s["log"])
                                    and "[stats]" in "\n".join(s["log"]) else None)(self.get_session(sid)),
                           label="capture started + stats lines")
        self.assertEqual(ready["status"], "running")
        self.assertFalse(ready["stop_requested"])

        capture = self.capture_dir / output
        self.assertTrue(capture.is_file())
        captures = {c["name"]: c for c in self.state()["captures"]}
        self.assertIn(output, captures)
        self.assertEqual(captures[output]["size"], capture.stat().st_size)
        self.assertGreater(captures[output]["size"], 0)
        self.assertTrue(captures[output]["in_use"])

        # A second capture cannot write to the same output while one is running.
        status, _h, raw = self.post("/api/captures/start", payload)
        self.assertEqual(status, 409)
        self.assertIn("already", as_json(raw)["error"].lower())

        # Capture files being written cannot be deleted.
        status, _h, raw = self.delete(f"/api/captures/{output}")
        self.assertEqual(status, 409)

        status, _h, raw = self.post(f"/api/sessions/{sid}/stop", {})
        self.assertEqual(status, 200, raw)
        stopped = wait_until(
            lambda: (lambda s: s if s and s["status"] == "stopped" and s["ended_at"] else None)(self.get_session(sid)),
            timeout=12, label="capture stopped",
        )
        self.assertTrue(stopped["stop_requested"])
        self.assertIsNotNone(stopped["exit_code"])
        if os.name == "posix":
            joined = "\n".join(stopped["log"])
            self.assertIn("[fake] capture ending", joined)
            self.assertIn("TCPDump Capture Summary", joined)
        # Stopping an already stopped session is idempotent.
        status, _h, raw = self.post(f"/api/sessions/{sid}/stop", {})
        self.assertEqual(status, 200)
        self.assertEqual(as_json(raw)["session"]["status"], "stopped")
        # Unknown session / cannot remove a running session.
        status, _h, _raw = self.post("/api/sessions/nope/stop", {})
        self.assertEqual(status, 404)

        status, _h, raw = self.delete(f"/api/sessions/{sid}")
        self.assertEqual(status, 200, raw)
        self.assertIsNone(self.get_session(sid))
        status, _h, _raw = self.delete(f"/api/sessions/{sid}")
        self.assertEqual(status, 404)

        captures = {c["name"]: c for c in self.state()["captures"]}
        self.assertFalse(captures[output]["in_use"])
        status, _h, _raw = self.delete(f"/api/captures/{output}")
        self.assertEqual(status, 200)
        self.assertFalse(capture.exists())

    def test_07_natural_exit_overwrite_and_rotated_conflict(self):
        output = "web-natural.pcap"
        payload = {"interface": "any", "output": output, "count": 1,
                   "stats_interval": 1, "overwrite": True}
        status, _h, raw = self.post("/api/captures/start", payload)
        self.assertEqual(status, 201, raw)
        sid = as_json(raw)["session"]["id"]
        done = wait_until(
            lambda: (lambda s: s if s and s["status"] != "running" else None)(self.get_session(sid)),
            timeout=12, label="natural capture exit",
        )
        self.assertEqual(done["status"], "exited")
        self.assertEqual(done["exit_code"], 0)
        joined = "\n".join(done["log"])
        self.assertIn("[stats]", joined)
        self.assertIn("TCPDump Capture Summary", joined)
        self.assertIn(f"Output:    {self.capture_dir / output}", joined)

        # Without overwrite the existing file is protected.
        payload["overwrite"] = False
        status, _h, raw = self.post("/api/captures/start", payload)
        self.assertEqual(status, 409)
        self.assertIn("already exists", as_json(raw)["error"])

        # A rotated chunk also counts as an existing capture.
        (self.capture_dir / "web-rot.pcap7").write_bytes(b"rotated")
        status, _h, raw = self.post("/api/captures/start", {"output": "web-rot.pcap"})
        self.assertEqual(status, 409)
        (self.capture_dir / "web-rot.pcap7").unlink()

        # Overwrite explicitly succeeds and can run again after exit.
        payload["overwrite"] = True
        status, _h, raw = self.post("/api/captures/start", payload)
        self.assertEqual(status, 201, raw)
        sid2 = as_json(raw)["session"]["id"]
        wait_until(
            lambda: (lambda s: s if s and s["status"] == "exited" else None)(self.get_session(sid2)),
            timeout=12, label="second natural capture exit",
        )

        for session_id in (sid, sid2):
            self.assertEqual(self.delete(f"/api/sessions/{session_id}")[0], 200)
        self.assertEqual(self.cleanup_capture(output)[0], 200)

    def test_08_summary_download_and_delete(self):
        name = "web-report.pcap"
        data = b"\xd4\xc3\xb2\xa1hello-summary"
        (self.capture_dir / name).write_bytes(data)

        status, _h, raw = http(self.url, path=f"/api/captures/{name}/summary?format=text")
        self.assertEqual(status, 200, raw)
        payload = as_json(raw)
        self.assertEqual(payload["format"], "text")
        self.assertIn("TCPDump Capture Summary", payload["text"])
        self.assertIn(name, payload["text"])
        self.assertNotIn("data", payload)

        status, _h, raw = http(self.url, path=f"/api/captures/{name}/summary?format=json")
        self.assertEqual(status, 200, raw)
        payload = as_json(raw)
        self.assertEqual(payload["format"], "json")
        self.assertEqual(payload["data"]["size_bytes"], len(data))
        self.assertTrue(payload["data"]["output"].endswith(name))
        self.assertIsNone(payload["data"]["duration_seconds"])

        status, _h, raw = http(self.url, path=f"/api/captures/{name}/summary?format=xml")
        self.assertEqual(status, 400)

        status, _h, _raw = http(self.url, path="/api/captures/missing.pcap/summary?format=text")
        self.assertEqual(status, 404)
        status, _h, _raw = http(self.url, path="/api/captures/not-a-pcap.txt/summary")
        self.assertEqual(status, 400)
        status, _h, _raw = http(self.url, path="/api/captures/..%2Fsecret.pcap/summary")
        self.assertIn(status, (400, 404))

        status, headers, body = http(self.url, path=f"/api/captures/{name}/download")
        self.assertEqual(status, 200)
        self.assertEqual(body, data)
        self.assertIn("application/vnd.tcpdump.pcap", headers.get("Content-Type", ""))
        self.assertIn(f'filename="{name}"', headers.get("Content-Disposition", ""))
        status, _h, _raw = http(self.url, path="/api/captures/missing.pcap/download")
        self.assertEqual(status, 404)
        status, _h, _raw = http(self.url, path="/api/captures/..%2Fsecret.pcap/download")
        self.assertIn(status, (400, 404))

        status, _h, raw = self.delete(f"/api/captures/{name}")
        self.assertEqual(status, 200, raw)
        self.assertFalse((self.capture_dir / name).exists())
        status, _h, _raw = self.delete(f"/api/captures/{name}")
        self.assertEqual(status, 404)

    def test_09_token_protected_server(self):
        tmp = tempfile.mkdtemp(prefix="tcpdump-web-auth-")
        capture_dir = Path(tmp) / "captures"
        token = "s3cret-token"
        dash = DashboardProcess(capture_dir, extra_args=["--token", token])
        try:
            url = dash.url
            status, _h, raw = http(url, path="/")
            self.assertEqual(status, 200)
            self.assertIn("TCPDump Dashboard", raw.decode("utf-8"))
            status, _h, _raw = http(url, path=f"/?token={token}")
            self.assertEqual(status, 200)

            status, _h, raw = http(url, path="/api/state")
            self.assertEqual(status, 401)
            self.assertIn("token", as_json(raw)["error"].lower())
            status, _h, _raw = http(url, path="/api/state", token="wrong-token")
            self.assertEqual(status, 401)
            status, _h, raw = http(url, path="/api/state", token=token)
            self.assertEqual(status, 200)
            self.assertTrue(as_json(raw)["auth_required"])
            status, _h, _raw = http(url, path="/api/interfaces", token=token)
            self.assertEqual(status, 200)
            status, _h, _raw = http(url, path="/api/captures/x.pcap/download", token=token)
            self.assertEqual(status, 404)
            status, _h, _raw = http(url, path="/api/captures/x.pcap/download")
            self.assertEqual(status, 401)

            csrf = dash.csrf_token()
            payload = {"interface": "eth0", "output": "auth-preview.pcap"}
            status, _h, _raw = http(url, method="POST", path="/api/captures/preview",
                                    body=payload, token=token, csrf=None)
            self.assertEqual(status, 403)
            status, _h, raw = http(url, method="POST", path="/api/captures/preview",
                                   body=payload, token=token, csrf=csrf)
            self.assertEqual(status, 200, raw)
            status, _h, raw = http(url, method="POST", path="/api/captures/preview",
                                   body=payload, csrf=csrf, token="wrong-token")
            self.assertEqual(status, 401)
        finally:
            dash.stop()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_10_startup_guards(self):
        tmp = tempfile.mkdtemp(prefix="tcpdump-web-guard-")
        env = os.environ.copy()
        env.pop("TCDUMP_WEB_TOKEN", None)
        base = [sys.executable, str(DASHBOARD), "--capture-dir", str(Path(tmp) / "captures"),
                "--logger", str(FAKE_LOGGER), "--port", "0"]
        try:
            # Binding to a non-loopback address without --token must fail fast.
            result = subprocess.run(base + ["--host", "0.0.0.0"], env=env, cwd=str(ROOT),
                                    capture_output=True, text=True, timeout=15)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("--token", result.stderr)

            # Tokens shorter than 4 characters are rejected.
            result = subprocess.run(base + ["--token", "abc"], env=env, cwd=str(ROOT),
                                    capture_output=True, text=True, timeout=15)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("at least 4", result.stderr)

            # A missing logger is reported cleanly.
            missing = [sys.executable, str(DASHBOARD), "--capture-dir", str(Path(tmp) / "c2"),
                       "--logger", str(Path(tmp) / "nope.sh"), "--port", "0"]
            result = subprocess.run(missing, env=env, cwd=str(ROOT),
                                    capture_output=True, text=True, timeout=15)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("logger not found", result.stderr)

            # Invalid port range.
            result = subprocess.run(base + ["--port", "70000"], env=env, cwd=str(ROOT),
                                    capture_output=True, text=True, timeout=15)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("--port", result.stderr)

            # Invalid --allowed-host values are rejected before the server starts.
            result = subprocess.run(base + ["--allowed-host", "bad host/evil"], env=env,
                                    cwd=str(ROOT), capture_output=True, text=True, timeout=15)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("--allowed-host", result.stderr)

            # --help works and documents the important flags.
            result = subprocess.run([sys.executable, str(DASHBOARD), "--help"], env=env,
                                    cwd=str(ROOT), capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0)
            for flag in ("--host", "--port", "--capture-dir", "--token", "--logger",
                         "--allowed-host", "--audit-log", "--no-audit"):
                self.assertIn(flag, result.stdout)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_11_allowed_hosts_for_forwarded_domains(self):
        # Codespaces (and similar port forwarders) reach the loopback-bound dashboard
        # through a forwarded domain, so the Host header is not a loopback name.
        tmp = tempfile.mkdtemp(prefix="tcpdump-web-hosts-")
        capture_dir = Path(tmp) / "captures"
        forwarded = "demo-codespace-8080.app.github.dev"
        dash = DashboardProcess(capture_dir, extra_args=["--allowed-host", forwarded])
        try:
            parsed = urlparse(dash.url)

            def get_with_host(host, path="/api/state"):
                conn = HTTPConnection(parsed.hostname, parsed.port, timeout=5)
                try:
                    conn.request("GET", path, headers={"Host": host})
                    resp = conn.getresponse()
                    return resp.status, resp.read()
                finally:
                    conn.close()

            status, raw = get_with_host(forwarded)
            self.assertEqual(status, 200, raw)
            self.assertIn("sessions", as_json(raw))
            status, raw = get_with_host(f"{forwarded}:443", "/")
            self.assertEqual(status, 200)
            self.assertIn("TCPDump Dashboard", raw.decode("utf-8"))
            for bad_host in ("other-codespace-8080.app.github.dev", "evil.example"):
                status, _raw = get_with_host(bad_host)
                self.assertEqual(status, 403, bad_host)
        finally:
            dash.stop()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_12_audit_log(self):
        tmp = tempfile.mkdtemp(prefix="tcpdump-web-audit-")
        capture_dir = Path(tmp) / "captures"
        audit = Path(tmp) / "state" / "audit.jsonl"
        token = "audit-secret-token-987654"
        dash = DashboardProcess(
            capture_dir,
            extra_args=["--token", token],
            env={"TCDUMP_AUDIT_LOG": str(audit)},
        )
        try:
            url = dash.url
            csrf = dash.csrf_token(token=token)

            def read_events():
                if not audit.is_file():
                    return []
                return [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines() if line.strip()]

            def sessions():
                status, _h, raw = http(url, path="/api/state", token=token)
                self.assertEqual(status, 200, raw)
                return as_json(raw)["sessions"]

            # GET /api/audit follows the same auth + Host guards as other API routes.
            status, _h, _raw = http(url, path="/api/audit")
            self.assertEqual(status, 401)
            status, _h, raw = http(url, path="/api/audit", token=token)
            self.assertEqual(status, 200, raw)
            data = as_json(raw)
            self.assertTrue(data["enabled"])
            self.assertEqual(data["path"], str(audit))
            self.assertEqual(data["events"], [])
            for bad in ("0", "501", "abc", "-1"):
                status, _h, _raw = http(url, path=f"/api/audit?limit={bad}", token=token)
                self.assertEqual(status, 400, bad)

            # preview -> audited
            payload = {"interface": "eth0", "preset": "dns", "output": "audit.pcap",
                       "filter": "host 1.2.3.4"}
            status, _h, raw = http(url, method="POST", path="/api/captures/preview",
                                   body=payload, csrf=csrf, token=token)
            self.assertEqual(status, 200, raw)
            events = read_events()
            self.assertEqual(events[-1]["action"], "preview")
            self.assertEqual(events[-1]["result"], "ok")
            self.assertEqual(events[-1]["tool"], "web")
            self.assertEqual(events[-1]["output"], "audit.pcap")
            self.assertEqual(events[-1]["interface"], "eth0")
            self.assertEqual(events[-1]["preset"], "dns")
            self.assertEqual(events[-1]["filter"], "host 1.2.3.4")
            self.assertIn("argv", events[-1])
            self.assertEqual(events[-1]["version"], (ROOT / "VERSION").read_text(encoding="utf-8").strip())
            self.assertIn("ts", events[-1])

            # start (natural exit) -> start + end events
            status, _h, raw = http(url, method="POST", path="/api/captures/start",
                                   body={**payload, "count": 3}, csrf=csrf, token=token)
            self.assertEqual(status, 201, raw)
            sid = as_json(raw)["session"]["id"]
            wait_until(lambda: next((s for s in sessions() if s["id"] == sid and s["status"] != "running"), None),
                       10.0, label="audit capture natural exit")
            events = read_events()
            starts = [e for e in events if e["action"] == "start"]
            self.assertEqual(starts[-1]["result"], "ok")
            self.assertEqual(starts[-1]["session"], sid)
            self.assertEqual(starts[-1]["output"], "audit.pcap")
            self.assertIsInstance(starts[-1]["pid"], int)
            ends = [e for e in events if e["action"] == "end" and e["session"] == sid]
            self.assertEqual(len(ends), 1)
            self.assertEqual(ends[0]["exit_code"], 0)
            self.assertEqual(ends[0]["status"], "exited")

            # start (long-running) + stop -> stop + end events
            status, _h, raw = http(url, method="POST", path="/api/captures/start",
                                   body={"output": "audit-long.pcap", "overwrite": True},
                                   csrf=csrf, token=token)
            self.assertEqual(status, 201, raw)
            sid2 = as_json(raw)["session"]["id"]
            wait_until(lambda: any(s["id"] == sid2 and s["status"] == "running" for s in sessions()),
                       10.0, label="second capture running")
            status, _h, raw = http(url, method="POST", path=f"/api/sessions/{sid2}/stop",
                                   body={}, csrf=csrf, token=token)
            self.assertEqual(status, 200, raw)
            wait_until(lambda: next((s for s in sessions() if s["id"] == sid2 and s["status"] == "stopped"), None),
                       10.0, label="second capture stopped")
            events = read_events()
            self.assertEqual([e for e in events if e["action"] == "stop"][-1]["session"], sid2)
            ends = [e for e in events if e["action"] == "end" and e["session"] == sid2]
            self.assertEqual(len(ends), 1)
            self.assertEqual(ends[0]["status"], "stopped")

            # summary + delete -> audited
            status, _h, raw = http(url, path="/api/captures/audit.pcap/summary?format=json", token=token)
            self.assertEqual(status, 200, raw)
            status, _h, raw = http(url, method="DELETE", path="/api/captures/audit.pcap",
                                   csrf=csrf, token=token)
            self.assertEqual(status, 200, raw)
            events = read_events()
            self.assertEqual([e for e in events if e["action"] == "summary"][-1]["result"], "ok")
            self.assertEqual([e for e in events if e["action"] == "summary"][-1]["name"], "audit.pcap")
            self.assertEqual([e for e in events if e["action"] == "delete"][-1]["name"], "audit.pcap")

            # Every line is a JSON object and no token / CSRF secret leaks.
            raw_text = audit.read_text(encoding="utf-8")
            for line in raw_text.splitlines():
                self.assertIsInstance(json.loads(line), dict)
            self.assertNotIn(token, raw_text)
            self.assertNotIn(csrf, raw_text)
            if os.name == "posix":
                self.assertEqual(audit.stat().st_mode & 0o777, 0o600)
                self.assertEqual(audit.parent.stat().st_mode & 0o777, 0o700)

            # GET /api/audit?limit=N returns the tail of the JSONL file.
            all_events = read_events()
            status, _h, raw = http(url, path="/api/audit?limit=2", token=token)
            self.assertEqual(status, 200, raw)
            tail = as_json(raw)["events"]
            self.assertEqual(tail, all_events[-2:])
        finally:
            dash.stop()

        # --no-audit disables the web audit log completely.
        try:
            dash2 = DashboardProcess(
                capture_dir,
                extra_args=["--no-audit"],
                env={"TCDUMP_AUDIT_LOG": str(audit)},
            )
            try:
                before = audit.read_text(encoding="utf-8")
                status, _h, raw = http(dash2.url, path="/api/audit")
                self.assertEqual(status, 200, raw)
                data = as_json(raw)
                self.assertFalse(data["enabled"])
                self.assertIsNone(data["path"])
                self.assertEqual(data["events"], [])
                csrf2 = dash2.csrf_token()
                status, _h, raw = http(dash2.url, method="POST", path="/api/captures/preview",
                                       body={"output": "no-audit.pcap"}, csrf=csrf2)
                self.assertEqual(status, 200, raw)
                self.assertEqual(audit.read_text(encoding="utf-8"), before)
            finally:
                dash2.stop()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
