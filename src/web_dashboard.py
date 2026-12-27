#!/usr/bin/env python3
"""TCPDump_Project - local web dashboard (Iteration 4).

A small, dependency-free (Python 3.8+ standard library) web front-end that
manages captures through the same backend as the CLI and the TUI:
``src/logger.sh``.

Features
--------
* Start captures (interface, preset, filter, output, count, rotation, live
  stats, optional TLS key log) with a live log viewer.
* Stop running captures gracefully (SIGINT to the logger process group, so
  ``logger.sh`` can flush its summary report) and remove old sessions.
* List capture files in the capture directory, download them, delete them,
  and generate text / JSON summaries with ``logger.sh --report-from``.
* Dry-run command preview (``logger.sh --dry-run``).
* Interface discovery via ``logger.sh -D``.

Security posture
----------------
* Binds to loopback (127.0.0.1) by default; binding to a non-loopback address
  requires ``--token`` (or ``TCDUMP_WEB_TOKEN``), checked as ``X-Auth-Token``.
* ``Host`` header allowlist (DNS-rebinding protection) for loopback binds.
* State-changing requests require the per-process ``X-CSRF-Token`` header.
* ``logger.sh`` is executed as an argv array (never through a shell); output
  names, interface names, presets and numbers are validated server-side and
  capture files are confined to the capture directory.
* A strict Content-Security-Policy is sent with the dashboard page.

Usage
-----
    python3 src/web_dashboard.py [--host 127.0.0.1] [--port 8080]
                                 [--capture-dir captures] [--token TOKEN]
or
    ./src/logger.sh --web [--port 8080]
"""

from __future__ import annotations

import argparse
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import traceback
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

ROOT = Path(__file__).resolve().parent.parent
WEB_DIR = Path(__file__).resolve().parent / "web"
DEFAULT_LOGGER = Path(__file__).resolve().with_name("logger.sh")


def _read_version() -> str:
    try:
        value = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        if value:
            return value
    except OSError:
        pass
    return "1.2.1"


def _default_state_root() -> Path:
    state = os.environ.get("TCDUMP_STATE_DIR")
    if state:
        return Path(state)
    xdg = os.environ.get("XDG_STATE_HOME")
    if xdg:
        return Path(xdg) / "tcpdump-toolkit"
    return Path.home() / ".local" / "state" / "tcpdump-toolkit"


def _default_audit_log() -> str | None:
    env = os.environ.get("TCDUMP_AUDIT_LOG")
    if env:
        return env
    if os.environ.get("TCDUMP_AUDIT_DISABLED") == "1":
        return None
    return str(_default_state_root() / "audit.jsonl")


VERSION = _read_version()
DEFAULT_CAPTURE_DIR = (
    Path(os.environ["TCDUMP_CAPTURE_DIR"]).expanduser()
    if os.environ.get("TCDUMP_CAPTURE_DIR")
    else ROOT / "captures"
)

PRESETS = ("", "ssh", "http", "https", "http-https", "web", "dns")
DEFAULTS = {
    "interface": "any",
    "preset": "",
    "filter": "",
    "output": "capture.pcap",
    "count": 0,
    "rotate_time": 600,
    "rotate_size": 2,
    "stats_interval": 0,
    "ssl_keys": "",
    "overwrite": False,
}
LIMITS = {
    "count": 10_000_000,
    "rotate_time": 86_400,
    "rotate_size": 1_000_000,
    "stats_interval": 3_600,
    "filter": 300,
    "ssl_keys": 240,
    "log_lines": 400,
    "body_bytes": 65_536,
}

RE_IFACE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,31}$")
RE_OUTPUT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\.pcap$")
RE_CAPTURE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\.(?:pcap|cap)(?:[0-9]+)?$")
RE_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
RE_ALLOWED_HOST = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; connect-src 'self'; font-src 'self'; "
    "base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
)


class ApiError(Exception):
    """An error that maps directly to an HTTP JSON response."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _validate_text_field(name: str, value: object, max_len: int) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ApiError(400, f"{name} must be a string")
    value = value.strip()
    if RE_CONTROL.search(value):
        raise ApiError(400, f"{name} must not contain control characters")
    if len(value) > max_len:
        raise ApiError(400, f"{name} must be at most {max_len} characters")
    return value


def _validate_int_field(name: str, value: object, default: int) -> int:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        raise ApiError(400, f"{name} must be an integer")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str) and value.strip().isdigit():
        number = int(value.strip())
    else:
        raise ApiError(400, f"{name} must be a non-negative integer")
    if number < 0 or number > LIMITS[name]:
        raise ApiError(400, f"{name} must be between 0 and {LIMITS[name]}")
    return number


def _clean_output_name(value: object) -> str:
    if not isinstance(value, str):
        raise ApiError(400, "output must be a string")
    name = value.strip()
    if not name:
        raise ApiError(400, "output file name is required")
    if "/" in name or "\\" in name or ".." in name:
        raise ApiError(400, "output file must be a plain file name (no folders or '..')")
    if not name.lower().endswith(".pcap"):
        name += ".pcap"
    if not RE_OUTPUT.match(name):
        raise ApiError(
            400,
            "output file must start with a letter or digit and contain only "
            "letters, digits, '.', '_' or '-' (max 64 characters + .pcap)",
        )
    return name


def _display_command(argv: list[str]) -> str:
    """Quote argv for display only. Never executed through a shell."""
    out = []
    for part in argv:
        if part and re.match(r"^[A-Za-z0-9_./:=@%+-]+$", part):
            out.append(part)
        else:
            out.append("'" + part.replace("'", "'\\''") + "'")
    return " ".join(out)


# ---------------------------------------------------------------------------
# Dashboard state / capture manager
# ---------------------------------------------------------------------------
class Dashboard:
    def __init__(self, capture_dir: Path, logger_path: Path, audit_log: str | None = None) -> None:
        self.capture_dir = capture_dir.resolve()
        self.capture_dir.mkdir(parents=True, exist_ok=True)
        self.logger_path = logger_path.resolve()
        self.logger_cmd = self._build_logger_cmd()
        self.lock = threading.RLock()
        self.sessions: dict[str, dict] = {}
        self._counter = 0
        self.audit_lock = threading.Lock()
        self.audit_log = Path(audit_log).expanduser() if audit_log else None

    # -- audit log (JSONL, best effort) ------------------------------------
    def audit(self, action: str, result: str = "ok", **fields: object) -> None:
        if self.audit_log is None:
            return
        event: dict = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "tool": "web",
            "version": VERSION,
            "action": action,
            "result": result,
            "user": os.environ.get("USER") or os.environ.get("USERNAME") or "",
        }
        event.update(fields)
        line = json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n"
        try:
            with self.audit_lock:
                parent = self.audit_log.parent
                missing = []
                probe = parent
                while not probe.exists() and probe != probe.parent:
                    missing.append(probe)
                    probe = probe.parent
                parent.mkdir(parents=True, exist_ok=True)
                # Tighten only directories created here; existing parents keep
                # the permissions the user chose for them.
                for created in reversed(missing):
                    try:
                        os.chmod(created, 0o700)
                    except OSError:
                        pass
                fd = os.open(str(self.audit_log), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                try:
                    os.write(fd, line.encode("utf-8"))
                finally:
                    os.close(fd)
        except OSError:
            pass  # auditing must never break the dashboard

    def audit_events(self, limit: int = 100) -> list[dict]:
        if self.audit_log is None or not self.audit_log.is_file():
            return []
        try:
            lines = self.audit_log.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []
        events: list[dict] = []
        for line in lines[-limit:]:
            try:
                parsed = json.loads(line)
            except ValueError:
                continue
            if isinstance(parsed, dict):
                events.append(parsed)
        return events

    # -- logger invocation -------------------------------------------------
    def _build_logger_cmd(self) -> list[str]:
        path = self.logger_path
        if not path.is_file():
            raise FileNotFoundError(f"logger not found: {path}")
        if path.suffix == ".py":
            return [sys.executable, "-u", str(path)]
        if os.name == "nt":
            # Windows cannot exec a shebang script directly; use Git Bash.
            bash = shutil.which("bash")
            if not bash:
                raise FileNotFoundError(
                    f"bash is required to run {path.name} on Windows (start the dashboard from Git Bash)"
                )
            return [bash, str(path)]
        if os.access(path, os.X_OK):
            return [str(path)]
        return ["bash", str(path)]

    def _run_logger(self, args: list[str], timeout: float = 30.0) -> subprocess.CompletedProcess:
        try:
            return subprocess.run(
                self.logger_cmd + args,
                cwd=str(ROOT),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ApiError(504, f"logger.sh timed out after {timeout:.0f}s") from exc

    # -- validation / argv building ---------------------------------------
    def build_capture(self, payload: object) -> tuple[list[str], dict]:
        if not isinstance(payload, dict):
            raise ApiError(400, "request body must be a JSON object")

        iface = _validate_text_field("interface", payload.get("interface"), 32)
        if not iface:
            iface = "any"
        if not RE_IFACE.match(iface):
            raise ApiError(
                400,
                "interface must start with a letter or digit and contain only "
                "letters, digits, '.', '_', ':', '@' or '-'",
            )

        preset = _validate_text_field("preset", payload.get("preset"), 16).lower()
        if preset not in PRESETS:
            allowed = ", ".join(p for p in PRESETS if p)
            raise ApiError(400, f"unknown preset '{preset}' (available: {allowed})")

        filter_expr = _validate_text_field("filter", payload.get("filter"), LIMITS["filter"])
        if any(word.startswith("-") for word in filter_expr.split()):
            raise ApiError(400, "filter must not contain tcpdump options (tokens starting with '-')")
        output = _clean_output_name(payload.get("output", DEFAULTS["output"]))
        output_path = (self.capture_dir / output).resolve()
        if output_path.parent != self.capture_dir:
            raise ApiError(400, "output file must stay inside the capture directory")

        count = _validate_int_field("count", payload.get("count"), DEFAULTS["count"])
        rotate_time = _validate_int_field("rotate_time", payload.get("rotate_time"), DEFAULTS["rotate_time"])
        rotate_size = _validate_int_field("rotate_size", payload.get("rotate_size"), DEFAULTS["rotate_size"])
        stats_interval = _validate_int_field(
            "stats_interval", payload.get("stats_interval"), DEFAULTS["stats_interval"]
        )
        ssl_keys = _validate_text_field("ssl_keys", payload.get("ssl_keys"), LIMITS["ssl_keys"])
        overwrite = payload.get("overwrite", False)
        if not isinstance(overwrite, bool):
            raise ApiError(400, "overwrite must be a boolean")

        args: list[str] = [
            "-i", iface,
            "-o", str(output_path),
            "-t", str(rotate_time),
            "-s", str(rotate_size),
            "-c", str(count),
            "--stats-interval", str(stats_interval),
            "--summary",
        ]
        if preset:
            args += ["--preset", preset]
        if filter_expr:
            args += ["-f", filter_expr]
        if ssl_keys:
            args += ["-k", ssl_keys]

        meta = {
            "interface": iface,
            "preset": preset,
            "filter": filter_expr,
            "output": output,
            "count": count,
            "rotate_time": rotate_time,
            "rotate_size": rotate_size,
            "stats_interval": stats_interval,
            "ssl_keys": ssl_keys,
            "overwrite": overwrite,
            "display": _display_command(["src/logger.sh"] + args),
        }
        return args, meta

    # -- session snapshots -------------------------------------------------
    def _snapshot_locked(self, session: dict) -> dict:
        return {
            "id": session["id"],
            "output": session["output"],
            "argv": list(session["argv"]),
            "command": session["command"],
            "interface": session["interface"],
            "preset": session["preset"],
            "filter": session["filter"],
            "count": session["count"],
            "stats_interval": session["stats_interval"],
            "status": session["status"],
            "exit_code": session["exit_code"],
            "pid": session["pid"],
            "started_at": session["started_at"],
            "ended_at": session["ended_at"],
            "stop_requested": session["stop_requested"],
            "log_count": session["log_count"],
            "log": list(session["log"]),
        }

    def session_snapshot(self, session_id: str) -> dict | None:
        with self.lock:
            session = self.sessions.get(session_id)
            return self._snapshot_locked(session) if session else None

    def list_sessions(self) -> list[dict]:
        with self.lock:
            ordered = sorted(self.sessions.values(), key=lambda s: s["started_at"], reverse=True)
            return [self._snapshot_locked(s) for s in ordered]

    # -- capture files -----------------------------------------------------
    def _capture_path(self, name: str) -> Path:
        if not isinstance(name, str) or not RE_CAPTURE.match(name):
            raise ApiError(400, "invalid capture file name")
        path = (self.capture_dir / name).resolve()
        if path.parent != self.capture_dir:
            raise ApiError(400, "invalid capture file name")
        if not path.is_file():
            raise ApiError(404, f"capture file not found: {name}")
        return path

    def list_captures(self) -> list[dict]:
        active_outputs = {s["output"] for s in self.sessions.values() if s["status"] == "running"}
        files = []
        try:
            entries = list(self.capture_dir.iterdir())
        except OSError:
            entries = []
        for entry in entries:
            try:
                if not entry.is_file() or not RE_CAPTURE.match(entry.name):
                    continue
                stat = entry.stat()
            except OSError:
                continue
            files.append(
                {
                    "name": entry.name,
                    "size": stat.st_size,
                    "mtime": stat.st_mtime,
                    "in_use": entry.name in active_outputs,
                }
            )
        files.sort(key=lambda f: (-f["mtime"], f["name"]))
        return files

    def _output_in_use_locked(self, output: str) -> bool:
        return any(
            s["output"] == output and s["status"] == "running" for s in self.sessions.values()
        )

    def _output_conflicts(self, output: str) -> bool:
        base = self.capture_dir / output
        if base.exists():
            return True
        return any(self.capture_dir.glob(output + "[0-9]*"))

    # -- preview / interfaces ---------------------------------------------
    def preview(self, payload: object) -> dict:
        args, meta = self.build_capture(payload)
        result = self._run_logger(args + ["--dry-run"], timeout=15.0)
        output = result.stdout.strip()
        error = result.stderr.strip()
        if result.returncode != 0 and not output:
            output = error
        self.audit(
            "preview",
            "ok" if result.returncode == 0 else "error",
            output=meta["output"], interface=meta["interface"], preset=meta["preset"],
            filter=meta["filter"], argv=args, exit_code=result.returncode,
        )
        return {"ok": result.returncode == 0, "output": output, "stderr": error, "argv": args}

    def interfaces(self) -> list[str]:
        result = self._run_logger(["-D"], timeout=8.0)
        names: list[str] = []
        if result.returncode == 0:
            for line in result.stdout.splitlines():
                match = re.match(r"^\s*\d+\.([^\s\[]+)", line)
                if match and match.group(1) not in names:
                    names.append(match.group(1))
        if "any" not in names:
            names.insert(0, "any")
        return names[:64]

    # -- start / stop / remove --------------------------------------------
    def start(self, payload: object) -> dict:
        args, meta = self.build_capture(payload)
        output = meta["output"]
        with self.lock:
            if self._output_in_use_locked(output):
                self.audit("start", "error", output=output, error="already running")
                raise ApiError(409, f"a running capture is already writing to {output}")
            if not meta["overwrite"] and self._output_conflicts(output):
                self.audit("start", "error", output=output, error="output exists")
                raise ApiError(
                    409,
                    f"{output} already exists in the capture directory; "
                    "enable overwrite or choose another file name",
                )
            self._counter += 1
            session_id = secrets.token_hex(4)
            while session_id in self.sessions:
                session_id = secrets.token_hex(4)

        popen_kwargs: dict = {
            "cwd": str(ROOT),
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
            "text": True,
            "errors": "replace",
            "bufsize": 1,
        }
        if os.name == "posix":
            popen_kwargs["start_new_session"] = True
        try:
            proc = subprocess.Popen(self.logger_cmd + args, **popen_kwargs)
        except OSError as exc:
            raise ApiError(500, f"could not start logger: {exc}") from exc

        now = time.time()
        session = {
            "id": session_id,
            "output": output,
            "argv": args,
            "command": meta["display"],
            "interface": meta["interface"],
            "preset": meta["preset"],
            "filter": meta["filter"],
            "count": meta["count"],
            "stats_interval": meta["stats_interval"],
            "status": "running",
            "exit_code": None,
            "pid": proc.pid,
            "started_at": now,
            "ended_at": None,
            "stop_requested": False,
            "log": deque(maxlen=LIMITS["log_lines"]),
            "log_count": 0,
            "proc": proc,
        }
        with self.lock:
            self.sessions[session_id] = session
        self.audit(
            "start", "ok", session=session_id, output=output, pid=proc.pid,
            interface=meta["interface"], preset=meta["preset"], filter=meta["filter"],
            argv=args,
        )

        threading.Thread(target=self._reader, args=(session,), daemon=True, name=f"log-{session_id}").start()
        return self.session_snapshot(session_id) or {}

    def _append_log(self, session: dict, line: str) -> None:
        line = line.rstrip("\r\n").replace("\r", "")
        with self.lock:
            session["log"].append(line)
            session["log_count"] += 1

    def _reader(self, session: dict) -> None:
        proc: subprocess.Popen = session["proc"]
        try:
            stream = proc.stdout
            if stream is not None:
                for line in stream:
                    self._append_log(session, line)
        except Exception:  # pragma: no cover - defensive
            self._append_log(session, "[dashboard] error while reading capture output")
        finally:
            try:
                rc = proc.wait()
            except Exception:  # pragma: no cover - defensive
                rc = -1
            with self.lock:
                session["exit_code"] = rc
                session["ended_at"] = time.time()
                if session["stop_requested"]:
                    session["status"] = "stopped"
                elif rc == 0:
                    session["status"] = "exited"
                else:
                    session["status"] = "failed"
                status = session["status"]
            self.audit(
                "end", "ok" if rc == 0 else "error", session=session["id"],
                output=session["output"], exit_code=rc, status=status,
            )

    def stop(self, session_id: str) -> dict:
        with self.lock:
            session = self.sessions.get(session_id)
            if session is None:
                raise ApiError(404, "session not found")
            if session["status"] != "running":
                return self._snapshot_locked(session)
            proc: subprocess.Popen = session["proc"]
            if not session["stop_requested"]:
                session["stop_requested"] = True
                self.audit("stop", "ok", session=session_id, output=session["output"])
                threading.Thread(
                    target=self._terminate, args=(session, proc), daemon=True, name=f"stop-{session_id}"
                ).start()
            return self._snapshot_locked(session)

    def _signal_process(self, proc: subprocess.Popen, sig: int) -> None:
        if os.name == "posix":
            try:
                os.killpg(os.getpgid(proc.pid), sig)
                return
            except (ProcessLookupError, PermissionError, OSError):
                pass
            try:
                proc.send_signal(sig)
            except (ProcessLookupError, OSError):
                pass
        else:  # pragma: no cover - non-POSIX fallback
            try:
                proc.terminate()
            except OSError:
                pass

    def _terminate(self, session: dict, proc: subprocess.Popen) -> None:
        # SIGINT lets logger.sh run its trap (summary report, cleanup).
        self._signal_process(proc, signal.SIGINT)
        try:
            proc.wait(timeout=8.0)
            return
        except subprocess.TimeoutExpired:
            pass
        self._append_log(session, "[dashboard] capture did not stop in time; sending SIGTERM")
        self._signal_process(proc, signal.SIGTERM)
        try:
            proc.wait(timeout=4.0)
            return
        except subprocess.TimeoutExpired:
            pass
        self._append_log(session, "[dashboard] forcing capture to stop")
        try:
            proc.kill()
        except OSError:
            pass

    def remove_session(self, session_id: str) -> dict:
        with self.lock:
            session = self.sessions.get(session_id)
            if session is None:
                raise ApiError(404, "session not found")
            if session["status"] == "running":
                raise ApiError(409, "stop the capture before removing the session")
            del self.sessions[session_id]
        self.audit("remove_session", "ok", session=session_id)
        return {"ok": True, "id": session_id}

    # -- summaries / delete capture ---------------------------------------
    def summary(self, name: str, fmt: str) -> dict:
        if fmt not in ("text", "json"):
            raise ApiError(400, "format must be 'text' or 'json'")
        path = self._capture_path(name)
        result = self._run_logger(["--report-from", str(path), "--summary-format", fmt], timeout=60.0)
        stdout = result.stdout.strip()
        stderr = result.stderr.strip()
        if result.returncode != 0:
            self.audit("summary", "error", name=name, format=fmt, exit_code=result.returncode)
            raise ApiError(500, stderr or f"logger.sh failed with status {result.returncode}")
        self.audit("summary", "ok", name=name, format=fmt)
        payload: dict = {"format": fmt, "name": name, "text": stdout}
        if fmt == "json":
            try:
                payload["data"] = json.loads(stdout)
            except ValueError:
                payload["data"] = None
        return payload

    def delete_capture(self, name: str) -> dict:
        path = self._capture_path(name)
        with self.lock:
            if self._output_in_use_locked(name):
                raise ApiError(409, f"{name} is being written by a running capture")
            try:
                path.unlink()
            except OSError as exc:
                raise ApiError(500, f"could not delete {name}: {exc}") from exc
        self.audit("delete", "ok", name=name)
        return {"ok": True, "name": name}


# ---------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------
class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler, *, app: Dashboard, csrf: str, token: str | None,
                 quiet: bool, allowed_hosts: set[str] | None) -> None:
        if ":" in address[0]:
            self.address_family = socket.AF_INET6
        super().__init__(address, handler)
        self.app = app
        self.csrf = csrf
        self.token = token
        self.quiet = quiet
        self.allowed_hosts = allowed_hosts


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: DashboardServer
    server_version = f"TCPDumpDashboard/{VERSION}"
    sys_version = ""

    # -- logging -----------------------------------------------------------
    def log_message(self, fmt: str, *args) -> None:  # noqa: A003
        if getattr(self.server, "quiet", False):
            return
        sys.stderr.write("[web] %s %s\n" % (self.log_date_time_string(), fmt % args))

    # -- response helpers --------------------------------------------------
    def _headers(self, status: int, content_type: str, length: int, extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")
        if extra:
            for key, value in extra.items():
                self.send_header(key, value)
        self.end_headers()

    def send_json(self, status: int, payload: object) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._headers(status, "application/json; charset=utf-8", len(body))
        self.wfile.write(body)

    def send_bytes(self, status: int, body: bytes, content_type: str, extra: dict | None = None) -> None:
        self._headers(status, content_type, len(body), extra)
        self.wfile.write(body)

    def send_empty(self, status: int) -> None:
        self._headers(status, "text/plain; charset=utf-8", 0)

    def send_api_error(self, status: int, message: str, extra: dict | None = None) -> None:
        body = json.dumps({"error": message}, ensure_ascii=False).encode("utf-8")
        headers = {"Connection": "close"}
        if extra:
            headers.update(extra)
        # A rejected request may leave an unread body on the socket; closing
        # the connection prevents it from being parsed as the next request.
        self.close_connection = True
        self._headers(status, "application/json; charset=utf-8", len(body), headers)
        self.wfile.write(body)

    # -- request guards ----------------------------------------------------
    def _host_allowed(self) -> bool:
        header = (self.headers.get("Host") or "").strip().lower()
        if not header:
            return False
        if header.startswith("["):
            hostname = header.split("]", 1)[0] + "]"
        else:
            hostname = header.split(":", 1)[0]
        allowed = getattr(self.server, "allowed_hosts", None)
        if allowed is None:
            return True
        return hostname in allowed

    def _authorized(self) -> bool:
        token = self.server.token
        if not token:
            return True
        supplied = self.headers.get("X-Auth-Token") or ""
        return hmac.compare_digest(supplied.encode("utf-8"), token.encode("utf-8"))

    def _csrf_ok(self) -> bool:
        supplied = self.headers.get("X-CSRF-Token") or ""
        return hmac.compare_digest(supplied.encode("utf-8"), self.server.csrf.encode("utf-8"))

    def _read_json(self) -> object:
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError as exc:
            raise ApiError(400, "invalid Content-Length") from exc
        if length < 0:
            raise ApiError(400, "invalid Content-Length")
        if length > LIMITS["body_bytes"]:
            raise ApiError(413, "request body too large")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ApiError(400, "request body must be valid JSON") from exc

    # -- dispatch ----------------------------------------------------------
    def _segments(self) -> tuple[list[str], dict[str, list[str]]]:
        parsed = urlparse(self.path)
        segments = [unquote(part) for part in parsed.path.split("/") if part]
        query = parse_qs(parsed.query, keep_blank_values=True)
        return segments, query

    def _guard(self, *, api: bool, mutating: bool) -> None:
        if not self._host_allowed():
            raise ApiError(403, "invalid Host header")
        if api and not self._authorized():
            raise ApiError(401, "access token required (send X-Auth-Token or open /?token=...)")
        if api and mutating and not self._csrf_ok():
            raise ApiError(403, "missing or invalid X-CSRF-Token")

    def _dispatch(self, method: str) -> None:
        segments, query = self._segments()
        api = bool(segments) and segments[0] == "api"
        try:
            self._guard(api=api, mutating=method != "GET")
            if method == "GET":
                self._handle_get(segments, query)
            elif method == "POST":
                self._handle_post(segments)
            elif method == "DELETE":
                self._handle_delete(segments)
            else:  # pragma: no cover - only GET/POST/DELETE are wired
                raise ApiError(405, "method not allowed")
        except ApiError as exc:
            if api:
                self.send_api_error(exc.status, exc.message)
            else:
                self._send_text_error(exc.status, exc.message)
        except (BrokenPipeError, ConnectionResetError):  # pragma: no cover - client went away
            pass
        except Exception:  # pragma: no cover - defensive
            traceback.print_exc()
            try:
                if api:
                    self.send_api_error(500, "internal server error")
                else:
                    self._send_text_error(500, "internal server error")
            except OSError:
                pass

    def _send_text_error(self, status: int, message: str) -> None:
        body = f"{status} {message}\n".encode("utf-8")
        self.close_connection = True
        self._headers(status, "text/plain; charset=utf-8", len(body), {"Connection": "close"})
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch("DELETE")

    # -- GET routes --------------------------------------------------------
    def _handle_get(self, segments: list[str], query: dict[str, list[str]]) -> None:
        app = self.server.app
        if not segments or segments == ["index.html"]:
            self._serve_index()
            return
        if len(segments) == 1 and segments[0] in ("app.css", "app.js", "favicon.svg"):
            self._serve_static(segments[0])
            return
        if segments == ["favicon.ico"]:
            self.send_empty(204)
            return
        if segments == ["api", "state"]:
            self.send_json(
                200,
                {
                    "version": VERSION,
                    "sessions": app.list_sessions(),
                    "captures": app.list_captures(),
                    "capture_dir": str(app.capture_dir),
                    "presets": [p for p in PRESETS if p],
                    "defaults": DEFAULTS,
                    "limits": LIMITS,
                    "auth_required": bool(self.server.token),
                },
            )
            return
        if segments == ["api", "interfaces"]:
            self.send_json(200, {"interfaces": app.interfaces()})
            return
        if segments == ["api", "captures"]:
            self.send_json(200, {"captures": app.list_captures()})
            return
        if segments == ["api", "audit"]:
            raw_limit = (query.get("limit") or ["100"])[0].strip()
            try:
                limit = int(raw_limit)
            except ValueError as exc:
                raise ApiError(400, "limit must be an integer between 1 and 500") from exc
            if not 1 <= limit <= 500:
                raise ApiError(400, "limit must be an integer between 1 and 500")
            self.send_json(200, {
                "enabled": app.audit_log is not None,
                "path": str(app.audit_log) if app.audit_log else None,
                "events": app.audit_events(limit),
            })
            return
        if len(segments) == 4 and segments[:2] == ["api", "captures"] and segments[3] == "summary":
            fmt = (query.get("format") or ["text"])[0].strip().lower() or "text"
            self.send_json(200, app.summary(segments[2], fmt))
            return
        if len(segments) == 4 and segments[:2] == ["api", "captures"] and segments[3] == "download":
            path = app._capture_path(segments[2])
            data = path.read_bytes()
            safe_name = path.name.replace('"', "")
            self.send_bytes(
                200,
                data,
                "application/vnd.tcpdump.pcap",
                {"Content-Disposition": f'attachment; filename="{safe_name}"'},
            )
            return
        raise ApiError(404, "not found")

    def _serve_index(self) -> None:
        index = WEB_DIR / "index.html"
        if not index.is_file():
            raise ApiError(500, "dashboard front-end files are missing (src/web/index.html)")
        html = index.read_text(encoding="utf-8")
        html = html.replace("{{CSRF_TOKEN}}", self.server.csrf).replace("{{VERSION}}", VERSION)
        body = html.encode("utf-8")
        self._headers(
            200,
            "text/html; charset=utf-8",
            len(body),
            {"Content-Security-Policy": CSP},
        )
        self.wfile.write(body)

    def _serve_static(self, name: str) -> None:
        path = WEB_DIR / name
        if not path.is_file():
            self._send_text_error(404, "not found")
            return
        types = {
            ".css": "text/css; charset=utf-8",
            ".js": "text/javascript; charset=utf-8",
            ".svg": "image/svg+xml",
        }
        body = path.read_bytes()
        extra = {"Content-Security-Policy": CSP} if name == "favicon.svg" else None
        self.send_bytes(200, body, types[path.suffix], extra)

    # -- POST routes -------------------------------------------------------
    def _handle_post(self, segments: list[str]) -> None:
        app = self.server.app
        if segments == ["api", "captures", "start"]:
            payload = self._read_json()
            session = app.start(payload)
            self.send_json(201, {"session": session})
            return
        if segments == ["api", "captures", "preview"]:
            payload = self._read_json()
            self.send_json(200, app.preview(payload))
            return
        if len(segments) == 4 and segments[:2] == ["api", "sessions"] and segments[3] == "stop":
            # Drain the (optional) body so keep-alive connections stay in sync.
            self._read_json()
            session = app.stop(segments[2])
            self.send_json(200, {"session": session})
            return
        raise ApiError(404, "not found")

    # -- DELETE routes -----------------------------------------------------
    def _handle_delete(self, segments: list[str]) -> None:
        app = self.server.app
        if len(segments) == 3 and segments[:2] == ["api", "sessions"]:
            self.send_json(200, app.remove_session(segments[2]))
            return
        if len(segments) == 3 and segments[:2] == ["api", "captures"]:
            self.send_json(200, app.delete_capture(segments[2]))
            return
        raise ApiError(404, "not found")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def _allowed_hosts(host: str, extra: tuple[str, ...] | list[str] = ()) -> set[str] | None:
    if host in ("0.0.0.0", "::", ""):
        return None  # explicitly bound to all interfaces: accept any Host
    hosts = {"127.0.0.1", "localhost", "::1", "[::1]", host.lower(), f"[{host.lower()}]"}
    hosts.update(name.lower() for name in extra)
    return hosts


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="web_dashboard.py",
        description="Local web dashboard for TCPDump_Project (manages captures via src/logger.sh).",
        epilog=(
            "Examples:\n"
            "  python3 src/web_dashboard.py\n"
            "  python3 src/web_dashboard.py --port 9000 --capture-dir ~/captures\n"
            "  TCDUMP_WEB_TOKEN=secret python3 src/web_dashboard.py --host 0.0.0.0\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--host", default="127.0.0.1",
                        help="bind address (default: 127.0.0.1; non-loopback requires --token)")
    parser.add_argument("--port", type=int, default=8080,
                        help="TCP port, 0 picks a free port (default: 8080)")
    parser.add_argument("--capture-dir", default=str(DEFAULT_CAPTURE_DIR),
                        help="directory for .pcap files (default: ./captures)")
    parser.add_argument("--token", default=os.environ.get("TCDUMP_WEB_TOKEN") or None,
                        help="require X-Auth-Token on API calls (env: TCDUMP_WEB_TOKEN)")
    parser.add_argument("--allowed-host", action="append", default=[], dest="allowed_hosts",
                        metavar="HOST",
                        help="extra Host header value to accept (repeatable), e.g. a forwarded "
                             "Codespaces domain; loopback names are always allowed")
    parser.add_argument("--logger", default=str(DEFAULT_LOGGER),
                        help="path to logger.sh (or a .py replacement, used by tests)")
    parser.add_argument("--audit-log", default=None, metavar="PATH",
                        help="append audit events as JSONL to PATH "
                             "(default: $TCDUMP_AUDIT_LOG or $XDG_STATE_HOME/tcpdump-toolkit/audit.jsonl)")
    parser.add_argument("--no-audit", action="store_true",
                        help="disable the web dashboard audit log")
    parser.add_argument("--quiet", action="store_true", help="do not log HTTP requests")
    parser.add_argument("--version", action="version", version=f"TCPDump Dashboard {VERSION}")
    args = parser.parse_args(argv)

    if not 0 <= args.port <= 65535:
        parser.error("--port must be between 0 and 65535")
    if not _is_loopback(args.host) and not args.token:
        parser.error(
            "binding to a non-loopback address requires --token TOKEN "
            "(or TCDUMP_WEB_TOKEN) to protect the dashboard API"
        )
    if args.token is not None and len(args.token) < 4:
        parser.error("--token must be at least 4 characters long")
    cleaned_hosts = []
    for value in args.allowed_hosts:
        normalized = value.strip().lower()
        if not RE_ALLOWED_HOST.match(normalized):
            parser.error(f"invalid --allowed-host value: {value!r}")
        cleaned_hosts.append(normalized)
    args.allowed_hosts = cleaned_hosts
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    capture_dir = Path(args.capture_dir).expanduser().resolve()
    logger_path = Path(args.logger).expanduser().resolve()
    if args.no_audit:
        audit_log = None
    elif args.audit_log:
        audit_log = args.audit_log
    else:
        audit_log = _default_audit_log()
    try:
        app = Dashboard(capture_dir, logger_path, audit_log=audit_log)
    except (OSError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if not os.access(app.capture_dir, os.W_OK):
        print(f"error: capture directory is not writable: {app.capture_dir}", file=sys.stderr)
        return 1

    csrf = secrets.token_hex(24)
    try:
        server = DashboardServer(
            (args.host, args.port),
            Handler,
            app=app,
            csrf=csrf,
            token=args.token,
            quiet=args.quiet,
            allowed_hosts=_allowed_hosts(args.host, args.allowed_hosts),
        )
    except OSError as exc:
        print(f"error: could not bind {args.host}:{args.port}: {exc}", file=sys.stderr)
        return 1

    actual_port = server.server_address[1]
    url_host = f"[{args.host}]" if ":" in args.host and not args.host.startswith("[") else args.host
    url = f"http://{url_host}:{actual_port}/"
    print("TCPDump Dashboard")
    print(f"  URL:         {url}")
    print(f"  Capture dir: {app.capture_dir}")
    print(f"  Audit log:   {app.audit_log if app.audit_log else 'disabled'}")
    print(f"  Capture engine: {app.logger_cmd[0]} ... (argv, no shell)")
    if args.token:
        print("  Auth:        required (X-Auth-Token header; open with /?token=TOKEN or enter it in the UI)")
    else:
        print("  Auth:        not set (loopback only; set --token before exposing the dashboard)")
    if not _is_loopback(args.host):
        print("  WARNING:     listening on a non-loopback address - traffic is plain HTTP, use a trusted network")
    print("  Press Ctrl+C to stop. Running captures keep running if the dashboard is stopped.")
    print(f"  Ready: {url}", flush=True)

    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        print("\n[*] Dashboard stopped.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
