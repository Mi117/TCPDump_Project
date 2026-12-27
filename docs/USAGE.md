# Usage

## Requirements

- Linux (Debian / Kali tested)
- `tcpdump`
- `sudo` / root for capture
- *optional:* Python 3.8+ for the web dashboard (`--web`), `--analyze` and `--evidence-bundle`
  (standard library only)
- *optional:* Wireshark for analysis, Chrome/Chromium for `SSLKEYLOGFILE`

```bash
sudo apt update && sudo apt install -y tcpdump
```

## Try it without installing

- **Browser sandbox (simulated)** — <https://mi117.github.io/TCPDump_Project/>: a static
  page (`demo/`) that simulates the web dashboard, the CLI and the TUI entirely in the
  browser. Good for a first look and for demos. It never captures real traffic, although
  the `.pcap` files it offers for download are valid classic libpcap files containing
  simulated packets.
- **Codespaces sandbox (real)** — <https://codespaces.new/Mi117/TCPDump_Project?quickstart=1>:
  a disposable Linux container built from `.devcontainer/`. `setup.sh` installs `tcpdump`
  and Python 3, `start-demo.sh` starts the real `./src/logger.sh --web` on
  `127.0.0.1:8080`, and port 8080 is forwarded and opened in your browser. See
  [`SANDBOX.md`](SANDBOX.md) for details and for `--allowed-host`.
- **Local install** — `./scripts/install.sh` (see [Install](#install)); the sandbox code is not
  needed at runtime.

## Install

`scripts/install.sh` installs the toolkit for the current user — no root needed, default
prefix `~/.local`:

```bash
./scripts/install.sh                 # copy to ~/.local/lib/tcpdump-toolkit + wrappers in ~/.local/bin
./scripts/install.sh --prefix /opt/toolkit
./scripts/install.sh --dry-run       # print what would happen, change nothing
./scripts/install.sh --with-tcpdump  # also apt-get install tcpdump when it is missing
make install                         # same as ./scripts/install.sh --prefix "$(PREFIX)"
```

- Installed tree: `PREFIX/lib/tcpdump-toolkit/` with `src/`, `VERSION`, `config/`, `docs/`,
  `README.md`, `CHANGELOG.md`, `LICENSE`.
- Wrappers: `PREFIX/bin/tcpdump-logger` (CLI/TUI/analyzer; `--version` prints
  `tcpdump-logger 1.2.1`) and `PREFIX/bin/tcpdump-logger-web` (dashboard; captures default to
  `$PWD/captures` unless `TCDUMP_CAPTURE_DIR` is set). Re-running upgrades in place.
- Uninstall: `./scripts/uninstall.sh [--prefix DIR] [--dry-run] [--purge]` removes only wrappers
  carrying the generated marker and the lib directory; `.pcap` files are never touched.
  `--purge` also removes the state directory (sessions + audit log); it refuses unsafe
  targets such as `/`, `$HOME`, the temp root or the current directory. Safe to run twice.

## Unified tool: `src/logger.sh`

```bash
chmod +x src/logger.sh
./src/logger.sh --help
```

### Examples

```bash
# Capture all traffic on all interfaces into capture.pcap (600s / 2MB rotation)
./src/logger.sh

# SSH traffic only
./src/logger.sh -f "port 22" -o proof.pcap

# HTTPS traffic on a specific interface
./src/logger.sh -i eth0 -f "port 443" -o https.pcap

# Watchdog: stop after 10 packets to a host, rotate 15s / 1MB
./src/logger.sh -c 10 -f "host 10.0.2.15" -t 15 -s 1 -o capture.pcap

# List interfaces
./src/logger.sh -D

# Filter presets (Iteration 1)
./src/logger.sh --preset ssh -o ssh.pcap
./src/logger.sh --preset http-https -i eth0 -o web.pcap
./src/logger.sh --preset dns -f "host 8.8.8.8" -o dns.pcap

> Nota: se usi `--preset` insieme a `-f/--filter`, i due filtri vengono combinati con `and`.

### Live stats e summary report (Iteration 2)

`logger.sh` può mostrare statistiche live durante la cattura e generare un report di riepilogo al termine:

```bash
# Statistiche live ogni 5 secondi
./src/logger.sh --preset dns --stats-interval 5 -o dns.pcap

# Report di riepilogo a fine cattura
./src/logger.sh --preset ssh --summary -o ssh.pcap

# Statistiche live + report scritto su file
./src/logger.sh -i eth0 -f "port 443" --stats-interval 2 --summary-file report.txt -o https.pcap

# Report in formato JSON (utile per automazione/agenti AI)
./src/logger.sh --preset http-https --summary --summary-format json --summary-file report.json -o web.pcap
```

- Le statistiche live mostrano: tempo trascorso, dimensione file attuale, velocità di crescita (byte/s).
- Il summary report include: interfaccia, filtro, preset, durata, dimensione, conteggio pacchetti (best effort), top IP sorgenti e porte destinazione.
- Se `tshark` è installato, il report include anche la gerarchia dei protocolli.
- I report sono utili per l'analisi post-cattura e per l'integrazione con agenti AI/SIEM.

### Summary from an existing PCAP (`--report-from`)

Generate a summary report from a `.pcap` file without starting a new capture:

```bash
# Text report printed to stdout
./src/logger.sh --report-from capture.pcap

# JSON report written to a file
./src/logger.sh --report-from capture.pcap --summary-format json --summary-file summary.json
```

This reuses the same summary logic (top source IPs, top destination ports, optional tshark
protocol hierarchy) as the live capture summary.

### Dry-run (`--dry-run`)

Build and print the tcpdump command without executing it. Useful for previewing, automation,
and agent-driven workflows:

```bash
./src/logger.sh --dry-run --preset dns -i eth0 -o dns.pcap
```

`--dry-run` does not require `tcpdump` to be installed and does not capture any traffic.

### Agent-ready CLI (`--version`, JSON plans, exit codes)

```bash
./src/logger.sh --version                                  # logger.sh 1.2.1
./src/logger.sh --dry-run --preset dns -f "host 8.8.8.8" --output-format json
```

The JSON plan contains the exact argv plus parsed fields (`tool`, `version`, `dry_run`,
`argv`, `display`, `interface`, `output`, `preset`, `preset_expression`, `filter`,
`user_filter`, `count`, `rotate_time`, `rotate_size`, `stats_interval`, `summary`,
`summary_format`, `ssl_keys`, `requires_sudo`, `tcpdump_available`, `will_execute`, and
`session` for `--session start`). Notices go to stderr/suppressed, so stdout is only JSON.
The schema is [`tool-schema.json`](tool-schema.json) and the full contract is
[`CLI_CONTRACT.md`](CLI_CONTRACT.md).

Stable exit codes: `0` success, `2` usage/validation error, `3` missing dependency
(`tcpdump`, Python 3.8+), `4` not found (report/analyze/evidence file, session), `5`
runtime/capture failure (including "session already running" and a session that dies
immediately).

### Audit log

Every CLI action that previews, captures, reports, analyzes, builds evidence or manages a
session appends one JSON line to an append-only audit log (mode `0600`):

```
<state>/audit.jsonl
```

`<state>` is `$TCDUMP_STATE_DIR`, else `$XDG_STATE_HOME/tcpdump-toolkit`, else
`~/.local/state/tcpdump-toolkit`. Each event has `ts`, `tool`, `version`, `action`, `result`,
`user` and action-specific fields; tokens, CSRF secrets and key material are never logged.
Audit failures are best effort and never break a command.

```bash
./src/logger.sh --dry-run --audit-log /tmp/audit.jsonl   # explicit path (or TCDUMP_AUDIT_LOG)
./src/logger.sh --no-audit -o capture.pcap               # disable for one run (or TCDUMP_AUDIT_DISABLED=1)
```

Actions: `preview`, `capture_start`, `capture_end`, `report`, `analyze`, `evidence`,
`session_start`, `session_stop`, `session_prune`; the web dashboard logs with `tool: "web"`
(`preview`, `start`, `stop`, `end`, `summary`, `delete`, `remove_session`).

### Background sessions

Manage detached captures with metadata under `<state>/sessions/<name>/`:

```bash
./src/logger.sh --session start --session-name dns --preset dns -o dns.pcap
./src/logger.sh --session status --session-name dns                # text
./src/logger.sh --session status --session-name dns --output-format json
./src/logger.sh --session tail --session-name dns --lines 20
./src/logger.sh --session list                                     # table (or --output-format json)
./src/logger.sh --session stop --session-name dns
./src/logger.sh --session prune --older-than 7
```

- Names match `[A-Za-z0-9][A-Za-z0-9_.-]{0,31}` (default `default`); invalid names exit `2`.
- `start` validates options and `tcpdump` before spawning (exit `3` if missing), refuses to
  overwrite a running session (exit `5`), fails with exit `5` (printing the log tail) when the
  child exits immediately, and replaces a finished session of the same name. The child runs in
  its own session (`setsid`), writes `pid`, `started_at`, `ended_at`, `exit_code`,
  `stop_requested`, `output`, `argv.json` and `session.log`, inherits the audit log and sends
  `capture_start` / `capture_end`; it always finishes with a summary report.
- `stop` sends `SIGINT` to the process group so the logger flushes its summary, escalates to
  `SIGTERM` then `SIGKILL`, and is idempotent (an already stopped session reports
  `already_stopped` and exits `0`).
- Status values: `running`, `stopped`, `exited`, `failed`, `unknown`.
- `prune` deletes finished sessions whose `ended_at` is older than `DAYS` (default `7`); running
  sessions are skipped.
- Optional systemd `--user` unit template:
  [`../config/tcpdump-capture@.service.example`](../config/tcpdump-capture@.service.example).
  It runs `tcpdump-logger` in the foreground under systemd (with `KillSignal=SIGINT` so the
  summary is flushed) instead of using `--session` — pick one mechanism:

  ```bash
  mkdir -p ~/.config/systemd/user
  cp config/tcpdump-capture@.service.example ~/.config/systemd/user/tcpdump-capture@.service
  # edit ExecStart: capture options and output path (uses ~/.local/bin/tcpdump-logger)
  systemctl --user daemon-reload
  systemctl --user enable --now tcpdump-capture@dns.service
  journalctl --user -u tcpdump-capture@dns.service -f
  ```

### Detection & evidence (`--analyze`, `--evidence-bundle`)

`src/analyzer.py` (Python 3.8+, standard library only) reads classic libpcap files — Ethernet
(with 802.1Q/802.1ad VLAN tags), Linux SLL, raw IP, BSD `NULL`/`LOOP`; little/big endian;
microsecond/nanosecond timestamps; IPv4 and IPv6 (extension headers) over TCP/UDP. Malformed
packets are skipped, truncated tails are tolerated, pcapng is rejected with exit `5`. Limits:
200,000 packets, 50 alerts per rule.

```bash
./src/logger.sh --analyze capture.pcap                           # JSONL alerts on stdout
./src/logger.sh --analyze capture.pcap --output-format text      # human-readable
./src/logger.sh --analyze capture.pcap --alerts-file alerts.jsonl
./src/logger.sh --evidence-bundle capture.pcap --evidence-dir evidence/
```

| Rule | Trigger | Severity |
|---|---|---|
| `ssh-bruteforce` | ≥ 8 TCP SYNs to port 22 from the same source to the same destination within 60 s | high |
| `port-scan` | ≥ 10 distinct TCP ports from one source within 10 s (one medium alert at the threshold, one escalation to high at ≥ 20 ports, 30 s cooldown) | medium / high |
| `dns-anomaly` (volume) | ≥ 20 queries for the same qname within 60 s | medium |
| `dns-anomaly` (long qname) | query name ≥ 60 characters | low |
| `dns-anomaly` (many subdomains) | ≥ 15 distinct query names under one base domain within 60 s | high |

Each alert is a JSON object (`ts`, `rule`, `severity`, `message`, `src`, optional `dst`,
`count`, `window_seconds`, `details`). With `--alerts-file PATH` alerts go to the file and
`[analyze] N alert(s) ...` is printed on stderr instead.

`--evidence-bundle FILE --evidence-dir DIR` creates
`DIR/evidence-<stem>-<UTCstamp>/` (a `-2`, `-3`, ... suffix on collision) containing a copy of
the pcap, `summary.txt` and `summary.json` (from `--report-from`), `alerts.jsonl`,
`manifest.json` (`tool`, `version`, `created_at`, `source`, `source_file`, `packets_analyzed`,
`alerts` totals/by rule, summary paths, `command.argv`, audit path + last ≤ 20 events, SHA-256
`files` list) and prints the bundle path. Partial bundles are removed on failure.

### Interactive CLI Menu (`--menu` / `-m`)

Launch a modern, keyboard-driven terminal UI for guided capture configuration:

```bash
./src/logger.sh --menu
# or short form
./src/logger.sh -m
```

You can also run it directly with `./src/menu.sh`.

The menu provides:
- **Capture wizard** — configure interface, preset, filter, output, count, rotation, stats interval,
  summary and TLS keys; a live **command preview** updates as you edit. Press `r` to run and
  `c` to inspect the shell command + `logger.sh --dry-run` output.
- **Quick preset capture** — one-click SSH / HTTP / HTTPS / HTTP+HTTPS / DNS captures
- **Live monitor** — live statistics every 2s + summary on stop
- **Summary from PCAP** — generate a text/JSON report from an existing capture file
- **TLS / Wireshark helper** — guided `SSLKEYLOGFILE` decryption setup
- **Settings** — view `config/logger.conf.example` in a scrollable pager, load
  `config/logger.conf` into the wizard session (allowlisted keys only, never sourced),
  reset defaults
- **Help** — keybindings, screens and safety notes

Navigation:

| Key | Action |
|---|---|
| `↑` / `↓` or `k` / `j` | move |
| `Enter` / `Space` | select / edit / toggle |
| `b` or `Esc` | back / cancel |
| `q` | quit from the main menu (or cancel a picker) |
| `1`-`9` | quick jump to a numbered item |
| `↑`/`↓`, `k`/`j` | scroll in the config pager |
| `Space` / `u` | page down / page up in the config pager |

Design notes:
- Pure bash + ANSI; no `whiptail`/`dialog`/`gum` dependency.
- Restrained teal/blue palette with 256-color support; ASCII fallback for limited terminals;
  set `NO_COLOR=1` (or `TERM=dumb`) to disable colors.
- The menu requires an interactive terminal (TTY). Piping or redirecting it exits with a
  clear error; use `./src/logger.sh --help` for non-interactive use.
- Capture execution stays in `logger.sh`: the menu builds an argv array (no `eval`) and shows
  the command before asking for confirmation.

### Web dashboard (Iteration 4)

A dependency-free local web dashboard for managing captures from a browser:

```bash
./src/logger.sh --web                      # http://127.0.0.1:8080/
./src/logger.sh --web --port 9000 --capture-dir ~/captures
./src/logger.sh --web --port 8080 --token "$(openssl rand -hex 16)"
# or directly (its own --help lists every option):
python3 src/web_dashboard.py --help
```

`logger.sh --web` hands all remaining arguments to `src/web_dashboard.py` (Python 3.8+,
standard library only; the front-end in `src/web/` is plain HTML/CSS/JS with no CDN or inline
scripts). Captures still run through `src/logger.sh`, so `tcpdump` and `sudo` are required
exactly as for the CLI: configure passwordless sudo for `tcpdump` (e.g. a sudoers rule for
`/usr/sbin/tcpdump`), or start the dashboard with `sudo` (it will then read the root-owned
capture directory). Every capture started from the dashboard runs `logger.sh` with `--summary`
and, when `Stats interval` > 0, `--stats-interval`.

What the page offers:

- **New capture** — interface (with a datalist filled from `logger.sh -D`), preset
  (`ssh`, `http`, `https`, `http-https`, `dns`), optional BPF filter (combined with the preset),
  output name (`.pcap` appended if omitted), packet count, rotation time/size, stats interval,
  optional SSL key log path and an overwrite checkbox.
  **Preview command** calls `logger.sh --dry-run`; **Start capture** starts a session.
- **Sessions** — one card per capture with status (`running`, `stopped`, `exited`, `failed`),
  start time, live elapsed timer, pid/exit code, the exact argv-style command and a live log
  (stdout+stderr, last 400 lines). **Stop** sends SIGINT to the capture process group
  (SIGTERM, then kill, if it does not end in time) so `logger.sh` can write its summary;
  **Remove** deletes a finished session from the list.
- **Captured files** — `.pcap`/`.cap` files (including rotated chunks such as `capture.pcap1`)
  in the capture directory with size and mtime. **Summary** runs
  `logger.sh --report-from FILE` and shows text or JSON; **Download** streams the file;
  **Delete** removes it (blocked while a capture is writing it; a capture cannot start on an
  output that already exists unless *Overwrite* is enabled, or that is already being written).
- **Audit trail** — preview, start, stop, natural end, summary, delete and remove-session
  actions are appended as JSONL to the audit log (`--audit-log PATH`, `TCDUMP_AUDIT_LOG`,
  default under the state dir; disabled with `--no-audit` or `TCDUMP_AUDIT_DISABLED=1`). The
  last events are available from `GET /api/audit?limit=N`.

#### Web server options

| Option | Default | Meaning |
|---|---|---|
| `--host HOST` | `127.0.0.1` | bind address; a non-loopback address requires `--token` |
| `--port PORT` | `8080` | TCP port; `0` picks a free port |
| `--capture-dir DIR` | `./captures` | directory for `.pcap` files (created if missing) |
| `--token TOKEN` | `TCDUMP_WEB_TOKEN` | require `X-Auth-Token` on API calls (min. 4 characters) |
| `--allowed-host HOST` | — | extra `Host` header to accept on loopback binds (repeatable; lowercase host name, the `:port` part of the request is ignored when matching). Needed behind port forwarders, e.g. GitHub Codespaces (`<codespace>-8080.app.github.dev`); invalid values abort startup |
| `--logger PATH` | `src/logger.sh` | logger backend override (used by the tests) |
| `--quiet` | off | do not log HTTP requests to stderr |
| `--audit-log PATH` | `TCDUMP_AUDIT_LOG` or `<state>/audit.jsonl` | append audit events to PATH |
| `--no-audit` | off | do not write audit events (also `TCDUMP_AUDIT_DISABLED=1`) |
| `--version` | — | print the dashboard version and exit |

The web dashboard state directory is the same as for the CLI: `$TCDUMP_STATE_DIR`, else
`$XDG_STATE_HOME/tcpdump-toolkit`, else `~/.local/state/tcpdump-toolkit`. `TCDUMP_CAPTURE_DIR`
sets the default capture directory when `--capture-dir` is not given (used by the installed
`tcpdump-logger-web` wrapper, which points it at `$PWD/captures`).

With a token, open `http://HOST:PORT/?token=TOKEN` once (the page stores it in
`sessionStorage` and removes it from the URL) or enter it when the dashboard prompts.

#### HTTP API

All state-changing requests need the per-process CSRF token found in the page's
`<meta name="csrf-token">` tag, sent as `X-CSRF-Token`. When auth is enabled, every `/api/*`
request also needs `X-Auth-Token` (the page shell and static assets are public).

| Method & path | Purpose |
|---|---|
| `GET /` | dashboard page (injects CSRF token + version) |
| `GET /app.css`, `/app.js`, `/favicon.svg` | static front-end assets |
| `GET /api/state` | version, sessions (with logs), captures, capture dir, presets, defaults, limits, auth flag |
| `GET /api/interfaces` | interfaces discovered with `logger.sh -D` (always includes `any`) |
| `GET /api/captures` | capture files in the capture directory |
| `GET /api/captures/<name>/summary?format=text\|json` | summary via `logger.sh --report-from` |
| `GET /api/captures/<name>/download` | download a capture (`application/vnd.tcpdump.pcap`) |
| `POST /api/captures/preview` | validate the form and return the `--dry-run` output + argv |
| `POST /api/captures/start` | start a capture session (`201`; `409` on output conflicts) |
| `POST /api/sessions/<id>/stop` | request a graceful stop (idempotent) |
| `DELETE /api/sessions/<id>` | remove a finished session (`409` while running) |
| `DELETE /api/captures/<name>` | delete a capture file (`409` while being written) |
| `GET /api/audit?limit=N` | last `N` audit events (`1`–`500`, default `100`): `{enabled, path, events}` |

`GET /api/audit` accepts the same `Host`/token guards as the other `/api/*` routes and returns
events in chronological order (newest last); `enabled` is `false` and `path` is `null` when
auditing is disabled.

Request bodies are JSON (max. 64 KiB). Errors are `{"error": "..."}` with `400` validation,
`401` missing/wrong token, `403` missing/wrong CSRF token or `Host`, `404` unknown
session/capture/route, `409` conflicts and `413` oversized bodies.

#### Security notes

- **Loopback by default** — the server binds `127.0.0.1`. Binding to `0.0.0.0`, `::` or a LAN
  address is refused unless `--token` / `TCDUMP_WEB_TOKEN` is set.
- **CSRF + DNS rebinding** — mutations require `X-CSRF-Token`; loopback binds only accept
  `Host` headers for `127.0.0.1`, `localhost` or `[::1]`, plus any names explicitly added
  with `--allowed-host HOST` (repeatable, lowercase host names validated at startup; the
  request's port is ignored). Only add host names you control or trust: a port forwarder
  such as GitHub Codespaces needs its forwarded domain listed because the browser sends
  that domain as `Host` while the server itself stays bound to `127.0.0.1`.
- **No shell** — `logger.sh` is executed as an argv list (`subprocess`, no `shell=True`);
  filters are passed as data, never evaluated. Output names must match
  `[A-Za-z0-9][A-Za-z0-9_.-]*.pcap`, interface names are restricted to
  `[A-Za-z0-9_.:@-]`, presets to the allowlist, numbers to documented ranges, and text fields
  reject control characters. Capture paths are resolved inside the capture directory.
- **Headers** — strict `Content-Security-Policy` (`default-src 'self'`, no inline scripts),
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `Cache-Control: no-store`.
- **Plain HTTP** — there is no TLS. On a non-loopback bind, use a trusted network, an SSH
  tunnel (`ssh -L 8080:127.0.0.1:8080 host`) or a TLS reverse proxy.
- **Process lifetime** — stopping the dashboard (Ctrl+C) does not stop captures already
  running; they keep running as children of the logger backend.

### Options

| Flag | Meaning |
|---|---|
| `-i, --interface IFACE` | interface (default `any`) |
| `-f, --filter EXPR` | tcpdump filter expression |
| `-p, --preset NAME` | filter preset: `ssh`, `http`, `https`, `http-https` (`web`), `dns` |
| `--stats-interval SEC` | print live capture stats every SEC seconds (0 = off) |
| `--summary` | print a capture summary report at the end |
| `--summary-file PATH` | write summary report to PATH (implies `--summary`) |
| `--summary-format FORMAT` | summary format: `text` \| `json` (default: `text`) |
| `--report-from FILE` | generate summary report from an existing .pcap (no capture) |
| `-m, --menu` | launch interactive CLI menu (TUI) |
| `--web [OPTS...]` | launch the local web dashboard (remaining options go to `web_dashboard.py`) |
| `--dry-run` | build and print the tcpdump command without executing it |
| `--output-format FORMAT` | `text` \| `json` (`--dry-run`, `--session start\|list\|status`) or `jsonl` \| `text` (`--analyze`) |
| `--version` | print `<prog> <version>` (`TCDUMP_PROG_NAME` overrides `<prog>`) |
| `--session ACTION` | `start` \| `stop` \| `status` \| `tail` \| `list` \| `prune` |
| `--session-name NAME` | session name (default `default`) |
| `--lines N` | lines printed by `--session tail` (default `20`) |
| `--older-than DAYS` | age cutoff for `--session prune` (default `7`) |
| `--analyze FILE` | rule-based alerts on a `.pcap` (JSONL on stdout by default) |
| `--alerts-file PATH` | write `--analyze` alerts to PATH instead of stdout |
| `--evidence-bundle FILE` | build an evidence bundle (`--evidence-dir DIR` required) |
| `--evidence-dir DIR` | output directory for `--evidence-bundle` |
| `--audit-log PATH` | append audit events to PATH (default under the state dir) |
| `--no-audit` | do not write audit events for this run |
| `-o, --output FILE` | output pcap (default `capture.pcap`) |
| `-t, --rotate-time SEC` | rotate every SEC seconds (0 = off) |
| `-s, --rotate-size MB` | rotate after MB megabytes (0 = off) |
| `-c, --count N` | stop after N packets (0 = unlimited) |
| `-k, --ssl-keys PATH` | export `SSLKEYLOGFILE` |
| `-D, --list-interfaces` | list interfaces |
| `-h, --help` | help |

## Task scripts

```bash
sudo ./scripts/checkspy.sh        # SSH capture -> proof.pcap
sudo ./scripts/key_extraction.sh  # SSL keys + capture -> capture.pcap
sudo ./scripts/watchdog.sh        # 10 packets -> capture.pcap
```

## Tests

```bash
bash tests/test_scripts.sh            # everything below (+ shellcheck if installed); no real tcpdump/sudo needed
bash tests/test_menu.sh               # TUI library: navigation, editing, argv builder, config parser
python3 tests/test_web_dashboard.py   # web dashboard HTTP/API tests only
python3 tests/test_analyzer.py        # detection rules + evidence bundles (synthetic pcaps, no tcpdump)
make test                             # runs tests/test_scripts.sh
make lint                             # shellcheck, py_compile and node --check
```

`test_menu.sh` simulates keypresses and captures screen output to a temporary file, so it runs
in CI without a real terminal (`shellcheck` is optional locally; CI installs it).
`test_web_dashboard.py` starts the real dashboard server on a free loopback port with
`tests/fake_logger.py` standing in for `logger.sh` (no `tcpdump`, root or network needed), so it
covers validation, CSRF/Host/token guards (including `--allowed-host` forwarded domains),
preview, live capture start/stats/stop/remove, natural exit, overwrite conflicts, summaries,
download, delete, audit events (`GET /api/audit`, no token/CSRF leakage) and startup guards.
`test_analyzer.py` builds synthetic classic-libpcap files in memory/temp files (Ethernet, VLAN,
Linux SLL, raw IP, BSD NULL/LOOP, IPv4/IPv6, endianness, µs/ns) to exercise every rule and its
negatives, CLI formats/exit codes, `--alerts-file`, and evidence bundle contents/manifest
hashes through `logger.sh`.
`test_scripts.sh` runs both automatically when a working Python 3.8+ is found (`python3` or
`python`); it also checks install/uninstall in a temp prefix, the CLI contract (exit codes
`0`/`2`/`3`/`4`/`5`, JSON dry-run plan validated against `docs/tool-schema.json`), audit-log
events, and background sessions using fake `sudo`/`tcpdump` only — it never runs real `sudo
tcpdump`. Environment variables `TCDUMP_STATE_DIR`, `TCDUMP_AUDIT_LOG` and
`TCDUMP_AUDIT_DISABLED` are isolated inside the tests, so your real state directory is not
touched. Static checks cover the browser demo (`demo/`), the Pages workflow and `.devcontainer/`
(including shellcheck on the sandbox scripts), plus `node --check` on the demo scripts when Node
is installed.

## Decrypting TLS in Wireshark

1. Set `SSLKEYLOGFILE` (or use `-k`) before starting the browser.
2. In Wireshark: **Edit → Preferences → Protocols → TLS**.
3. Set **Pre-Master-Secret log filename** to the key log.
4. Open the captured `.pcap` and inspect the decrypted application data.

## Notes

- `-G` / `-C` only make sense together with `-w` (the logger always sets it).
- Capture files and key logs are ignored by `.gitignore` — keep them private.
