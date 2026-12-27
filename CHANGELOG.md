# Changelog

All notable changes to **TCPDump_Project** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.2.1] - 2026-12-27

Security and correctness patch from a full codebase audit. No new features; the
CLI contract is unchanged except that unsafe filter tokens are now rejected.

### Security

- **`tcpdump` option injection via `-f/--filter`**: filter words starting with `-`
  are rejected with exit `2` (HTTP `400` in the web dashboard; the TUI inherits the
  CLI check) before any capture or session starts, so a filter can no longer smuggle
  `-Z`, `-r`, `-w`, `-z` and similar options into `sudo tcpdump`. Filter word
  splitting also disables pathname expansion, so `*` stays a literal BPF token.
- **`uninstall.sh --purge` path guard**: the state directory derived from
  `TCDUMP_STATE_DIR` is canonicalized and refused (exit `2`, before anything is
  removed or printed) when it resolves to `/`, a top-level directory, `$HOME`,
  `$HOME/.local[/state]`, `$XDG_STATE_HOME`, the temp root, or `$PWD`.
- **Installer wrapper quoting**: generated `tcpdump-logger` / `tcpdump-logger-web`
  wrappers now single-quote the installed logger path, so shell metacharacters in
  `PREFIX` (`$(...)`, backticks, quotes) are never evaluated when a wrapper runs.

### Fixed

- **JSON escaping**: `json_escape` in `src/logger.sh` now escapes every C0 control
  character and DEL as `\u00XX` (plus the existing short escapes), so the audit log,
  `--dry-run --output-format json`, `--summary-format json` and session JSON are
  always valid JSON even for inputs containing ESC, VT, etc.
- **Private state directories**: the state root, `sessions/` and per-session
  directories are created with mode `0700` (and existing session dirs are tightened);
  newly created web audit parent directories are also chmod'd `0700`. `audit.jsonl`
  remains `0600`.
- **Session JSON hardening**: `--session status|list --output-format json` validates
  `argv.json` as a JSON array of strings (tampered or corrupt files fall back to
  `[]`) and emits `null` for non-numeric `pid`, timestamps and exit codes instead of
  splicing raw file contents.
- **`make demo`**: now runs `$(PYTHON) -m http.server 8000 --directory demo`, matching
  `docs/SANDBOX.md`, instead of calling the non-existent `node demo/serve.mjs`.

### Changed

- Browser demo rejects `-`-prefixed filter tokens with the same message as the CLI,
  keeping the sandbox honest; version strings synced to `1.2.1`.
- Docs updated: `docs/CLI_CONTRACT.md` (filter rules, exit-code trigger, directory
  modes, session JSON fallbacks, version), `docs/USAGE.md` (`--purge` guard, version),
  `docs/tool-schema.json` and `docs/ARCHITECTURE.md` (version).

## [1.2.0] - 2026-12-27

Executes the rest of the roadmap: per-user installer, agent-ready CLI contract, local audit
log, background capture sessions, rule-based detection and evidence bundles.

### Added

- **Installer / uninstaller** (`scripts/install.sh`, `scripts/uninstall.sh`, `Makefile`):
  - `install.sh [--prefix DIR] [--dry-run] [--with-tcpdump]` copies the toolkit into
    `PREFIX/lib/tcpdump-toolkit/` (default `PREFIX=~/.local`, no root needed) and writes
    marked wrappers `PREFIX/bin/tcpdump-logger` (CLI/TUI/analyzer, `TCDUMP_PROG_NAME=tcpdump-logger`)
    and `PREFIX/bin/tcpdump-logger-web` (dashboard, captures default to `$PWD/captures`).
    Re-running upgrades in place; `--dry-run` changes nothing.
  - `uninstall.sh [--prefix DIR] [--dry-run] [--purge]` removes only wrapper files carrying
    the generated marker and the installed lib directory, never `.pcap` files; `--purge`
    additionally removes the state directory (sessions + audit log); safe to run twice.
  - `Makefile` targets: `install`, `dry-run-install`, `uninstall`, `test`, `lint`, `version`,
    `demo`, `help`.
  - Single version source: new [`VERSION`](VERSION) file (`1.2.0`) read by `src/logger.sh`
    and `src/web_dashboard.py` (with an embedded fallback).
- **Agent-ready CLI contract** ([`docs/CLI_CONTRACT.md`](docs/CLI_CONTRACT.md),
  [`docs/tool-schema.json`](docs/tool-schema.json)):
  - `--version` prints `<prog> <version>` (`TCDUMP_PROG_NAME` overrides the program name).
  - Stable exit codes: `0` success, `2` usage/validation error, `3` missing dependency
    (`tcpdump`, Python 3.8+), `4` not found (report/analyze/evidence file, session),
    `5` runtime/capture failure.
  - `--dry-run --output-format json` prints one JSON plan (`tool`, `version`, `dry_run`,
    `argv`, `display`, `interface`, `output`, `preset`, `preset_expression`, `filter`,
    `user_filter`, `count`, `rotate_time`, `rotate_size`, `stats_interval`, `summary`,
    `summary_format`, `ssl_keys`, `requires_sudo`, `tcpdump_available`, `will_execute` and
    `session` for `--session start`); notices are suppressed so stdout is only the JSON.
    `--dry-run` no longer requires `tcpdump` to be installed.
  - `--output-format text|json` for dry-run and session output, `jsonl|text` for `--analyze`;
    invalid combinations exit `2`.
- **Audit log** (`src/logger.sh`, `src/web_dashboard.py`):
  - Append-only JSON Lines log (one event per action: `ts`, `tool`, `version`, `action`,
    `result`, `user` + action fields), file mode `0600`, best effort (never breaks a command).
  - Default path `<state>/audit.jsonl` where `<state>` = `TCDUMP_STATE_DIR` →
    `$XDG_STATE_HOME/tcpdump-toolkit` → `~/.local/state/tcpdump-toolkit`; `--audit-log PATH`,
    `TCDUMP_AUDIT_LOG`, `--no-audit`, `TCDUMP_AUDIT_DISABLED=1`.
  - CLI actions: `preview`, `capture_start`, `capture_end`, `report`, `analyze`, `evidence`,
    `session_start`, `session_stop`, `session_prune`; web actions (`tool:"web"`): `preview`,
    `start`, `stop`, `end`, `summary`, `delete`, `remove_session`.
  - Web options `--audit-log PATH` / `--no-audit` and read-only `GET /api/audit?limit=N`
    (1–500, default 100; returns `{enabled, path, events}`; same Host/token guards as other
    `/api/*` routes). Tokens, CSRF secrets and key material are never logged.
- **Background sessions** (`--session start|stop|status|tail|list|prune`, `--session-name`,
  `--lines`, `--older-than`):
  - State under `<state>/sessions/<name>/{pid,started_at,ended_at,exit_code,stop_requested,output,argv.json,session.log}`;
    children run detached (`setsid` when available), inherit the audit log, write
    `capture_start`/`capture_end` events and a summary report.
  - `start` validates options and `tcpdump`, refuses to overwrite a running session (exit `5`),
    fails with exit `5` if the child exits immediately (prints the log tail), replaces a
    finished session of the same name; default name `default`; names validated against
    `[A-Za-z0-9][A-Za-z0-9_.-]{0,31}` (invalid → exit `2`).
  - `stop` sends `SIGINT` to the process group (summary flush), escalates to `TERM`/`KILL`,
    records `stop_requested`, and is idempotent (`already_stopped`).
  - `status`/`start` print text or JSON (`--output-format json`), `list` prints a table or a
    JSON array, `tail` prints the last `N` log lines, `prune` deletes finished sessions older
    than `DAYS` (running ones are skipped).
  - Optional systemd `--user` unit template:
    [`config/tcpdump-capture@.service.example`](config/tcpdump-capture@.service.example).
- **Detection & evidence** (`src/analyzer.py`, standard library only; `--analyze FILE`,
  `--alerts-file PATH`, `--evidence-bundle FILE --evidence-dir DIR`):
  - Classic libpcap reader: little/big endian, microsecond/nanosecond magic, link types
    Ethernet (with 802.1Q/802.1ad VLAN tags), Linux SLL, raw IP, BSD `NULL`/`LOOP`;
    IPv4 + IPv6 (extension headers), TCP/UDP; malformed packets skipped, truncated tails
    tolerated; pcapng rejected with exit `5`; limits 200,000 packets and 50 alerts per rule.
  - Rules: `ssh-bruteforce` (≥ 8 SYNs to port 22 per source/destination within 60 s, high),
    `port-scan` (≥ 10 distinct TCP ports within 10 s, medium; escalates once to high at ≥ 20
    ports, 30 s cooldown), `dns-anomaly` (high-volume: ≥ 20 queries per qname/60 s, medium;
    long-qname: ≥ 60 chars, low; many-subdomains: ≥ 15 distinct qnames under one base domain
    within 60 s, high).
  - Alerts are JSONL (`ts`, `rule`, `severity`, `message`, `src`, optional `dst`, `count`,
    `window_seconds`, `details`) or text; `--alerts-file` writes them to a file and prints
    `[analyze] N alert(s) ...` on stderr.
  - Evidence bundle: `DIR/evidence-<stem>-<UTCstamp>/` (suffix `-2`, `-3`, ... on collision)
    containing a byte-for-byte copy of the pcap, `summary.txt` + `summary.json` (produced via
    `logger.sh --report-from`), `alerts.jsonl` and `manifest.json` (`tool`, `version`,
    `created_at`, `source`, `source_file`, `packets_analyzed`, `alerts` totals/by_rule,
    `summary` paths, `command.argv`, `audit` path + last ≤ 20 events, SHA-256 `files` list).
    Partial bundles are removed on failure.
- **Browser sandbox (demo) synced to 1.2.0**: CLI tab adds `--version`,
  `--output-format json|text|jsonl`, `--dry-run --output-format json` (same field names as
  `logger.sh`), accepts `--session/--audit-log/--no-audit`, honest "[sandbox] ... not simulated"
  notes for `--analyze`, `--evidence-bundle`, `--alerts-file` and non-dry-run `--session`;
  version strings updated; CTA shows the installer.
- **Tests**:
  - `tests/test_analyzer.py` (new): synthetic pcap builder covering all three rules and their
    thresholds/negatives, link types, endianness, µs/ns precision, VLAN, IPv6, TCP options,
    malformed/truncated input, bad magic/pcapng errors, CLI formats/exit codes, `--alerts-file`,
    and `--evidence-bundle` (contents, manifest SHA-256/counts/audit tail, `-2` suffix,
    `--no-audit`, failure cleanup) through `logger.sh`.
  - `tests/test_web_dashboard.py`: `test_12_audit_log` (audit events for preview/start/end/stop/
    summary/delete, `GET /api/audit`, limit validation, no token/CSRF leakage, `0600` mode,
    `--no-audit`); tests default to `TCDUMP_AUDIT_DISABLED=1` so they never write to the real
    state directory.
  - `tests/test_scripts.sh`: installer/uninstaller checks (temp prefix, wrappers, idempotent
    reinstall, uninstall keeps captures and unmarked scripts, `--purge`), CLI contract checks
    (exit codes 0/2/3/4/5, restricted PATH, JSON dry-run fields + schema validation via
    `docs/tool-schema.json`, session dry-run plan), audit log checks (preview/report/capture
    events, `--no-audit`, `TCDUMP_AUDIT_DISABLED`, `XDG_STATE_HOME` default, `0600` mode) and
    background session checks (start/status/tail/list/stop/restart/exit/prune/errors, failed
    immediate start, audit correlation) using fake `sudo`/`tcpdump` only.
- **Documentation**: `docs/CLI_CONTRACT.md`, `docs/tool-schema.json`; README, `docs/USAGE.md`,
  `docs/ARCHITECTURE.md`, `docs/SANDBOX.md`, `ROADMAP.md` updated for 1.2.0.

### Fixed

- `--stats-interval`/`--summary` capture finalisation now escalates `SIGINT` → `SIGTERM` →
  `SIGKILL` for the child tcpdump so a session stop can never hang when the child ignores
  `SIGINT`; the summary report receives the output path explicitly.
- Web dashboard tests no longer write to the developer's real state directory.

## [1.1.0] - 2026-12-26

Adds a one-click "try it" path: an instant, safe browser sandbox (GitHub Pages) and a
real Linux sandbox in GitHub Codespaces, both reachable from README and demo buttons.

### Added

- **Instant browser sandbox (`demo/`, GitHub Pages)** — <https://mi117.github.io/TCPDump_Project/>:
  a static, dependency-free site (no CDN, no backend, no inline scripts; CSP
  `connect-src 'none'`) that launches with one click and boots a simulated workspace.
  - **Web Dashboard** tab mirroring `src/web/`: new-capture form with the same validation
    rules, dry-run command preview, start/stop/remove sessions with streaming tcpdump-style
    packets and `[stats]` lines, captured-file table with text/JSON summary
    (`--report-from`), download (valid classic libpcap files built in the browser) and
    delete, plus two seeded demo captures.
  - **Terminal · CLI** tab supporting `--help`, `--dry-run` (presets, filters, rotation,
    stats interval, TLS key path), `--list-interfaces`, `--report-from` (text/JSON),
    `--web`, `--menu` and `clear`.
  - **Interactive TUI** tab mirroring `src/menu.sh`: capture wizard with live preview, quick
    presets, live monitor, summary from PCAP, TLS/Wireshark helper, settings, help and exit,
    driven by clicks or keyboard.
  - Guided 6-step tour (sticky controls, auto-scroll to each target, skip/explore), skippable
    boot intro, reset, reduced-motion support, and an install CTA with copyable commands and
    honest "simulated, no real capture" labelling.
  - Everything is simulated with in-page timers; nothing leaves the browser and no real
    traffic is captured.
- **Real sandbox in GitHub Codespaces (`.devcontainer/`)**: `devcontainer.json` installs
  `tcpdump` and Python 3 (`setup.sh`), starts the real `src/logger.sh --web` dashboard on
  `127.0.0.1:8080` (`start-demo.sh`, idempotent, with health check) and forwards/opens port
  8080 in the browser; the Codespaces forwarded host name is allow-listed automatically.
- **`--allowed-host HOST` (repeatable)** for `src/web_dashboard.py` and
  `src/logger.sh --web`: accept one extra `Host` header value (validated, lowercased) besides
  the loopback names, so the loopback-bound dashboard works behind port forwarders such as
  `<codespace>-8080.app.github.dev`.
- **GitHub Pages workflow** (`.github/workflows/pages.yml`) deploying `demo/` on pushes to
  `master` that touch `demo/` or the workflow (plus `workflow_dispatch`).
- **Tests**: `tests/test_web_dashboard.py` gains
  `test_11_allowed_hosts_for_forwarded_domains` (allowed forwarded host accepted with and
  without `:port`, other forwarded hosts and `evil.example` rejected with 403) and an invalid
  `--allowed-host` startup guard; `tests/test_scripts.sh` checks the demo assets (local
  scripts/styles only, no network APIs, `node --check` when Node is available), the Pages
  workflow, `devcontainer.json` wiring and shebang/`bash -n`/shellcheck for
  `.devcontainer/*.sh`.
- **Documentation**: `docs/SANDBOX.md`; README hero buttons, "Try it first" section, updated
  structure tree and options; usage/architecture notes for the sandboxes and
  `--allowed-host`.

### Changed

- `src/web_dashboard.py` version bumped to `1.1.0` (reported by `--version` and `/api/state`);
  the demo landing page and footer now reference `v1.1.0`.

## [1.0.0] - 2026-12-26

First tagged release, completing the first four roadmap iterations: the unified
`tcpdump` logging CLI, filter presets, live statistics and summary reports, the
interactive terminal UI and the local web dashboard.

### Added

- **Unified logging CLI** (`src/logger.sh`): `tcpdump` wrapper with interface and
  BPF filter selection, output path, packet count, time/size rotation and TLS key
  logging (`-k` / `SSLKEYLOGFILE`).
- **Filter presets** (Iteration 1): `--preset ssh | http | https | http-https`
  (alias `web`) `| dns`, combinable with custom filters (`and`).
- **Live statistics and summary reports** (Iteration 2): `--stats-interval`,
  `--summary`, `--summary-file`, `--summary-format text|json` and
  `--report-from FILE` (reuses the summary engine on existing captures; includes
  best-effort top source IPs, top destination ports and an optional tshark
  protocol hierarchy).
- **Interactive CLI menu (TUI)** (Iteration 3): `./src/logger.sh --menu` or
  `./src/menu.sh` — capture wizard with live command preview, quick presets, live
  monitor, summary from an existing PCAP, TLS/Wireshark helper, settings with a
  scrollable config pager and help. Pure bash + ANSI (no whiptail/dialog/gum),
  `NO_COLOR` friendly, requires a TTY.
- **Local web dashboard** (Iteration 4): `./src/logger.sh --web` or
  `python3 src/web_dashboard.py` — dependency-free Python 3.8+ standard-library
  server (`ThreadingHTTPServer`) plus a single-page front-end in `src/web/`
  (`index.html`, `app.css`, `app.js`, `favicon.svg`; no CDN, no inline scripts).
  - start/stop/remove capture sessions with a live log viewer (last 400 lines,
    stdout + stderr merged);
  - dry-run command preview (`logger.sh --dry-run`) and interface discovery (`-D`);
  - capture browser with size/mtime, text/JSON summary, download and delete;
  - graceful stop sends SIGINT to the logger process group (SIGTERM, then kill),
    so `logger.sh` can flush its summary report.
- **Dashboard security controls**: loopback bind (`127.0.0.1`) by default;
  non-loopback binds require `--token` / `TCDUMP_WEB_TOKEN` (`X-Auth-Token`,
  constant-time comparison); per-process CSRF token (`X-CSRF-Token`) on every
  `POST`/`DELETE`; `Host` header allowlist on loopback binds (DNS-rebinding guard);
  strict `Content-Security-Policy`, `X-Frame-Options: DENY`, `nosniff`,
  `no-referrer`, `no-store`; argv-only `subprocess` execution (no shell); strict
  server-side validation of presets, interfaces, numbers and output names; capture
  paths and capture names confined to the capture directory.
- **Agent-ready helpers**: `--dry-run` and `--report-from FILE` in `src/logger.sh`,
  consumed by the TUI and the web dashboard.
- **Tests**:
  - `tests/test_scripts.sh` — shebangs, `bash -n`, shellcheck, CLI smoke checks,
    plus runners for the menu and web suites;
  - `tests/test_menu.sh` — TUI library checks with simulated keypresses (no TTY);
  - `tests/test_web_dashboard.py` + `tests/fake_logger.py` — 10 HTTP/API integration
    tests against the real server on an ephemeral loopback port with a
    deterministic logger stand-in (assets/headers, Host/CSRF/token guards,
    validation, preview/no-shell, live capture start/stats/stop/remove, natural
    exit, overwrite/rotated-chunk conflicts, summaries, download, delete, startup
    guards);
  - all suites run in GitHub Actions CI.
- **Documentation**: README walkthrough and quick start, `docs/USAGE.md`,
  `docs/ARCHITECTURE.md`, `ROADMAP.md`, `CONTRIBUTING.md`, this `CHANGELOG.md`.
- **CI**: GitHub Actions workflow (`.github/workflows/ci.yml`) that installs
  shellcheck, sets up Python 3 and runs `bash tests/test_scripts.sh` on every push
  and pull request.
- **Project hygiene**: `.gitignore` for capture files, TLS key logs and Python
  bytecode; `.gitattributes` enforcing LF for scripts, docs and web assets;
  MIT license.

### Changed

- `src/menu.sh` is a pure front-end over `src/logger.sh`: it builds argv arrays
  (never `eval`) and hands execution to the backend; `config/logger.conf` is parsed
  as data for an allowlisted set of keys and is never sourced.
- The web dashboard runs `src/logger.sh` with `--summary` (and `--stats-interval`
  when configured), keeping all capture logic in the backend.

### Fixed

- `--report-from` and `--summary` no longer abort under `set -euo pipefail` when
  `tcpdump`, `tshark` or `capinfos` fail on a truncated, foreign or non-PCAP file:
  the packet count falls back to `N/A` and the size to `0` when a file cannot be
  read, so text and JSON reports are always produced. This fixes the smoke checks
  failing on Linux CI runners where `tcpdump` is installed.

[Unreleased]: https://github.com/Mi117/TCPDump_Project/compare/v1.2.1...HEAD
[1.2.1]: https://github.com/Mi117/TCPDump_Project/releases/tag/v1.2.1
[1.2.0]: https://github.com/Mi117/TCPDump_Project/releases/tag/v1.2.0
[1.1.0]: https://github.com/Mi117/TCPDump_Project/releases/tag/v1.1.0
[1.0.0]: https://github.com/Mi117/TCPDump_Project/releases/tag/v1.0.0
