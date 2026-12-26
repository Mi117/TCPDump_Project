# Changelog

All notable changes to **TCPDump_Project** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

[Unreleased]: https://github.com/Mi117/TCPDump_Project/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/Mi117/TCPDump_Project/releases/tag/v1.1.0
[1.0.0]: https://github.com/Mi117/TCPDump_Project/releases/tag/v1.0.0
