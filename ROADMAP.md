# Roadmap

## Done

- [x] Core packet capture scripts (`scripts/checkspy.sh`, `scripts/key_extraction.sh`, `scripts/watchdog.sh`)
- [x] Unified logging tool (`src/logger.sh`)
- [x] Configuration example (`config/logger.conf.example`)
- [x] Documentation (`docs/USAGE.md`, `docs/ARCHITECTURE.md`)
- [x] Visual walkthrough (screenshots)
- [x] Initial repository setup
- [x] CI: shellcheck lint + script tests on every push
- [x] Filter presets (SSH, HTTP/HTTPS, DNS) in `src/logger.sh`
- [x] Live capture statistics / summary reports in `src/logger.sh`
- [x] Iteration 3 — UX: interactive CLI menu (TUI) in `src/menu.sh` + `src/logger.sh --menu`:
      capture wizard with command preview, quick presets, live monitor, summary-from-pcap,
      TLS helper, settings/config pager and help
- [x] Supporting CLI modes: `--dry-run` and `--report-from FILE`
- [x] Iteration 4 — Platform: local web dashboard (`src/web_dashboard.py`, `src/web/*`,
      `src/logger.sh --web`): start/stop captures with live logs, dry-run command preview,
      capture browser with text/JSON summary, download and delete; loopback-only by default
      with token, CSRF and Host-header protection
- [x] One-click browser sandbox (`demo/`, GitHub Pages): simulated dashboard, CLI and TUI
      with guided tour and install CTA — <https://mi117.github.io/TCPDump_Project/>
- [x] Real Codespaces sandbox (`.devcontainer/`): tcpdump + Python installed, real dashboard
      auto-started and opened on a forwarded port; web dashboard `--allowed-host` option for
      forwarded domains
- [x] Iteration 5 — Operations: per-user installer/uninstaller (`scripts/install.sh`,
      `scripts/uninstall.sh`, `Makefile`), `tcpdump-logger` / `tcpdump-logger-web` wrappers,
      single `VERSION` source, docs in the installed tree

### Agent-ready & safety
- [x] `--version`, `--dry-run --output-format json` and JSONL/text outputs
- [x] Stable exit codes (`0`/`2`/`3`/`4`/`5`) and machine-readable schema (`docs/tool-schema.json`,
      `docs/CLI_CONTRACT.md`)
- [x] Audit log (append-only JSONL, `0600`, `--audit-log`/`--no-audit`/`TCDUMP_AUDIT_DISABLED`,
      `GET /api/audit?limit=N` on the dashboard)
- [ ] Safe-by-default preset allowlist with an explicit raw-filter opt-in

### Background monitoring
- [x] Background capture sessions: `--session start|stop|status|tail|list|prune` with JSON output,
      clean `SIGINT` stop, state under `TCDUMP_STATE_DIR`/XDG state dir
- [x] Retention policy (`--session prune --older-than DAYS`) and optional systemd `--user` unit
      template (`config/tcpdump-capture@.service.example`)

### Detection & response
- [x] Rule-based detection in `src/analyzer.py`: `ssh-bruteforce`, `port-scan`, `dns-anomaly`
      (high volume, long qnames, many subdomains) on classic libpcap (Ethernet/VLAN/SLL/RAW/LOOP,
      IPv4/IPv6, µs/ns, LE/BE)
- [x] `--analyze FILE [--output-format jsonl|text] [--alerts-file PATH]`
- [x] Evidence bundle: `--evidence-bundle FILE --evidence-dir DIR` (pcap, text+JSON summary,
      alerts.jsonl, SHA-256 manifest, audit tail; duplicate runs get a `-2` suffix)

## Next — upcoming iterations (next months)

### Detection & response (next)
- [ ] Beaconing detection and recommended actions per alert
- [ ] Optional pcapng input (only classic libpcap today)

### Ecosystem integration
- [ ] Export SIEM/CSV/JSON
- [ ] Integrazioni opzionali Zeek/Suricata/Wireshark

## Ideas

- [ ] Capture scheduling and retention policies beyond manual `--session prune`
- [ ] Automatic Wireshark integration
- [ ] Cross-platform support notes (macOS / BSD)
