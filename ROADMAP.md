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

## Next — upcoming iterations (next months)

### Iteration 5 — Operations
- [ ] Install / packaging script (single-command setup)

## Future — Modern cybersecurity roadmap

### Agent-ready & safety
- [ ] `--dry-run` e output JSON/JSONL strutturato
- [ ] Codici di uscita stabili e schema machine-readable (`docs/tool-schema.json`)
- [ ] Safe-by-default (allowlist preset, modalità raw filter esplicita)
- [ ] Audit log locale delle azioni di cattura

### Background monitoring
- [ ] Sessioni di cattura: start/stop/status/tail
- [ ] Policy di retention/rotazione e servizio systemd utente

### Detection & response
- [ ] Rilevamenti basati su regole (SSH brute force, port scan, anomalie DNS, beaconing)
- [ ] Alert JSONL con evidenze e azioni consigliate
- [ ] Export "evidence bundle" (pcap + report + alert)

### Ecosystem integration
- [ ] Export SIEM/CSV/JSON
- [ ] Integrazioni opzionali Zeek/Suricata/Wireshark

## Ideas

- [ ] Capture scheduling and retention policies
- [ ] Automatic Wireshark integration
- [ ] Cross-platform support notes (macOS / BSD)
