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

## Next — upcoming iterations (next months)

### Iteration 3 — UX
- [ ] Interactive CLI menu (TUI)

### Iteration 4 — Platform
- [ ] Web dashboard interface to manage captures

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
