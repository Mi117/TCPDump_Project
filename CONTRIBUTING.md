# Contributing

Thanks for your interest in improving **TCPDump_Project**.

## Workflow

1. Fork the repository and create a feature branch:
   ```bash
   git checkout -b feature/my-feature
   ```
2. Make your changes in `src/`, `scripts/`, `config/` or `docs/`.
3. Lint and test locally:
   ```bash
   shellcheck src/*.sh scripts/*.sh tests/*.sh
   bash tests/test_scripts.sh              # shell + TUI + web dashboard checks
   python3 tests/test_web_dashboard.py     # web dashboard tests only (needs Python 3.8+)
   ```
4. Commit with a clear message:
   ```bash
   git commit -m "feat: add DNS filter preset"
   ```
5. Push and open a Pull Request.

## Guidelines

- Keep shell scripts POSIX-friendly where possible and quote variables.
- Keep the web dashboard Python 3.8+ **standard library only**; front-end assets in `src/web/`
  must stay dependency-free (no CDN, no inline scripts, DOM built with `textContent`).
- Never pass user input to a shell: build argv arrays (`logger.sh`, `web_dashboard.py`).
- Never commit capture files (`*.pcap`, `sslkeys.log`) — they may contain sensitive data.
- Update `docs/`, `ROADMAP.md` and `CHANGELOG.md` when adding features or fixing bugs.
- Test your changes on Linux (the project targets Linux guests / hosts); the web suite uses
  `tests/fake_logger.py`, so it runs without `tcpdump` or root on any OS with Python 3.8+.

## Reporting issues

Open a GitHub issue with:
- what you expected,
- what happened,
- the exact command and output.
