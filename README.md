# TCPDump_Project — Build a Network Logging Tool

[![CI](https://github.com/Mi117/TCPDump_Project/actions/workflows/ci.yml/badge.svg)](https://github.com/Mi117/TCPDump_Project/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Mi117/TCPDump_Project)](https://github.com/Mi117/TCPDump_Project/releases)
![License](https://img.shields.io/badge/license-MIT-blue)
![Platform](https://img.shields.io/badge/platform-Linux-informational)
![Built with](https://img.shields.io/badge/built%20with-tcpdump%20%2B%20bash%20%2B%20python-1f425f)

A personal cybersecurity project that builds a **network logging tool** on top of
**`tcpdump`** — capturing, filtering, rotating and decrypting network traffic — run
inside a **Debian / Kali Linux VM** on **Oracle VirtualBox**.

The repository contains the coursework task scripts (kept as evidence), a unified
logging CLI, documentation, tests, CI linting and a screenshot walkthrough as visual proof.

---

## What is tcpdump?

`tcpdump` is a command-line packet capture utility for Unix-like systems (Linux / BSD / macOS).
It requires superuser privileges and captures raw network packets. It supports:

- capturing on any interface — `-i <iface>`
- filtering by protocol, host, port, source and destination — `host`, `src`, `dst`, `port`
- writing captures to a file — `-w file.pcap`, and reading them back — `-r file.pcap`
- rotating capture files by time and size — `-G <seconds>`, `-C <megabytes>`
- different display formats — `-A` (ASCII), `-XX` (hex), `-#` (line numbers), `-tttt` (timestamps)

> `tcpdump` does **not** decrypt encrypted traffic by itself. Decryption is done in
> Wireshark using TLS keys exported by the browser through `SSLKEYLOGFILE`.

## What this project does

The project implements the objectives of the *"Analyze Network Traffic with TCPDump:
Build a Logging Tool"* coursework:

1. **Getting started** — capture traffic with `sudo tcpdump`; superuser is required and
   encrypted payloads are not readable natively.
2. **Shell script + targeting** — build the logging script; list interfaces (`-D`),
   isolate one interface (`-i`), limit capture by host / IP / source / destination / port.
3. **Save and read** — write captures with `-w`, read them with `-r`, analyse with Wireshark.
4. **Sequential dumps** — rotate files by time (`-G`) and size (`-C`).
5. **SSL keys + Wireshark** — export `SSLKEYLOGFILE` and point Wireshark at the
   TLS pre-master-secret log to decode encrypted traffic.

## Features

- **Unified logging CLI** — `src/logger.sh` wraps tcpdump: interface, filter/preset
  (SSH, HTTP/HTTPS, DNS), output, packet count, time/size rotation and TLS key logging
  in one command.
- **Live stats & summary report** — `--stats-interval` prints live capture statistics;
  `--summary` / `--summary-file` produce a text or JSON summary report at the end.
- **Interactive CLI menu (TUI)** — `./src/logger.sh --menu` (or `./src/menu.sh`) launches a
  keyboard-driven interface: capture wizard with live command preview, quick presets,
  live monitor, summary from an existing pcap, TLS helper, settings with a paged config
  viewer and help. Pure bash + ANSI, no extra UI dependencies, `NO_COLOR` friendly.
- **Local web dashboard** — `./src/logger.sh --web` serves a single-page dashboard
  (Python 3.8+ standard library only, no CDN assets): start/stop captures with a live log
  viewer, preview commands (`--dry-run`), list/download/delete `.pcap` files and generate
  text/JSON summaries (`--report-from`). Binds to `127.0.0.1` by default, with token,
  CSRF and Host-header protection.
- **Agent-ready CLI helpers** — `--dry-run` prints the exact tcpdump command without
  executing it; `--report-from FILE` builds a summary report from an existing `.pcap`.
- **Task scripts** — the original course scripts, cleaned up and linted.
- **Safe by default** — capture files and key logs are ignored by git.
- **Documented** — architecture and usage guides in `docs/`.
- **Tested** — `tests/test_scripts.sh` runs shebang/syntax checks, CLI smoke tests, the
  simulated-key TUI suite (`tests/test_menu.sh`) and the web dashboard integration tests
  (`tests/test_web_dashboard.py`); CI also runs `shellcheck`.
- **Extensible** — `logger.sh` is the single capture backend for the CLI, TUI and web dashboard.

## Repository structure

```text
TCPDump_Project/
├── README.md
├── CHANGELOG.md                  # release history (Keep a Changelog)
├── LICENSE                       # MIT
├── CONTRIBUTING.md
├── ROADMAP.md
├── .gitattributes                # enforces LF for scripts / docs / web assets
├── .gitignore                    # never commit pcaps / key logs / Python cache
├── .github/workflows/
│   └── ci.yml                    # CI: shellcheck + CLI + TUI + web tests
├── src/
│   ├── logger.sh                 # unified logging CLI (main tool)
│   ├── menu.sh                   # interactive CLI menu (TUI front-end)
│   ├── web_dashboard.py          # local web dashboard server (stdlib only)
│   └── web/                      # dashboard front-end (no CDN, no inline JS)
│       ├── index.html
│       ├── app.css
│       ├── app.js
│       └── favicon.svg
├── scripts/
│   ├── checkspy.sh               # SSH capture (port 22)
│   ├── key_extraction.sh         # SSL keys + capture to a host
│   └── watchdog.sh               # short packet-count capture
├── config/
│   └── logger.conf.example       # example configuration
├── tests/
│   ├── test_scripts.sh           # syntax + smoke checks + runs menu/web suites
│   ├── test_menu.sh              # TUI checks (simulated keys, no TTY needed)
│   ├── test_web_dashboard.py     # dashboard HTTP/API integration tests
│   └── fake_logger.py            # deterministic logger.sh stand-in for web tests
├── docs/
│   ├── ARCHITECTURE.md
│   ├── USAGE.md
│   ├── TCP Dump_Tasks breakdown.pdf
│   └── TCPDump Quick Reference.pdf
└── screenshots/                  # walkthrough images (see screenshots/README.md)
```

## Quick start

```bash
git clone https://github.com/Mi117/TCPDump_Project.git
cd TCPDump_Project

sudo apt update && sudo apt install -y tcpdump   # capture engine
chmod +x src/logger.sh src/menu.sh scripts/*.sh tests/*.sh

./src/logger.sh --help
./src/logger.sh --menu        # interactive TUI
./src/logger.sh --web         # web dashboard -> http://127.0.0.1:8080/
```

> The web dashboard only needs **Python 3.8+** (standard library). Captures still run
> through `src/logger.sh` → `sudo tcpdump`, so set up passwordless sudo for `tcpdump`
> or start the dashboard with `sudo`.

### Unified logging tool

```bash
# Capture everything -> capture.pcap (rotate every 600 s / 2 MB)
./src/logger.sh

# SSH traffic only
./src/logger.sh -f "port 22" -o proof.pcap

# HTTPS on a specific interface
./src/logger.sh -i eth0 -f "port 443" -o https.pcap

# Watchdog: 10 packets to one host, rotate 15 s / 1 MB
./src/logger.sh -c 10 -f "host 10.0.2.15" -t 15 -s 1 -o capture.pcap

# TLS key logging for Wireshark decryption
./src/logger.sh -k /home/kali/tcpdump_project/sslkeys.log -f "host example.com"

# List available interfaces
./src/logger.sh -D

# Filter presets (Iteration 1)
./src/logger.sh --preset ssh -o ssh.pcap
./src/logger.sh --preset http-https -i eth0 -o web.pcap
./src/logger.sh --preset dns -f "host 8.8.8.8" -o dns.pcap

# Live stats & summary report (Iteration 2)
./src/logger.sh --preset dns --stats-interval 5 -o dns.pcap
./src/logger.sh --preset ssh --summary -o ssh.pcap
./src/logger.sh -i eth0 -f "port 443" --stats-interval 2 --summary-file report.txt -o https.pcap

# Interactive CLI menu (Iteration 3)
./src/logger.sh --menu
./src/menu.sh

# Local web dashboard (Iteration 4) -> http://127.0.0.1:8080/
./src/logger.sh --web
./src/logger.sh --web --port 9000 --capture-dir ~/captures
./src/logger.sh --web --port 8080 --token "$(openssl rand -hex 16)"
TCDUMP_WEB_TOKEN=change-me ./src/logger.sh --web --host 0.0.0.0

# Preview the command without capturing / report from an existing pcap
./src/logger.sh --dry-run --preset dns -i eth0 -o dns.pcap
./src/logger.sh --report-from capture.pcap --summary-format json --summary-file summary.json
```

| Flag | Meaning |
|---|---|
| `-i, --interface IFACE` | interface to capture on (default `any`) |
| `-f, --filter EXPR` | tcpdump/BPF filter expression |
| `-p, --preset NAME` | filter preset: `ssh`, `http`, `https`, `http-https` (`web`), `dns` |
| `--stats-interval SEC` | live capture stats every SEC seconds (0 = off) |
| `--summary` | print capture summary report at the end |
| `--summary-file PATH` | write summary report to PATH |
| `--summary-format FORMAT` | `text` | `json` (default: `text`) |
| `--report-from FILE` | summary report from an existing `.pcap` (no capture) |
| `-m, --menu` | launch the interactive CLI menu (TUI) |
| `--web [OPTS...]` | launch the local web dashboard (remaining options go to `web_dashboard.py`) |
| `--dry-run` | print the tcpdump command without executing it |
| `-o, --output FILE` | output pcap (default `capture.pcap`) |
| `-t, --rotate-time SEC` | rotate every `SEC` seconds (`0` = off) |
| `-s, --rotate-size MB` | rotate after `MB` megabytes (`0` = off) |
| `-c, --count N` | stop after `N` packets (`0` = unlimited) |
| `-k, --ssl-keys PATH` | export `SSLKEYLOGFILE=PATH` |
| `-D, --list-interfaces` | list interfaces and exit |
| `-h, --help` | show help |

### Web dashboard

```bash
./src/logger.sh --web [--host 127.0.0.1] [--port 8080] [--capture-dir captures] [--token TOKEN]
# or directly:
python3 src/web_dashboard.py --help
```

The dashboard is a dependency-free local server (`src/web_dashboard.py`, Python 3.8+
standard library) with a single-page front-end (`src/web/index.html`, `app.css`, `app.js`):

- **New capture** form: interface (with discovered interfaces), preset, BPF filter, output
  name, packet count, rotation time/size, live stats interval, optional SSL key log,
  overwrite flag — with **Preview command** (`logger.sh --dry-run`) and **Start capture**.
- **Sessions** panel: live log for each capture (last 400 lines), stdout + stderr merged,
  **Stop** (SIGINT to the logger process group so `logger.sh` can write its summary) and
  **Remove** for finished sessions.
- **Captured files**: list `.pcap` files in the capture directory, show size/modified time,
  **Summary** (text / JSON via `logger.sh --report-from`), **Download** and **Delete**
  (blocked while a capture is writing the file).

Security defaults:

- Listens on `127.0.0.1` only. Binding to a non-loopback address (e.g. `--host 0.0.0.0`)
  requires `--token TOKEN` or `TCDUMP_WEB_TOKEN` (entered in the UI or passed as
  `/?token=...` once; the API checks the `X-Auth-Token` header).
- A per-process CSRF token (`X-CSRF-Token`) is required for every `POST`/`DELETE`.
- Loopback binds only accept `Host: 127.0.0.1`, `localhost` or `[::1]` (DNS-rebinding guard).
- `logger.sh` runs as an argv array (never through a shell); inputs are validated and
  capture names are confined to the capture directory; responses carry a strict CSP,
  `X-Frame-Options: DENY` and `nosniff`.
- Traffic is plain HTTP: for remote access use an SSH tunnel or a TLS reverse proxy.
  See [`docs/USAGE.md`](docs/USAGE.md#web-dashboard-iteration-4) for the full option/API reference.

### Task scripts

```bash
sudo ./scripts/checkspy.sh        # SSH capture            -> proof.pcap
sudo ./scripts/key_extraction.sh  # SSL keys + NASA host   -> capture.pcap
sudo ./scripts/watchdog.sh        # 10 packets to a host   -> capture.pcap
```

### Running the checks

```bash
bash tests/test_scripts.sh              # syntax, smoke checks, menu library, web suite (+ shellcheck if installed)
bash tests/test_menu.sh                 # TUI library only (also run by test_scripts.sh)
python3 tests/test_web_dashboard.py     # web dashboard HTTP/API tests only (uses tests/fake_logger.py)
```

---

## Walkthrough — visual proof

Every step below is documented with a screenshot from the lab VM.
A short index of all images is in [`screenshots/README.md`](screenshots/README.md).

### Environment

Debian/Kali Linux running inside Oracle VirtualBox — the environment used for every capture.

![Kali Linux running in Oracle VirtualBox](screenshots/environment-virtualbox-kali.png)

### Task 1 — Basic commands

The starting point: capturing live traffic with `tcpdump` and reading the verbose output
(timestamps, ARP/DNS/TCP summaries, flags and sequence numbers).

![Basic tcpdump commands](screenshots/task1-basic-commands.png)

Adding detail to the output — protocol decoding, lengths and packet structure.

![Detailed basic commands](screenshots/task1-basic-commands-detailed.png)

### Task 2 — Shell script and targeting

**List the interfaces** available to the capture engine:

```bash
sudo tcpdump -D
```

![Listing interfaces with tcpdump -D](screenshots/task2-list-interfaces.png)

Output of `-D`: `eth0` (connected), `any` (pseudo-device for all interfaces), `lo` (loopback),
plus bluetooth / netfilter / D-Bus interfaces.

![tcpdump -D output](screenshots/task2-tcpdump-d-output.png)

**Isolate one interface** with `-i`:

```bash
sudo tcpdump -i eth0
```

![Isolating an interface with -i](screenshots/task2-isolate-interface.png)

Capturing only on `eth0` — DNS queries, ARP replies and the first TLS handshake packets
are visible while other interfaces are ignored.

![Capturing on eth0](screenshots/task2-capture-on-eth0.png)

**Target the traffic** with host / source / destination / port filters:

```bash
sudo tcpdump host <host>
sudo tcpdump src <ip> / dst <ip> / port <n>
```

![Filtering by src, dst, port, host](screenshots/task2-filter-src-dst-port-host.png)

**Build the logging scripts** in `~/tcpdump_project` and make them executable:

```bash
ls -al
chmod 777 watchdog.sh
```

![Project scripts listing](screenshots/task2-project-scripts-listing.png)

![Making the script executable](screenshots/task2-chmod-script.png)

The script itself (`watchdog.sh`) in VS Code — a shebang line plus a single `tcpdump`
command with packet count, size and time limits:

![watchdog.sh in VS Code](screenshots/task2-watchdog-script-vscode.png)

### Task 3 — Save and read captures

**Write the capture to a file:**

```bash
sudo tcpdump -w capture.pcap
```

![Creating the capture file](screenshots/task3-create-capture-file.png)

**Read it back** with `tcpdump -r` — or notice that opening a `.pcap` in a text editor
shows only binary data:

![Raw pcap in VS Code](screenshots/task3-pcap-raw-in-vscode.png)

That is why the capture is analysed in **Wireshark**, which decodes each layer and shows
the application data (still encrypted at this stage):

![Wireshark showing encrypted application data](screenshots/task3-wireshark-encrypted-data.png)

### Task 4 — Sequential dumps (rotation)

**Limit file size** so a long capture cannot fill the disk — here 1 MB per file:

```bash
sudo tcpdump -w capture.pcap -C 1
```

![Capturing with a 1 MB size limit](screenshots/task4-size-limit-1mb.png)

**Rotate by time and size** (`-G` seconds, `-C` megabytes), producing multiple numbered
capture files instead of one large dump:

```bash
sudo tcpdump -w capture.pcap -G 600 -C 1
```

![Multiple capture files](screenshots/task4-multiple-capture-files.png)

### Task 5 — SSL keys and Wireshark decryption

**Export the TLS keys** from the browser and capture the target host:

```bash
export SSLKEYLOGFILE=/home/kali/tcpdump_project/sslkeys.log
/usr/bin/google-chrome-stable &
sudo tcpdump host apd.nasa.gov -w capture.pcap -G 600 -C 1
```

![key_extraction.sh script](screenshots/task5-key-extraction-script.png)

**Configure Wireshark** — open *Edit → Preferences*:

![Wireshark Edit → Preferences](screenshots/task5-wireshark-preferences.png)

…then select **Protocols → TLS** and set the *Pre-Master-Secret log filename* to the
key log created above:

![Wireshark Protocols → TLS](screenshots/task5-wireshark-protocols-tls.png)

**Result** — the captured traffic to `apd.nasa.gov` decoded in Wireshark (TLS 1.2
Client Hello / Server Hello, cipher suites, handshake messages with the SNI visible):

![TLS handshake to apd.nasa.gov in Wireshark](screenshots/task5-nasa-tls-handshake.png)

---

## Documentation

- [`docs/USAGE.md`](docs/USAGE.md) — detailed usage guide and Wireshark setup
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — repository design and extension points
- [`CHANGELOG.md`](CHANGELOG.md) — release history and notable changes
- [`ROADMAP.md`](ROADMAP.md) — planned features
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — contribution workflow
- [`screenshots/README.md`](screenshots/README.md) — index of all walkthrough images

## Roadmap

Current release: [`v1.0.0`](https://github.com/Mi117/TCPDump_Project/releases/tag/v1.0.0) — see [`CHANGELOG.md`](CHANGELOG.md).

- [x] Filter presets (SSH, HTTP/HTTPS, DNS)
- [x] Live capture statistics / summary reports
- [x] Interactive CLI (TUI) — `src/menu.sh` / `--menu`
- [x] Local web dashboard to manage captures — `src/web_dashboard.py` / `--web`
- [ ] Installer / packaging script

### Future — Modern cybersecurity roadmap

**Agent-ready & safety**
- [ ] `--dry-run` e output JSON/JSONL strutturato
- [ ] Codici di uscita stabili e schema machine-readable (`docs/tool-schema.json`)
- [ ] Safe-by-default (allowlist preset, modalità raw filter esplicita)
- [ ] Audit log locale delle azioni di cattura

**Background monitoring**
- [ ] Sessioni di cattura: start/stop/status/tail
- [ ] Policy di retention/rotazione e servizio systemd utente

**Detection & response**
- [ ] Rilevamenti basati su regole (SSH brute force, port scan, anomalie DNS, beaconing)
- [ ] Alert JSONL con evidenze e azioni consigliate
- [ ] Export "evidence bundle" (pcap + report + alert)

**Ecosystem integration**
- [ ] Export SIEM/CSV/JSON
- [ ] Integrazioni opzionali Zeek/Suricata/Wireshark

## Notes and safety

- Capture files (`*.pcap`) and key logs (`sslkeys.log`) are ignored by git — they can
  contain sensitive data. Never commit them.
- Capturing traffic requires `sudo`; run the tool only on networks you own or are
  authorised to monitor.
- The `-G` / `-C` rotation options only apply together with `-w` (the logger always sets it).

## License

MIT — see [`LICENSE`](LICENSE). © 2026 Michele Filandro (Mi117)

---

*Created as part of a cybersecurity degree path project: building a network logging tool with tcpdump.*
