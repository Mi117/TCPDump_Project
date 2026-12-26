# Usage

## Requirements

- Linux (Debian / Kali tested)
- `tcpdump`
- `sudo` / root for capture
- *optional:* Python 3.8+ for the web dashboard (`--web`; standard library only)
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
- **Local install** — follow the examples below; the sandbox code is not needed at runtime.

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
| `--version` | — | print the dashboard version and exit |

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
| `--summary-format FORMAT` | summary format: `text` | `json` (default: `text`) |
| `--report-from FILE` | generate summary report from an existing .pcap (no capture) |
| `-m, --menu` | launch interactive CLI menu (TUI) |
| `--web [OPTS...]` | launch the local web dashboard (remaining options go to `web_dashboard.py`) |
| `--dry-run` | build and print the tcpdump command without executing it |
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
bash tests/test_scripts.sh            # shebang, syntax, shellcheck (if installed), CLI smoke checks,
                                      # menu library and web dashboard tests
bash tests/test_menu.sh               # TUI library: navigation, editing, argv builder, config parser
python3 tests/test_web_dashboard.py   # web dashboard HTTP/API tests only
```

`test_menu.sh` simulates keypresses and captures screen output to a temporary file, so it runs
in CI without a real terminal (`shellcheck` is optional locally; CI installs it).
`test_web_dashboard.py` starts the real dashboard server on a free loopback port with
`tests/fake_logger.py` standing in for `logger.sh` (no `tcpdump`, root or network needed), so it
covers validation, CSRF/Host/token guards (including `--allowed-host` forwarded domains),
preview, live capture start/stats/stop/remove, natural exit, overwrite conflicts, summaries,
download, delete and startup guards. `test_scripts.sh` runs it automatically when a working
Python 3.8+ is found (`python3` or `python`); it also runs static checks for the browser demo
(`demo/`), the Pages workflow and `.devcontainer/` (including shellcheck on the sandbox
scripts), plus `node --check` on the demo scripts when Node is installed.

## Decrypting TLS in Wireshark

1. Set `SSLKEYLOGFILE` (or use `-k`) before starting the browser.
2. In Wireshark: **Edit → Preferences → Protocols → TLS**.
3. Set **Pre-Master-Secret log filename** to the key log.
4. Open the captured `.pcap` and inspect the decrypted application data.

## Notes

- `-G` / `-C` only make sense together with `-w` (the logger always sets it).
- Capture files and key logs are ignored by `.gitignore` — keep them private.
