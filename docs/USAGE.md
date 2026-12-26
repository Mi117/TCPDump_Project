# Usage

## Requirements

- Linux (Debian / Kali tested)
- `tcpdump`
- `sudo` / root for capture
- *optional:* Wireshark for analysis, Chrome/Chromium for `SSLKEYLOGFILE`

```bash
sudo apt update && sudo apt install -y tcpdump
```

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
bash tests/test_scripts.sh   # shebang, syntax, shellcheck (if installed), CLI smoke checks
bash tests/test_menu.sh      # TUI library: navigation, editing, argv builder, config parser
```

`test_menu.sh` simulates keypresses and captures screen output to a temporary file, so it runs
in CI without a real terminal (`shellcheck` is optional locally; CI installs it).

## Decrypting TLS in Wireshark

1. Set `SSLKEYLOGFILE` (or use `-k`) before starting the browser.
2. In Wireshark: **Edit → Preferences → Protocols → TLS**.
3. Set **Pre-Master-Secret log filename** to the key log.
4. Open the captured `.pcap` and inspect the decrypted application data.

## Notes

- `-G` / `-C` only make sense together with `-w` (the logger always sets it).
- Capture files and key logs are ignored by `.gitignore` — keep them private.
