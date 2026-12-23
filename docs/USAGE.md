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
- Se `tshark` è installato, il report include anche l'gerarchia dei protocolli.
- I report sono utili per l'analisi post-cattura e per l'integrazione con agenti AI/SIEM.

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

## Decrypting TLS in Wireshark

1. Set `SSLKEYLOGFILE` (or use `-k`) before starting the browser.
2. In Wireshark: **Edit → Preferences → Protocols → TLS**.
3. Set **Pre-Master-Secret log filename** to the key log.
4. Open the captured `.pcap` and inspect the decrypted application data.

## Notes

- `-G` / `-C` only make sense together with `-w` (the logger always sets it).
- Capture files and key logs are ignored by `.gitignore` — keep them private.
