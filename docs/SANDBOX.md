# Sandboxes — try it before installing

Two one-click sandboxes let visitors explore **TCPDump_Project** without setting up Linux,
`tcpdump` or Python first:

| | Browser sandbox | Codespaces sandbox |
|---|---|---|
| Link | <https://mi117.github.io/TCPDump_Project/> | <https://codespaces.new/Mi117/TCPDump_Project?quickstart=1> |
| Runs where | Your browser tab (static GitHub Pages site) | A disposable Linux container on GitHub Codespaces |
| Real capture? | **No** — fully simulated | **Yes** — real `tcpdump` inside the container |
| Real app code? | No (independent JS simulation that mirrors the UI/behaviour) | Yes — `src/logger.sh`, `src/menu.sh`, `src/web_dashboard.py`, `src/web/` |
| Needs an account? | No | GitHub account (free Codespaces quota applies) |
| Time to start | Instant (≈2 s boot animation) | About a minute for the first container build |
| Files | `demo/` | `.devcontainer/` |
| Setup cost | None | Container is deleted when you stop/delete the Codespace |

---

## 1. Browser sandbox (`demo/`)

The landing page and sandbox are plain static files hosted on GitHub Pages:

```text
demo/
├── index.html       landing, simulated workspace, real-sandbox section, install CTA
├── styles.css       dashboard/terminal/TUI styling
├── sample-data.js   presets, interfaces, packet templates, summary + argv builders
├── pcap.js          classic libpcap writer (Ethernet/IPv4/TCP/UDP frames)
├── core.js          sandbox state, simulated capture engine, dashboard rendering
├── cli.js           simulated terminal (logger.sh argument parser + output)
├── tui.js           simulated interactive TUI (mirrors src/menu.sh)
├── app.js           launch, boot overlay, guided tour, copy buttons
└── favicon.svg
```

### What you can do

- **Web Dashboard** tab — mirrors `src/web/`: configure a capture (interface, preset, filter,
  output, count, rotation, stats interval, SSL key path, overwrite), preview the exact
  `logger.sh --dry-run` command, start/stop/remove sessions with live tcpdump-style packets
  and `[stats]` lines, browse captures, open text/JSON summaries (`--report-from`), download
  valid `.pcap` files (openable in Wireshark) and delete files. Two captures are seeded:
  `dns-sandbox.pcap` and `https-sandbox.pcap`.
- **Terminal · CLI** tab — `--help`, `--version`, `--dry-run` (all presets, filters, rotation,
  stats interval, TLS key path, `sudo` prefix, quoted filters) and
  `--dry-run --output-format json` (same plan fields as `logger.sh`), `--list-interfaces`,
  `--report-from FILE` with `--summary-format text|json`, `--web`, `--menu`, `clear`, and
  the v1.2.0 flags `--session`, `--audit-log`, `--no-audit`. Features that need real
  processes or Python (`--session` beyond a dry-run, `--analyze`, `--evidence-bundle`,
  `--alerts-file`) are accepted and print an honest `[sandbox] … not simulated` note; invalid
  combinations (e.g. non-dry-run `--output-format json`) show the real error and exit code.
- **Interactive TUI** tab — the same screens as `src/menu.sh`: capture wizard with live
  preview, quick presets, live monitor, summary from PCAP, TLS/Wireshark helper, settings
  (config example), help and exit, driven by mouse clicks or the keyboard
  (`↑`/`↓`, `j`/`k`, `Enter`, digits, `b`, `Esc`, `q`).
- **Guided tour** — six steps: prefill an HTTPS capture, generate the dry-run preview, start
  the simulated capture, stop it gracefully, inspect the summary/JSON/download, then jump to
  the install steps. The tour bar stays on screen while the page scrolls to the target.
- **Get the full app** — copyable command blocks (clone, `./scripts/install.sh` + the
  `tcpdump-logger` / `tcpdump-logger-web` launchers, run) plus links to the release, source
  and docs.

### Safety properties

- **No backend, no network** — the page is served as static files; its CSP is
  `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:;
  font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'`.
  Demo scripts contain no `fetch`, `XMLHttpRequest`, `WebSocket` or `sendBeacon` calls.
- **No external assets** — no CDN scripts, styles or fonts; links to GitHub open in new tabs
  only when clicked.
- **DOM built with `textContent`** — no `innerHTML`, so simulated output cannot inject markup.
- **Clearly labelled as simulated** — badges in the workspace bar, dashboard banner, status
  pill and footer; the CTA note states that no real traffic is captured.
- **Reduced motion respected** — `prefers-reduced-motion` shortens the boot sequence and
  disables smooth scrolling.
- **Accessibility** — semantic landmarks, tablist/tab semantics, `aria-live` log/status
  regions, visible focus, keyboard-operable TUI and tour, responsive down to 390 px.

### What is real and what is simulated

| Simulated | Real |
|---|---|
| Capture execution (`logger.sh` / `tcpdump` are never run) | `.pcap` downloads: valid classic libpcap (magic `0xa1b2c3d4`, Ethernet link type, correct IPv4/TCP/UDP lengths and checksums) with simulated packets |
| Session logs, `[stats]` lines, timings | Summary text/JSON structure and the argv/dry-run command text built by `sample-data.js` |
| Seed files `dns-sandbox.pcap` and `https-sandbox.pcap` | Form validation rules (output names, path traversal, conflicts, running duplicates, numeric ranges) |
| `--dry-run --output-format json` plan built in JS (`buildDryRunPlan`) | Same field names and values as `logger.sh`'s JSON plan (checked by the CLI e2e) |
| `--session`, `--analyze`, `--evidence-bundle`, `--alerts-file`: honest `[sandbox] … not simulated` notes | Real exit-code-2 errors for invalid option combinations, like `logger.sh` |

Not simulated in the browser: real background sessions, audit-log files, detection rules,
evidence bundles, and any traffic capture. Use the Codespaces sandbox or a local install for
those; the real CLI contract is in [`CLI_CONTRACT.md`](CLI_CONTRACT.md).

### Preview locally

```bash
python3 -m http.server 8000 --directory demo
# open http://127.0.0.1:8000/
```

### Deployment

`.github/workflows/pages.yml` deploys `demo/` with `actions/configure-pages`,
`actions/upload-pages-artifact` (`path: demo`) and `actions/deploy-pages` on pushes to
`master` that touch `demo/**` or the workflow (and on manual `workflow_dispatch`). The
repository's **Pages** source must be set to **GitHub Actions** (done once with
`gh api -X POST repos/Mi117/TCPDump_Project/pages -f build_type=workflow`).

---

## 2. Codespaces sandbox (`.devcontainer/`)

<https://codespaces.new/Mi117/TCPDump_Project?quickstart=1> opens a disposable Linux
container built from `.devcontainer/`:

| File | Purpose |
|---|---|
| `devcontainer.json` | Base image `mcr.microsoft.com/devcontainers/base:ubuntu`; `postCreateCommand: bash .devcontainer/setup.sh`; `postStartCommand: bash .devcontainer/start-demo.sh`; forwards port `8080` with `onAutoForward: "openBrowser"` |
| `setup.sh` | Idempotent: installs `tcpdump` and `python3` with `apt-get` if missing, makes `src/logger.sh` / `src/menu.sh` / `scripts/*.sh` / `tests/*.sh` executable, creates `captures/`, and warns if passwordless `sudo` is unavailable |
| `start-demo.sh` | Idempotent: checks `http://127.0.0.1:8080/api/state`, and if nothing is healthy starts `nohup bash src/logger.sh --web --host 127.0.0.1 --port 8080 --capture-dir captures --allowed-host <forwarded-host>`; logs to `/tmp/tcpdump-sandbox/dashboard.log`, pid in `dashboard.pid`, waits until healthy |

What happens when the Codespace opens:

1. **Create** — the image is pulled and `setup.sh` installs `tcpdump` + Python 3.
2. **Start** — `start-demo.sh` launches the real dashboard on `127.0.0.1:8080` in the
   background. It is called on every container start, so stopping and restarting a Codespace
   brings the dashboard back.
3. **Forward + open** — port 8080 is forwarded by Codespaces and VS Code opens the forwarded
   URL in a browser tab automatically (`onAutoForward: "openBrowser"`).

`openBrowser` is used instead of `openPreview` on purpose: the dashboard sends
`X-Frame-Options: DENY` and CSP `frame-ancestors 'none'`, so it cannot be rendered inside
an editor preview iframe.

### Why `--allowed-host` is needed

Codespaces does not expose the container's loopback directly. The browser requests
`https://<codespace>-8080.app.github.dev/` and the forwarder proxies the request to
`127.0.0.1:8080` while keeping the `Host: <codespace>-8080.app.github.dev` header. Because the
dashboard's DNS-rebinding guard only accepts loopback `Host` names on loopback binds, that
request would get `403 invalid Host header`.

Rather than weakening the bind address, `src/web_dashboard.py` accepts extra host names:

```text
--allowed-host HOST    extra Host header value to accept (repeatable); loopback names are
                       always allowed. Values are trimmed, lowercased and validated against
                       ^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$ ; invalid values abort startup.
```

`start-demo.sh` adds `--allowed-host "${CODESPACE_NAME,,}-${PORT}.${GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN:-app.github.dev}"`
when `CODESPACE_NAME` is set (and any extra value in `TCDUMP_SANDBOX_ALLOWED_HOST`). The
request's `:port` is ignored when matching, so `Host: <codespace>-8080.app.github.dev:443`
also works. Any other forwarded domain (for example another Codespace's URL) is still
rejected with 403.

Manual equivalent outside Codespaces:

```bash
./src/logger.sh --web --host 127.0.0.1 --port 8080 \
  --allowed-host my-codespace-8080.app.github.dev
```

### Security notes

- The dashboard stays bound to `127.0.0.1`; the container's network namespace is the only
  network visible to captures.
- Keep the forwarded port **private** (the Codespaces default): access then requires your
  GitHub authentication. Do not make the port public: the dashboard is plain HTTP and, in
  the sandbox, starts without an auth token, relying on the loopback bind and Codespaces'
  authenticated port forwarding.
- Only allow host names you control. Every other `Host` (including DNS-rebinding attempts)
  is rejected before any handler runs.
- Captures and any installed packages live only in the disposable container; stop or delete
  the Codespace to discard them.

### Manual use in the sandbox

```bash
./src/logger.sh --help
./src/logger.sh --version
./src/logger.sh --dry-run --preset dns -i any -o dns.pcap --output-format json
./src/logger.sh --menu                      # TUI (needs a TTY; use the Codespaces terminal)
./src/logger.sh --web --port 8081           # a second dashboard instance if needed
./src/logger.sh --session start --session-name dns --preset dns -o captures/dns.pcap
./src/logger.sh --session list && ./src/logger.sh --session stop --session-name dns
./src/logger.sh --analyze captures/dns.pcap --output-format text
./scripts/install.sh --prefix "$HOME/.local" && tcpdump-logger --version
bash tests/test_scripts.sh                  # full test suite inside the container
sudo tcpdump -D                             # list interfaces
```

Optional: `sudo apt-get install -y tshark` adds Wireshark's `tshark` (and its protocol
hierarchy section to summary reports); it is not required.

### Local dev containers

The same setup works with VS Code **Dev Containers** (Clone Repository in Container Volume
or "Reopen in Container") or the Dev Containers CLI (`devcontainer up --workspace-folder .`).
In that case `CODESPACE_NAME` is empty, so `start-demo.sh` starts the dashboard without the
Codespaces host and you open <http://127.0.0.1:8080/> directly (VS Code forwards port 8080).

### Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `TCDUMP_SANDBOX_PORT` | `8080` | Port for the sandbox dashboard (keep in sync with the forwarded port if you change it) |
| `TCDUMP_SANDBOX_ALLOWED_HOST` | — | Extra host name to allow (single value) |
| `CODESPACE_NAME`, `GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN` | set by Codespaces | Used to build and allow the forwarded host |

Logs and pid file: `${TMPDIR:-/tmp}/tcpdump-sandbox/dashboard.{log,pid}`.

---

## Limitations and verification

- **Browser sandbox** captures nothing: it is an interactive simulation for evaluation and
  demos. Use the Codespaces sandbox or a local install for real traffic.
- **Codespaces sandbox** requires a GitHub account and consumes Codespaces quota; it is a
  shared-resource, ephemeral environment and captures only traffic visible inside the
  container (not your local network).
- **Verification** — the demo is exercised end-to-end in a headless browser (boot, guided
  tour, dashboard/CLI/TUI flows, `--version`, JSON dry-run plan, sandbox notes for
  `--session`/`--analyze`/`--evidence-bundle`, downloads, clipboard, responsive layout, no
  console errors and no external requests) and `tests/test_scripts.sh` statically checks
  `demo/` (including that the demo version matches `VERSION`), the Pages workflow and
  `devcontainer.json`; the dashboard's forwarded-host behavior is covered by
  `tests/test_web_dashboard.py` (`test_11_allowed_hosts_for_forwarded_domains`). The
  Codespaces container itself is not booted by CI, so a first live Codespaces launch remains
  the definitive check of that path.
