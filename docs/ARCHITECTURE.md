# Architecture

## Overview

`TCPDump_Project` is a small but structured toolkit around **tcpdump**.
It is organised so new capture features and user-facing interfaces can be added
without rewriting the core. Three front-ends (CLI, TUI, local web dashboard) share
the same backend: `src/logger.sh`.

```text
TCPDump_Project/
├── README.md                  # project overview + walkthrough
├── CHANGELOG.md               # release history (Keep a Changelog)
├── LICENSE                    # MIT
├── CONTRIBUTING.md            # how to contribute
├── ROADMAP.md                 # planned features
├── .gitignore                 # capture outputs / logs / Python cache are never committed
├── .devcontainer/             # GitHub Codespaces "real sandbox"
│   ├── devcontainer.json      # image, setup/start hooks, forwardPorts 8080 (openBrowser)
│   ├── setup.sh               # installs tcpdump + python3, prepares captures/
│   └── start-demo.sh          # idempotent start of logger.sh --web (+ --allowed-host)
├── .github/
│   └── workflows/
│       ├── ci.yml             # CI: shellcheck + CLI + TUI + web tests + demo/devcontainer checks
│       └── pages.yml          # deploys demo/ to GitHub Pages
├── demo/                      # static browser sandbox (no backend, no CDN, no network)
│   ├── index.html             # landing, simulated workspace, real-sandbox + install CTA
│   ├── styles.css
│   ├── sample-data.js         # presets, packet templates, summary/argv builders
│   ├── pcap.js                # classic libpcap writer (runs in the browser)
│   ├── core.js                # simulated dashboard state, capture engine, rendering
│   ├── cli.js                 # simulated terminal CLI
│   ├── tui.js                 # simulated interactive TUI
│   ├── app.js                 # launch/boot overlay, guided tour, copy buttons, init
│   └── favicon.svg
├── src/
│   ├── logger.sh              # unified logging CLI (main tool / backend)
│   ├── menu.sh                # interactive CLI menu (TUI front-end)
│   ├── web_dashboard.py       # local HTTP server + capture manager (stdlib only)
│   └── web/                   # dashboard front-end (no CDN, no inline scripts)
│       ├── index.html         # single-page layout ({{CSRF_TOKEN}} / {{VERSION}})
│       ├── app.css            # dark teal theme matching the TUI palette
│       ├── app.js             # polling, form, sessions, captures, summaries
│       └── favicon.svg
├── scripts/
│   ├── checkspy.sh            # SSH capture (port 22)
│   ├── key_extraction.sh      # SSL key capture + NASA host capture
│   └── watchdog.sh            # short packet-count capture
├── config/
│   └── logger.conf.example    # example configuration
├── tests/
│   ├── test_scripts.sh        # shebang, syntax, CLI smoke checks + menu/web runners
│   ├── test_menu.sh           # TUI library checks with simulated keys
│   ├── test_web_dashboard.py  # dashboard HTTP/API integration tests
│   └── fake_logger.py         # deterministic logger.sh stand-in for web tests
├── docs/
│   ├── ARCHITECTURE.md        # this file
│   ├── USAGE.md               # detailed usage guide
│   ├── SANDBOX.md             # browser demo + Codespaces sandbox notes
│   ├── TCP Dump_Tasks breakdown.pdf
│   └── TCPDump Quick Reference.pdf
└── screenshots/               # visual proof of the lab work
    └── README.md              # index of all walkthrough images
```

## Components

| Component | Role |
|---|---|
| `src/logger.sh` | Backend/CLI entry point: interface, filter/preset, output, rotation, packet count, SSL key path, live stats, summary report, `--dry-run`, `--report-from`, `--menu`, `--web` (hands over to the dashboard) |
| `src/menu.sh` | TUI front-end: keyboard-driven screens that build a logger argv array and execute it, with live command preview |
| `src/web_dashboard.py` | Web back-end: `ThreadingHTTPServer` on loopback, JSON API, in-memory capture sessions (subprocess argv lists, log reader thread, SIGINT→SIGTERM→kill stop), capture browser, summaries, CSRF/Host/token guards, extra Host names via `--allowed-host` |
| `src/web/index.html`, `app.css`, `app.js`, `favicon.svg` | Static single-page front-end served locally; `app.js` polls `/api/state`, builds DOM with `textContent`, keeps logs pinned to the bottom |
| `demo/*` | Static browser sandbox deployed to GitHub Pages: a self-contained simulation of the dashboard, CLI and TUI (no backend, no CDN, `connect-src 'none'`, no real capture); writes valid classic libpcap files for downloads |
| `.devcontainer/*` | Codespaces / dev-container sandbox: installs `tcpdump` + Python, starts the real `src/logger.sh --web` on `127.0.0.1:8080`, allows the Codespaces forwarded host and opens port 8080 in the browser |
| `docs/SANDBOX.md` | How the browser demo and Codespaces sandbox work, `--allowed-host` rationale, limitations |
| `.github/workflows/pages.yml` | Deploys `demo/` to GitHub Pages on pushes to `master` (and manual dispatch) |
| `scripts/*.sh` | Original task scripts kept as coursework evidence |
| `config/logger.conf.example` | Defaults copied to `config/logger.conf`; the TUI loads allowlisted keys without sourcing the file |
| `tests/test_scripts.sh` | Shebang, syntax, CLI smoke checks, menu test runner, web test runner (when Python 3.8+ is available), plus static checks for `demo/`, `pages.yml` and `.devcontainer/` |
| `tests/test_menu.sh` | TUI library tests: navigation, editing, command builder, config parser |
| `tests/test_web_dashboard.py` | Dashboard integration tests: HTTP server on port 0 with `fake_logger.py` (assets/headers, Host/CSRF/token guards, `--allowed-host` forwarded domains, validation, preview, start/stats/stop/remove, natural exit, conflicts, summaries, download, delete, startup guards) |
| `tests/fake_logger.py` | Deterministic `logger.sh` replacement used by the web tests (interfaces, dry-run, report-from, fake capture with stats and signal handling) |
| `.github/workflows/ci.yml` | CI: installs shellcheck, sets up Python 3 and runs the full test suite on push / PR |
| `.github/workflows/pages.yml` | Deploys the static `demo/` site to GitHub Pages (configure-pages, upload-pages-artifact, deploy-pages) |

## Data flow

```text
user -> src/menu.sh (TUI, needs a TTY)  --argv[]-->  src/logger.sh -> tcpdump -> *.pcap
  ^                                                                    \-> sslkeys.log (TLS keys)
  |                                                                    \-> stats monitor (--stats-interval) -> stderr
  |                                                                    \-> summary report (--summary)         -> stdout/file
  +-- preview / edit capture state <-- command preview (--dry-run)                |
                                                                             Wireshark (decrypt)

user -> browser -> src/web_dashboard.py (loopback HTTP) --argv[]--> src/logger.sh -> tcpdump -> captures/*.pcap
                     ^   |  GET /api/state (poll), POST preview/start, POST stop, DELETE session/capture,
                     |   |  GET summary?format=text|json --(logger.sh --report-from)--> report
                     +---+-- src/web/index.html + app.css + app.js (served locally, CSP 'self')

user -> src/logger.sh --report-from FILE -> summary report (text/json) -> stdout/file
user -> src/logger.sh --dry-run ...      -> prints tcpdump command only (no capture)

visitor -> GitHub Pages: index.html + styles.css + demo/*.js
             -> in-browser simulated engine (timers, textContent DOM, pcap.js download)   [no network]

visitor -> Codespaces port forward (<codespace>-8080.app.github.dev)
             -> src/web_dashboard.py (127.0.0.1:8080, --allowed-host <that domain>) -> logger.sh -> tcpdump
```

- **UI isolation:** `src/menu.sh` only collects user choices and builds an argv array.
  It never uses `eval` and hands execution to `src/logger.sh`, so capture logic stays in one place.
- **Terminal safety:** UI rendering and key reads use the controlling terminal (`/dev/tty` on fd 3),
  so stdout remains free for return values and command output. Non-TTY execution exits with a clear error.
- **Config loading:** `config/logger.conf` is parsed as data for an allowlisted set of keys;
  it is never sourced, so it cannot execute commands.
- **Web dashboard isolation:** `src/web_dashboard.py` keeps no capture state of its own; it
  builds a `logger.sh` argv list, runs it with `subprocess.Popen` (no shell), reads stdout+stderr
  in a reader thread into a bounded deque (400 lines) and exposes snapshots via `/api/state`.
  Sessions live in memory (`id`, `output`, `argv`, `status`, `pid`, `started_at`, `ended_at`,
  `log`); stopping writes SIGINT to the process group so `logger.sh` can flush its summary,
  then escalates to SIGTERM and kill. Capture files are confined to `--capture-dir` and names are
  validated with strict regexes before any filesystem access.
- **Browser sandbox isolation:** `demo/` never talks to a backend. Its CSP forbids all
  network connections (`connect-src 'none'`), scripts and styles are local files, DOM is
  built with `textContent`, and downloads are produced locally from `pcap.js`. Every
  simulated surface is labelled as such; the real app is only linked, never loaded.
- **Web security model:** loopback bind by default; non-loopback binds require `--token`
  (`TCDUMP_WEB_TOKEN`, checked as `X-Auth-Token`). Loopback binds enforce a `Host` allowlist
  (`127.0.0.1`, `localhost`, `[::1]`, plus any `--allowed-host` names such as a Codespaces
  forwarded domain, validated at startup) against DNS rebinding. Every `POST`/`DELETE` requires the
  per-process `X-CSRF-Token` injected into `index.html`. The page is served with
  `Content-Security-Policy` (`default-src 'self'`, no inline scripts), `X-Frame-Options: DENY`,
  `nosniff`, `no-referrer` and `no-store`; error responses close the connection so unread
  request bodies cannot desync keep-alive sockets. Front-end DOM is built with `textContent`
  only (no `innerHTML`).

## Extension points

- **Filter presets:** implemented via `--preset` / `preset_filter()` in `src/logger.sh`.
  Available presets: `ssh`, `http`, `https`, `http-https` (`web`), `dns`. New presets
  are added by extending `preset_filter()` and updating help/docs.
- **Observability (stats + summary):** `--stats-interval`, `--summary`, `--summary-file`,
  `--summary-format` in `src/logger.sh`. Live stats monitor runs as a background loop
  during capture; summary report is generated on capture end or signal (SIGINT/SIGTERM).
- **Config file loading:** implemented in `src/menu.sh` (`load_config_file`) for the allowlisted
  keys mirroring `config/logger.conf.example`. Unknown/invalid lines are skipped and reported.
- **UI layer:** `src/menu.sh` implements the TUI as a pure-bash front-end over `src/logger.sh`;
  `src/web_dashboard.py` + `src/web/*` implement the web dashboard over the same backend.
  TUI primitives (`ui_select`, `ui_input`, `ui_preview_box`) are reusable for new screens.
- **Web routes / front-end:** add a route in `Handler` (`_handle_get`, `_handle_post`,
  `_handle_delete`) and a corresponding method on `Dashboard`; validate all input in the handler
  layer before it reaches `subprocess`. Front-end code lives in `src/web/app.js` (no build step,
  no external dependencies). `--logger PATH` lets the test suite swap in `tests/fake_logger.py`;
  `tests/test_web_dashboard.py` starts the real server on a free port (`--port 0`) and discovers
  its URL from the `Ready:` line.
- **CLI helper modes:** `--dry-run` and `--report-from FILE` live in `src/logger.sh` and are
  consumed by the TUI and the web dashboard; `--report-from` reuses `generate_summary_report()`.
- **Sandbox surfaces:** `demo/` is a parallel, simulated front-end that mirrors the real
  dashboard/CLI/TUI behaviour in the browser; `sample-data.js` holds the presets, packet
  templates, argv and summary builders. `.devcontainer/start-demo.sh` is the Codespaces glue:
  to support another port-forwarding host, add it through `--allowed-host` (or
  `TCDUMP_SANDBOX_ALLOWED_HOST`) rather than binding to a non-loopback address.
- **CI:** `tests/test_scripts.sh` runs syntax, shellcheck (when installed), smoke checks,
  `tests/test_menu.sh`, `tests/test_web_dashboard.py` (when a working Python 3.8+ is found)
  and the demo/devcontainer static checks on every push/PR.

## Design principles

1. Keep tcpdump as the single capture engine.
2. Wrap it with predictable options, quoting and error handling.
3. Never commit capture files or key logs.
4. Document every feature with examples and screenshots.
5. Keep capture execution in `logger.sh`; front-ends (TUI, web dashboard) only build argv arrays.
6. Config files are parsed as data (allowlist), never sourced.
7. Front-ends are dependency-free: pure bash/ANSI for the TUI, Python standard library plus
   locally served HTML/CSS/JS for the dashboard.
8. Bind local services to loopback, validate every input server-side and never trust the browser.
