# Architecture

## Overview

`TCPDump_Project` is a small but structured toolkit around **tcpdump**.
It is organised so new capture features and (later) a user-facing interface
can be added without rewriting the core.

```text
TCPDump_Project/
├── README.md                  # project overview + walkthrough
├── LICENSE                    # MIT
├── CONTRIBUTING.md            # how to contribute
├── ROADMAP.md                 # planned features
├── .gitignore                 # capture outputs are never committed
├── .github/
│   └── workflows/
│       └── shellcheck.yml     # CI: lint shell scripts
├── src/
│   ├── logger.sh              # unified logging CLI (main tool / backend)
│   └── menu.sh                # interactive CLI menu (TUI front-end)
├── scripts/
│   ├── checkspy.sh            # SSH capture (port 22)
│   ├── key_extraction.sh      # SSL key capture + NASA host capture
│   └── watchdog.sh            # short packet-count capture
├── config/
│   └── logger.conf.example    # example configuration
├── tests/
│   ├── test_scripts.sh        # shebang, syntax and CLI smoke checks
│   └── test_menu.sh           # TUI library checks with simulated keys
├── docs/
│   ├── ARCHITECTURE.md        # this file
│   ├── USAGE.md               # detailed usage guide
│   ├── TCP Dump_Tasks breakdown.pdf
│   └── TCPDump Quick Reference.pdf
└── screenshots/               # visual proof of the lab work
    └── README.md              # index of all walkthrough images
```

## Components

| Component | Role |
|---|---|
| `src/logger.sh` | Backend/CLI entry point: interface, filter/preset, output, rotation, packet count, SSL key path, live stats, summary report, `--dry-run`, `--report-from`, `--menu` |
| `src/menu.sh` | TUI front-end: keyboard-driven screens that build a logger argv array and execute it, with live command preview |
| `scripts/*.sh` | Original task scripts kept as coursework evidence |
| `config/logger.conf.example` | Defaults copied to `config/logger.conf`; the TUI loads allowlisted keys without sourcing the file |
| `tests/test_scripts.sh` | Shebang, syntax, CLI smoke checks and menu test runner |
| `tests/test_menu.sh` | TUI library tests: navigation, editing, command builder, config parser |
| `.github/workflows/shellcheck.yml` | CI lint on push / PR |

## Data flow

```text
user -> src/menu.sh (TUI, needs a TTY)  --argv[]-->  src/logger.sh -> tcpdump -> *.pcap
  ^                                                                    \-> sslkeys.log (TLS keys)
  |                                                                    \-> stats monitor (--stats-interval) -> stderr
  |                                                                    \-> summary report (--summary)         -> stdout/file
  +-- preview / edit capture state <-- command preview (--dry-run)                |
                                                                             Wireshark (decrypt)

user -> src/logger.sh --report-from FILE -> summary report (text/json) -> stdout/file
user -> src/logger.sh --dry-run ...      -> prints tcpdump command only (no capture)
```

- **UI isolation:** `src/menu.sh` only collects user choices and builds an argv array.
  It never uses `eval` and hands execution to `src/logger.sh`, so capture logic stays in one place.
- **Terminal safety:** UI rendering and key reads use the controlling terminal (`/dev/tty` on fd 3),
  so stdout remains free for return values and command output. Non-TTY execution exits with a clear error.
- **Config loading:** `config/logger.conf` is parsed as data for an allowlisted set of keys;
  it is never sourced, so it cannot execute commands.

## Extension points

- **Filter presets:** implemented via `--preset` / `preset_filter()` in `src/logger.sh`.
  Available presets: `ssh`, `http`, `https`, `http-https` (`web`), `dns`. New presets
  are added by extending `preset_filter()` and updating help/docs.
- **Observability (stats + summary):** `--stats-interval`, `--summary`, `--summary-file`,
  `--summary-format` in `src/logger.sh`. Live stats monitor runs as a background loop
  during capture; summary report is generated on capture end or signal (SIGINT/SIGTERM).
- **Config file loading:** implemented in `src/menu.sh` (`load_config_file`) for the allowlisted
  keys mirroring `config/logger.conf.example`. Unknown/invalid lines are skipped and reported.
- **UI layer:** `src/menu.sh` implements the TUI as a pure-bash front-end over `src/logger.sh`.
  A future web dashboard (Iteration 4) should call `src/logger.sh` as the same backend.
  TUI primitives (`ui_select`, `ui_input`, `ui_preview_box`) are reusable for new screens.
- **CLI helper modes:** `--dry-run` and `--report-from FILE` live in `src/logger.sh` and are
  consumed by the TUI; `--report-from` reuses `generate_summary_report()`.
- **CI:** `tests/test_scripts.sh` runs syntax, shellcheck (when installed), smoke checks and
  `tests/test_menu.sh` on every push/PR.

## Design principles

1. Keep tcpdump as the single capture engine.
2. Wrap it with predictable options, quoting and error handling.
3. Never commit capture files or key logs.
4. Document every feature with examples and screenshots.
5. Keep capture execution in `logger.sh`; front-ends (TUI, future web) only build argv arrays.
6. Config files are parsed as data (allowlist), never sourced.
