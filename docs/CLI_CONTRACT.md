# CLI Contract (v1.2.1)

This document is the stable, machine-readable contract for agents, scripts and
automation that drive TCPDump_Project. It covers the CLI entry points, exit
codes, streams, JSON documents, the audit log, background sessions, detection
alerts and evidence bundles.

- Machine-readable schema for the dry-run plan (plus alert / audit / session
  definitions): [`docs/tool-schema.json`](tool-schema.json)
- Version source of truth: [`VERSION`](../VERSION) (read by `src/logger.sh`
  and `src/web_dashboard.py`)

## 1. Entry points

| Command | Purpose |
| --- | --- |
| `./src/logger.sh [OPTIONS]` | Canonical CLI (capture, preview, reports, menu, web, sessions, analysis) |
| `./src/logger.sh --web [DASHBOARD OPTS]` | Local web dashboard (`src/web_dashboard.py`) |
| `./src/logger.sh --version` | Print `<prog> <version>` |
| `tcpdump-logger` | Installed CLI wrapper (after `scripts/install.sh`) |
| `tcpdump-logger-web` | Installed dashboard wrapper; captures default to `$PWD/captures` |
| `python3 src/analyzer.py analyze FILE` | Detector used by `--analyze` (same rules as `logger.sh --analyze`) |
| `python3 src/analyzer.py bundle FILE --out-dir DIR` | Evidence bundle builder used by `--evidence-bundle FILE --evidence-dir DIR` |
| `make install` / `make uninstall` / `make test` / `make lint` | Convenience wrappers around the scripts |

`TCDUMP_PROG_NAME` overrides the program name reported by `--version`, `--help`
and the JSON plan's `tool` field (installed wrappers set it).

## 2. Exit codes

The CLI uses a small, stable exit-code contract. Everything not listed here is
a bug; please report it.

| Code | Meaning | Typical triggers |
| --- | --- | --- |
| `0` | Success | help/version, dry-run, report written, capture/analyze/bundle finished, session command succeeded |
| `2` | Usage / validation error | unknown option, missing option argument, non-integer count/rotation/lines, unknown preset, bad `--summary-format`/`--output-format`, bad `--session` action or name, conflicting options, filter token starting with `-` |
| `3` | Missing dependency | `tcpdump` not on PATH for a real capture or `-D`; Python 3.8+ not found for `--web`, `--analyze`, `--evidence-bundle`; `bash` missing for `--menu` |
| `4` | Not found | `--report-from`/`--analyze`/`--evidence-bundle` file does not exist; `--session status|stop|tail` for an unknown session or missing log |
| `5` | Runtime / capture failure | `tcpdump` (or `sudo tcpdump`) exited non-zero, session already running, analyzer could not parse the pcap / write output, evidence bundle could not be built |

Notes:

- `--dry-run` does **not** require `tcpdump` to be installed; the plan simply
  reports `"tcpdump_available": false`.
- A `-f/--filter` expression is word-split **without** pathname expansion, so a
  literal `*` stays in `argv`. Any filter token starting with `-` is rejected
  with exit `2` (before a session is started) because `tcpdump` would parse it
  as an option under `sudo`. The web dashboard rejects the same filter tokens
  with HTTP 400.
- `--web` exits with the dashboard's own status (0 on clean shutdown, 1 on
  startup errors such as a missing logger or bad bind).
- `src/analyzer.py` uses the same codes for its `analyze`/`bundle` commands.
- On a capture failure the wrapper exits `5` even if `tcpdump` returned some
  other non-zero status; the original status is recorded in `exit_code` in the
  audit log and session metadata.

Example (POSIX shell):

```bash
./src/logger.sh --dry-run --preset dns --output-format json > plan.json
rc=$?
if [ "$rc" -ne 0 ]; then
    echo "logger.sh failed with exit code $rc" >&2
fi
```

## 3. Streams

- **stdout** carries the requested artifact only:
  - dry-run text: `[*] Preset: ...`, `[*] SSLKEYLOGFILE=...`, `[dry-run] Would execute: ...`
  - dry-run JSON (`--output-format json`): exactly one JSON object, one line,
    no leading notices (the preset and `SSLKEYLOGFILE` notices are suppressed)
  - reports/summaries when no `--summary-file` is given
  - `--analyze` alerts (JSON Lines by default, or text)
  - `--evidence-bundle`: the absolute bundle directory path (one line)
  - session records for `--session start|stop|status` and the JSON array for
    `--session list`; session logs for `--session tail`
  - `--version`: `<prog> <version>`
- **stderr** carries diagnostics: `error: ...` messages, `[*] Preset: ...` /
  `[*] SSLKEYLOGFILE=...` / `[*] Running: ...` capture notices, live
  `[stats] ...` lines, `[*] Summary written to: ...`, `[analyze] N alert(s) ...`.
- A non-zero exit always comes with an `error: ...` line on stderr (except
  where a child tool's own stderr is forwarded, e.g. `tcpdump -D`).

## 4. Dry-run JSON plan

`--dry-run --output-format json` prints one JSON object described by
[`docs/tool-schema.json`](tool-schema.json). It is a **pure preview**:
`will_execute` is `false`, `sudo`/`tcpdump` are never run, and no session
directory is created (even with `--session start`).

```json
{"tool":"logger.sh","version":"1.2.1","dry_run":true,"argv":["sudo","tcpdump","-i","eth0","-w","dns.pcap","-G","600","-C","2","(port","53)","and","(host","8.8.8.8)"],"display":"sudo tcpdump -i eth0 -w dns.pcap -G 600 -C 2 (port 53) and (host 8.8.8.8)","interface":"eth0","output":"dns.pcap","preset":"dns","preset_expression":"port 53","filter":"(port 53) and (host 8.8.8.8)","user_filter":"host 8.8.8.8","count":0,"rotate_time":600,"rotate_size":2,"stats_interval":0,"summary":false,"summary_format":"text","ssl_keys":"","requires_sudo":true,"tcpdump_available":false,"will_execute":false}
```

| Field | Type | Notes |
| --- | --- | --- |
| `tool` | string | `logger.sh` (or `TCDUMP_PROG_NAME`) |
| `version` | string | from `VERSION` |
| `dry_run` | `true` | constant |
| `argv` | string[] | exact vector that would run; filter words are split on whitespace |
| `display` | string | human-readable join of `argv`; do not parse |
| `interface` | string | default `any` |
| `output` | string | default `capture.pcap` |
| `preset` | string | `""`, `ssh`, `http`, `https`, `http-https`, `web`, `dns` |
| `preset_expression` | string | `port 22`, `port 80`, `port 443`, `port 80 or port 443`, `port 53`, or `""` |
| `filter` | string | effective filter (`(<preset>) and (<user_filter>)` when both exist) |
| `user_filter` | string | raw `-f/--filter` value |
| `count`, `rotate_time`, `rotate_size`, `stats_interval` | integer ≥ 0 | defaults `0`, `600`, `2`, `0` |
| `summary` | boolean | true for `--summary` / `--summary-file` |
| `summary_format` | `text` \| `json` | default `text` |
| `ssl_keys` | string | `-k` value or `""` |
| `requires_sudo` | `true` | constant |
| `tcpdump_available` | boolean | whether `tcpdump` is on PATH (informational) |
| `will_execute` | `false` | constant |
| `session` | string | only with `--session start`: the session name that would be used |

`--output-format` values: `text` (default), `json` (only with `--dry-run` or
`--session start|list|status`), `jsonl` (only with `--analyze`). Anything else
exits `2`. `--output-format json` without `--dry-run`/sessions exits `2`.

## 5. Audit log

Every meaningful action appends one JSON object per line (JSON Lines, UTF-8) to
an append-only log. Default path:

```
${TCDUMP_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/tcpdump-toolkit}/audit.jsonl
```

Precedence for the CLI: `--no-audit` > `--audit-log PATH` > `$TCDUMP_AUDIT_LOG` >
default path. `TCDUMP_AUDIT_DISABLED=1` in the environment disables logging
(children of a background session inherit it).

- The log file is created with mode `0600` (umask `077`); existing files are
  appended to unchanged.
- Auditing is **best effort**: if the file cannot be created or written, the
  command still succeeds and nothing is printed.
- Events are compact single-line JSON with `ts` (UTC ISO-8601), `tool`,
  `version`, `action`, `result`, `user` and action-specific fields. Original
  CLI arguments are logged as `args`, the executable vector as `argv`.
- **Never logged:** web access tokens, CSRF tokens, `SSLKEYLOGFILE`/key
  contents, environment variables or request headers. (`ssl_keys` stores the
  path only, as part of `args`/plan fields, never file contents.)
- No built-in rotation: `audit.jsonl` grows by one short line per action.
  Rotate it externally (e.g. `logrotate` with `copytruncate`) if needed.

| `tool` | `action` | `result` | Extra fields (selection) |
| --- | --- | --- | --- |
| `logger.sh` | `preview` | `ok` | `output`, `interface`, `preset`, `filter`, `args`, `argv`, `will_execute` |
| `logger.sh` | `capture_start` | `ok` | `output`, `interface`, `preset`, `filter`, `args` |
| `logger.sh` | `capture_end` | `ok` \| `failed` | same as start + `exit_code`, `duration_seconds` |
| `logger.sh` | `report` | `ok` \| `failed` | `output`, `summary_format`, `summary_file` |
| `logger.sh` | `analyze` | `ok` \| `failed` | `output` (pcap), `alerts_file` or `exit_code` |
| `logger.sh` | `evidence` | `ok` \| `failed` | `output` (pcap), `bundle` (on success) |
| `logger.sh` | `session_start` | `ok` \| `failed` | `session`, `pid`, `output` (or `exit_code` on failure) |
| `logger.sh` | `session_stop` | `ok` \| `already_stopped` | `session` |
| `logger.sh` | `session_prune` | `ok` | `removed`, `older_than_days` |
| `web` | `preview` | `ok` \| `error` | `output`, `interface`, `preset`, `filter`, `argv`, `exit_code` |
| `web` | `start` | `ok` \| `error` | `session`, `output`, `pid`, `interface`, `preset`, `filter`, `argv` (or `error`) |
| `web` | `stop` | `ok` | `session`, `output` |
| `web` | `end` | `ok` \| `error` | `session`, `output`, `exit_code`, `status` |
| `web` | `summary` | `ok` \| `error` | `name`, `format`, `exit_code` (on error) |
| `web` | `delete` | `ok` | `name` |
| `web` | `remove_session` | `ok` | `session` |

Background-session children are started with an explicit `--audit-log` (or
`--no-audit`), so their `capture_start`/`capture_end` events land in the same
file as the parent's `session_start`.

Evidence bundles attach the last 20 audit events available at bundle time to
`manifest.json` under `audit.tail` (disable with `--no-audit` / `TCDUMP_AUDIT_DISABLED=1`).

### Web dashboard audit

- `--audit-log PATH` / `TCDUMP_AUDIT_LOG` select the file; default is the state
  path above. `--no-audit` or `TCDUMP_AUDIT_DISABLED=1` disables it.
- `GET /api/audit?limit=N` returns `{"enabled": bool, "path": string|null,
  "events": [...]}` with the last `N` parsed events (default 100, valid range
  1–500; invalid values return HTTP 400). The route follows the same Host
  allowlist and `X-Auth-Token` rules as every other `/api/*` route; it is a
  `GET`, so no CSRF token is required.

## 6. Background sessions

State layout (per user; override the root with `TCDUMP_STATE_DIR`):

```
$STATE_ROOT/
  audit.jsonl
  sessions/<name>/
    pid             child logger.sh PID (session/process-group leader when setsid exists)
    started_at      Unix epoch seconds
    ended_at        Unix epoch seconds (written when the child exits)
    exit_code       logger.sh exit code (0, 2, 3, 4, 5)
    stop_requested  present when --session stop asked the session to stop
    output          absolute path of the capture file
    argv.json       JSON array of logger.sh arguments used by the child
    session.log     combined stdout+stderr of the child (stats, summary, errors)
```

State, `sessions/` and session directories are created with mode `0700`;
`audit.jsonl` is created with mode `0600`. Tampered or corrupt `argv.json` or
numeric metadata never breaks `--output-format json`: invalid `argv` becomes
`[]` and non-numeric `pid`/timestamps/exit codes become `null`.

| Action | Behaviour |
| --- | --- |
| `--session start` | Validates options, requires `tcpdump`, starts the capture detached (`setsid` when available, else a plain background child), waits ~0.3 s and fails with exit `5` if the child died immediately (prints the last 20 log lines). Refuses to overwrite a session that is still running (exit `5`); a finished session with the same name is replaced. Default session name: `default`. |
| `--session stop` | Sends `SIGINT` to the child's process group (or PID) so `logger.sh` can flush its summary; waits up to 6 s, then `SIGTERM` (up to 3 s), then `SIGKILL`. Stopping an already finished session succeeds and logs `already_stopped`. Prints the session record. |
| `--session status` | Prints the session record (text or JSON with `--output-format json`). Exit `4` if unknown. |
| `--session tail` | Prints the last `--lines N` lines of `session.log` (default 20). Exit `4` if the session or log is missing. |
| `--session list` | Lists sessions as a table, or a JSON array with `--output-format json` (`[]` when empty; text prints `No sessions.`). |
| `--session prune` | Removes **finished** sessions whose `ended_at` (or `started_at` when never ended) is older than `--older-than DAYS` (default 7). Running sessions are skipped. |

Session names must match `^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$` (no path
separators); invalid names exit `2`.

Status values: `running` (pid alive and no `exit_code`), `stopped` (finished
with `stop_requested`), `exited` (exit code 0 without a stop request), `failed`
(non-zero exit without a stop request), `unknown` (no `exit_code` and not
running, e.g. killed hard).

Session JSON record (`--session start|status --output-format json`, elements of
`--session list --output-format json`):

```json
{"name":"dns","status":"running","pid":4242,"output":"/home/me/captures/dns.pcap","started_at":1766000000,"ended_at":null,"exit_code":null,"log":"/home/me/.local/state/tcpdump-toolkit/sessions/dns/session.log","argv":["-i","any","-o","/home/me/captures/dns.pcap","-t","600","-s","2","-c","0","--stats-interval","0","--summary","--summary-format","text","--preset","dns"]}
```

Graceful shutdown details: on `SIGINT`/`SIGTERM` the capture child sends
`SIGINT` to `tcpdump`, waits up to 2.5 s, escalates to `SIGTERM` (1.5 s) and
finally `SIGKILL`, then writes the summary report (if requested), the
`exit_code`/`ended_at` files and a `capture_end` audit event. `exit_code` is
`0` when `tcpdump` stopped cleanly.

Optional systemd user unit template:
[`config/tcpdump-capture@.service.example`](../config/tcpdump-capture@.service.example)
(runs `logger.sh` in the foreground under systemd; choose either that or
`--session`, not both).

## 7. Detection and evidence

### 7.1 `--analyze FILE`

`python3 src/analyzer.py analyze FILE [--format jsonl|text] [--output PATH]` is
the engine behind `logger.sh --analyze FILE [--output-format jsonl|text]
[--alerts-file PATH]`. Default output is JSON Lines on stdout (empty when no
alerts); `text` prints one readable line per alert or `No alerts.`. With
`--alerts-file PATH` the alerts go to `PATH` (or `--format text`) and stderr
gets `[analyze] N alert(s) from M packet(s) -> PATH`; stdout stays empty.

Supported input: classic libpcap (`.pcap`), little/big endian, microsecond and
nanosecond magic, link types Ethernet (with 802.1Q/802.1ad VLAN tags), Linux
cooked SLL, raw IP, BSD loopback (`NULL` and `LOOP`), IPv4 and IPv6 (common
extension headers), TCP and UDP. **pcapng is not supported** (exits `5`).
Malformed or truncated packets are skipped; a clean EOF or a truncated trailing
record ends the scan. At most 200,000 packets and 50 alerts per rule are
processed per file.

| Rule | Severity | Trigger (sliding window) | `details` |
| --- | --- | --- | --- |
| `ssh-bruteforce` | `high` | ≥ 8 TCP SYN (SYN set, ACK clear) packets to port 22 from one source to one destination within 60 s; re-fires at most once per 60 s per pair | `{"dst_port":22}` |
| `port-scan` | `medium`, escalating to `high` | ≥ 10 distinct TCP destination ports from one source to one destination within 10 s; one alert per 30 s cooldown, plus one `high` alert when the scan widens to ≥ 20 distinct ports in the same window | `{"ports":[first 32 sorted ports]}` |
| `dns-anomaly` | `medium` | ≥ 20 DNS queries (QR=0, UDP 53) for the same qname from one source within 60 s; re-fires at most once per 60 s | `{"kind":"high-volume","qname":...,"qtype":...}` |
| `dns-anomaly` | `low` | one query whose qname is ≥ 60 characters (once per source+qname) | `{"kind":"long-qname","qname":...,"length":...,"qtype":...}` |
| `dns-anomaly` | `high` | ≥ 15 distinct qnames under one base domain (last two labels) from one source within 60 s; re-fires at most once per 60 s | `{"kind":"many-subdomains","base":...,"examples":[up to 5]}` |

Alert object (JSON Lines, keys in this order): `ts`, `rule`, `severity`,
`message`, `src`, optional `dst`, optional `count`, optional
`window_seconds`, optional `details`. `ts` is the UTC timestamp of the packet
that crossed the threshold. Alerts are sorted by `(ts, rule)`.

Detection is deliberately conservative and heuristic: it is a quick triage aid
for your own captures, not an IDS, and it does not reassemble TCP streams or
decrypt TLS.

### 7.2 `--evidence-bundle FILE --evidence-dir DIR`

Creates `DIR/evidence-<file-stem>-<UTC yyyymmdd-HHMMSS>/` (suffix `-2`, `-3`,
... if it already exists) and prints its absolute path on stdout:

```
evidence-capture-20261226-173000/
  <original>.pcap     byte-for-byte copy (shutil.copy2)
  summary.txt         logger.sh --report-from FILE --summary-format text
  summary.json        logger.sh --report-from FILE --summary-format json
  alerts.jsonl        analyzer alerts (may be empty)
  manifest.json       provenance and integrity data
```

`manifest.json` fields: `tool` (`TCPDump_Project`), `version`, `created_at`
(UTC), `source` (absolute input path), `source_file`, `packets_analyzed`,
`alerts` (`total`, `by_rule`, `file`), `summary` (`text`, `json`),
`command.argv`, `audit` (`path`, `tail` = last ≤ 20 audit events, empty when
auditing is disabled) and `files` (sorted list of `{name, size, sha256}` for
every bundled file except `manifest.json`). If any step fails, the partial
bundle directory is removed and the command exits `5` (or `4` for a missing
input file).

Evidence manifests are tamper-evident aids, not a legal chain-of-custody
system: the hashes cover the bundled copies, and `audit.tail` is a snapshot
from the local audit log.

## 8. Environment variables

| Variable | Used by | Meaning |
| --- | --- | --- |
| `TCDUMP_PROG_NAME` | `logger.sh` | Display name for `--version`/`--help`/plan `tool` (installed wrappers set `tcpdump-logger`) |
| `TCDUMP_STATE_DIR` | `logger.sh`, `web_dashboard.py`, `uninstall.sh --purge` | State root (sessions, default audit log) |
| `XDG_STATE_HOME` | same | Default state root parent: `$XDG_STATE_HOME/tcpdump-toolkit` |
| `TCDUMP_AUDIT_LOG` | `logger.sh`, `web_dashboard.py` | Audit log path (overridden by `--audit-log`) |
| `TCDUMP_AUDIT_DISABLED=1` | `logger.sh`, `web_dashboard.py`, `analyzer.py bundle` | Disable audit logging |
| `TCDUMP_CAPTURE_DIR` | `tcpdump-logger-web` wrapper, `web_dashboard.py` | Default capture directory (wrapper sets `$PWD/captures`; `--capture-dir` wins) |
| `PYTHON` | `logger.sh` | Preferred Python interpreter (must be ≥ 3.8; falls back to `python3`, `python`) |
| `TCDUMP_WEB_TOKEN` | `web_dashboard.py` | Equivalent of `--token` |

## 9. Compatibility policy

- Additive options/fields are minor-version changes; existing options, exit
  codes and JSON field names/meanings stay stable within 1.x.
- Diagnostics on stderr are not part of the contract; parse stdout artifacts
  (JSON plan, alerts, sessions, audit log) instead.
- The web dashboard keeps its security model: loopback bind by default, Host
  allowlist, token auth for `/api/*` when configured, CSRF header on mutating
  requests, argv-only execution (no shell), captures restricted to the capture
  directory.
