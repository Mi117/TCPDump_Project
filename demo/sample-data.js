/* TCPDump_Project - interactive sandbox data (100% simulated, no network access).
 * Text, presets and output formats mirror src/logger.sh and src/menu.sh so the
 * browser demo stays faithful to the real CLI, TUI and web dashboard. */
(function () {
  'use strict';

  const PRESET_FILTERS = Object.freeze({
    ssh: 'port 22',
    http: 'port 80',
    https: 'port 443',
    'http-https': 'port 80 or port 443',
    web: 'port 80 or port 443',
    dns: 'port 53',
  });

  const PRESET_LABELS = Object.freeze({
    '': 'Custom filter',
    ssh: 'SSH — port 22',
    http: 'HTTP — port 80',
    https: 'HTTPS — port 443',
    'http-https': 'Web — ports 80 + 443',
    web: 'Web — ports 80 + 443',
    dns: 'DNS — port 53',
  });

  const INTERFACES = Object.freeze([
    { name: 'any', label: '1.any (Pseudo-device that captures on all interfaces)' },
    { name: 'eth0', label: '2.eth0 [Up, Running]' },
    { name: 'wlan0', label: '3.wlan0 [Up, Running]' },
    { name: 'lo', label: '4.lo [Up, Loopback]' },
  ]);

  const VERSION = '1.2.0';

  const HELP_TEXT = `Usage: logger.sh [OPTIONS]

Capture network traffic with tcpdump. Version ${VERSION}.

Options:
  -i, --interface IFACE      Interface to capture on (default: any)
  -f, --filter EXPR          tcpdump filter (e.g. "port 22", "host 1.2.3.4")
  -p, --preset NAME          Filter preset: ssh | http | https | http-https | dns
  --stats-interval SEC       Print live capture stats every SEC seconds (0 = off, default: 0)
  --summary                  Print a capture summary report at the end
  --summary-file PATH        Write summary report to PATH (implies --summary)
  --summary-format FORMAT    Summary format: text | json (default: text)
  --report-from FILE         Generate summary report from an existing .pcap (no capture)
  -m, --menu                 Launch interactive CLI menu (TUI)
  --web [OPTS...]            Launch the local web dashboard (remaining options go to
                             src/web_dashboard.py, e.g. --port 8080 --host 127.0.0.1)
  --dry-run                  Build and print the tcpdump command without executing it
  --output-format FORMAT     Machine-readable output: text | json (--dry-run, --session
                             start|list|status) or jsonl | text (--analyze)
  --version                  Print the version (logger.sh ${VERSION}) and exit
  -o, --output FILE          Output pcap file (default: capture.pcap)
  -t, --rotate-time SEC      Rotate output every SEC seconds (default: 600, 0 = off)
  -s, --rotate-size MB       Rotate output after MB megabytes (default: 2, 0 = off)
  -c, --count N              Stop after N packets (default: 0 = unlimited)
  -k, --ssl-keys PATH        Export SSLKEYLOGFILE=PATH (TLS key capture)
  -D, --list-interfaces      List available interfaces and exit
  -h, --help                 Show this help

Background sessions (state dir: ~/.local/state/tcpdump-toolkit):
  --session ACTION           start | stop | status | tail | list | prune
  --session-name NAME        Session name for start/stop/status/tail (default: default)
  --lines N                  Lines shown by --session tail (default: 20)
  --older-than DAYS          --session prune removes finished sessions older than DAYS (default: 7)

Detection & evidence (needs Python 3.8+, standard library only):
  --analyze FILE             Rule-based alerts on a .pcap: JSONL alerts on stdout
                             (ssh-bruteforce, port-scan, dns-anomaly)
  --alerts-file PATH         Write alerts to PATH instead of stdout
  --evidence-bundle FILE     Build an evidence bundle (pcap + summary + alerts + manifest)
  --evidence-dir DIR         Output directory for --evidence-bundle

Audit log (JSONL; default: $XDG_STATE_HOME/tcpdump-toolkit/audit.jsonl):
  --audit-log PATH           Append audit events to PATH
  --no-audit                 Do not write audit events for this run

Exit codes:
  0 success | 2 usage/validation error | 3 missing dependency | 4 not found | 5 runtime/capture failure

Presets:
  ssh        SSH traffic          (port 22)
  http       HTTP traffic         (port 80)
  https      HTTPS traffic        (port 443)
  http-https HTTP + HTTPS traffic (port 80 or port 443)  [alias: web]
  dns        DNS traffic          (port 53)

Examples:
  logger.sh -i eth0 -f "port 443" -o https.pcap
  logger.sh -c 10 -f "host 10.0.2.15" -o watchdog.pcap
  logger.sh -f "port 22" -t 600 -s 2 -o proof.pcap
  logger.sh -k /home/kali/tcpdump_project/sslkeys.log -f "host example.com"
  logger.sh --preset ssh -o ssh.pcap
  logger.sh --preset http-https -i eth0 -o web.pcap
  logger.sh --preset dns -f "host 8.8.8.8" -o dns.pcap
  logger.sh --preset dns --stats-interval 5 -o dns.pcap
  logger.sh --preset ssh --summary -o ssh.pcap
  logger.sh -i eth0 -f "port 443" --stats-interval 2 --summary-file report.txt -o https.pcap
  logger.sh --report-from capture.pcap --summary-file summary.txt
  logger.sh --dry-run --preset dns -i eth0
  logger.sh --dry-run --preset dns -i eth0 --output-format json
  logger.sh --session start --session-name dns --preset dns -o dns.pcap
  logger.sh --session list --output-format json
  logger.sh --analyze capture.pcap
  logger.sh --evidence-bundle capture.pcap --evidence-dir evidence
  logger.sh --menu
  logger.sh --web --port 8080`;

  const CONFIG_EXAMPLE = `# TCPDump_Project - logger configuration example
#
# Copy to logger.conf and adjust for your environment.
# The interactive menu (Settings -> Load config/logger.conf) parses this
# file as data using an allowlist of keys (never sourced) and applies the
# values to the capture wizard session.

INTERFACE=any
FILTER="port 22"
OUTPUT=proof.pcap
ROTATE_TIME=600
ROTATE_SIZE=2
COUNT=0

# Optional filter preset (ssh|http|https|http-https|dns). Leave empty to use FILTER only.
PRESET=

# Live stats interval in seconds (0 = off)
STATS_INTERVAL=0

# Generate summary report at end (0 = off, 1 = on)
SUMMARY=0

# Summary output file (leave empty to print to stdout)
SUMMARY_FILE=

# Summary format: text|json
SUMMARY_FORMAT=text

# Path used for TLS key extraction (SSLKEYLOGFILE)
SSL_KEYS=/home/kali/tcpdump_project/sslkeys.log`;

  const TLS_HELPER_TEXT = `TLS / Wireshark Helper
======================

Decrypt TLS traffic in Wireshark
  1. Export the TLS key log from the browser:
       export SSLKEYLOGFILE=/home/kali/sslkeys.log
  2. Start a capture with the same key log:
       logger.sh -k /home/kali/sslkeys.log --preset https -o tls.pcap
  3. In Wireshark: Edit -> Preferences -> Protocols -> TLS
     set "Pre-Master-Secret log filename" to /home/kali/sslkeys.log

Notes
  - tcpdump itself never decrypts traffic; it only captures the packets.
  - Treat sslkeys.log like a password: it can decrypt captured sessions.
  - Key logs and *.pcap files are ignored by git in this project.`;

  const MENU_ITEMS = Object.freeze([
    { id: 'wizard', key: '1', label: 'Capture wizard', desc: 'Configure every logger.sh option with a live preview' },
    { id: 'quick', key: '2', label: 'Quick preset', desc: 'SSH / HTTP+HTTPS / DNS captures in a few keys' },
    { id: 'monitor', key: '3', label: 'Live monitor', desc: 'Live stats every 2s + summary on stop' },
    { id: 'summary', key: '4', label: 'Summary from PCAP', desc: 'Generate a report from an existing .pcap file' },
    { id: 'tls', key: '5', label: 'TLS helper', desc: 'Guided SSLKEYLOGFILE / Wireshark setup' },
    { id: 'settings', key: '6', label: 'Settings', desc: 'View config example, load config, reset defaults' },
    { id: 'help', key: '7', label: 'Help', desc: 'Keybindings and safety notes' },
    { id: 'exit', key: '8', label: 'Exit', desc: 'Close TCPDump Logger' },
  ]);

  const QUICK_PRESETS = Object.freeze([
    { preset: 'ssh', label: 'SSH capture', output: 'ssh-sandbox.pcap', description: 'port 22 — remote shell traffic' },
    { preset: 'http-https', label: 'Web capture', output: 'web-sandbox.pcap', description: 'port 80 or port 443 — HTTP + HTTPS' },
    { preset: 'dns', label: 'DNS capture', output: 'dns-query-sandbox.pcap', description: 'port 53 — name resolution queries' },
  ]);

  // ---------------------------------------------------------------- traffic
  // Each profile is a deterministic cycle of simulated packets. The same data
  // drives the live log viewer, the summary report and the downloadable .pcap.
  const PROFILES = Object.freeze({
    dns: {
      label: 'DNS',
      packets: [
        { src: '10.0.2.15', dst: '1.1.1.1', sport: 54312, dport: 53, proto: 'UDP', payload: 'dns-query', text: '41023+ A? example.com. (29)' },
        { src: '1.1.1.1', dst: '10.0.2.15', sport: 53, dport: 54312, proto: 'UDP', payload: 'dns-answer', text: '41023 1/0/0 A 93.184.216.34 (45)' },
        { src: '10.0.2.15', dst: '1.1.1.1', sport: 54313, dport: 53, proto: 'UDP', payload: 'dns-query', text: '18477+ AAAA? example.com. (29)' },
        { src: '1.1.1.1', dst: '10.0.2.15', sport: 53, dport: 54313, proto: 'UDP', payload: 'dns-answer', text: '18477 1/0/0 AAAA 2606:2800:220:1:248:1893:25c8:1946 (57)' },
        { src: '10.0.2.15', dst: '9.9.9.9', sport: 54314, dport: 53, proto: 'UDP', payload: 'dns-query', text: '33019+ A? api.github.com. (31)' },
        { src: '9.9.9.9', dst: '10.0.2.15', sport: 53, dport: 54314, proto: 'UDP', payload: 'dns-answer', text: '33019 1/0/0 A 140.82.121.6 (47)' },
      ],
    },
    https: {
      label: 'HTTPS',
      packets: [
        { src: '10.0.2.15', dst: '93.184.216.34', sport: 50112, dport: 443, proto: 'TCP', flags: 'S', payloadLen: 0, payload: null },
        { src: '93.184.216.34', dst: '10.0.2.15', sport: 443, dport: 50112, proto: 'TCP', flags: 'SA', payloadLen: 0, payload: null },
        { src: '10.0.2.15', dst: '93.184.216.34', sport: 50112, dport: 443, proto: 'TCP', flags: 'A', payloadLen: 0, payload: null },
        { src: '10.0.2.15', dst: '93.184.216.34', sport: 50112, dport: 443, proto: 'TCP', flags: 'PA', payloadLen: 517, payload: 'tls-hello' },
        { src: '93.184.216.34', dst: '10.0.2.15', sport: 443, dport: 50112, proto: 'TCP', flags: 'PA', payloadLen: 1380, payload: 'tls-server' },
        { src: '10.0.2.15', dst: '93.184.216.34', sport: 50112, dport: 443, proto: 'TCP', flags: 'PA', payloadLen: 318, payload: 'tls-key' },
      ],
    },
    http: {
      label: 'HTTP',
      packets: [
        { src: '10.0.2.15', dst: '93.184.216.34', sport: 50140, dport: 80, proto: 'TCP', flags: 'S', payloadLen: 0, payload: null },
        { src: '93.184.216.34', dst: '10.0.2.15', sport: 80, dport: 50140, proto: 'TCP', flags: 'SA', payloadLen: 0, payload: null },
        { src: '10.0.2.15', dst: '93.184.216.34', sport: 50140, dport: 80, proto: 'TCP', flags: 'A', payloadLen: 0, payload: null },
        { src: '10.0.2.15', dst: '93.184.216.34', sport: 50140, dport: 80, proto: 'TCP', flags: 'PA', payloadLen: 94, payload: 'http-get' },
        { src: '93.184.216.34', dst: '10.0.2.15', sport: 80, dport: 50140, proto: 'TCP', flags: 'PA', payloadLen: 268, payload: 'http-response' },
        { src: '10.0.2.15', dst: '93.184.216.34', sport: 50140, dport: 80, proto: 'TCP', flags: 'FA', payloadLen: 0, payload: null },
      ],
    },
    ssh: {
      label: 'SSH',
      packets: [
        { src: '10.0.2.15', dst: '10.0.2.25', sport: 50222, dport: 22, proto: 'TCP', flags: 'S', payloadLen: 0, payload: null },
        { src: '10.0.2.25', dst: '10.0.2.15', sport: 22, dport: 50222, proto: 'TCP', flags: 'SA', payloadLen: 0, payload: null },
        { src: '10.0.2.15', dst: '10.0.2.25', sport: 50222, dport: 22, proto: 'TCP', flags: 'A', payloadLen: 0, payload: null },
        { src: '10.0.2.25', dst: '10.0.2.15', sport: 22, dport: 50222, proto: 'TCP', flags: 'PA', payloadLen: 41, payload: 'ssh-banner' },
        { src: '10.0.2.15', dst: '10.0.2.25', sport: 50222, dport: 22, proto: 'TCP', flags: 'PA', payloadLen: 41, payload: 'ssh-banner' },
        { src: '10.0.2.15', dst: '10.0.2.25', sport: 50222, dport: 22, proto: 'TCP', flags: 'PA', payloadLen: 1044, payload: 'ssh-kex' },
      ],
    },
    web: {
      label: 'HTTP + HTTPS',
      packets: [
        { src: '10.0.2.15', dst: '93.184.216.34', sport: 50112, dport: 443, proto: 'TCP', flags: 'S', payloadLen: 0, payload: null },
        { src: '93.184.216.34', dst: '10.0.2.15', sport: 443, dport: 50112, proto: 'TCP', flags: 'SA', payloadLen: 0, payload: null },
        { src: '10.0.2.15', dst: '93.184.216.34', sport: 50112, dport: 443, proto: 'TCP', flags: 'PA', payloadLen: 517, payload: 'tls-hello' },
        { src: '10.0.2.15', dst: '93.184.216.34', sport: 50140, dport: 80, proto: 'TCP', flags: 'S', payloadLen: 0, payload: null },
        { src: '93.184.216.34', dst: '10.0.2.15', sport: 80, dport: 50140, proto: 'TCP', flags: 'SA', payloadLen: 0, payload: null },
        { src: '10.0.2.15', dst: '93.184.216.34', sport: 50140, dport: 80, proto: 'TCP', flags: 'PA', payloadLen: 94, payload: 'http-get' },
        { src: '93.184.216.34', dst: '10.0.2.15', sport: 80, dport: 50140, proto: 'TCP', flags: 'PA', payloadLen: 268, payload: 'http-response' },
        { src: '10.0.2.15', dst: '1.1.1.1', sport: 54312, dport: 53, proto: 'UDP', payload: 'dns-query', text: '41023+ A? example.com. (29)' },
      ],
    },
    custom: {
      label: 'Mixed traffic',
      packets: [
        { src: '10.0.2.15', dst: '1.1.1.1', sport: 54312, dport: 53, proto: 'UDP', payload: 'dns-query', text: '41023+ A? example.com. (29)' },
        { src: '1.1.1.1', dst: '10.0.2.15', sport: 53, dport: 54312, proto: 'UDP', payload: 'dns-answer', text: '41023 1/0/0 A 93.184.216.34 (45)' },
        { src: '10.0.2.15', dst: '93.184.216.34', sport: 50112, dport: 443, proto: 'TCP', flags: 'S', payloadLen: 0, payload: null },
        { src: '10.0.2.15', dst: '93.184.216.34', sport: 50112, dport: 443, proto: 'TCP', flags: 'PA', payloadLen: 517, payload: 'tls-hello' },
        { src: '10.0.2.15', dst: '10.0.2.25', sport: 50222, dport: 22, proto: 'TCP', flags: 'PA', payloadLen: 41, payload: 'ssh-banner' },
        { src: '10.0.2.15', dst: '93.184.216.34', sport: 50140, dport: 80, proto: 'TCP', flags: 'PA', payloadLen: 94, payload: 'http-get' },
      ],
    },
  });

  function resolveProfile(preset) {
    if (preset === 'http-https' || preset === 'web') return 'web';
    if (preset && Object.prototype.hasOwnProperty.call(PROFILES, preset)) return preset;
    return 'custom';
  }

  function profilePackets(profile) {
    const key = Object.prototype.hasOwnProperty.call(PROFILES, profile) ? profile : 'custom';
    return PROFILES[key].packets;
  }

  function formatClock(timestampMs) {
    const d = new Date(timestampMs);
    const pad = (n, width) => String(n).padStart(width || 2, '0');
    return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`;
  }

  function packetFor(profile, index) {
    const list = profilePackets(profile);
    return list[((index % list.length) + list.length) % list.length];
  }

  function formatPacketLine(profile, index, timestampMs) {
    const tpl = packetFor(profile, index);
    const clock = formatClock(timestampMs);
    const endpoints = `${tpl.src}.${tpl.sport} > ${tpl.dst}.${tpl.dport}`;
    if (tpl.proto === 'UDP') {
      return `${clock} IP ${endpoints}: ${tpl.text}`;
    }
    const seq = 1000 + (index + 1) * 1043;
    const win = tpl.src === '10.0.2.15' ? 64240 : 502;
    return `${clock} IP ${endpoints}: Flags [${tpl.flags}], seq ${seq}, win ${win}, length ${tpl.payloadLen || 0}`;
  }

  // ---------------------------------------------------------------- bytes/summary
  function humanBytes(bytes) {
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let value = Number(bytes) || 0;
    let i = 0;
    while (value >= 1024 && i < units.length - 1) {
      value /= 1024;
      i += 1;
    }
    return i === 0 ? `${Math.round(value)}${units[i]}` : `${value.toFixed(1)}${units[i]}`;
  }

  function formatLocalDateTime(epochSeconds) {
    const d = new Date(epochSeconds * 1000);
    const pad = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ` +
      `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  function topCounts(profile, packets, field) {
    const counts = new Map();
    const n = Math.max(1, Number(packets) || 1);
    for (let i = 0; i < n; i += 1) {
      const tpl = packetFor(profile, i);
      const key = String(tpl[field]);
      counts.set(key, (counts.get(key) || 0) + 1);
    }
    return Array.from(counts.entries()).sort((a, b) => {
      if (b[1] !== a[1]) return b[1] - a[1];
      return a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0;
    });
  }

  function protocolHierarchy(profile, packets) {
    const n = Math.max(1, Number(packets) || 1);
    const kinds = { udp: 0, dns: 0, tcp: 0, tls: 0, http: 0, ssh: 0 };
    let udpBytes = 0;
    let tcpBytes = 0;
    let dnsBytes = 0;
    let tlsBytes = 0;
    let httpBytes = 0;
    let sshBytes = 0;
    for (let i = 0; i < n; i += 1) {
      const tpl = packetFor(profile, i);
      const payloadLen = tpl.payloadLen || 0;
      if (tpl.proto === 'UDP') {
        kinds.udp += 1;
        udpBytes += 8 + payloadLen + 29;
        if (tpl.dport === 53 || tpl.sport === 53) {
          kinds.dns += 1;
          dnsBytes += 8 + payloadLen + 29;
        }
      } else if (tpl.proto === 'TCP') {
        kinds.tcp += 1;
        const bytes = payloadLen + 40;
        tcpBytes += bytes;
        if (tpl.dport === 443 || tpl.sport === 443) {
          kinds.tls += 1;
          tlsBytes += bytes;
        } else if (tpl.dport === 80 || tpl.sport === 80) {
          kinds.http += 1;
          httpBytes += bytes;
        } else if (tpl.dport === 22 || tpl.sport === 22) {
          kinds.ssh += 1;
          sshBytes += bytes;
        }
      }
    }
    const lines = [
      '===================================================================',
      'Protocol Hierarchy Statistics',
      'Filter: ',
      '',
      `eth                                      frames:${n} bytes:${udpBytes + tcpBytes + n * 14}`,
      `  ip                                     frames:${n} bytes:${udpBytes + tcpBytes}`,
    ];
    if (kinds.udp) {
      lines.push(`    udp                                  frames:${kinds.udp} bytes:${udpBytes}`);
      if (kinds.dns) lines.push(`      dns                                frames:${kinds.dns} bytes:${dnsBytes}`);
    }
    if (kinds.tcp) {
      lines.push(`    tcp                                  frames:${kinds.tcp} bytes:${tcpBytes}`);
      if (kinds.tls) lines.push(`      tls                                frames:${kinds.tls} bytes:${tlsBytes}`);
      if (kinds.http) lines.push(`      http                               frames:${kinds.http} bytes:${httpBytes}`);
      if (kinds.ssh) lines.push(`      ssh                                  frames:${kinds.ssh} bytes:${sshBytes}`);
    }
    lines.push('===================================================================');
    return lines.join('\n');
  }

  function padKey(key, width) {
    return key + ' '.repeat(Math.max(1, width - key.length));
  }

  /**
   * Build a summary report in the same layout as logger.sh.
   * meta: {output, interface, preset, filter, packets, size, mtimeSec, mode}
   * mode: 'report-from' (file mtime, duration N/A) or 'capture' (started/duration).
   */
  function buildSummaryText(meta, mode) {
    const m = meta || {};
    const profile = resolveProfile(m.preset || '');
    const fromMode = mode === 'capture' ? 'capture' : 'report-from';
    const topIps = topCounts(profile, m.packets, 'src')
      .map(([ip, count]) => `${String(count).padStart(4)} ${ip}`)
      .join('\n');
    const topPorts = topCounts(profile, m.packets, 'dport')
      .map(([port, count]) => `${String(count).padStart(4)} ${port}`)
      .join('\n');
    const lines = [
      '=== TCPDump Capture Summary ===',
      `${padKey('Output:', 11)}${m.output || ''}`,
      `${padKey('Interface:', 11)}${m.interface || '<any>'}`,
      `${padKey('Filter:', 11)}${m.filter || '<none>'}`,
      `${padKey('Preset:', 11)}${m.preset || '<none>'}`,
    ];
    if (fromMode === 'capture') {
      lines.push(`${padKey('Started:', 11)}${formatLocalDateTime(m.mtimeSec || Math.floor(Date.now() / 1000))}`);
      lines.push(`${padKey('Duration:', 11)}${Number(m.duration) || 0}s`);
    } else {
      lines.push(`${padKey('Modified:', 11)}${formatLocalDateTime(m.mtimeSec || Math.floor(Date.now() / 1000))} (file mtime)`);
      lines.push(`${padKey('Duration:', 11)}N/A (report from existing pcap)`);
    }
    lines.push(`${padKey('Size:', 11)}${humanBytes(m.size)} (${Number(m.size) || 0} bytes)`);
    lines.push(`${padKey('Packets:', 11)}${m.packets === 'N/A' ? 'N/A' : String(m.packets)}`);
    lines.push('', '-- Top source IPs (best effort) --', topIps);
    lines.push('', '-- Top destination ports (best effort) --', topPorts);
    lines.push('', '-- Protocol hierarchy (tshark) --', protocolHierarchy(profile, m.packets));
    return lines.join('\n') + '\n';
  }

  function buildSummaryJson(meta, mode) {
    const m = meta || {};
    return {
      output: m.output || '',
      interface: m.interface || '',
      filter: m.filter || '',
      preset: m.preset || '',
      duration_seconds: mode === 'capture' ? (Number(m.duration) || 0) : null,
      size_bytes: Number(m.size) || 0,
      packets: m.packets === 'N/A' ? 'N/A' : String(m.packets),
    };
  }

  // ---------------------------------------------------------------- command builder
  function effectiveFilter(config) {
    const preset = config.preset || '';
    const custom = (config.filter || '').trim();
    if (preset && PRESET_FILTERS[preset]) {
      const expr = PRESET_FILTERS[preset];
      return custom ? `(${expr}) and (${custom})` : expr;
    }
    return custom;
  }

  function buildTcpdumpArgv(config) {
    const c = config || {};
    const argv = ['sudo', 'tcpdump', '-i', c.interface || 'any', '-w', c.output || 'capture.pcap'];
    if ((Number(c.count) || 0) > 0) argv.push('-c', String(Number(c.count)));
    if ((Number(c.rotateTime) || 0) > 0) argv.push('-G', String(Number(c.rotateTime)));
    if ((Number(c.rotateSize) || 0) > 0) argv.push('-C', String(Number(c.rotateSize)));
    const filter = effectiveFilter(c);
    if (filter) argv.push(...filter.split(/\s+/).filter(Boolean));
    return argv;
  }

  /** Mirrors `logger.sh --dry-run` stdout (preset line, SSLKEYLOGFILE, command). */
  function buildDryRun(config) {
    const c = config || {};
    const lines = [];
    if (c.preset && PRESET_FILTERS[c.preset]) {
      lines.push(`[*] Preset: ${c.preset} -> ${PRESET_FILTERS[c.preset]}`);
    }
    if (c.sslKeys) {
      lines.push(`[*] SSLKEYLOGFILE=${c.sslKeys}`);
    }
    lines.push(`[dry-run] Would execute: ${buildTcpdumpArgv(c).join(' ')}`);
    return lines.join('\n');
  }

  /** Mirrors `logger.sh --dry-run --output-format json` (docs/tool-schema.json). */
  function buildDryRunPlan(config) {
    const c = config || {};
    const argv = buildTcpdumpArgv(c);
    const presetExpr = (c.preset && PRESET_FILTERS[c.preset]) || '';
    const custom = (c.filter || '').trim();
    const filter = presetExpr ? (custom ? `(${presetExpr}) and (${custom})` : presetExpr) : custom;
    const plan = {
      tool: 'logger.sh',
      version: VERSION,
      dry_run: true,
      argv,
      display: argv.join(' '),
      interface: c.interface || 'any',
      output: c.output || 'capture.pcap',
      preset: c.preset || '',
      preset_expression: presetExpr,
      filter,
      user_filter: c.filter || '',
      count: Number(c.count) || 0,
      rotate_time: Number(c.rotateTime) || 0,
      rotate_size: Number(c.rotateSize) || 0,
      stats_interval: Number(c.statsInterval) || 0,
      summary: Boolean(c.summary),
      summary_format: c.summaryFormat || 'text',
      ssl_keys: c.sslKeys || '',
      requires_sudo: true,
      tcpdump_available: true,
      will_execute: false,
    };
    if (c.sessionAction === 'start') plan.session = c.sessionName || 'default';
    return plan;
  }

  /** Mirrors the web dashboard's session "command" display line. */
  function buildSessionCommand(config) {
    const c = config || {};
    const parts = [
      'src/logger.sh',
      '-i', c.interface || 'any',
      '-o', `captures/${c.output || 'capture.pcap'}`,
      '-t', String(Number(c.rotateTime) || 0),
      '-s', String(Number(c.rotateSize) || 0),
      '-c', String(Number(c.count) || 0),
      '--stats-interval', String(Number(c.statsInterval) || 0),
      '--summary',
    ];
    if (c.preset) parts.push('--preset', c.preset);
    if (c.filter) parts.push('-f', JSON.stringify(c.filter));
    if (c.sslKeys) parts.push('-k', JSON.stringify(c.sslKeys));
    return parts.join(' ');
  }

  window.TCDUMP_DEMO_DATA = {
    VERSION,
    PRESET_FILTERS,
    PRESET_LABELS,
    INTERFACES,
    HELP_TEXT,
    CONFIG_EXAMPLE,
    TLS_HELPER_TEXT,
    MENU_ITEMS,
    QUICK_PRESETS,
    PROFILES,
    resolveProfile,
    profilePackets,
    packetFor,
    formatClock,
    formatPacketLine,
    humanBytes,
    formatLocalDateTime,
    topCounts,
    protocolHierarchy,
    buildSummaryText,
    buildSummaryJson,
    effectiveFilter,
    buildTcpdumpArgv,
    buildDryRun,
    buildDryRunPlan,
    buildSessionCommand,
  };
})();
