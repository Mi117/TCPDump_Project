/* TCPDump_Project - sandbox terminal (simulated src/logger.sh CLI). */
(function () {
  'use strict';

  const App = window.TCDUMP_DEMO_APP;
  if (!App) return;
  const D = App.D;
  const { $, el } = App;

  let lines = [];

  function welcome() {
    lines = [];
    push('TCPDump_Project sandbox terminal — simulated CLI, no real capture.', 'cli-dim');
    push('Type a command below or pick a quick command. Start with: ./src/logger.sh --help', 'cli-dim');
    push('');
  }

  function render() {
    const out = $('cli-output');
    if (!out) return;
    out.textContent = '';
    for (const entry of lines) {
      out.append(el('div', { class: entry.cls || '' }, entry.text === '' ? '\u00a0' : entry.text));
    }
    out.scrollTop = out.scrollHeight;
  }

  function push(text, cls) {
    for (const line of String(text).split('\n')) {
      lines.push({ text: line, cls: cls || '' });
    }
    if (lines.length > 800) lines.splice(0, lines.length - 800);
    render();
  }

  function reset() {
    welcome();
    render();
  }

  // ---------------------------------------------------------------- parsing
  function tokenize(input) {
    const tokens = [];
    const re = /"([^"]*)"|'([^']*)'|([^\s"']+)/g;
    let match;
    while ((match = re.exec(input))) {
      if (match[1] !== undefined) tokens.push(match[1]);
      else if (match[2] !== undefined) tokens.push(match[2]);
      else tokens.push(match[3]);
    }
    return tokens;
  }

  function parseUint(flag, value) {
    if (!/^\d+$/.test(value)) throw new Error(`error: ${flag} must be a non-negative integer`);
    return Number(value);
  }

  function parseArgs(tokens) {
    const cfg = {
      interface: 'any', filter: '', preset: '', output: 'capture.pcap', count: 0,
      rotateTime: 600, rotateSize: 2, statsInterval: 0, sslKeys: '', summaryFormat: 'text',
      summary: false, sessionAction: '', sessionName: 'default', outputFormat: '', outputFormatSet: false,
    };
    let help = false;
    let listIfaces = false;
    let menu = false;
    let web = false;
    let dryRun = false;
    let reportFrom = null;
    let version = false;
    let analyze = null;
    let alertsFile = null;
    let evidence = null;
    let evidenceDir = null;

    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (tok === '--web') {
        web = true;
        break;
      }
      const nextArg = (flag) => {
        if (i + 1 >= tokens.length) throw new Error(`error: option ${flag} requires an argument`);
        i += 1;
        return tokens[i];
      };
      switch (tok) {
        case '-h':
        case '--help':
          help = true;
          break;
        case '-D':
        case '--list-interfaces':
          listIfaces = true;
          break;
        case '-m':
        case '--menu':
          menu = true;
          break;
        case '--dry-run':
          dryRun = true;
          break;
        case '--version':
          version = true;
          break;
        case '--summary':
          cfg.summary = true;
          break;
        case '--output-format':
          cfg.outputFormat = nextArg(tok);
          cfg.outputFormatSet = true;
          if (!['text', 'json', 'jsonl'].includes(cfg.outputFormat)) {
            throw new Error('error: --output-format must be text, json or jsonl');
          }
          break;
        case '--session':
          cfg.sessionAction = nextArg(tok);
          break;
        case '--session-name':
          cfg.sessionName = nextArg(tok);
          break;
        case '--lines':
        case '--older-than':
          parseUint(tok, nextArg(tok));
          break;
        case '--analyze':
          analyze = nextArg(tok);
          break;
        case '--alerts-file':
          alertsFile = nextArg(tok);
          break;
        case '--evidence-bundle':
          evidence = nextArg(tok);
          break;
        case '--evidence-dir':
          evidenceDir = nextArg(tok);
          break;
        case '--audit-log':
          nextArg(tok);
          break;
        case '--no-audit':
          break;
        case '--summary-file':
          nextArg(tok);
          break;
        case '--summary-format':
          cfg.summaryFormat = nextArg(tok);
          if (cfg.summaryFormat !== 'text' && cfg.summaryFormat !== 'json') {
            throw new Error('error: --summary-format must be text or json');
          }
          break;
        case '--stats-interval':
          cfg.statsInterval = parseUint(tok, nextArg(tok));
          break;
        case '--report-from':
          reportFrom = nextArg(tok);
          break;
        case '-i':
        case '--interface':
          cfg.interface = nextArg(tok);
          break;
        case '-f':
        case '--filter':
          cfg.filter = nextArg(tok);
          break;
        case '-p':
        case '--preset':
          cfg.preset = nextArg(tok).toLowerCase();
          break;
        case '-o':
        case '--output':
          cfg.output = nextArg(tok);
          break;
        case '-t':
        case '--rotate-time':
          cfg.rotateTime = parseUint(tok, nextArg(tok));
          break;
        case '-s':
        case '--rotate-size':
          cfg.rotateSize = parseUint(tok, nextArg(tok));
          break;
        case '-c':
        case '--count':
          cfg.count = parseUint(tok, nextArg(tok));
          break;
        case '-k':
        case '--ssl-keys':
          cfg.sslKeys = nextArg(tok);
          break;
        default:
          if (tok.startsWith('-')) throw new Error(`error: unknown option: ${tok}`);
          throw new Error(`error: unexpected argument: ${tok}`);
      }
    }
    return {
      cfg, help, listIfaces, menu, web, dryRun, reportFrom, version,
      analyze, alertsFile, evidence, evidenceDir,
    };
  }

  function reportMeta(cap) {
    return {
      output: cap.name,
      interface: cap.iface,
      preset: cap.preset,
      filter: cap.filter,
      packets: cap.packets,
      size: cap.size,
      mtimeSec: cap.mtime,
    };
  }

  // ---------------------------------------------------------------- run
  function run(rawInput) {
    const raw = String(rawInput || '').trim();
    if (!raw) return;
    if (raw === 'clear') {
      lines = [];
      render();
      return;
    }
    push(`sandbox@linux:~/TCPDump_Project$ ${raw}`, 'cli-cmd');

    let tokens = tokenize(raw);
    if (tokens[0] === 'sudo') tokens = tokens.slice(1);
    const first = tokens[0] || '';
    if (!first.startsWith('-')) {
      const isLogger = first === 'logger.sh' || first.endsWith('/logger.sh');
      if (!isLogger) {
        push(`sandbox: command not simulated: ${first}`, 'cli-err');
        push('Try ./src/logger.sh --help, or use the quick command buttons below.', 'cli-dim');
        return;
      }
      tokens = tokens.slice(1);
    }

    let parsed;
    try {
      parsed = parseArgs(tokens);
    } catch (err) {
      push(err.message, 'cli-err');
      return;
    }

    if (parsed.help) {
      push(D.HELP_TEXT);
      return;
    }
    if (parsed.version) {
      push(`logger.sh ${D.VERSION}`);
      return;
    }
    if (parsed.analyze !== null || parsed.evidence !== null || parsed.alertsFile !== null) {
      push('[sandbox] Detection (--analyze) and evidence bundles (--evidence-bundle) run in the real CLI — they need Python 3.8+ and a real .pcap file, so they are not simulated here.', 'cli-dim');
      return;
    }
    if (parsed.cfg.sessionAction && !parsed.dryRun) {
      push('[sandbox] Background sessions (--session) manage real tcpdump processes and are not simulated in the browser demo.', 'cli-dim');
      return;
    }
    if (parsed.cfg.outputFormat === 'json' && !parsed.dryRun) {
      push('error: --output-format json is supported with --dry-run and --session start|list|status', 'cli-err');
      return;
    }
    if (parsed.cfg.outputFormat === 'jsonl' && parsed.analyze === null) {
      push('error: --output-format jsonl is only valid with --analyze', 'cli-err');
      return;
    }
    if (parsed.menu) {
      push('[sandbox] Launching the interactive TUI…', 'cli-dim');
      App.switchTab('tui');
      return;
    }
    if (parsed.listIfaces) {
      push(D.INTERFACES.map((iface) => iface.label).join('\n'));
      return;
    }
    if (parsed.reportFrom !== null) {
      const name = parsed.reportFrom.replace(/^captures\//, '');
      const cap = App.getState().captures.find((c) => c.name === name);
      if (!cap) {
        push(`error: report-from file not found: ${parsed.reportFrom}`, 'cli-err');
        return;
      }
      const meta = reportMeta(cap);
      if (parsed.cfg.summaryFormat === 'json') {
        push(JSON.stringify(D.buildSummaryJson(meta, 'report-from')));
      } else {
        push(D.buildSummaryText(meta, 'report-from').replace(/\n$/, ''));
      }
      return;
    }
    const badFilterWord = (parsed.cfg.filter || '').split(/\s+/).find((word) => word.startsWith('-'));
    if (badFilterWord) {
      push(`error: filter must not contain tcpdump options (token starting with '-'): ${badFilterWord}`, 'cli-err');
      return;
    }
    if (parsed.cfg.preset && !Object.prototype.hasOwnProperty.call(D.PRESET_FILTERS, parsed.cfg.preset)) {
      push(`error: unknown preset '${parsed.cfg.preset}' (available: ssh, http, https, http-https, dns)`, 'cli-err');
      return;
    }
    if (parsed.web) {
      push('[sandbox] The dashboard is already running in the Web Dashboard tab — switching there.', 'cli-dim');
      App.switchTab('dashboard');
      return;
    }
    if (parsed.dryRun) {
      if (parsed.cfg.outputFormat === 'json') {
        push(JSON.stringify(D.buildDryRunPlan(parsed.cfg)));
      } else {
        push(D.buildDryRun(parsed.cfg));
      }
      return;
    }

    push('[sandbox] Live capture is disabled in the browser demo — no real packets are captured.', 'cli-dim');
    push(`Would run: ${D.buildTcpdumpArgv(parsed.cfg).join(' ')}`, 'cli-dim');
    push('Add --dry-run to inspect the exact command, or use the Web Dashboard tab for a simulated capture.', 'cli-dim');
  }

  // ---------------------------------------------------------------- init
  function init() {
    const form = $('cli-form');
    if (!form) return;
    form.addEventListener('submit', (event) => {
      event.preventDefault();
      const input = $('cli-input');
      const value = input.value;
      input.value = '';
      run(value);
      input.focus();
    });
    $('cli-chips').addEventListener('click', (event) => {
      const chip = event.target.closest('button[data-cmd]');
      if (!chip) return;
      run(chip.dataset.cmd);
    });
    $('btn-cli-clear').addEventListener('click', () => {
      lines = [];
      render();
      const input = $('cli-input');
      if (input) input.focus();
    });
  }

  App.cli = { init, reset, render, run };
})();
