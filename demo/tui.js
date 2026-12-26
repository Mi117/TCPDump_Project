/* TCPDump_Project - sandbox interactive TUI (simulated src/menu.sh). */
(function () {
  'use strict';

  const App = window.TCDUMP_DEMO_APP;
  if (!App) return;
  const D = App.D;
  const { $, el } = App;

  let tui = { screen: 'main', selected: 0, quickSelected: 0, summarySelected: 0 };

  function reset() {
    tui = { screen: 'main', selected: 0, quickSelected: 0, summarySelected: 0 };
    render();
  }

  function focus() {
    const screen = $('tui-screen');
    if (!screen) return;
    try { screen.focus({ preventScroll: true }); } catch (_err) { /* ignore */ }
  }

  function summaryName() {
    const captures = App.getState().captures;
    if (!captures.length) return null;
    const index = Math.min(Math.max(0, tui.summarySelected), captures.length - 1);
    return captures[index].name;
  }

  function captureMeta(cap) {
    return {
      output: cap.name, interface: cap.iface, preset: cap.preset, filter: cap.filter,
      packets: cap.packets, size: cap.size, mtimeSec: cap.mtime,
    };
  }

  function helpText() {
    const screens = D.MENU_ITEMS.filter((item) => item.id !== 'exit')
      .map((item) => `  ${item.key}  ${item.label.padEnd(20)} ${item.desc}`);
    return [
      'Help & About',
      '============',
      '',
      'Screens',
      ...screens,
      '  8  Exit                 Close TCPDump Logger',
      '',
      'Navigation',
      '  Up/Down or j/k         Move',
      '  Enter or Space         Select / open',
      '  b or Esc               Back / cancel',
      '  q                      Quit from the main menu',
      '  1-9                    Quick jump to a numbered item',
      '',
      'Safety notes',
      '  • Captures and TLS key logs are git-ignored',
      '  • Only capture networks you own or are authorised to monitor',
      '  • TLS decryption happens in Wireshark via SSLKEYLOGFILE, not tcpdump',
      '  • Sandbox note: this browser demo never captures real traffic',
    ].join('\n');
  }

  // ---------------------------------------------------------------- render helpers
  function backButton(label) {
    return el('button', { type: 'button', class: 'btn btn-tiny', dataset: { tuiAction: 'back' } }, label || '← Back (Esc)');
  }

  function subScreen(screen, title, subtitle, content, actions) {
    screen.append(
      el('div', { class: 'tui-sub-title' }, title),
      el('div', { class: 'tui-sub-sub' }, subtitle),
      content,
      el('div', { class: 'tui-actions' }, actions));
  }

  function renderMain(screen) {
    screen.append(el('div', { class: 'tui-header' },
      el('strong', {}, 'TCPDump Logger'),
      el('span', {}, 'Interactive terminal menu — sandbox simulation')));
    const menu = el('div', { class: 'tui-menu' });
    D.MENU_ITEMS.forEach((item, index) => {
      const nodes = [
        el('span', { class: 'tui-item-key' }, `${item.key}.`),
        el('span', { class: 'tui-item-body' },
          el('span', { class: 'tui-item-label' }, item.label),
          el('span', { class: 'tui-item-desc' }, item.desc)),
      ];
      menu.append(el('button', {
        type: 'button',
        class: 'tui-item' + (index === tui.selected ? ' is-selected' : ''),
        dataset: { tuiAction: 'item', index: String(index) },
        'aria-current': index === tui.selected ? 'true' : null,
      }, nodes));
    });
    screen.append(menu);
  }

  function renderWizard(screen) {
    const cfg = App.rawFormConfig();
    const projectConfig = [
      `INTERFACE=${cfg.interface}`,
      `PRESET=${cfg.preset || '<none>'}`,
      `FILTER=${cfg.filter ? JSON.stringify(cfg.filter) : '<none>'}`,
      `OUTPUT=${cfg.output}`,
      `COUNT=${cfg.count}`,
      `ROTATE_TIME=${cfg.rotateTime}`,
      `ROTATE_SIZE=${cfg.rotateSize}`,
      `STATS_INTERVAL=${cfg.statsInterval}`,
      `SSL_KEYS=${cfg.sslKeys || '<off>'}`,
      `OVERWRITE=${cfg.overwrite ? 'yes' : 'no'}`,
    ].join('\n');
    const preview = D.buildDryRun(Object.assign({}, cfg, { output: `captures/${cfg.output}` }));
    const content = el('div', {},
      el('p', { class: 'tui-line tui-dim' }, 'Current dashboard draft (edit it in the Web Dashboard tab):'),
      el('pre', { class: 'tui-pre' }, projectConfig),
      el('p', { class: 'tui-line tui-dim' }, 'Live dry-run preview (logger.sh --dry-run):'),
      el('pre', { class: 'tui-pre' }, preview));
    subScreen(screen, 'Capture Wizard', 'Configure every logger.sh option with a live preview', content, [
      el('button', { type: 'button', class: 'btn btn-tiny btn-primary', dataset: { tuiAction: 'open-dashboard' } }, 'Open form in Dashboard'),
      backButton(),
    ]);
  }

  function renderQuick(screen) {
    const list = el('div', { class: 'tui-menu' });
    D.QUICK_PRESETS.forEach((preset, index) => {
      const nodes = [
        el('span', { class: 'tui-item-key' }, `${index + 1}.`),
        el('span', { class: 'tui-item-body' },
          el('span', { class: 'tui-item-label' }, preset.label),
          el('span', { class: 'tui-item-desc' }, preset.description)),
      ];
      list.append(el('button', {
        type: 'button',
        class: 'tui-item' + (index === tui.quickSelected ? ' is-selected' : ''),
        dataset: { tuiAction: 'quick', index: String(index) },
      }, nodes));
    });
    subScreen(screen, 'Quick Preset', 'SSH / HTTP+HTTPS / DNS captures in a few keys — loads the preset into the dashboard', list, [backButton()]);
  }

  function renderMonitor(screen) {
    const cfg = App.rawFormConfig();
    const text = [
      'Live monitor = capture + live stats every 2 seconds + a summary report on stop.',
      '',
      'It will use your current dashboard draft:',
      `  interface=${cfg.interface}  preset=${cfg.preset || '<none>'}  output=monitor-<time>.pcap`,
      '',
      'logger.sh emits:  [stats] elapsed=… size=… file=…',
      'and writes the full summary to the session log when stopped.',
    ].join('\n');
    const content = el('div', {}, el('pre', { class: 'tui-pre' }, text));
    subScreen(screen, 'Live Monitor', 'Live stats every 2s + summary on stop', content, [
      el('button', { type: 'button', class: 'btn btn-tiny btn-primary', dataset: { tuiAction: 'start-monitor' } }, 'Start live monitor in Dashboard'),
      backButton(),
    ]);
  }

  function renderSummaryList(screen) {
    const captures = App.getState().captures;
    if (!captures.length) {
      subScreen(screen, 'Summary from PCAP', 'Generate a report from an existing capture file',
        el('p', { class: 'tui-line tui-dim' }, 'No capture files in captures/ yet — start a simulated capture first.'),
        [backButton()]);
      return;
    }
    tui.summarySelected = Math.min(Math.max(0, tui.summarySelected), captures.length - 1);
    const list = el('div', { class: 'tui-menu' });
    captures.forEach((cap, index) => {
      const nodes = [
        el('span', { class: 'tui-item-key' }, `${index + 1}.`),
        el('span', { class: 'tui-item-body' },
          el('span', { class: 'tui-item-label' }, cap.name),
          el('span', { class: 'tui-item-desc' }, `${App.formatTableBytes(cap.size)} · ${cap.packets} packets · ${App.formatTime(cap.mtime)}`)),
      ];
      list.append(el('button', {
        type: 'button',
        class: 'tui-item' + (index === tui.summarySelected ? ' is-selected' : ''),
        dataset: { tuiAction: 'summary-file', index: String(index) },
      }, nodes));
    });
    subScreen(screen, 'Summary from PCAP', 'Pick a capture file — logger.sh --report-from builds the report', list, [backButton()]);
  }

  function renderSummaryView(screen) {
    const name = summaryName();
    if (!name) {
      tui.screen = 'summary-list';
      render();
      return;
    }
    const cap = App.getState().captures.find((c) => c.name === name);
    const report = D.buildSummaryText(captureMeta(cap), 'report-from').replace(/\n$/, '');
    const content = el('div', {}, el('pre', { class: 'tui-pre' }, report));
    subScreen(screen, `Summary — ${name}`, 'logger.sh --report-from summary (simulated)', content, [
      el('button', { type: 'button', class: 'btn btn-tiny btn-primary', dataset: { tuiAction: 'open-summary-dashboard' } }, 'Open in Dashboard Summary'),
      backButton('← Back to files (Esc)'),
    ]);
  }

  function render() {
    const screen = $('tui-screen');
    if (!screen) return;
    screen.textContent = '';
    switch (tui.screen) {
      case 'wizard':
        renderWizard(screen);
        break;
      case 'quick':
        renderQuick(screen);
        break;
      case 'monitor':
        renderMonitor(screen);
        break;
      case 'summary-list':
        renderSummaryList(screen);
        break;
      case 'summary-view':
        renderSummaryView(screen);
        break;
      case 'tls':
        subScreen(screen, 'TLS / Wireshark Helper', 'Guided SSLKEYLOGFILE setup', el('pre', { class: 'tui-pre' }, D.TLS_HELPER_TEXT), [backButton()]);
        break;
      case 'settings':
        subScreen(screen, 'Settings', 'config/logger.conf.example — parsed as data with an allowlist (never sourced)', el('pre', { class: 'tui-pre' }, D.CONFIG_EXAMPLE), [backButton()]);
        break;
      case 'help':
        subScreen(screen, 'Help & About', 'Keys, screens and safety notes', el('pre', { class: 'tui-pre' }, helpText()), [backButton()]);
        break;
      case 'exit': {
        const text = 'TCPDump Logger closed (sandbox).\n\nIn the real app this returns you to your shell.\nPress "Relaunch menu" to open it again.';
        subScreen(screen, 'Exit', 'Menu session ended', el('pre', { class: 'tui-pre' }, text), [
          el('button', { type: 'button', class: 'btn btn-tiny btn-primary', dataset: { tuiAction: 'relaunch' } }, 'Relaunch menu'),
          el('button', { type: 'button', class: 'btn btn-tiny', dataset: { tuiAction: 'open-dashboard' } }, 'Back to Dashboard'),
          backButton(),
        ]);
        break;
      }
      default:
        renderMain(screen);
    }
  }

  // ---------------------------------------------------------------- actions
  function activate(index) {
    const item = D.MENU_ITEMS[index];
    if (!item) return;
    tui.selected = index;
    switch (item.id) {
      case 'wizard': tui.screen = 'wizard'; break;
      case 'quick': tui.screen = 'quick'; tui.quickSelected = 0; break;
      case 'monitor': tui.screen = 'monitor'; break;
      case 'summary': tui.screen = 'summary-list'; tui.summarySelected = 0; break;
      case 'tls': tui.screen = 'tls'; break;
      case 'settings': tui.screen = 'settings'; break;
      case 'help': tui.screen = 'help'; break;
      case 'exit': tui.screen = 'exit'; break;
      default: return;
    }
    render();
  }

  function goBack() {
    if (tui.screen === 'summary-view') tui.screen = 'summary-list';
    else tui.screen = 'main';
    render();
  }

  // Actions that hand control to the dashboard tab return the menu to its main
  // screen, so reopening the TUI tab starts from a predictable place.
  function handOffToDashboard() {
    tui.screen = 'main';
    tui.selected = 0;
    App.switchTab('dashboard');
  }

  function applyQuickPreset(index) {
    const quick = D.QUICK_PRESETS[index];
    if (!quick) return;
    const base = App.rawFormConfig();
    App.applyFormConfig(Object.assign({}, base, {
      interface: 'any', preset: quick.preset, filter: '', output: quick.output,
      count: 0, rotateTime: 600, rotateSize: 2, statsInterval: 2, sslKeys: '', overwrite: false,
    }));
    handOffToDashboard();
    App.clearFormError();
    App.toast(`Quick preset loaded: ${quick.label} — press "Start capture" to run it.`, 'ok');
    const start = $('btn-start');
    if (start) {
      try { start.focus({ preventScroll: true }); } catch (_err) { /* ignore */ }
    }
  }

  function startMonitor() {
    const base = App.rawFormConfig();
    const d = new Date();
    const pad = (n) => String(n).padStart(2, '0');
    const output = `monitor-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}.pcap`;
    App.applyFormConfig(Object.assign({}, base, {
      interface: 'any', filter: '', output, count: 0, rotateTime: 600, rotateSize: 2,
      statsInterval: 2, sslKeys: '', overwrite: false,
    }));
    handOffToDashboard();
    App.clearFormError();
    const session = App.startCapture();
    if (session) {
      const list = $('sessions-list');
      if (list) list.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    }
  }

  function onClick(event) {
    const button = event.target.closest('button[data-tui-action]');
    if (!button) return;
    const action = button.dataset.tuiAction;
    if (action === 'item') {
      activate(Number(button.dataset.index));
    } else if (action === 'back') {
      goBack();
    } else if (action === 'quick') {
      applyQuickPreset(Number(button.dataset.index));
    } else if (action === 'summary-file') {
      tui.summarySelected = Number(button.dataset.index);
      tui.screen = 'summary-view';
      render();
    } else if (action === 'start-monitor') {
      startMonitor();
    } else if (action === 'open-dashboard') {
      handOffToDashboard();
    } else if (action === 'open-summary-dashboard') {
      const name = summaryName();
      if (name) {
        handOffToDashboard();
        App.showSummary(name, 'text');
      }
    } else if (action === 'relaunch') {
      tui.screen = 'main';
      tui.selected = 0;
      render();
      focus();
    }
  }

  function onKey(event) {
    const state = App.getState();
    if (!state || state.activeTab !== 'tui') return;
    const target = event.target;
    if (target && (/^(INPUT|TEXTAREA|SELECT)$/.test(target.tagName) || target.isContentEditable)) return;
    if (event.altKey || event.ctrlKey || event.metaKey) return;

    const key = event.key;
    const screen = tui.screen;
    let handled = true;
    const move = (delta, length) => {
      if (!length) return;
      if (screen === 'quick') tui.quickSelected = (tui.quickSelected + delta + length) % length;
      else if (screen === 'summary-list') tui.summarySelected = (tui.summarySelected + delta + length) % length;
      else tui.selected = (tui.selected + delta + length) % length;
      render();
    };

    if (screen === 'main') {
      if (key === 'ArrowDown' || key === 'j') move(1, D.MENU_ITEMS.length);
      else if (key === 'ArrowUp' || key === 'k') move(-1, D.MENU_ITEMS.length);
      else if (key === 'Enter' || key === ' ') activate(tui.selected);
      else if (/^[1-8]$/.test(key)) activate(Number(key) - 1);
      else if (key === 'q' || key === 'Q') activate(D.MENU_ITEMS.length - 1);
      else handled = false;
    } else if (screen === 'quick') {
      const n = D.QUICK_PRESETS.length;
      if (key === 'ArrowDown' || key === 'j') move(1, n);
      else if (key === 'ArrowUp' || key === 'k') move(-1, n);
      else if (key === 'Enter' || key === ' ') applyQuickPreset(tui.quickSelected);
      else if (/^[1-3]$/.test(key)) applyQuickPreset(Number(key) - 1);
      else if (key === 'Escape' || key === 'b' || key === 'B') goBack();
      else handled = false;
    } else if (screen === 'summary-list') {
      const n = state.captures.length;
      if (key === 'ArrowDown' || key === 'j') move(1, n);
      else if (key === 'ArrowUp' || key === 'k') move(-1, n);
      else if ((key === 'Enter' || key === ' ') && n > 0) {
        tui.summarySelected = Math.min(Math.max(0, tui.summarySelected), n - 1);
        tui.screen = 'summary-view';
        render();
      } else if (key === 'Escape' || key === 'b' || key === 'B') goBack();
      else handled = false;
    } else if (key === 'Escape' || key === 'b' || key === 'B') {
      goBack();
    } else {
      handled = false;
    }

    if (handled) event.preventDefault();
  }

  function init() {
    const screen = $('tui-screen');
    if (!screen) return;
    screen.addEventListener('click', onClick);
    document.addEventListener('keydown', onKey);
  }

  App.tui = { init, reset, render, focus };
})();
