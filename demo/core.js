/* TCPDump_Project - sandbox core: state, dashboard rendering, simulated capture engine. */
(function () {
  'use strict';

  const D = window.TCDUMP_DEMO_DATA;
  const PCAP = window.TCDUMP_DEMO_PCAP;
  if (!D || !PCAP) return;

  const App = (window.TCDUMP_DEMO_APP = window.TCDUMP_DEMO_APP || {});
  Object.assign(App, { D, PCAP });

  const TICK_MS = 850;
  const MAX_LOG_LINES = 400;
  const DEFAULT_FORM = Object.freeze({
    interface: 'any',
    preset: 'https',
    filter: '',
    output: 'demo-capture.pcap',
    count: 0,
    rotateTime: 600,
    rotateSize: 2,
    statsInterval: 2,
    sslKeys: '',
    overwrite: false,
  });

  // ---------------------------------------------------------------- helpers
  const $ = (id) => document.getElementById(id);
  App.$ = $;

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [key, value] of Object.entries(attrs)) {
        if (value === null || value === undefined || value === false) continue;
        if (key === 'class') node.className = value;
        else if (key === 'text') node.textContent = value;
        else if (key === 'dataset') {
          for (const [dk, dv] of Object.entries(value)) {
            if (dv !== null && dv !== undefined) node.dataset[dk] = String(dv);
          }
        } else if (value === true) node.setAttribute(key, '');
        else node.setAttribute(key, String(value));
      }
    }
    for (const child of children.flat(Infinity)) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  }
  App.el = el;

  function formatTableBytes(bytes) {
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let value = Number(bytes) || 0;
    let i = 0;
    while (value >= 1024 && i < units.length - 1) {
      value /= 1024;
      i += 1;
    }
    return i === 0 ? `${value} ${units[i]}` : `${value.toFixed(1)} ${units[i]}`;
  }

  function formatTime(epochSeconds) {
    if (!epochSeconds) return '—';
    const d = new Date(epochSeconds * 1000);
    try {
      return d.toLocaleString([], {
        month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit',
      });
    } catch (_err) {
      return d.toISOString();
    }
  }

  function formatDuration(startSeconds, endSeconds) {
    const end = endSeconds || Date.now() / 1000;
    const total = Math.max(0, Math.floor(end - startSeconds));
    const h = Math.floor(total / 3600);
    const m = Math.floor((total % 3600) / 60);
    const s = total % 60;
    const pad = (n) => String(n).padStart(2, '0');
    return h > 0 ? `${h}:${pad(m)}:${pad(s)}` : `${pad(m)}:${pad(s)}`;
  }

  function suggestedName() {
    const d = new Date();
    const pad = (n) => String(n).padStart(2, '0');
    return `capture-${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-` +
      `${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}.pcap`;
  }

  let toastTimer = null;
  function toast(message, kind) {
    const node = $('toast');
    if (!node) return;
    node.textContent = message;
    node.className = 'toast' + (kind ? ` is-${kind}` : '');
    node.hidden = false;
    if (toastTimer) window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => { node.hidden = true; }, 4400);
  }

  Object.assign(App, { toast, formatTableBytes, formatTime, formatDuration, suggestedName, DEFAULT_FORM });

  // ---------------------------------------------------------------- state
  let state = null;
  const sessionNodes = new Map();
  const captureRows = new Map();
  let capturesSignature = null;

  function freshState() {
    const now = Math.floor(Date.now() / 1000);
    const seedDefs = [
      { name: 'dns-sandbox.pcap', profile: 'dns', preset: 'dns', filter: '(port 53)', iface: 'any', packets: 12, age: 420 },
      { name: 'https-sandbox.pcap', profile: 'https', preset: 'https', filter: '(port 443)', iface: 'eth0', packets: 32, age: 960 },
    ];
    const captures = seedDefs.map((def) => {
      const mtime = now - def.age;
      const bytes = PCAP.build(def.profile, def.packets, mtime);
      return {
        name: def.name, profile: def.profile, preset: def.preset, filter: def.filter,
        iface: def.iface, packets: def.packets, size: bytes.length, mtime, in_use: false,
      };
    });
    return {
      booted: false,
      activeTab: 'dashboard',
      sessions: [],
      captures,
      nextSession: 1,
      nextPid: 4242 + Math.floor(Math.random() * 200),
      summary: { name: null, format: 'text' },
      tour: { mode: 'idle', step: 0, sessionId: null, output: null },
    };
  }

  function getState() { return state; }
  App.getState = getState;

  function stopAllTimers() {
    if (!state) return;
    for (const session of state.sessions) {
      if (session.timer) {
        window.clearInterval(session.timer);
        session.timer = null;
      }
    }
  }

  function findCapture(name) {
    return state.captures.find((c) => c.name === name);
  }

  function captureMeta(cap) {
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

  function trimLog(session) {
    if (session.log.length > MAX_LOG_LINES) {
      session.log.splice(0, session.log.length - MAX_LOG_LINES);
    }
  }

  // ---------------------------------------------------------------- form
  function applyFormConfig(cfg) {
    const c = cfg || {};
    $('f-interface').value = c.interface !== undefined ? c.interface : 'any';
    $('f-preset').value = c.preset !== undefined ? c.preset : '';
    $('f-filter').value = c.filter || '';
    $('f-output').value = c.output !== undefined ? c.output : 'capture.pcap';
    $('f-count').value = String(c.count !== undefined ? c.count : 0);
    $('f-rotate-time').value = String(c.rotateTime !== undefined ? c.rotateTime : 600);
    $('f-rotate-size').value = String(c.rotateSize !== undefined ? c.rotateSize : 2);
    $('f-stats-interval').value = String(c.statsInterval !== undefined ? c.statsInterval : 0);
    $('f-ssl-keys').value = c.sslKeys || '';
    $('f-overwrite').checked = !!c.overwrite;
  }

  function rawFormConfig() {
    const num = (id, fallback) => {
      const raw = $(id).value.trim();
      if (raw === '') return 0;
      const n = Number(raw);
      return Number.isFinite(n) && n >= 0 ? Math.floor(n) : fallback;
    };
    let output = $('f-output').value.trim() || 'capture.pcap';
    if (!output.toLowerCase().endsWith('.pcap')) output += '.pcap';
    return {
      interface: $('f-interface').value.trim() || 'any',
      preset: $('f-preset').value,
      filter: $('f-filter').value.trim(),
      output,
      count: num('f-count', 0),
      rotateTime: num('f-rotate-time', 600),
      rotateSize: num('f-rotate-size', 2),
      statsInterval: num('f-stats-interval', 0),
      sslKeys: $('f-ssl-keys').value.trim(),
      overwrite: $('f-overwrite').checked,
    };
  }

  function readIntField(id, label, max) {
    const raw = $(id).value.trim();
    if (raw === '') return 0;
    if (!/^\d+$/.test(raw)) throw new Error(`${label} must be a non-negative whole number.`);
    const value = Number(raw);
    if (!Number.isSafeInteger(value) || value > max) throw new Error(`${label} must be between 0 and ${max}.`);
    return value;
  }

  function readFormConfig() {
    let iface = $('f-interface').value.trim();
    if (!iface) iface = 'any';
    if (!/^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,31}$/.test(iface)) {
      throw new Error("interface must start with a letter or digit and contain only letters, digits, '.', '_', ':', '@' or '-'");
    }
    const preset = $('f-preset').value.trim().toLowerCase();
    if (preset !== '' && !Object.prototype.hasOwnProperty.call(D.PRESET_FILTERS, preset)) {
      throw new Error(`unknown preset '${preset}' (available: ssh, http, https, http-https, dns)`);
    }
    const filter = $('f-filter').value.trim();
    if (filter.length > 300) throw new Error('filter must be at most 300 characters');
    if (/[\x00-\x1f\x7f]/.test(filter)) throw new Error('filter must not contain control characters');
    if (filter.split(/\s+/).some((word) => word.startsWith('-'))) {
      throw new Error("filter must not contain tcpdump options (tokens starting with '-')");
    }

    let output = $('f-output').value.trim();
    if (!output) throw new Error('output file name is required');
    if (output.includes('/') || output.includes('\\') || output.includes('..')) {
      throw new Error("output file must be a plain file name (no folders or '..')");
    }
    if (!output.toLowerCase().endsWith('.pcap')) output += '.pcap';
    if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\.pcap$/.test(output)) {
      throw new Error("output file must start with a letter or digit and contain only letters, digits, '.', '_' or '-' (max 64 characters + .pcap)");
    }
    const count = readIntField('f-count', 'Packet count', 10000000);
    const rotateTime = readIntField('f-rotate-time', 'Rotate time', 86400);
    const rotateSize = readIntField('f-rotate-size', 'Rotate size', 1000000);
    const statsInterval = readIntField('f-stats-interval', 'Stats interval', 3600);
    const sslKeys = $('f-ssl-keys').value.trim();
    if (sslKeys.length > 240) throw new Error('ssl_keys must be at most 240 characters');
    if (/[\x00-\x1f\x7f]/.test(sslKeys)) throw new Error('ssl_keys must not contain control characters');
    return {
      interface: iface, preset, filter, output, count, rotateTime, rotateSize, statsInterval, sslKeys,
      overwrite: $('f-overwrite').checked,
    };
  }

  function showFormError(message) {
    const box = $('form-error');
    box.textContent = message;
    box.hidden = false;
  }

  function clearFormError() {
    const box = $('form-error');
    box.textContent = '';
    box.hidden = true;
  }

  Object.assign(App, {
    applyFormConfig, rawFormConfig, readFormConfig, showFormError, clearFormError,
  });

  // ---------------------------------------------------------------- capture engine
  function tickSession(session) {
    if (!session || session.status !== 'running') return;
    if (!state.sessions.includes(session)) {
      if (session.timer) window.clearInterval(session.timer);
      return;
    }
    const cfg = session.config;
    if (cfg.count > 0 && session.sentPackets >= cfg.count) {
      finishSession(session, 'exited', 0);
      return;
    }
    const nowMs = Date.now();
    session.log.push(D.formatPacketLine(session.profile, session.sentPackets, nowMs));
    session.sentPackets += 1;

    const entry = findCapture(cfg.output);
    if (entry) {
      const bytes = PCAP.build(session.profile, session.sentPackets, Math.floor(session.startedAt));
      entry.size = bytes.length;
      entry.packets = session.sentPackets;
      entry.mtime = Math.floor(nowMs / 1000);
      entry.in_use = true;
      session.bytes = bytes.length;
    }
    if (cfg.statsInterval > 0 && nowMs - session.lastStatsAt >= cfg.statsInterval * 1000) {
      session.lastStatsAt = nowMs;
      const elapsed = Math.max(0, Math.floor((nowMs - session.startedAt * 1000) / 1000));
      const size = entry ? entry.size : 24;
      session.log.push(`[stats] elapsed=${elapsed}s size=${D.humanBytes(size)} file=${cfg.output}`);
    }
    trimLog(session);
    if (cfg.count > 0 && session.sentPackets >= cfg.count) {
      finishSession(session, 'exited', 0);
      return;
    }
    renderDashboard();
  }

  function finishSession(session, status, exitCode) {
    if (!session || session.status !== 'running') return;
    if (session.timer) {
      window.clearInterval(session.timer);
      session.timer = null;
    }
    const now = Date.now() / 1000;
    session.status = status;
    session.exitCode = exitCode;
    session.endedAt = now;
    if (status === 'stopped') session.log.push('^C');

    const cfg = session.config;
    const packets = session.sentPackets;
    const started = Math.floor(session.startedAt);
    const bytes = PCAP.build(session.profile, packets, started).length;
    const meta = {
      output: cfg.output,
      interface: cfg.interface || 'any',
      preset: cfg.preset || '',
      filter: D.effectiveFilter(cfg),
      packets,
      size: bytes,
      mtimeSec: started,
      duration: Math.max(0, Math.floor(now - session.startedAt)),
    };

    let entry = findCapture(cfg.output);
    if (!entry) {
      entry = { name: cfg.output, profile: session.profile, preset: meta.preset, filter: meta.filter, iface: meta.interface, packets, size: bytes, mtime: Math.floor(now), in_use: false };
      state.captures.push(entry);
    } else {
      entry.profile = session.profile;
      entry.preset = meta.preset;
      entry.filter = meta.filter;
      entry.iface = meta.interface;
      entry.packets = packets;
      entry.size = bytes;
      entry.mtime = Math.floor(now);
      entry.in_use = false;
    }

    const report = D.buildSummaryText(meta, 'capture').replace(/\n$/, '');
    for (const line of report.split('\n')) session.log.push(line);
    trimLog(session);

    if (state.summary.name === cfg.output) {
      showSummary(state.summary.name, state.summary.format);
    }
    renderDashboard();
  }

  function startCapture() {
    clearFormError();
    let cfg;
    try {
      cfg = readFormConfig();
    } catch (err) {
      showFormError(err.message);
      return null;
    }
    if (state.sessions.some((s) => s.status === 'running' && s.output === cfg.output)) {
      showFormError(`a running capture is already writing to ${cfg.output}`);
      return null;
    }
    const existing = findCapture(cfg.output);
    if (existing && !cfg.overwrite) {
      showFormError(`${cfg.output} already exists in the capture directory; enable overwrite or choose another file name`);
      return null;
    }
    if (existing) {
      state.captures = state.captures.filter((c) => c.name !== cfg.output);
      if (state.summary.name === cfg.output) closeSummary();
    }

    const startedMs = Date.now();
    const startedAt = startedMs / 1000;
    const profile = D.resolveProfile(cfg.preset);
    const session = {
      id: `s${state.nextSession++}`,
      output: cfg.output,
      status: 'running',
      exitCode: null,
      pid: state.nextPid++,
      startedAt,
      endedAt: null,
      command: D.buildSessionCommand(cfg),
      config: cfg,
      profile,
      log: [],
      sentPackets: 0,
      timer: null,
      lastStatsAt: startedMs,
      bytes: 24,
    };

    if (cfg.preset && D.PRESET_FILTERS[cfg.preset]) {
      session.log.push(`[*] Preset: ${cfg.preset} -> ${D.PRESET_FILTERS[cfg.preset]}`);
    }
    if (cfg.sslKeys) session.log.push(`[*] SSLKEYLOGFILE=${cfg.sslKeys}`);
    session.log.push(`[*] Running: ${D.buildTcpdumpArgv(Object.assign({}, cfg, { output: `captures/${cfg.output}` })).join(' ')}`);

    state.sessions.push(session);
    state.captures.push({
      name: cfg.output, profile, preset: cfg.preset || '', filter: D.effectiveFilter(cfg),
      iface: cfg.interface || 'any', packets: 0, size: 24, mtime: Math.floor(startedAt), in_use: true,
    });

    tickSession(session);
    if (session.status === 'running') {
      session.timer = window.setInterval(() => tickSession(session), TICK_MS);
    }

    if ($('f-output').value.trim() === cfg.output) {
      $('f-output').value = suggestedName();
    }
    $('f-overwrite').checked = false;
    toast(`Capture started: ${cfg.output} (simulated)`, 'ok');
    capturesSignature = null;
    renderDashboard();
    return session;
  }

  function stopSessionById(id) {
    const session = state.sessions.find((s) => s.id === id);
    if (!session || session.status !== 'running') return;
    finishSession(session, 'stopped', 0);
    toast('Capture stopped — summary written to the session log.', 'ok');
  }

  function removeSessionById(id) {
    const session = state.sessions.find((s) => s.id === id);
    if (!session) return;
    if (session.status === 'running') finishSession(session, 'stopped', 0);
    if (session.timer) window.clearInterval(session.timer);
    state.sessions = state.sessions.filter((s) => s.id !== id);
    renderDashboard();
  }

  Object.assign(App, { startCapture, stopSessionById, removeSessionById });

  // ---------------------------------------------------------------- rendering
  function createSessionCard(session) {
    const running = session.status === 'running';
    const logPre = el('pre', {
      class: 'session-log', dataset: { log: '1' }, tabindex: '0', 'aria-label': `Live log for ${session.output}`,
    });
    const pinnedState = { pinned: true };
    logPre.addEventListener('scroll', () => {
      pinnedState.pinned = logPre.scrollHeight - logPre.scrollTop - logPre.clientHeight < 28;
    });
    const metaParts = [
      el('span', {}, `started ${formatTime(session.startedAt)}`),
      el('span', { class: 'sep' }, '·'),
      el('span', { dataset: { elapsed: '1' } }, formatDuration(session.startedAt, session.endedAt)),
    ];
    if (running) {
      metaParts.push(el('span', { class: 'sep' }, '·'), el('span', {}, `pid ${session.pid}`));
    } else {
      metaParts.push(
        el('span', { class: 'sep' }, '·'),
        el('span', {}, session.exitCode === null || session.exitCode === undefined ? 'no exit code' : `exit ${session.exitCode}`),
      );
    }
    const actionBtn = running
      ? el('button', { type: 'button', class: 'btn btn-tiny btn-stop', dataset: { action: 'stop', id: session.id } }, 'Stop')
      : el('button', { type: 'button', class: 'btn btn-tiny', dataset: { action: 'remove', id: session.id } }, 'Remove');
    const card = el('article', { class: 'session', dataset: { id: session.id } },
      el('div', { class: 'session-head' },
        el('div', { class: 'session-title' },
          el('strong', {}, session.output),
          el('span', { class: `badge badge-${session.status}` }, session.status)),
        el('div', { class: 'session-actions' }, actionBtn)),
      el('div', { class: 'session-meta' }, metaParts),
      el('code', { class: 'session-cmd' }, session.command),
      logPre);
    return { card, logPre, elapsedNode: card.querySelector('[data-elapsed]'), pinnedState, status: session.status };
  }

  function renderSessions() {
    const list = $('sessions-list');
    const sessions = state.sessions;
    $('sessions-count').textContent = String(sessions.length);
    if (!sessions.length) {
      list.textContent = '';
      list.append(el('p', { class: 'empty' }, 'No captures yet. Configure one on the left, or preview the command first.'));
      sessionNodes.clear();
      return;
    }
    const emptyNode = list.querySelector('.empty');
    if (emptyNode) emptyNode.remove();

    const alive = new Set();
    for (const session of sessions) {
      alive.add(session.id);
      let node = sessionNodes.get(session.id);
      if (!node || node.status !== session.status) {
        const fresh = createSessionCard(session);
        if (node && node.card.parentNode === list) node.card.replaceWith(fresh.card);
        else if (node) {
          node.card.remove();
          list.append(fresh.card);
        } else {
          list.append(fresh.card);
        }
        sessionNodes.set(session.id, fresh);
        node = fresh;
      }
      const logText = session.log.length ? session.log.join('\n') : 'waiting for output…';
      if (node.lastLogText !== logText) {
        node.lastLogText = logText;
        const previousScroll = node.logPre.scrollTop;
        node.logPre.textContent = logText;
        if (session.status === 'running' && node.pinnedState.pinned) {
          node.logPre.scrollTop = node.logPre.scrollHeight;
        } else {
          node.logPre.scrollTop = previousScroll;
        }
      }
      if (node.elapsedNode) node.elapsedNode.textContent = formatDuration(session.startedAt, session.endedAt);
    }
    for (const [id, node] of Array.from(sessionNodes.entries())) {
      if (!alive.has(id)) {
        node.card.remove();
        sessionNodes.delete(id);
      }
    }
  }

  function createCaptureRow(file) {
    const deleteBtn = el('button', {
      type: 'button', class: 'btn btn-tiny btn-danger', dataset: { action: 'delete', name: file.name },
      title: file.in_use ? 'Being written by a running capture' : 'Delete this file',
    }, 'Delete');
    if (file.in_use) deleteBtn.disabled = true;
    const actions = el('div', { class: 'row-actions' },
      el('button', { type: 'button', class: 'btn btn-tiny', dataset: { action: 'summary', name: file.name } }, 'Summary'),
      el('button', { type: 'button', class: 'btn btn-tiny', dataset: { action: 'download', name: file.name } }, 'Download'),
      deleteBtn);
    const sizeCell = el('td', { class: 'size-cell' }, formatTableBytes(file.size));
    const timeCell = el('td', { class: 'time-cell' }, formatTime(file.mtime));
    const row = el('tr', {},
      el('td', {}, el('div', { class: 'file-cell' },
        el('code', {}, file.name),
        file.in_use ? el('span', { class: 'in-use' }, 'live') : null)),
      sizeCell,
      timeCell,
      el('td', { class: 'actions-col' }, actions));
    return { row, sizeCell, timeCell };
  }

  function renderCaptures() {
    const tbody = $('captures-body');
    const captures = state.captures;
    $('captures-empty').hidden = captures.length > 0;
    const signature = captures.map((c) => `${c.name}:${c.in_use ? 1 : 0}`).join('|');
    if (signature !== capturesSignature) {
      capturesSignature = signature;
      tbody.textContent = '';
      captureRows.clear();
      for (const file of captures) {
        const rowNode = createCaptureRow(file);
        captureRows.set(file.name, rowNode);
        tbody.append(rowNode.row);
      }
      return;
    }
    for (const file of captures) {
      const rowNode = captureRows.get(file.name);
      if (!rowNode) continue;
      rowNode.sizeCell.textContent = formatTableBytes(file.size);
      rowNode.timeCell.textContent = formatTime(file.mtime);
    }
  }

  function renderDashboard() {
    if (!state) return;
    renderSessions();
    renderCaptures();
  }
  App.renderDashboard = renderDashboard;

  // ---------------------------------------------------------------- summary / files
  function setSummaryButtons(format) {
    const textBtn = $('summary-text-btn');
    const jsonBtn = $('summary-json-btn');
    textBtn.className = 'seg-btn' + (format === 'text' ? ' is-active' : '');
    jsonBtn.className = 'seg-btn' + (format === 'json' ? ' is-active' : '');
    textBtn.setAttribute('aria-pressed', String(format === 'text'));
    jsonBtn.setAttribute('aria-pressed', String(format === 'json'));
  }

  function showSummary(name, format) {
    const cap = findCapture(name);
    if (!cap) {
      toast(`Capture not found: ${name}`, 'error');
      return false;
    }
    const fmt = format === 'json' ? 'json' : 'text';
    state.summary.name = name;
    state.summary.format = fmt;
    const meta = captureMeta(cap);
    const text = fmt === 'json'
      ? JSON.stringify(D.buildSummaryJson(meta, 'report-from'), null, 2)
      : D.buildSummaryText(meta, 'report-from');
    $('summary-title').textContent = name;
    $('summary-meta').textContent = `${fmt} · ${formatTime(Date.now() / 1000)} · simulated`;
    $('summary-output').textContent = text;
    setSummaryButtons(fmt);
    const panel = $('summary-panel');
    panel.hidden = false;
    // During the guided tour the tour's own scroll manager reveals the panel
    // below the sticky tour bar; a second smooth scroll here would fight it.
    if (!(state.tour && state.tour.mode === 'tour')) {
      try { panel.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); } catch (_err) { /* ignore */ }
    }
    return true;
  }

  function closeSummary() {
    if (state) state.summary = { name: null, format: 'text' };
    const panel = $('summary-panel');
    if (panel) panel.hidden = true;
  }

  function downloadCapture(file) {
    try {
      const bytes = PCAP.build(file.profile, file.packets, file.mtime);
      const blob = new Blob([bytes], { type: PCAP.mime });
      const url = URL.createObjectURL(blob);
      const link = el('a', { href: url, download: file.name });
      document.body.append(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1500);
      toast(`Downloaded ${file.name} (${formatTableBytes(bytes.length)} · simulated .pcap)`, 'ok');
    } catch (_err) {
      toast(`Could not build ${file.name} in this browser.`, 'error');
    }
  }

  Object.assign(App, { showSummary, closeSummary });

  // ---------------------------------------------------------------- tabs
  const TABS = [
    ['dashboard', 'tab-dashboard', 'panel-dashboard'],
    ['cli', 'tab-cli', 'panel-cli'],
    ['tui', 'tab-tui', 'panel-tui'],
  ];

  function setTab(tab, focus) {
    if (!state) return;
    state.activeTab = tab;
    for (const [name, tabId, panelId] of TABS) {
      const btn = $(tabId);
      const panel = $(panelId);
      const active = name === tab;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-selected', String(active));
      btn.tabIndex = active ? 0 : -1;
      panel.hidden = !active;
    }
    if (tab === 'cli' && App.cli) App.cli.render();
    if (tab === 'tui' && App.tui) {
      App.tui.render();
      if (focus !== false) App.tui.focus();
    }
    if (tab === 'dashboard') renderDashboard();
  }

  function switchTab(tab) {
    setTab(tab, true);
  }
  Object.assign(App, { setTab, switchTab });

  // ---------------------------------------------------------------- reset
  function resetSandbox(options) {
    const opts = options || {};
    stopAllTimers();
    const keepBooted = opts.keepBooted !== undefined ? !!opts.keepBooted : !!(state && state.booted);
    state = freshState();
    state.booted = keepBooted;

    sessionNodes.clear();
    captureRows.clear();
    capturesSignature = null;
    $('sessions-list').textContent = '';
    $('captures-body').textContent = '';
    $('sessions-count').textContent = '0';

    if (App.cli) App.cli.reset();
    if (App.tui) App.tui.reset();

    applyFormConfig(DEFAULT_FORM);
    clearFormError();
    $('preview-box').hidden = true;
    closeSummary();
    const tourBar = $('tour-bar');
    if (tourBar) tourBar.hidden = true;

    renderDashboard();
    setTab('dashboard', false);
    if (App.cli) App.cli.render();
    if (App.tui) App.tui.render();

    if (keepBooted) {
      const launchCard = $('launch-card');
      const sandbox = $('sandbox');
      if (launchCard) launchCard.hidden = true;
      if (sandbox) sandbox.hidden = false;
    }
    if (opts.silent !== true && keepBooted) toast('Sandbox reset — sample captures restored.', 'ok');
  }
  App.resetSandbox = resetSandbox;

  // ---------------------------------------------------------------- core events
  function onPreview() {
    clearFormError();
    let cfg;
    try {
      cfg = readFormConfig();
    } catch (err) {
      $('preview-box').hidden = true;
      showFormError(err.message);
      return;
    }
    const previewCfg = Object.assign({}, cfg, { output: `captures/${cfg.output}` });
    $('preview-text').textContent = D.buildDryRun(previewCfg);
    $('preview-box').hidden = false;
  }

  function initCore() {
    const form = $('capture-form');
    if (!form) return;
    form.addEventListener('submit', (event) => {
      event.preventDefault();
      startCapture();
    });
    $('btn-preview').addEventListener('click', onPreview);
    $('preview-close').addEventListener('click', () => { $('preview-box').hidden = true; });

    $('sessions-list').addEventListener('click', (event) => {
      const button = event.target.closest('button[data-action]');
      if (!button) return;
      const action = button.dataset.action;
      const id = button.dataset.id;
      if (!id) return;
      if (action === 'stop') {
        button.disabled = true;
        stopSessionById(id);
      } else if (action === 'remove') {
        button.disabled = true;
        removeSessionById(id);
      }
    });

    $('captures-body').addEventListener('click', (event) => {
      const button = event.target.closest('button[data-action]');
      if (!button) return;
      const action = button.dataset.action;
      const name = button.dataset.name;
      const cap = findCapture(name);
      if (!cap) return;
      if (action === 'summary') {
        const format = state.summary.name === name ? state.summary.format : 'text';
        showSummary(name, format);
      } else if (action === 'download') {
        downloadCapture(cap);
      } else if (action === 'delete') {
        if (cap.in_use) {
          toast(`${name} is being written by a running capture.`, 'error');
          return;
        }
        if (!window.confirm(`Delete ${name}? This cannot be undone.`)) return;
        state.captures = state.captures.filter((c) => c.name !== name);
        if (state.summary.name === name) closeSummary();
        toast(`Deleted ${name}`, 'ok');
        capturesSignature = null;
        renderDashboard();
      }
    });

    $('summary-text-btn').addEventListener('click', () => {
      if (state && state.summary.name) showSummary(state.summary.name, 'text');
    });
    $('summary-json-btn').addEventListener('click', () => {
      if (state && state.summary.name) showSummary(state.summary.name, 'json');
    });
    $('summary-close').addEventListener('click', closeSummary);

    for (const [name, tabId] of TABS) {
      $(tabId).addEventListener('click', () => switchTab(name));
    }
    const tablist = document.querySelector('.demo-tabs');
    if (tablist) {
      tablist.addEventListener('keydown', (event) => {
        if (event.key !== 'ArrowRight' && event.key !== 'ArrowLeft') return;
        const current = TABS.findIndex(([name]) => name === state.activeTab);
        const delta = event.key === 'ArrowRight' ? 1 : -1;
        const next = TABS[(current + delta + TABS.length) % TABS.length];
        switchTab(next[0]);
        $(next[1]).focus();
        event.preventDefault();
      });
    }
  }

  App.initCore = initCore;
})();
