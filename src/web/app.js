/* TCPDump Dashboard - front-end (no dependencies, no inline scripts) */
(() => {
  'use strict';

  const CSRF = (document.querySelector('meta[name="csrf-token"]') || {}).content || '';
  const TOKEN_KEY = 'tcpdump-web-token';
  const POLL_MS = 1500;

  // ---------------------------------------------------------------- token
  let authToken = '';
  try {
    const url = new URL(window.location.href);
    const fromUrl = url.searchParams.get('token');
    if (fromUrl) {
      authToken = fromUrl;
      sessionStorage.setItem(TOKEN_KEY, fromUrl);
      url.searchParams.delete('token');
      window.history.replaceState(null, '', url.pathname + url.search + url.hash);
    } else {
      authToken = sessionStorage.getItem(TOKEN_KEY) || '';
    }
  } catch (_err) {
    authToken = '';
  }

  // ---------------------------------------------------------------- helpers
  const $ = (id) => document.getElementById(id);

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
    for (const child of children.flat()) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  function formatBytes(bytes) {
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
    node.textContent = message;
    node.className = 'toast' + (kind ? ` is-${kind}` : '');
    node.hidden = false;
    if (toastTimer) window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => {
      node.hidden = true;
    }, 4200);
  }

  class ApiError extends Error {
    constructor(status, message) {
      super(message);
      this.status = status;
    }
  }

  // ---------------------------------------------------------------- API
  async function request(path, options = {}, allowRetry = true) {
    const method = options.method || 'GET';
    const headers = {};
    if (options.body !== undefined) headers['Content-Type'] = 'application/json';
    if (method !== 'GET') headers['X-CSRF-Token'] = CSRF;
    if (authToken) headers['X-Auth-Token'] = authToken;

    let res;
    try {
      res = await fetch(path, {
        method,
        headers,
        cache: 'no-store',
        body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      });
    } catch (_err) {
      throw new ApiError(0, 'Dashboard server is not reachable.');
    }

    if (res.status === 401 && allowRetry) {
      const entered = window.prompt('Access token for this dashboard:');
      if (entered) {
        authToken = entered.trim();
        try { sessionStorage.setItem(TOKEN_KEY, authToken); } catch (_err) { /* ignore */ }
        return request(path, options, false);
      }
    }

    let data = null;
    const contentType = res.headers.get('Content-Type') || '';
    if (contentType.includes('application/json')) {
      try { data = await res.json(); } catch (_err) { data = null; }
    }
    if (!res.ok) {
      const message = data && data.error ? data.error : `Request failed (HTTP ${res.status}).`;
      throw new ApiError(res.status, message);
    }
    return data;
  }

  // ---------------------------------------------------------------- state
  let currentState = null;
  let lastRenderSignature = '';
  let refreshing = false;
  const logPinned = new Map();
  const summaryState = { name: null, format: 'text', seq: 0 };

  function setConnBadge(kind, text) {
    const badge = $('conn-badge');
    badge.className = `badge badge-${kind}`;
    badge.textContent = text;
  }

  // ---------------------------------------------------------------- render
  function sessionCard(session) {
    const running = session.status === 'running';
    const pinned = logPinned.get(session.id) !== false;
    const logText = session.log.length ? session.log.join('\n') : 'waiting for output…';
    const logPre = el('pre', {
      class: 'session-log',
      dataset: { log: '1' },
      tabindex: '0',
      'aria-label': `Live log for ${session.output}`,
      text: logText,
    });
    logPre.addEventListener('scroll', () => {
      const atBottom = logPre.scrollHeight - logPre.scrollTop - logPre.clientHeight < 28;
      logPinned.set(session.id, atBottom);
    });
    const meta = [
      el('span', {}, `started ${formatTime(session.started_at)}`),
      el('span', { class: 'sep' }, '·'),
      el('span', {
        dataset: {
          elapsed: '1',
          start: session.started_at,
          end: session.ended_at || '',
        },
      }, formatDuration(session.started_at, session.ended_at)),
    ];
    if (running) {
      meta.push(el('span', { class: 'sep' }, '·'), el('span', {}, `pid ${session.pid}`));
    } else {
      meta.push(
        el('span', { class: 'sep' }, '·'),
        el('span', {}, session.exit_code === null || session.exit_code === undefined
          ? 'no exit code'
          : `exit ${session.exit_code}`),
      );
    }

    const actions = running
      ? [el('button', {
          type: 'button', class: 'btn btn-tiny btn-stop', dataset: { action: 'stop', id: session.id },
        }, 'Stop')]
      : [el('button', {
          type: 'button', class: 'btn btn-tiny', dataset: { action: 'remove', id: session.id },
        }, 'Remove')];

    const card = el('article', { class: 'session', dataset: { id: session.id } },
      el('div', { class: 'session-head' },
        el('div', { class: 'session-title' },
          el('strong', {}, session.output),
          el('span', { class: `badge badge-${session.status}` }, session.status),
        ),
        el('div', { class: 'session-actions' }, actions),
      ),
      el('div', { class: 'session-meta' }, meta),
      el('code', { class: 'session-cmd' }, session.command),
      logPre,
    );
    return { card, logPre, pinned };
  }

  function renderSessions(sessions) {
    const list = $('sessions-list');
    $('sessions-count').textContent = String(sessions.length);

    // Keep log scroll positions across re-renders.
    list.querySelectorAll('.session').forEach((card) => {
      const pre = card.querySelector('[data-log]');
      if (!pre) return;
      if (card.dataset.id && logPinned.has(card.dataset.id)) return;
      const atBottom = pre.scrollHeight - pre.scrollTop - pre.clientHeight < 28;
      logPinned.set(card.dataset.id, atBottom);
    });

    list.textContent = '';
    if (!sessions.length) {
      list.append(el('p', { class: 'empty' },
        'No captures yet. Configure one on the left, or preview the command first.'));
      return;
    }
    const pendingScroll = [];
    for (const session of sessions) {
      const { card, logPre, pinned } = sessionCard(session);
      if (pinned) pendingScroll.push(logPre);
      list.append(card);
    }
    for (const pre of pendingScroll) pre.scrollTop = pre.scrollHeight;

    // Drop remembered scroll state for sessions that are gone.
    const alive = new Set(sessions.map((s) => s.id));
    for (const id of Array.from(logPinned.keys())) {
      if (!alive.has(id)) logPinned.delete(id);
    }
  }

  function renderCaptures(captures) {
    const tbody = $('captures-body');
    tbody.textContent = '';
    $('captures-empty').hidden = captures.length > 0;

    for (const file of captures) {
      const fileCell = el('div', { class: 'file-cell' },
        el('code', {}, file.name),
        file.in_use ? el('span', { class: 'in-use' }, 'live') : null,
      );
      const actions = el('div', { class: 'row-actions' },
        el('button', {
          type: 'button', class: 'btn btn-tiny',
          dataset: { action: 'summary', name: file.name },
        }, 'Summary'),
        el('button', {
          type: 'button', class: 'btn btn-tiny',
          dataset: { action: 'download', name: file.name },
        }, 'Download'),
        el('button', {
          type: 'button', class: 'btn btn-tiny btn-danger',
          dataset: { action: 'delete', name: file.name },
          title: file.in_use ? 'Being written by a running capture' : 'Delete this file',
        }, 'Delete'),
      );
      tbody.append(el('tr', {},
        el('td', {}, fileCell),
        el('td', { class: 'size-cell' }, formatBytes(file.size)),
        el('td', { class: 'time-cell' }, formatTime(file.mtime)),
        el('td', { class: 'actions-col' }, actions),
      ));
    }
  }

  function render(state) {
    const signature = JSON.stringify({ sessions: state.sessions, captures: state.captures });
    if (signature === lastRenderSignature) return;
    lastRenderSignature = signature;
    renderSessions(state.sessions || []);
    renderCaptures(state.captures || []);
  }

  function updateElapsed() {
    for (const node of document.querySelectorAll('[data-elapsed]')) {
      const start = Number(node.dataset.start);
      const end = node.dataset.end ? Number(node.dataset.end) : null;
      if (Number.isFinite(start)) {
        node.textContent = formatDuration(start, end);
      }
    }
  }

  // ---------------------------------------------------------------- polling
  async function refresh() {
    if (refreshing) return;
    refreshing = true;
    try {
      const state = await request('/api/state');
      currentState = state;
      $('dir-badge').textContent = state.capture_dir || 'captures/';
      $('dir-badge').title = state.capture_dir || 'capture directory';
      render(state);
      setConnBadge('ok', 'live');
    } catch (err) {
      setConnBadge('error', err.status === 401 ? 'auth needed' : 'offline');
      if (err.status === 401 && !refresh.warned) {
        refresh.warned = true;
        toast(err.message, 'error');
      }
    } finally {
      refreshing = false;
    }
  }

  async function loadInterfaces() {
    try {
      const data = await request('/api/interfaces');
      const list = $('iface-list');
      list.textContent = '';
      for (const name of data.interfaces || []) {
        list.append(el('option', { value: name }));
      }
    } catch (_err) {
      /* interface discovery is best-effort */
    }
  }

  // ---------------------------------------------------------------- form
  function readIntField(id, label) {
    const raw = $(id).value.trim();
    if (raw === '') return 0;
    if (!/^\d+$/.test(raw)) {
      throw new Error(`${label} must be a non-negative whole number.`);
    }
    return Number(raw);
  }

  function collectPayload() {
    return {
      interface: $('f-interface').value.trim(),
      preset: $('f-preset').value,
      filter: $('f-filter').value.trim(),
      output: $('f-output').value.trim(),
      count: readIntField('f-count', 'Packet count'),
      rotate_time: readIntField('f-rotate-time', 'Rotate time'),
      rotate_size: readIntField('f-rotate-size', 'Rotate size'),
      stats_interval: readIntField('f-stats-interval', 'Stats interval'),
      ssl_keys: $('f-ssl-keys').value.trim(),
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

  function setBusy(button, busy) {
    button.disabled = busy;
    if (busy) button.dataset.label = button.textContent;
    if (!busy && button.dataset.label) {
      button.textContent = button.dataset.label;
      delete button.dataset.label;
    }
  }

  async function onPreview() {
    clearFormError();
    const button = $('btn-preview');
    setBusy(button, true);
    try {
      const payload = collectPayload();
      const data = await request('/api/captures/preview', { method: 'POST', body: payload });
      const box = $('preview-box');
      const text = (data.output || '(no output)') + (!data.ok && data.stderr ? `\n${data.stderr}` : '');
      $('preview-text').textContent = text;
      box.hidden = false;
    } catch (err) {
      showFormError(err.message);
    } finally {
      setBusy(button, false);
    }
  }

  async function onStart(event) {
    event.preventDefault();
    clearFormError();
    const button = $('btn-start');
    let payload;
    try {
      payload = collectPayload();
    } catch (err) {
      showFormError(err.message);
      return;
    }
    setBusy(button, true);
    try {
      await request('/api/captures/start', { method: 'POST', body: payload });
      toast(`Capture started: ${payload.output}`, 'ok');
      if ($('f-output').value.trim() === payload.output) {
        $('f-output').value = suggestedName();
      }
      $('f-overwrite').checked = false;
      await refresh();
    } catch (err) {
      showFormError(err.message);
    } finally {
      setBusy(button, false);
    }
  }

  // ---------------------------------------------------------------- sessions actions
  async function onSessionsClick(event) {
    const button = event.target.closest('button[data-action]');
    if (!button) return;
    const action = button.dataset.action;
    const id = button.dataset.id;
    if (!id) return;
    try {
      if (action === 'stop') {
        button.disabled = true;
        await request(`/api/sessions/${encodeURIComponent(id)}/stop`, { method: 'POST' });
        toast('Stopping capture…');
        await refresh();
      } else if (action === 'remove') {
        button.disabled = true;
        await request(`/api/sessions/${encodeURIComponent(id)}`, { method: 'DELETE' });
        logPinned.delete(id);
        await refresh();
      }
    } catch (err) {
      button.disabled = false;
      toast(err.message, 'error');
    }
  }

  // ---------------------------------------------------------------- captures actions
  async function downloadCapture(name) {
    const headers = {};
    if (authToken) headers['X-Auth-Token'] = authToken;
    try {
      const res = await fetch(`/api/captures/${encodeURIComponent(name)}/download`, {
        headers, cache: 'no-store',
      });
      if (!res.ok) {
        let message = `Download failed (HTTP ${res.status}).`;
        try {
          const data = await res.json();
          if (data && data.error) message = data.error;
        } catch (_err) { /* ignore */ }
        throw new Error(message);
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const link = el('a', { href: url, download: name });
      document.body.append(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1500);
      toast(`Downloaded ${name}`, 'ok');
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  function setSummaryButtons(format) {
    const textBtn = $('summary-text-btn');
    const jsonBtn = $('summary-json-btn');
    textBtn.className = 'seg-btn' + (format === 'text' ? ' is-active' : '');
    jsonBtn.className = 'seg-btn' + (format === 'json' ? ' is-active' : '');
    textBtn.setAttribute('aria-pressed', String(format === 'text'));
    jsonBtn.setAttribute('aria-pressed', String(format === 'json'));
  }

  async function openSummary(name, format) {
    summaryState.name = name;
    summaryState.format = format;
    summaryState.seq += 1;
    const seq = summaryState.seq;
    const panel = $('summary-panel');
    $('summary-title').textContent = name;
    $('summary-meta').textContent = `generating ${format} summary…`;
    $('summary-output').textContent = 'Running logger.sh --report-from …';
    setSummaryButtons(format);
    panel.hidden = false;
    panel.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    try {
      const data = await request(
        `/api/captures/${encodeURIComponent(name)}/summary?format=${encodeURIComponent(format)}`,
      );
      if (seq !== summaryState.seq) return;
      let text = data.text || '';
      if (format === 'json' && data.data) {
        text = JSON.stringify(data.data, null, 2);
      }
      $('summary-output').textContent = text || '(empty report)';
      $('summary-meta').textContent = `${format} · ${formatTime(Date.now() / 1000)}`;
    } catch (err) {
      if (seq !== summaryState.seq) return;
      $('summary-output').textContent = `Could not generate summary: ${err.message}`;
      $('summary-meta').textContent = 'failed';
      toast(err.message, 'error');
    }
  }

  function closeSummary() {
    summaryState.name = null;
    summaryState.seq += 1;
    $('summary-panel').hidden = true;
  }

  async function onCapturesClick(event) {
    const button = event.target.closest('button[data-action]');
    if (!button) return;
    const action = button.dataset.action;
    const name = button.dataset.name;
    if (!name) return;
    if (action === 'summary') {
      const format = summaryState.name === name ? summaryState.format : 'text';
      openSummary(name, format);
      return;
    }
    if (action === 'download') {
      downloadCapture(name);
      return;
    }
    if (action === 'delete') {
      if (!window.confirm(`Delete ${name}? This cannot be undone.`)) return;
      button.disabled = true;
      try {
        await request(`/api/captures/${encodeURIComponent(name)}`, { method: 'DELETE' });
        if (summaryState.name === name) closeSummary();
        toast(`Deleted ${name}`, 'ok');
        lastRenderSignature = '';
        await refresh();
      } catch (err) {
        button.disabled = false;
        toast(err.message, 'error');
      }
    }
  }

  // ---------------------------------------------------------------- boot
  function init() {
    $('capture-form').addEventListener('submit', onStart);
    $('btn-preview').addEventListener('click', onPreview);
    $('preview-close').addEventListener('click', () => { $('preview-box').hidden = true; });
    $('sessions-list').addEventListener('click', onSessionsClick);
    $('captures-body').addEventListener('click', onCapturesClick);
    $('summary-text-btn').addEventListener('click', () => {
      if (summaryState.name) openSummary(summaryState.name, 'text');
    });
    $('summary-json-btn').addEventListener('click', () => {
      if (summaryState.name) openSummary(summaryState.name, 'json');
    });
    $('summary-close').addEventListener('click', closeSummary);

    refresh();
    loadInterfaces();
    window.setInterval(refresh, POLL_MS);
    window.setInterval(updateElapsed, 1000);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
