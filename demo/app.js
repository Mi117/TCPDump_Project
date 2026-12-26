/* TCPDump_Project - sandbox entry: launch/boot, guided tour, copy buttons, init. */
(function () {
  'use strict';

  const App = window.TCDUMP_DEMO_APP;
  if (!App) return;
  const { $, el } = App;

  let bootActive = false;
  let bootTimers = [];

  function prefersReducedMotion() {
    return !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  }

  function scrollToId(id, block) {
    const node = $(id);
    if (!node) return;
    try {
      node.scrollIntoView({ behavior: prefersReducedMotion() ? 'auto' : 'smooth', block: block || 'start' });
    } catch (_err) {
      node.scrollIntoView();
    }
  }

  // Bring a tour target into view without letting the sticky tour bar cover it.
  // block: 'center' centres the target in the free area below the bar; otherwise
  // the page scrolls as little as needed to show the target.
  function revealTourTarget(id, block) {
    const node = $(id);
    if (!node || node.hidden || node.offsetParent === null) return;
    const bar = $('tour-bar');
    const barBottom = bar && !bar.hidden ? bar.getBoundingClientRect().bottom : 0;
    const visibleTop = barBottom + 14;
    const visibleBottom = window.innerHeight - 14;
    if (visibleBottom - visibleTop < 160) return;
    const rect = node.getBoundingClientRect();
    let delta = 0;
    if (block === 'center') {
      const free = visibleBottom - visibleTop;
      const spare = Math.max(0, free - Math.min(rect.height, free));
      delta = rect.top - visibleTop - spare / 2;
    } else if (rect.height <= visibleBottom - visibleTop) {
      if (rect.top < visibleTop) delta = rect.top - visibleTop;
      else if (rect.bottom > visibleBottom) delta = rect.bottom - visibleBottom;
    } else if (rect.top < visibleTop || rect.bottom > visibleBottom) {
      delta = rect.top - visibleTop;
    }
    if (Math.abs(delta) < 2) return;
    const top = Math.max(0, window.scrollY + delta);
    try {
      window.scrollTo({ top, behavior: prefersReducedMotion() ? 'auto' : 'smooth' });
    } catch (_err) {
      window.scrollTo(0, top);
    }
  }

  // ---------------------------------------------------------------- boot
  const BOOT_LINES = [
    { text: '$ ./src/logger.sh --web', cls: 'cli-cmd' },
    { text: '[sandbox] Booting isolated browser instance…', cls: 'boot-line-dim' },
    { text: '[*] Dashboard ready on http://127.0.0.1:8080/', cls: 'boot-line-ok' },
    { text: '[*] tcpdump: simulated · network access: disabled · data stays in this tab', cls: 'boot-line-dim' },
    { text: '[sandbox] Workspace ready — no installation required.', cls: 'boot-line-ok' },
  ];

  function clearBootTimers() {
    for (const timer of bootTimers) window.clearTimeout(timer);
    bootTimers = [];
  }

  function appendBootLine(text, cls) {
    const pre = $('boot-lines');
    pre.append(el('div', { class: cls || '' }, text));
    pre.scrollTop = pre.scrollHeight;
  }

  function finishBoot() {
    clearBootTimers();
    if (!bootActive) return;
    bootActive = false;
    $('boot-screen').hidden = true;
    App.renderDashboard();
    if (App.cli) App.cli.render();
    if (App.tui) App.tui.render();
    const state = App.getState();
    if (state && state.tour.mode === 'idle') showTourIntro();
  }

  function runBootSequence() {
    const reduced = prefersReducedMotion();
    clearBootTimers();
    $('boot-lines').textContent = '';
    $('boot-screen').hidden = false;
    bootActive = true;

    if (reduced) {
      for (const line of BOOT_LINES) appendBootLine(line.text, line.cls);
      bootTimers.push(window.setTimeout(finishBoot, 250));
      return;
    }
    BOOT_LINES.forEach((line, index) => {
      if (index === 0) {
        appendBootLine(line.text, line.cls);
        return;
      }
      bootTimers.push(window.setTimeout(() => {
        if (bootActive) appendBootLine(line.text, line.cls);
      }, index * 380));
    });
    bootTimers.push(window.setTimeout(() => {
      if (bootActive) finishBoot();
    }, BOOT_LINES.length * 380 + 520));
  }

  function launchSandbox() {
    if (bootActive) return;
    const state = App.getState();
    if (state && state.booted) {
      scrollToId('try', 'start');
      return;
    }
    App.resetSandbox({ keepBooted: true, silent: true });
    App.getState().booted = true;
    $('launch-card').hidden = true;
    $('sandbox').hidden = false;
    scrollToId('try', 'start');
    runBootSequence();
  }

  // ---------------------------------------------------------------- guided tour
  const TOUR_STEPS = [
    {
      short: 'Preview the command',
      text: "Step 1 — This is the real dashboard UI, driven by a simulated backend. We've pre-filled an HTTPS capture (24 packets, live stats every 2s). Press Next to generate a dry-run command preview — or edit anything you like.",
      enter: () => {
        App.applyFormConfig({
          interface: 'any', preset: 'https', filter: '', output: 'https-demo.pcap',
          count: 24, rotateTime: 600, rotateSize: 2, statsInterval: 2, sslKeys: '', overwrite: false,
        });
        App.clearFormError();
        $('preview-box').hidden = true;
      },
    },
    {
      short: 'Dry-run preview',
      text: 'Preview command runs logger.sh --dry-run: it builds the exact sudo tcpdump command without capturing anything. Notice the preset filter and rotation flags. Press Next to start the simulated capture.',
      focus: 'preview-box',
      enter: () => { $('btn-preview').click(); },
    },
    {
      short: 'Live capture',
      text: 'Capture running! Watch tcpdump-style packets and [stats] lines stream into the session. Press Next to stop it gracefully.',
      focus: 'sessions-card',
      enter: (state) => {
        const session = App.startCapture();
        state.tour.sessionId = session ? session.id : null;
        state.tour.output = session ? session.output : null;
      },
    },
    {
      short: 'Graceful stop & summary',
      text: 'Stopped with SIGINT, just like the real dashboard: logger.sh flushes its summary report into the session log and the capture joins Captured files. Press Next to inspect the report.',
      focus: 'sessions-card',
      enter: (state) => {
        let target = state.tour.sessionId
          ? state.sessions.find((s) => s.id === state.tour.sessionId && s.status === 'running')
          : null;
        if (!target && state.tour.output) {
          target = state.sessions.find((s) => s.output === state.tour.output && s.status === 'running');
        }
        if (!target) target = state.sessions.find((s) => s.status === 'running');
        if (target) {
          state.tour.sessionId = target.id;
          state.tour.output = target.output;
          App.stopSessionById(target.id);
        }
      },
    },
    {
      short: 'Summary, JSON & download',
      text: 'Summary generated by logger.sh --report-from. Try the JSON tab, download a real .pcap you can open in Wireshark, or delete the file. Press Next to see how to get the full app.',
      focus: 'summary-panel',
      focusBlock: 'center',
      enter: (state) => {
        let name = null;
        if (state.tour.output && state.captures.some((c) => c.name === state.tour.output)) name = state.tour.output;
        else if (state.captures.some((c) => c.name === 'https-demo.pcap')) name = 'https-demo.pcap';
        else if (state.captures.length) name = state.captures[0].name;
        if (name) App.showSummary(name, 'text');
      },
    },
    {
      short: 'Get the full app',
      text: "That's the sandbox! Explore the Terminal · CLI and Interactive TUI tabs above — or run the full toolkit locally or in a real Codespaces sandbox. The three steps below take you from download to first capture.",
      enter: () => {},
    },
  ];

  function setTourDots(activeIndex) {
    const dots = $('tour-dots');
    dots.textContent = '';
    TOUR_STEPS.forEach((_, index) => {
      let cls = 'tour-dot';
      if (activeIndex >= 0) {
        if (index < activeIndex) cls += ' is-done';
        else if (index === activeIndex) cls += ' is-active';
      }
      dots.append(el('span', { class: cls }));
    });
  }

  function showTourIntro() {
    const state = App.getState();
    if (!state || state.tour.mode !== 'idle') return;
    state.tour.mode = 'intro';
    state.tour.step = 0;
    $('tour-bar').hidden = false;
    $('tour-step-label').textContent = 'Guided tour · 6 quick steps';
    setTourDots(-1);
    $('tour-text').textContent = 'This is a working simulation of the dashboard, CLI and TUI. Take the 60-second guided tour, or explore on your own.';
    $('btn-tour-skip').textContent = 'Explore on my own';
    $('btn-tour-next').textContent = 'Start tour →';
  }

  function enterTourStep(index) {
    const state = App.getState();
    if (!state) return;
    state.tour.mode = 'tour';
    state.tour.step = index;
    App.switchTab('dashboard');
    const step = TOUR_STEPS[index];
    try {
      if (step.enter) step.enter(state);
    } catch (_err) { /* keep the tour usable even if an action was changed by the user */ }
    App.renderDashboard();
    $('tour-bar').hidden = false;
    $('tour-step-label').textContent = `Step ${index + 1} of ${TOUR_STEPS.length} · ${step.short}`;
    setTourDots(index);
    $('tour-text').textContent = step.text;
    $('btn-tour-skip').textContent = 'Skip tour';
    $('btn-tour-next').textContent = index === TOUR_STEPS.length - 1 ? 'Go to download steps ↓' : 'Next →';
    if (step.focus) window.setTimeout(() => revealTourTarget(step.focus, step.focusBlock), 60);
  }

  function startTour() {
    App.resetSandbox({ keepBooted: true, silent: true });
    const state = App.getState();
    state.tour = { mode: 'tour', step: 0, sessionId: null, output: null };
    enterTourStep(0);
    scrollToId('try', 'start');
  }

  function finishTour(scrollToCta) {
    const state = App.getState();
    if (state) state.tour.mode = 'idle';
    $('tour-bar').hidden = true;
    if (scrollToCta) {
      scrollToId('get-full-app', 'start');
      App.toast('The full app is three steps away ↓', 'ok');
    }
  }

  function onTourNext() {
    const state = App.getState();
    if (!state) return;
    if (state.tour.mode === 'intro') {
      startTour();
      return;
    }
    if (state.tour.mode !== 'tour') return;
    if (state.tour.step >= TOUR_STEPS.length - 1) {
      finishTour(true);
      return;
    }
    enterTourStep(state.tour.step + 1);
  }

  function onTourSkip() {
    const state = App.getState();
    if (!state) return;
    if (state.tour.mode === 'intro') {
      state.tour.mode = 'idle';
      $('tour-bar').hidden = true;
      return;
    }
    finishTour(false);
  }

  // ---------------------------------------------------------------- clipboard
  async function copyText(text) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (_err) { /* fall through to legacy copy */ }
    try {
      const area = document.createElement('textarea');
      area.value = text;
      area.setAttribute('readonly', '');
      area.className = 'clipboard-helper';
      document.body.append(area);
      area.select();
      const ok = document.execCommand('copy');
      area.remove();
      return ok;
    } catch (_err) {
      return false;
    }
  }

  function onDocumentClick(event) {
    const button = event.target.closest('button.copy-btn');
    if (!button) return;
    const target = $(button.dataset.copyTarget);
    if (!target) return;
    const text = target.textContent;
    copyText(text).then((ok) => {
      if (ok) {
        const original = button.textContent;
        button.textContent = 'Copied!';
        App.toast('Commands copied to clipboard.', 'ok');
        window.setTimeout(() => { button.textContent = original; }, 1800);
      } else {
        App.toast('Could not copy automatically — select the commands and copy them manually.', 'error');
      }
    });
  }

  // ---------------------------------------------------------------- init
  function bindLanding() {
    $('btn-launch').addEventListener('click', launchSandbox);
    $('btn-launch-2').addEventListener('click', launchSandbox);
    $('btn-tour').addEventListener('click', startTour);
    $('btn-reset').addEventListener('click', () => {
      App.resetSandbox({ keepBooted: true });
      scrollToId('try', 'start');
    });
    $('btn-boot-skip').addEventListener('click', finishBoot);
    $('btn-tour-skip').addEventListener('click', onTourSkip);
    $('btn-tour-next').addEventListener('click', onTourNext);
    document.addEventListener('click', onDocumentClick);
  }

  function init() {
    const datalist = $('iface-list');
    if (datalist) {
      for (const iface of App.D.INTERFACES) datalist.append(el('option', { value: iface.name }));
    }
    App.initCore();
    if (App.cli) App.cli.init();
    if (App.tui) App.tui.init();
    bindLanding();

    App.resetSandbox({ keepBooted: false, silent: true });
    $('launch-card').hidden = false;
    $('sandbox').hidden = true;
    $('tour-bar').hidden = true;
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
