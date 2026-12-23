/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 N3K0CH1
 * Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.
 */

(() => {
  const locHref = String((window.location && window.location.href) || '');
  const locHost = String((window.location && window.location.hostname) || '').toLowerCase();
  if (!locHost || locHref.startsWith('about:')) {
    return JSON.stringify({ state: 'idle', reason: 'blank_page' });
  }

  /* __AETHER_CAP_PRELUDE__ */

  // Discover Light DOM + open Shadow DOM roots + accessible same-origin iframe documents ONCE per probe tick.
  // Each entry tracks { root, doc, frameEl, parentEntry } so live CDP viewport coordinates stay accurate after scrolling.
  const _probeEntries = [{ root: document, doc: document, frameEl: null, parentEntry: null }];
  const _docEntryMap = typeof WeakMap === 'function' ? new WeakMap() : null;
  if (_docEntryMap) {
    try { _docEntryMap.set(document, _probeEntries[0]); } catch (_) {}
  }
  try {
    const _rootSeen = typeof Set === 'function' ? new Set([document]) : null;
    for (let rIdx = 0; rIdx < _probeEntries.length && _probeEntries.length < 32; rIdx++) {
      const entry = _probeEntries[rIdx];
      const r = entry.root;
      const all = r && r.querySelectorAll ? r.querySelectorAll('*') : [];
      for (let i = 0; i < all.length && _probeEntries.length < 32; i++) {
        const node = all[i];
        if (!node) continue;
        const sr = node.shadowRoot;
        if (sr && (!_rootSeen || !_rootSeen.has(sr))) {
          if (_rootSeen) _rootSeen.add(sr);
          _probeEntries.push({ root: sr, doc: entry.doc, frameEl: entry.frameEl, parentEntry: entry.parentEntry });
        }
        const tag = String(node.tagName || '').toUpperCase();
        if (tag === 'IFRAME' && isNotDisplayHidden(node)) {
          try {
            const cdoc = node.contentDocument;
            if (cdoc && cdoc.documentElement && (!_rootSeen || !_rootSeen.has(cdoc))) {
              const subEntry = { root: cdoc, doc: cdoc, frameEl: node, parentEntry: entry };
              if (_rootSeen) _rootSeen.add(cdoc);
              if (_docEntryMap) {
                try { _docEntryMap.set(cdoc, subEntry); } catch (_) {}
              }
              _probeEntries.push(subEntry);
            }
          } catch (_) {}
        }
      }
    }
  } catch (_) {}

  const getLiveFrameOffset = (docEntry) => {
    let ox = 0;
    let oy = 0;
    let cur = docEntry;
    let guard = 0;
    while (cur && cur.frameEl && guard < 12) {
      guard++;
      const f = cur.frameEl;
      try {
        const fRect = typeof f.getBoundingClientRect === 'function' ? f.getBoundingClientRect() : null;
        if (fRect) {
          ox += (fRect.left || 0) + (f.clientLeft || 0);
          oy += (fRect.top || 0) + (f.clientTop || 0);
          const fView = (f.ownerDocument && f.ownerDocument.defaultView) || window;
          const st = fView && fView.getComputedStyle ? fView.getComputedStyle(f) : null;
          if (st) {
            ox += parseFloat(st.paddingLeft || '0') || 0;
            oy += parseFloat(st.paddingTop || '0') || 0;
          }
        }
      } catch (_) {}
      cur = cur.parentEntry || null;
    }
    return { x: ox, y: oy };
  };

  const getTopFrameElement = (docEntry) => {
    let cur = docEntry;
    let topFrame = null;
    let guard = 0;
    while (cur && cur.frameEl && guard < 12) {
      guard++;
      topFrame = cur.frameEl;
      cur = cur.parentEntry || null;
    }
    return topFrame;
  };

  const queryAllDeep = (selector, maxNodes = 400) => {
    const out = [];
    const seen = typeof Set === 'function' ? new Set() : null;
    for (let rIdx = 0; rIdx < _probeEntries.length && out.length < maxNodes; rIdx++) {
      const root = _probeEntries[rIdx].root;
      try {
        const list = root && root.querySelectorAll ? root.querySelectorAll(selector) : [];
        for (let i = 0; i < list.length && out.length < maxNodes; i++) {
          const n = list[i];
          if (seen) {
            if (seen.has(n)) continue;
            seen.add(n);
          }
          out.push(n);
        }
      } catch (_) {}
    }
    return out;
  };

  const SKIP_TEXT_TAGS = { SCRIPT: 1, STYLE: 1, NOSCRIPT: 1, TEMPLATE: 1 };
  // Collect readable text from a shadow root / iframe body without <script>/<style> payloads.
  const collectRootText = (root, maxChars) => {
    const out = [];
    let len = 0;
    const walk = (node, depth) => {
      if (!node || len >= maxChars || depth > 40) return;
      if (node.nodeType === 3) {
        const v = String(node.nodeValue || '');
        if (v.trim()) {
          out.push(v);
          len += v.length;
        }
        return;
      }
      const tag = String(node.tagName || '').toUpperCase();
      if (tag && SKIP_TEXT_TAGS[tag]) return;
      if ((node.nodeType === 1 || node._isElement) && !isNotDisplayHidden(node)) return;
      const ch = node.childNodes || node.children || [];
      if (!ch.length && typeof node.textContent === 'string' && node.nodeType === 1) {
        const tv = node.textContent;
        if (tv.trim()) {
          out.push(tv);
          len += tv.length;
        }
        return;
      }
      for (let i = 0; i < ch.length && len < maxChars; i++) walk(ch[i], depth + 1);
    };
    try { walk(root, 0); } catch (_) {}
    return out.join(' ').replace(/\s+/g, ' ').trim();
  };

  const getAllVisibleBodyText = (maxChars = 12000) => {
    let acc = getVisibleBodyText(maxChars);
    for (let rIdx = 1; rIdx < _probeEntries.length && acc.length < maxChars; rIdx++) {
      const entry = _probeEntries[rIdx];
      try {
        let subTxt = '';
        if (entry.root === entry.doc && entry.doc && entry.doc !== document && entry.doc.body) {
          const b = entry.doc.body;
          subTxt = (typeof b.innerText === 'string' && b.innerText.trim())
            ? b.innerText.trim()
            : collectRootText(b, maxChars - acc.length);
        } else if (entry.root && entry.root !== entry.doc) {
          // Open Shadow DOM root (custom-element download widgets render their timers/prompts here).
          subTxt = collectRootText(entry.root, maxChars - acc.length);
        }
        if (subTxt) acc += '\n' + subTxt.slice(0, Math.max(0, maxChars - acc.length));
      } catch (_) {}
    }
    return acc.slice(0, maxChars);
  };

  // elementFromPoint() stops at an open shadow host; descend through nested open shadow roots.
  const deepElementFromPoint = (doc, x, y) => {
    let hit = null;
    try { hit = doc.elementFromPoint(x, y); } catch (_) { return null; }
    for (let guard = 0; hit && guard < 8; guard++) {
      const sr = hit.shadowRoot;
      if (!sr || typeof sr.elementFromPoint !== 'function') break;
      let inner = null;
      try { inner = sr.elementFromPoint(x, y); } catch (_) { inner = null; }
      if (!inner || inner === hit) break;
      hit = inner;
    }
    return hit;
  };

  // True when `host` is a shadow host (directly or transitively) of `el`.
  const isShadowHostOf = (host, el) => {
    let cur = el;
    for (let guard = 0; cur && guard < 12; guard++) {
      let rn = null;
      try { rn = typeof cur.getRootNode === 'function' ? cur.getRootNode() : null; } catch (_) { rn = null; }
      const h = rn && rn.host ? rn.host : null;
      if (!h) return false;
      if (h === host) return true;
      cur = h;
    }
    return false;
  };

  const isVisible = (el) => {
    if (!el || (el.hasAttribute && el.hasAttribute('hidden'))) return false;
    let cur = el;
    while (cur && (cur.nodeType === 1 || cur._isElement)) {
      if (cur.hasAttribute && cur.hasAttribute('hidden')) return false;
      const inlineStyle = String((cur.getAttribute && cur.getAttribute('style')) || '').toLowerCase();
      if (/display\s*:\s*none|visibility\s*:\s*hidden/.test(inlineStyle)) return false;
      try {
        const view = (cur.ownerDocument && cur.ownerDocument.defaultView) || window;
        const st = view && view.getComputedStyle ? view.getComputedStyle(cur) : null;
        if (st && (st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity === '' || st.opacity === undefined ? '1' : st.opacity) === 0)) {
          return false;
        }
      } catch (_) {}
      cur = cur.parentElement || (cur.getRootNode && cur.getRootNode().host) || null;
    }
    return true;
  };

  // ---- Countdown parsing helpers (defined before Step A so a human_gate payload can carry live seconds) ----
  const extractSecondsFromText = (text, { requireUnit = false } = {}) => {
    const t = String(text || '').trim();
    if (!t || t.length > 140) return 0;
    if (/\b\d{4}-\d{2}-\d{2}\b|\b\d{1,2}\/\d{1,2}\/\d{2,4}\b/.test(t)) return 0;
    const mmss = t.match(/\b(\d{1,2}):(\d{2})\b/);
    if (mmss) {
      // A clock form is authoritative: never fall through and misread "15:00" as 15 seconds.
      const total = parseInt(mmss[1], 10) * 60 + parseInt(mmss[2], 10);
      return (total > 0 && total <= 600) ? total : 0;
    }
    const minM = t.match(/\b(\d{1,2})\s*(?:minutes?|minuten|minutos|minuti|mins?|m)\b/i);
    if (minM) {
      const secAfter = t.slice((minM.index || 0) + minM[0].length).match(/\b(\d{1,2})\s*(?:seconds?|secs?|s|sekunden|secondes|segundos|secondi)\b/i);
      const total = parseInt(minM[1], 10) * 60 + (secAfter ? parseInt(secAfter[1], 10) : 0);
      return (total > 0 && total <= 600) ? total : 0;
    }
    const unitRe = /\b(\d{1,3})\s*(?:s|sec|secs|seconds?|sekunden|secondes|segundos)\b/i;
    const um = t.match(unitRe);
    if (um) {
      const un = parseInt(um[1], 10);
      if (un > 0 && un <= 600) return un;
    }
    if (requireUnit) return 0;
    const m = t.match(/\b(\d{1,3})\b/);
    if (m) {
      const n = parseInt(m[1], 10);
      if (n > 0 && n <= 600) return n;
    }
    return 0;
  };

  const COUNTDOWN_FINISHED_RE = /^(?:0+\s*(?:s|sec|secs|seconds?)?|0{1,2}:00)$/i;
  const RING_TIMER_TEXT_RE = /^(?:\d{1,3}\s*(?:s|sec|secs|seconds?)?|\d{1,2}:\d{2})$/i;
  const COUNTER_LABEL_RE = /\b(?:downloads|downloaded|views|viewed|visits|visitors|times|likes|shares|comments|stars|votes|followers|members|users|files|pages|items|results|bytes|[kmgt]i?b)\b|%/i;
  const COUNTER_ATTR_RE = /download|view|visit|like|share|comment|star|vote|follow|member|size|byte|rating|stat|badge|notif|cart|unread/i;

  const getNodeMeta = (node) => {
    try {
      return (
        String(node.id || (node.getAttribute && node.getAttribute('id')) || '') + ' ' +
        String((node.getAttribute && node.getAttribute('class')) || (typeof node.className === 'string' ? node.className : '') || '') + ' ' +
        String((node.getAttribute && (node.getAttribute('aria-label') || node.getAttribute('title'))) || '')
      );
    } catch (_) {
      return '';
    }
  };

  // Circular/SVG ring timers: only a short bare-integer (or unit / mm:ss) text that is not a counter badge.
  const isRingTimerNode = (node, txt) => {
    if (!RING_TIMER_TEXT_RE.test(txt)) return false;
    try {
      if (node.closest && node.closest('nav, header, footer, [role="navigation"], [role="banner"], [role="contentinfo"]')) return false;
    } catch (_) {}
    if (COUNTER_ATTR_RE.test(getNodeMeta(node))) return false;
    let cur = node.parentElement || null;
    for (let depth = 0; cur && depth < 2; depth++) {
      if (COUNTER_ATTR_RE.test(getNodeMeta(cur))) return false;
      const pTxt = String(cur.innerText || cur.textContent || '').replace(/\s+/g, ' ').trim();
      if (pTxt && pTxt.length <= 80 && COUNTER_LABEL_RE.test(pTxt)) return false;
      cur = cur.parentElement || null;
    }
    return true;
  };

  const readCountdownSeconds = () => {
    const strictNodes = queryAllDeep(
      '#countdown, .countdown, #countdown_str, #seconds, .seconds, #sec, .sec, .w-seconds, #dlw, [data-countdown], [data-seconds], [role="timer"], [id*="countdown" i], [class*="countdown" i]',
      60
    );
    const genericNodes = queryAllDeep(
      '#timer, .timer, #wait_time, #wait, [id*="timer" i], [class*="timer" i], [id*="wait" i]',
      40
    );
    const ringNodes = queryAllDeep(
      'svg text, svg tspan, .count, [class*="circle" i], [class*="radial" i], [class*="ring" i], [class*="progress" i], [class*="pie" i], [class*="donut" i], [class*="dial" i], [class*="clock" i], [class*="counter" i], [id*="counter" i]',
      80
    );
    const checkNodes = (nodes, mode) => {
      for (let i = 0; i < nodes.length; i++) {
        const node = nodes[i];
        if (!isVisible(node)) continue;
        // Live visible text wins over static data-* attributes (hosts often keep the initial duration there).
        const txt = String(node.innerText || node.textContent || '').replace(/\s+/g, ' ').trim();
        if (/\d/.test(txt)) {
          if (txt.length > 90) continue;
          const hasTimeUnit = /\b\d{1,3}\s*(?:s|sec|secs|seconds?|sekunden|secondes|segundos|mins?|minutes?)\b|\b\d{1,2}:\d{2}\b/i.test(txt);
          const isSizeLike = !hasTimeUnit && /\b(?:[kmgtp]i?b|bytes?)\b|%/i.test(txt);
          if (!isSizeLike) {
            try { if (node.setAttribute) node.setAttribute('data-aether-saw-live-timer', '1'); } catch (_) {}
          }
          if (COUNTDOWN_FINISHED_RE.test(txt)) continue;
          if (mode === 'ring') {
            if (txt.length > 8 || !isRingTimerNode(node, txt)) continue;
            const rn = extractSecondsFromText(txt);
            if (rn > 0) return rn;
            continue;
          }
          const reqUnit = mode === 'generic' && !/^\d{1,3}$/.test(txt);
          const n = extractSecondsFromText(txt, { requireUnit: reqUnit });
          if (n > 0) return n;
          continue;
        }
        if (mode === 'ring') continue;
        // If live numeric text was previously observed and the host cleared it to "", the timer finished.
        if (node.getAttribute && node.getAttribute('data-aether-saw-live-timer') === '1') continue;
        const ds = node.getAttribute && (node.getAttribute('data-seconds') || node.getAttribute('data-countdown'));
        if (ds && /^\d{1,3}$/.test(String(ds).trim())) {
          const dn = parseInt(String(ds).trim(), 10);
          if (dn > 0 && dn <= 600) return dn;
        }
      }
      return 0;
    };
    return checkNodes(strictNodes, 'strict') || checkNodes(genericNodes, 'generic') || checkNodes(ringNodes, 'ring');
  };

  const humanGate = (reason) => {
    const payload = { state: 'human_gate', reason: reason, url: locHref };
    try {
      const liveSecs = readCountdownSeconds();
      if (liveSecs > 0) payload.seconds = liveSecs;
    } catch (_) {}
    return JSON.stringify(payload);
  };

  // ---- Step A: Strict Human-Gate Check FIRST (NEVER solve, click, wait out, or bypass!) ----
  // Ignore unrevealed Step-2 modals hidden with display:none/visibility:hidden/[hidden] so Step-1
  // non-CAPTCHA buttons ('Slow Download' / 'Free Download') can advance normally; any non-hidden
  // CAPTCHA/Turnstile/anti-bot element (even 0x0 loading frames) halts immediately with 0 clicks.
  // An embedded widget the USER already solved (its hidden response token is filled) is skipped so the
  // countdown + clicking resume automatically; interstitials and image/text captchas never count as solved.
  let sawVerifiedGate = false;
  const gateNodes = queryAllDeep(GATE_BASE_SELECTORS.join(','), 120);
  for (let i = 0; i < gateNodes.length; i++) {
    if (!isNotDisplayHidden(gateNodes[i])) continue;
    if (isGateWidgetVerified(gateNodes[i], queryAllDeep)) {
      sawVerifiedGate = true;
      continue;
    }
    return humanGate('gate_selector');
  }
  try {
    const turnstileEls = queryAllDeep('input[name="cf-turnstile-response"], [id^="cf-chl-widget-"]', 60);
    for (let i = 0; i < turnstileEls.length; i++) {
      const tel = turnstileEls[i];
      const checkNode = (tel.tagName === 'INPUT' && (tel.getAttribute('type') || tel.type || '').toLowerCase() === 'hidden')
        ? (tel.parentElement || tel)
        : tel;
      if (!isNotDisplayHidden(checkNode)) continue;
      if (isGateWidgetVerified(tel, queryAllDeep)) {
        sawVerifiedGate = true;
        continue;
      }
      return humanGate('turnstile_widget');
    }
  } catch (_) {}
  const isWidgetResponseField = (el) => {
    const nm = String((el && el.getAttribute && el.getAttribute('name')) || '');
    return GATE_WIDGET_FIELD_NAME_RE.test(nm);
  };
  try {
    const attrGates = queryAllDeep('img[src*="captcha" i], input[name*="captcha" i]', 60);
    for (let i = 0; i < attrGates.length; i++) {
      const ag = attrGates[i];
      if (isWidgetResponseField(ag)) continue;
      if (isNotDisplayHidden(ag)) {
        return humanGate('captcha_attr_selector');
      }
    }
  } catch (_) {}

  const imgs = queryAllDeep('img', 200);
  for (let i = 0; i < imgs.length; i++) {
    const im = imgs[i];
    if (!isNotDisplayHidden(im)) continue;
    const meta = (
      (im.getAttribute('src') || '') + ' ' +
      (im.getAttribute('id') || '') + ' ' +
      (im.getAttribute('class') || '') + ' ' +
      (im.getAttribute('alt') || '')
    ).toLowerCase();
    if (meta.includes('captcha') || meta.includes('securimage')) {
      return humanGate('captcha_image');
    }
  }

  // Password fields in site chrome (header/nav/footer/sidebars) or plain account-login forms/drawers are not
  // download gates unless their metadata says they unlock the file itself.
  const PW_CHROME_SEL = 'header, nav, footer, aside, .navbar, .topbar, .sidebar, .site-header, .site-footer, .login-modal, .auth-modal, [class*="login" i], [id*="login" i], [class*="signin" i], [class*="sign-in" i]';
  const LOGIN_FORM_FIELD_SEL = 'input[name="login"], input[name="username"], input[name="user"], input[name="email"], input[type="email"], input[name="op"][value="login"]';
  const inputs = queryAllDeep('input', 200);
  for (let i = 0; i < inputs.length; i++) {
    const inp = inputs[i];
    if (!isNotDisplayHidden(inp)) continue;
    const tp = (inp.getAttribute('type') || inp.type || '').toLowerCase();
    if (tp === 'password') {
      let pForm = null;
      try { pForm = inp.form || (inp.closest ? inp.closest('form') : null); } catch (_) { pForm = null; }
      const fMeta = pForm ? ((pForm.getAttribute('action') || '') + ' ' + (pForm.getAttribute('id') || '') + ' ' + (pForm.getAttribute('class') || '')) : '';
      const inpMeta = (
        (inp.getAttribute('name') || '') + ' ' +
        (inp.getAttribute('id') || '') + ' ' +
        (inp.getAttribute('placeholder') || '')
      ).toLowerCase();
      let inChromeNav = false;
      try { inChromeNav = Boolean(inp.closest && inp.closest(PW_CHROME_SEL)); } catch (_) { inChromeNav = false; }
      let isLoginForm = false;
      try {
        isLoginForm = Boolean(pForm && (
          /(?:^|[^a-z])(?:login|log-in|signin|sign-in|auth)(?:$|[^a-z])/i.test(fMeta) ||
          (pForm.querySelector && pForm.querySelector(LOGIN_FORM_FIELD_SEL))
        ));
      } catch (_) { isLoginForm = false; }
      const isDownloadPw = /(?:^|[^a-z])(?:download|file|link|archive|unlock|extract|decryption|dl[_-]?pass)(?:$|[^a-z])/i.test(inpMeta);
      if ((!inChromeNav && !isLoginForm) || (isDownloadPw && !isLoginForm)) {
        return humanGate('password_input');
      }
      continue;
    }
    const nm = (inp.getAttribute('name') || '').toLowerCase();
    if (tp === 'hidden' && GATE_WIDGET_FIELD_NAME_RE.test(nm)) continue;
    const meta = (
      nm + ' ' +
      (inp.getAttribute('id') || '') + ' ' +
      (inp.getAttribute('class') || '') + ' ' +
      (inp.getAttribute('placeholder') || '')
    ).toLowerCase();
    if (meta.includes('captcha') || (tp !== 'hidden' && nm === 'code')) {
      return humanGate('captcha_input');
    }
  }

  const bodyTextRaw = getAllVisibleBodyText(12000);
  const fullTextLow = ((document.title || '') + '\n' + bodyTextRaw).toLowerCase();
  // Interstitial / text-captcha phrases always gate; widget prompt phrases ("verify you are human") are
  // ignored once every embedded widget on the page reports a solved response token.
  const hardGatePhrases = ['checking your browser', 'just a moment', 'enter the captcha'];
  const widgetPromptPhrases = [
    'verify you are human',
    'are you a human',
    'complete the captcha',
    'security check',
    'solve the captcha',
    'confirm you are human',
    'human verification'
  ];
  const gatePhrases = sawVerifiedGate ? hardGatePhrases : hardGatePhrases.concat(widgetPromptPhrases);
  for (let i = 0; i < gatePhrases.length; i++) {
    if (fullTextLow.includes(gatePhrases[i])) {
      return humanGate(gatePhrases[i]);
    }
  }

  // ---- Helper: Host Identification ----
  const inferHostKey = (h) => {
    if (h === '1fichier.com' || h.endsWith('.1fichier.com')) return '1fichier';
    if (h === 'rapidgator.net' || h.endsWith('.rapidgator.net') || h === 'rg.to' || h.endsWith('.rg.to')) return 'rapidgator';
    if (h === 'send.cm' || h.endsWith('.send.cm') || h === 'send.now' || h.endsWith('.send.now')) return 'sendcm';
    if (h === 'datanodes.to' || h.endsWith('.datanodes.to')) return 'datanodes';
    if (h === 'krakenfiles.com' || h.endsWith('.krakenfiles.com')) return 'krakenfiles';
    if (h === 'workupload.com' || h.endsWith('.workupload.com')) return 'workupload';
    if (h === 'buzzheavier.com' || h.endsWith('.buzzheavier.com') || h === 'bzzhr.co' || h.endsWith('.bzzhr.co')) return 'buzzheavier';
    if (h === 'pixeldrain.com' || h.endsWith('.pixeldrain.com')) return 'pixeldrain';
    if (h === 'mediafire.com' || h.endsWith('.mediafire.com')) return 'mediafire';
    if (h === 'ddownload.com' || h.endsWith('.ddownload.com') || h === 'ddl.to' || h.endsWith('.ddl.to')) return 'ddownload';
    if (/(?:^|\.)katfile\.[a-z]+$/.test(h)) return 'katfile';
    if (/(?:^|\.)clicknupload\.[a-z]+$/.test(h)) return 'clicknupload';
    const reg = regDomain(h);
    return (reg.split('.')[0] || h);
  };

  const hostKey = inferHostKey(locHost);
  const hasXfsOp1 = queryAllDeep('form input[name="op"][value="download1"], input[name="op"][value="download1"]', 2).length > 0;
  const hasXfsOp2 = queryAllDeep('form input[name="op"][value="download2"], input[name="op"][value="download2"]', 2).length > 0;

  // ---- Step B: Host Cooldown / Quota DOM Detection ----
  const parseDurationSeconds = (segment) => {
    const s = String(segment || '').toLowerCase();
    const tryAgain = s.match(/(?:try\s+again\s+in|available\s+in|next\s+download\s+in)\s+([^.!?\n]{1,60})/i);
    const target = tryAgain ? tryAgain[1] : s;
    let total = 0;
    let matched = false;
    const hms = target.match(/\b(\d{1,2}):(\d{2}):(\d{2})\b/);
    if (hms) {
      return parseInt(hms[1], 10) * 3600 + parseInt(hms[2], 10) * 60 + parseInt(hms[3], 10);
    }
    const reUnit = /(\d+)\s*(hours?|hrs?|h|minutes?|mins?|m|seconds?|secs?|s)\b/gi;
    let m;
    while ((m = reUnit.exec(target)) !== null) {
      const val = parseInt(m[1], 10);
      const u = m[2].toLowerCase();
      if (u.startsWith('h')) total += val * 3600;
      else if (u.startsWith('m')) total += val * 60;
      else total += val;
      matched = true;
    }
    return matched ? total : 0;
  };

  const cooldownPatterns = [
    /delay\s+between\s+free\s+downloads[^\n]{0,140}/i,
    /reached\s+your\s+(?:hourly|daily)\s+downloads?\s+limit[^\n]{0,120}/i,
    /you\s+have\s+to\s+wait\s+[^\n]{1,90}?(?:till|until)\s+(?:the\s+)?next\s+download/i,
    /you\s+must\s+wait\s+(?:at\s+least\s+)?(\d+)\s*(hours?|hrs?|minutes?|mins?|seconds?|secs?)[^\n]{0,80}/i,
    /wait\s+\d+\s*(?:hours?|hrs?|minutes?|mins?)[^\n]{0,60}?(?:between\s+downloads|to\s+download\s+for\s+free|before\s+downloading)/i,
    /download\s+limit\s+exceeded[^\n]{0,100}/i,
    /free\s+download\s+quota\s+exceeded[^\n]{0,100}/i
  ];

  for (let i = 0; i < cooldownPatterns.length; i++) {
    const cm = bodyTextRaw.match(cooldownPatterns[i]);
    if (cm) {
      const snippet = cm[0].trim();
      let waitSecs = parseDurationSeconds(snippet);
      if (waitSecs <= 0) {
        const idx = cm.index || 0;
        const windowSlice = bodyTextRaw.slice(idx, idx + 220);
        waitSecs = parseDurationSeconds(windowSlice);
      }
      const isQuotaWording = /delay\s+between|hourly|daily|limit|quota|between\s+(?:each\s+|free\s+)?downloads?|(?:till|until)\s+(?:the\s+)?next\s+download/i.test(snippet);
      if (waitSecs > 0 && waitSecs <= 120 && !isQuotaWording) {
        if (hasXfsOp2 || readCountdownSeconds() > 0) continue;
        if (/you\s+must\s+wait\b/i.test(snippet) && /seconds?|secs?/i.test(snippet)) {
          return JSON.stringify({ state: 'countdown', seconds: waitSecs, host_key: hostKey, url: locHref });
        }
      }
      if (waitSecs <= 0) {
        waitSecs = /daily/i.test(snippet) ? 21600 : (/hourly/i.test(snippet) ? 3600 : 1800);
      }
      return JSON.stringify({
        state: 'cooldown',
        host_key: hostKey,
        wait_seconds: waitSecs,
        message: snippet.slice(0, 200)
      });
    }
  }

  // ---- Step C: Shared Element Safety, URL Validation & Countdown Detection ----
  const DISALLOWED_PATH_RE = /^\/(?:report|report_file|abuse|dmca|login|signin|sign-in|register|signup|sign-up|premium|pricing|plans|upgrade|upload|faq|help|terms|privacy|tos|contact|about|account|user|users|profile|donate|affiliate|reseller|voucher|earn|money|dmca-policy)(?:\/|$|\?)|^\/download\/(?:wait|captcha|index|limit|error|premium|fast)(?:\/|$|\?)/i;

  const isAllowedDownloadUrl = (rawHref, baseUrl = locHref) => {
    const clean = String(rawHref || '').trim();
    if (!clean || clean === '#' || clean.toLowerCase().startsWith('javascript:')) return true;
    try {
      const u = resolveUrl(clean, baseUrl || locHref);
      const scheme = (u.protocol || '').toLowerCase();
      if (scheme !== 'http:' && scheme !== 'https:') return false;
      const th = (u.hostname || '').toLowerCase();
      if (!th || isAdHost(th)) return false;
      if (isInternalHost(th) && !isInternalHost(locHost)) return false;
      const pLow = (u.pathname || '/').toLowerCase();
      if (DISALLOWED_PATH_RE.test(pLow)) return false;
      if (sameFamily(th, locHost)) return true;
      if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(th) && /^\/(?:d|dl|files|download|cgi-bin\/dl\.cgi)(?:\/|$)/.test(pLow)) {
        return true;
      }
      if (CDN_DOMAINS.some((d) => th === d || th.endsWith('.' + d))) return true;
      if (DIRECT_BIN_EXT_RE.test(pLow) && !matchesDomainList(th, AUTH_DOMAINS)) {
        return true;
      }
      const qLow = (u.search || '').toLowerCase();
      if ((qLow.includes('content-disposition=attachment') || qLow.includes('response-content-disposition=attachment')) && !matchesDomainList(th, AUTH_DOMAINS)) {
        return true;
      }
      return false;
    } catch (_) {
      return false;
    }
  };

  const isElementDisabled = (el) => {
    if (!el) return true;
    if (el.disabled || (el.hasAttribute && el.hasAttribute('disabled')) || el.getAttribute('aria-disabled') === 'true') {
      return true;
    }
    const cls = String((typeof el.className === 'string' ? el.className : '') || (el.getAttribute && el.getAttribute('class')) || '').toLowerCase();
    if (/(?:^|\s)(?:disabled|is-disabled|btn-disabled)(?:\s|$)/.test(cls)) return true;
    try {
      const view = (el.ownerDocument && el.ownerDocument.defaultView) || window;
      const st = view && view.getComputedStyle ? view.getComputedStyle(el) : null;
      if (st && st.pointerEvents === 'none') return true;
    } catch (_) {}
    return false;
  };

  const BANNED_SUBSTRINGS = [
    'premium', 'high speed', 'high-speed', 'upgrade', 'sign up', 'signup',
    'sign in', 'signin', 'log in', 'chrome extension', 'browser extension',
    'mobile app', 'desktop app', 'get app', 'install app', 'download app',
    'report abuse', 'report file', 'copy link', 'embed code', 'download manager',
    'jdownloader', 'forgot password', 'create account'
  ];
  const BANNED_TOKEN_RE = /(?:^|[^a-z0-9])(?:premium|fast|high[-_ ]?speed|turbo|vip|pro|upgrade|register|sign[-_ ]?up|sign[-_ ]?in|login|log[-_ ]?in|vpn|pricing|plans|voucher|reseller|purchase|subscribe|dmca|abuse|affiliate|sponsor|extension|idm)(?:$|[^a-z0-9])|(?:fast|turbo|vip|pro|vpn)[-_ ]?(?:download|dl|speed|access|member|account|plan|btn|link)/i;
  const BANNED_LABEL_RE = /(?:^|[^a-z0-9])(?:report|abuse|dmca|upload|share|embed|delete|remove|flag|bookmark|favorite|comment|edit)(?:$|[^a-z0-9])/i;
  const IN_PROGRESS_LABEL_RE = /^(?:downloading|preparing|loading|generating|starting|waiting|please\s+wait|processing|creating\s+link)\b|\.{2,}$|…$/i;
  const EMBEDDED_WAIT_KEYWORD_RE = /\b(?:wait|please\s+wait|download\s+in|ready\s+in|available\s+in|starting\s+in|warten|patienter|espere|aguarde)\b[^\d]{0,12}(\d{1,3})\s*(?:s|sec|secs|seconds?|sekunden|secondes|segundos)?\b/i;
  const EMBEDDED_WAIT_PAREN_RE = /\((\d{1,3})\s*s(?:ec(?:s|onds?)?)?\)\s*$/i;

  const getElementRawText = (el) => {
    if (!el) return '';
    const tag = (el.tagName || '').toUpperCase();
    if (tag === 'INPUT') return String(el.value || el.getAttribute('value') || '').trim();
    const txt = String(el.innerText || el.textContent || '').trim();
    if (txt) return txt;
    return String(el.getAttribute('aria-label') || el.getAttribute('title') || '').trim();
  };

  const getElementLabel = (el) => getElementRawText(el).replace(/\s+/g, ' ').trim();

  // Extract clean primary-line & metadata-stripped CTA variants so multi-line buttons like
  // "FREE DOWNLOAD\nSlow speed • 1.6 GB" or "Download\n(512 MB)" match cleanly.
  const getCtaLabelVariants = (el) => {
    const raw = getElementRawText(el);
    if (!raw) return [];
    const lines = raw.split(/\r?\n/).map((ln) => ln.replace(/\s+/g, ' ').trim()).filter(Boolean);
    const full = lines.join(' ');
    const stripDecor = (s) => s
      .replace(/[\u2190-\u21FF\u2B00-\u2BFF\u2600-\u27BF\u27F0-\u27FF\u2900-\u297F\u25A0-\u25FF\u00AB\u00BB\u2039\u203A\uFE0E\uFE0F]+/g, ' ')
      .replace(/^\s*(?:-+>|=+>|>{1,2})\s*|\s*(?:-+>|=+>|>{1,2})\s*$/g, ' ')
      .replace(/\s*(?:•|\||—|–|-)\s*(?:[\d.,]+\s*[kmgtp]?i?b|slow\s+speed|free\s+user|no\s+limit|unlimited|free)\b.*$/i, '')
      .replace(/\s*\([\d.,]+\s*[kmgtp]?i?b\)\s*$/i, '')
      .replace(/\s+/g, ' ')
      .trim();
    const out = [];
    const pushUniq = (v) => { if (v && !out.includes(v)) out.push(v); };
    pushUniq(full);
    pushUniq(stripDecor(full));
    if (lines.length > 1) {
      pushUniq(lines[0]);
      pushUniq(stripDecor(lines[0]));
    }
    return out;
  };

  const getElementHref = (el) => {
    if (!el || !el.getAttribute) return '';
    return String(
      el.getAttribute('href') ||
      el.getAttribute('hx-get') ||
      el.getAttribute('hx-post') ||
      el.getAttribute('formaction') ||
      el.getAttribute('data-href') ||
      el.getAttribute('data-url') ||
      el.getAttribute('data-download-url') ||
      el.getAttribute('data-file-url') ||
      el.getAttribute('data-link') ||
      ''
    ).trim();
  };

  const isSafeFreeElement = (el, { allowDisabled = false } = {}) => {
    if (!el || !isVisible(el)) return false;
    const tag = (el.tagName || '').toUpperCase();
    if (tag === 'INPUT' && (el.getAttribute('type') || '').toLowerCase() === 'hidden') return false;
    if (!allowDisabled && isElementDisabled(el)) return false;

    const label = getElementLabel(el);
    const cls = String((typeof el.className === 'string' ? el.className : '') || (el.getAttribute && el.getAttribute('class')) || '');
    const id = String(el.id || (el.getAttribute && el.getAttribute('id')) || '');
    const nameAttr = String((el.getAttribute && el.getAttribute('name')) || '');
    const elBaseUrl = (el.ownerDocument && el.ownerDocument.URL) || locHref;
    const rawHref = getElementHref(el);
    let hrefInspect = rawHref;
    if (rawHref && !rawHref.startsWith('#') && !rawHref.toLowerCase().startsWith('javascript:')) {
      try {
        const u = resolveUrl(rawHref, elBaseUrl);
        const p = u.pathname || '/';
        const segs = p.split('/').filter(Boolean);
        let pathForInspect = p;
        if (segs.length >= 2) {
          const lastSeg = segs[segs.length - 1];
          if (/\.[a-z0-9]{1,8}$/i.test(lastSeg) && !/\.(?:html?|php|asp|aspx|jsp|cfm|cgi)$/i.test(lastSeg)) {
            pathForInspect = '/' + segs.slice(0, -1).join('/') + '/';
          }
        }
        const hostPrefix = sameFamily(u.hostname, locHost) ? '' : ((u.hostname || '') + ' ');
        hrefInspect = hostPrefix + pathForInspect + (u.search || '') + (u.hash || '');
      } catch (_) {}
    }
    // Strip filenames like "App_Pro.zip" / "FastTrack.rar" from label before testing BANNED_TOKEN_RE
    const labelNoFilename = label.replace(/\b[\w.-]+\.(?:zip|rar|7z|tar|gz|xz|zst|iso|exe|msi|dmg|deb|rpm|apk|mp4|mkv|webm|mp3|flac|pdf|epub|bin)\b/gi, ' ');
    const rawHay = (labelNoFilename + ' ' + cls + ' ' + id + ' ' + nameAttr + ' ' + hrefInspect).replace(/([a-z])([A-Z])/g, '$1 $2');
    const hay = rawHay.toLowerCase();
    for (let i = 0; i < BANNED_SUBSTRINGS.length; i++) {
      if (hay.includes(BANNED_SUBSTRINGS[i])) return false;
    }
    if (BANNED_TOKEN_RE.test(hay)) return false;
    if (label && BANNED_LABEL_RE.test(label.toLowerCase())) return false;
    if (!allowDisabled && label && IN_PROGRESS_LABEL_RE.test(label.trim())) return false;
    if (rawHref && !isAllowedDownloadUrl(rawHref, elBaseUrl)) return false;
    const form = el.closest ? el.closest('form') : null;
    if (form) {
      const action = String(form.getAttribute('action') || '').trim();
      if (action && !isAllowedDownloadUrl(action, elBaseUrl)) return false;
    }
    return true;
  };

  const getClickSignature = (el) => {
    const lbl = getElementLabel(el).toLowerCase().slice(0, 80);
    const href = getElementHref(el);
    const form = el.closest ? el.closest('form') : null;
    const fAct = form ? String(form.getAttribute('action') || '').trim() : '';
    const opIn = form && form.querySelector ? form.querySelector('input[name="op"]') : null;
    const opVal = opIn ? String(opIn.value || opIn.getAttribute('value') || '') : '';
    return lbl + '|' + href + '|' + fAct + '|' + opVal;
  };

  if (!window.__aetherNavHookInstalled) {
    window.__aetherNavHookInstalled = true;
    try {
      const markNav = () => { window.__aetherNavPendingAt = Date.now(); };
      window.addEventListener('beforeunload', markNav);
      window.addEventListener('pagehide', markNav);
      if (document && typeof document.addEventListener === 'function') {
        document.addEventListener('submit', markNav, true);
      }
    } catch (_) {}
  }

  const MAX_SAME_SIG_CLICKS = 3;
  const MAX_TOTAL_NODE_CLICKS = 6;
  const POPUP_RETRY_COOLDOWN_MS = 350;
  const NOOP_RETRY_COOLDOWN_MS = 5000;
  const NAV_PENDING_TTL_MS = 6000;

  const isElementAlreadyClicked = (el, sig) => {
    if (!el || el.getAttribute('data-aether-clicked') !== '1') return false;
    const totalClicks = parseInt(el.getAttribute('data-aether-total-clicks') || el.getAttribute('data-aether-click-count') || '1', 10) || 1;
    if (totalClicks >= MAX_TOTAL_NODE_CLICKS) return true;
    const clicks = parseInt(el.getAttribute('data-aether-click-count') || '1', 10) || 1;
    const prevSig = el.getAttribute('data-aether-clicked-sig');
    if (prevSig !== null && prevSig !== '' && prevSig !== sig) {
      // Button label/href/form changed (e.g. Step 1 -> Step 2 on reused node): allow fresh click budget
      return false;
    }
    if (clicks >= MAX_SAME_SIG_CLICKS) return true;
    const clickedAt = parseInt(el.getAttribute('data-aether-clicked-at') || '0', 10) || 0;
    if (clickedAt <= 0) return true;
    const now = Date.now();
    const domPopupAt = Number((document.documentElement && typeof document.documentElement.getAttribute === 'function' && document.documentElement.getAttribute('data-aether-popup-blocked-at')) || 0) || 0;
    const popupBlockedAt = Math.max(Number(window.__aetherPopupBlockedAt || 0) || 0, domPopupAt);
    const navPendingAt = Number(window.__aetherNavPendingAt || 0) || 0;
    const navStillFresh = navPendingAt >= clickedAt && (now - navPendingAt) < NAV_PENDING_TTL_MS;
    if (navStillFresh) return true;
    // Never blindly re-submit a POST/verified-gate form on slow server TTFB (could burn Turnstile/CSRF tokens)
    const ownerForm = el.closest ? el.closest('form') : null;
    if (ownerForm) {
      const fMethod = String(ownerForm.getAttribute('method') || '').toUpperCase();
      if (fMethod === 'POST' || sawVerifiedGate) return true;
    }
    if (popupBlockedAt >= (clickedAt - 200) && (now - clickedAt) >= POPUP_RETRY_COOLDOWN_MS && (popupBlockedAt + 250) >= navPendingAt) {
      // A popunder/ad popup intercepted the prior click and was blocked/closed -> retry immediately
      return false;
    }
    if ((now - clickedAt) >= NOOP_RETRY_COOLDOWN_MS) {
      // Page stayed completely unchanged after click (silent popunder preventDefault) -> bounded retry
      return false;
    }
    return true;
  };

  const OVERLAY_PROTECTED_RE = /turnstile|recaptcha|hcaptcha|funcaptcha|friendlycaptcha|frc-captcha|captcha|securimage|cf-challenge|challenge-running|challenge-stage|arkose|geetest|altcha|consent|onetrust|qc-cmp|didomi|osano/i;

  // Neutralize transparent non-CAPTCHA clickjacking overlays covering our verified download CTA
  const neutralizeTransparentOverlay = (hitEl, targetEl, doc) => {
    if (!hitEl || hitEl === targetEl || (typeof targetEl.contains === 'function' && targetEl.contains(hitEl))) {
      return false;
    }
    if (typeof hitEl.contains === 'function' && hitEl.contains(targetEl)) return false;
    if (isShadowHostOf(hitEl, targetEl)) return false;
    const tag = String(hitEl.tagName || '').toUpperCase();
    if (tag === 'IFRAME' || tag === 'HTML' || tag === 'BODY' || tag === 'FORM') return false;
    try {
      if ((hitEl.matches && hitEl.matches(GATE_SEL)) || (hitEl.querySelector && hitEl.querySelector(GATE_SEL))) {
        return false;
      }
      const hitMeta = String(hitEl.id || '') + ' ' + String((typeof hitEl.className === 'string' ? hitEl.className : '') || (hitEl.getAttribute && hitEl.getAttribute('class')) || '');
      if (OVERLAY_PROTECTED_RE.test(hitMeta)) return false;
      if (hitEl.querySelector && hitEl.querySelector('form, input, button, select, textarea, iframe, img, svg, canvas, altcha-widget')) {
        return false;
      }
      const view = (doc && doc.defaultView) || window;
      const st = view && view.getComputedStyle ? view.getComputedStyle(hitEl) : null;
      if (!st) return false;
      const pos = String(st.position || '').toLowerCase();
      if (pos !== 'fixed' && pos !== 'absolute') return false;
      const r = typeof hitEl.getBoundingClientRect === 'function' ? hitEl.getBoundingClientRect() : null;
      const vw = view.innerWidth || 1040;
      const vh = view.innerHeight || 760;
      if (!r || r.width <= 0 || r.height <= 0) return false;
      const isLargeShield = (r.width * r.height) >= (vw * vh * 0.45);
      let isLocalizedBtnShield = false;
      if (!isLargeShield && typeof targetEl.getBoundingClientRect === 'function') {
        const tr = targetEl.getBoundingClientRect();
        if (tr && tr.width > 0 && tr.height > 0) {
          const ix = Math.max(0, Math.min(r.right, tr.right) - Math.max(r.left, tr.left));
          const iy = Math.max(0, Math.min(r.bottom, tr.bottom) - Math.max(r.top, tr.top));
          isLocalizedBtnShield = (ix * iy) >= (tr.width * tr.height * 0.7);
        }
      }
      if (!isLargeShield && !isLocalizedBtnShield) return false;
      if (tag === 'A') {
        const href = String(hitEl.getAttribute('href') || '').trim();
        if (href && !href.startsWith('#') && !/^javascript:/i.test(href)) {
          const baseDocUrl = (doc && doc.URL) || locHref;
          try {
            const u = resolveUrl(href, baseDocUrl);
            if (!isAdHost(u.hostname) && sameFamily(u.hostname, window.location.hostname)) {
              return false;
            }
          } catch (_) {}
        }
      }
      const opacity = parseFloat(st.opacity === '' || st.opacity === undefined ? '1' : st.opacity);
      const txt = String(hitEl.innerText || hitEl.textContent || '').trim();
      const bg = String(st.backgroundColor || '').toLowerCase();
      const isTransparent = opacity <= 0.15 || bg === 'transparent' || bg === 'rgba(0, 0, 0, 0)';
      if (isTransparent && txt.length === 0 && hitEl.style) {
        if (typeof hitEl.style.setProperty === 'function') {
          hitEl.style.setProperty('pointer-events', 'none', 'important');
        } else {
          hitEl.style.pointerEvents = 'none';
        }
        return true;
      }
    } catch (_) {}
    return false;
  };

  let sawAlreadyClicked = false;
  const tryClickElement = (el, step) => {
    if (!isSafeFreeElement(el)) return null;
    const sig = getClickSignature(el);
    if (isElementAlreadyClicked(el, sig)) {
      sawAlreadyClicked = true;
      return null;
    }
    const prevSigClick = el.getAttribute('data-aether-clicked-sig');
    const prevSameSig = (prevSigClick !== null && prevSigClick !== '' && prevSigClick === sig);
    const nextClicks = prevSameSig
      ? ((parseInt(el.getAttribute('data-aether-click-count') || '0', 10) || 0) + 1)
      : 1;
    const nextTotal = (parseInt(el.getAttribute('data-aether-total-clicks') || el.getAttribute('data-aether-click-count') || '0', 10) || 0) + 1;
    el.setAttribute('data-aether-clicked', '1');
    el.setAttribute('data-aether-clicked-sig', sig);
    el.setAttribute('data-aether-click-count', String(nextClicks));
    el.setAttribute('data-aether-total-clicks', String(nextTotal));
    el.setAttribute('data-aether-clicked-at', String(Date.now()));
    window.__aetherLastClickedEl = el;
    const ownerDoc = el.ownerDocument || document;
    const docEntry = (_docEntryMap && _docEntryMap.get(ownerDoc)) || { frameEl: null, parentEntry: null };
    if (window.__aetherCdpTrustedClick === true && typeof el.getBoundingClientRect === 'function' && typeof ownerDoc.elementFromPoint === 'function') {
      try {
        const topFrame = getTopFrameElement(docEntry);
        if (topFrame && typeof topFrame.scrollIntoView === 'function') {
          topFrame.scrollIntoView({ behavior: 'instant', block: 'center', inline: 'center' });
        }
        if (typeof el.scrollIntoView === 'function') {
          el.scrollIntoView({ behavior: 'instant', block: 'center', inline: 'center' });
        }
        const rect = el.getBoundingClientRect();
        const ownerWin = ownerDoc.defaultView || window;
        const vw = ownerWin.innerWidth || (ownerDoc.documentElement ? ownerDoc.documentElement.clientWidth : 0) || 0;
        const vh = ownerWin.innerHeight || (ownerDoc.documentElement ? ownerDoc.documentElement.clientHeight : 0) || 0;
        if (rect && rect.width >= 2 && rect.height >= 2 && vw > 4 && vh > 4) {
          const lx = Math.max(1, Math.min(vw - 2, rect.left + rect.width / 2));
          const ly = Math.max(1, Math.min(vh - 2, rect.top + rect.height / 2));
          let hit = deepElementFromPoint(ownerDoc, lx, ly);
          for (let peel = 0; peel < 3 && hit && neutralizeTransparentOverlay(hit, el, ownerDoc); peel++) {
            hit = deepElementFromPoint(ownerDoc, lx, ly);
          }
          const hitTag = hit ? String(hit.tagName || '').toUpperCase() : '';
          if (hit && hitTag !== 'IFRAME' && (hit === el || (typeof el.contains === 'function' && el.contains(hit)))) {
            const off = getLiveFrameOffset(docEntry);
            const cx = Math.round(lx + off.x);
            const cy = Math.round(ly + off.y);
            const topVw = window.innerWidth || (document.documentElement ? document.documentElement.clientWidth : 0) || 0;
            const topVh = window.innerHeight || (document.documentElement ? document.documentElement.clientHeight : 0) || 0;
            const inTopViewport = topVw > 4 && topVh > 4 && cx >= 1 && cx <= topVw - 2 && cy >= 1 && cy <= topVh - 2;
            if (inTopViewport) {
              let topBlocked = false;
              if (ownerDoc !== document && topFrame && typeof document.elementFromPoint === 'function') {
                let topHit = deepElementFromPoint(document, cx, cy);
                for (let tPeel = 0; tPeel < 3 && topHit && neutralizeTransparentOverlay(topHit, topFrame, document); tPeel++) {
                  topHit = deepElementFromPoint(document, cx, cy);
                }
                if (topHit && topHit !== topFrame && !(typeof topFrame.contains === 'function' && topFrame.contains(topHit))) {
                  topBlocked = true;
                }
              }
              if (!topBlocked) {
                return JSON.stringify({ state: 'cdp_click', step: step, x: cx, y: cy, url: locHref });
              }
            }
          }
        }
      } catch (_) {}
    }
    el.click();
    return JSON.stringify({ state: 'clicked', step: step, url: locHref });
  };

  const tryClickSelectors = (selectors, step, extraPred) => {
    for (let s = 0; s < selectors.length; s++) {
      const list = queryAllDeep(selectors[s], 80);
      for (let i = 0; i < list.length; i++) {
        const el = list[i];
        if (extraPred && !extraPred(el)) continue;
        const res = tryClickElement(el, step);
        if (res) return res;
      }
    }
    return null;
  };

  // Seconds embedded in a CTA's own label ("Wait 25s", "Download (12s)", "Please wait 10 seconds").
  const getLabelEmbeddedSeconds = (el) => {
    const lbl = getElementLabel(el);
    if (!lbl || lbl.length > 60) return 0;
    const kw = lbl.length <= 45 ? lbl.match(EMBEDDED_WAIT_KEYWORD_RE) : null;
    const pm = !kw ? lbl.match(EMBEDDED_WAIT_PAREN_RE) : null;
    const raw = parseInt(((kw && kw[1]) || (pm && pm[1]) || '0'), 10);
    if (raw > 0 && raw <= 600) return raw;
    return lbl.length <= 45 ? extractSecondsFromText(lbl, { requireUnit: true }) : 0;
  };

  const isRapidgator = hostKey === 'rapidgator';
  const is1Fichier = hostKey === '1fichier';
  const isXfsHost = (
    hasXfsOp1 ||
    hasXfsOp2 ||
    queryAllDeep('a#dl_link', 1).length > 0 ||
    [
      'dailyuploads', 'katfile', 'usersdrive', 'sendcm',
      'datanodes', 'uploady', 'clicknupload', 'ddownload', 'mexashare', 'fileq'
    ].includes(hostKey)
  );

  // ---- Step D: Fast-Path Known Hoster Recipes ----

  // 1. Rapidgator (rapidgator.net, rg.to)
  if (isRapidgator) {
    const rgFinal = tryClickSelectors(
      ['a.btn-download', 'a[href*="/download/"]'],
      'rg_final_download',
      (el) => {
        const h = (el.getAttribute('href') || '').toLowerCase();
        if (!h || h === '#') return false;
        return !/\/download\/(?:index|captcha|wait|free|slow|fast|premium|limit|error)/.test(h);
      }
    );
    if (rgFinal) return rgFinal;

    const rgSecs = readCountdownSeconds();
    if (rgSecs > 0) {
      return JSON.stringify({ state: 'countdown', seconds: rgSecs, host_key: hostKey, url: locHref });
    }

    const rgSlow = tryClickSelectors(['a.act-link.btn-free', '#slow-download', 'a.btn-free'], 'rg_slow_download');
    if (rgSlow) return rgSlow;

    const rgFreeRe = /^(slow|free|regular)\s*(speed\s*)?download$/i;
    const rgCands = queryAllDeep('a, button, input[type="button"], input[type="submit"]', 120);
    for (let i = 0; i < rgCands.length; i++) {
      const el = rgCands[i];
      if (rgFreeRe.test(getElementLabel(el))) {
        const res = tryClickElement(el, 'rg_slow_label');
        if (res) return res;
      }
    }
  }

  // 2. XFileSharing (XFS) Family (including fileq, katfile, send.cm, uploady, datanodes, etc.)
  if (isXfsHost) {
    const xfsFinal = tryClickSelectors(
      ['a#dl_link', 'a.download-btn', 'a[href*="/d/"]', 'a[href*="/cgi-bin/dl.cgi"]'],
      'xfs_final_link',
      (el) => {
        const href = (el.getAttribute('href') || '').trim();
        if (!href || href.startsWith('#') || /^javascript:/i.test(href)) return false;
        const idLow = String(el.id || (el.getAttribute && el.getAttribute('id')) || '').toLowerCase();
        if (idLow !== 'dl_link' && !/\/cgi-bin\/dl\.cgi/i.test(href)) {
          try {
            if (el.closest && el.closest('nav, header, footer, aside, [role="navigation"]')) return false;
          } catch (_) {}
        }
        return true;
      }
    );
    if (xfsFinal) return xfsFinal;

    if (hasXfsOp2) {
      const op2Input = queryAllDeep('form input[name="op"][value="download2"], input[name="op"][value="download2"]', 1)[0] || null;
      const op2Form = (op2Input && op2Input.closest) ? op2Input.closest('form') : null;
      const dlBtn = queryAllDeep('#downloadbtn, button#downloadbtn, input#downloadbtn', 1)[0] ||
        (op2Form ? op2Form.querySelector('button[type="submit"], input[type="submit"], button:not([type="button"])') : null);
      // Never click early: a live page timer OR a timer embedded in the button label means "wait".
      const effSecs = readCountdownSeconds() || (dlBtn ? getLabelEmbeddedSeconds(dlBtn) : 0);
      if (effSecs > 0) {
        return JSON.stringify({ state: 'countdown', seconds: effSecs, host_key: hostKey, url: locHref });
      }
      // A disabled button with no visible timer falls through to the generic Step E/E.1 logic.
      if (dlBtn && !isElementDisabled(dlBtn)) {
        const res = tryClickElement(dlBtn, 'xfs_download2');
        if (res) return res;
      }
    }

    if (hasXfsOp1) {
      const xfsStep1 = tryClickSelectors(
        ['input[name="method_free"]', 'button[name="method_free"]', '#method_free'],
        'xfs_method_free'
      );
      if (xfsStep1) return xfsStep1;
    }
  }

  // 3. 1Fichier (1fichier.com)
  if (is1Fichier) {
    const f1Final = tryClickSelectors(['a.ok.btn-general', 'a[href*="1fichier.com/c"]'], '1fichier_final');
    if (f1Final) return f1Final;

    const f1Secs = readCountdownSeconds();
    const f1Submits = queryAllDeep('form.alc input[type="submit"], form.alc button[type="submit"], form input[type="submit"]', 40);
    for (let i = 0; i < f1Submits.length; i++) {
      const el = f1Submits[i];
      const val = getElementLabel(el).toLowerCase();
      const inAlc = !!(el.closest && el.closest('form.alc'));
      if (inAlc || val.includes('access to download') || val === 'download') {
        const effSecs = f1Secs || getLabelEmbeddedSeconds(el);
        if (effSecs > 0) {
          return JSON.stringify({ state: 'countdown', seconds: effSecs, host_key: hostKey, url: locHref });
        }
        if (isElementDisabled(el)) continue;
        const res = tryClickElement(el, '1fichier_submit');
        if (res) return res;
      }
    }
  }

  // 4. Workupload / Krakenfiles / Buzzheavier / Nitroflare / Turbobit / MediaFire / Google Drive
  if (hostKey === 'workupload') {
    const wu = tryClickSelectors(
      ['#download a[href*="/download/"]', 'a.btn-prio[href*="/download/"]', 'a[href*="/download/"]', 'a[href*="/start/"]'],
      'workupload_download'
    );
    if (wu) return wu;
  } else if (hostKey === 'krakenfiles') {
    const kf = tryClickSelectors(
      ['form#dl-form button[type="submit"]', 'button.dl-free', 'a.dl-free', '#dl-form .submit-btn'],
      'krakenfiles_download'
    );
    if (kf) return kf;
  } else if (hostKey === 'buzzheavier') {
    const bh = tryClickSelectors(
      ['a[hx-get*="/download"]', 'button[hx-get*="/download"]', 'a.link-button[href*="/download"]'],
      'buzzheavier_download'
    );
    if (bh) return bh;
  } else if (locHost.includes('nitroflare.com')) {
    const nfSecs = readCountdownSeconds();
    if (nfSecs > 0) return JSON.stringify({ state: 'countdown', seconds: nfSecs, host_key: 'nitroflare', url: locHref });
    const nf = tryClickSelectors(
      ['#slow-download', 'button#slow-download', 'a#slow-download', 'a#download'],
      'nitroflare_free'
    );
    if (nf) return nf;
  } else if (locHost.includes('turbobit.net') || locHost.includes('hitfile.net')) {
    const tbSecs = readCountdownSeconds();
    if (tbSecs > 0) return JSON.stringify({ state: 'countdown', seconds: tbSecs, host_key: 'turbobit', url: locHref });
    const tb = tryClickSelectors(
      ['a#nopay-btn', 'a.nopay-btn', 'a[href*="/download/free/"]', 'a#download-file-link'],
      'turbobit_free'
    );
    if (tb) return tb;
  } else if (hostKey === 'mediafire') {
    const mf = tryClickSelectors(
      ['a#downloadButton', 'a.popsok[href*="download"]', '#download_link a.input'],
      'mediafire_download'
    );
    if (mf) return mf;
  } else if (locHost === 'drive.google.com' || locHost.endsWith('.drive.google.com') || locHost === 'drive.usercontent.google.com') {
    const gd = tryClickSelectors(
      ['form#download-form button[type="submit"]', 'form#download-form input[type="submit"]', 'a#uc-download-link'],
      'gdrive_confirm_download'
    );
    if (gd) return gd;
  }

  // ---- Step E: Universal Dynamic Scoring Engine (Works on ANY unknown or redesigned filehoster!) ----
  const isInsideSiteChrome = (el) => !!(
    el &&
    el.closest &&
    el.closest('nav, header, footer, aside, [role="navigation"], [role="banner"], [role="contentinfo"], [role="menubar"]')
  );

  const isPlaceholderAnchor = (el) => {
    if ((el.tagName || '').toUpperCase() !== 'A') return false;
    if (el.hasAttribute && (
      el.hasAttribute('onclick') ||
      el.hasAttribute('hx-get') ||
      el.hasAttribute('hx-post') ||
      el.hasAttribute('download') ||
      el.hasAttribute('data-download') ||
      el.hasAttribute('data-href') ||
      el.hasAttribute('data-url') ||
      el.hasAttribute('data-download-url') ||
      el.hasAttribute('data-file-url') ||
      el.hasAttribute('data-link')
    )) {
      return false;
    }
    const href = String(el.getAttribute('href') || '').trim().toLowerCase();
    return !href || href === '#' || href.startsWith('#') || href === 'javascript:void(0)' || href === 'javascript:;';
  };

  // Share/embed/BBCode tab strips ("Download link" | "Code for forums" | "HTML code") are never download CTAs.
  const SHARE_TAB_SEL = '[role="tab"], [role="tablist"], [data-toggle="tab"], [data-bs-toggle="tab"], [data-toggle="pill"], [data-bs-toggle="pill"], .nav-tabs, .nav-pills, .nav-link';
  const SHARE_SIBLING_LABEL_RE = /^(?:code\s+for\s+forums?|forum\s+code|html\s+code|bb\s*code|bbcode|embed(?:\s+code)?|markdown)$/i;
  const isShareTabControl = (el) => {
    try {
      if (el.closest && el.closest(SHARE_TAB_SEL)) return true;
      let cur = el;
      for (let depth = 0; cur && depth < 2; depth++) {
        const parent = cur.parentElement || null;
        if (!parent) break;
        const sibs = parent.children || [];
        if (sibs.length <= 12) {
          for (let s = 0; s < sibs.length; s++) {
            const sib = sibs[s];
            if (!sib || sib === cur) continue;
            const sLbl = String(sib.innerText || sib.textContent || '').replace(/\s+/g, ' ').trim();
            if (sLbl && sLbl.length <= 40 && SHARE_SIBLING_LABEL_RE.test(sLbl)) return true;
          }
        }
        cur = parent;
      }
    } catch (_) {}
    return false;
  };

  const isLargeWrapper = (el) => {
    const tag = (el.tagName || '').toUpperCase();
    if (tag === 'A' || tag === 'BUTTON' || tag === 'INPUT') return false;
    try {
      if (el.querySelectorAll && el.querySelectorAll('a, button, input').length > 1) return true;
      if (typeof el.getBoundingClientRect === 'function') {
        const r = el.getBoundingClientRect();
        const view = (el.ownerDocument && el.ownerDocument.defaultView) || window;
        const vw = (view && view.innerWidth) || 1040;
        const vh = (view && view.innerHeight) || 760;
        if (r && r.width > 0 && r.height > 0 && (r.width * r.height) > (vw * vh * 0.45)) return true;
      }
    } catch (_) {}
    return false;
  };

  const STRONG_CTA_RE = /^(?:(?:free|slow|slow\s+speed|regular|normal|standard|basic|direct|manual|alternative|mirror|primary)\s+)?(?:download|get\s+file|save\s+file)(?:\s+(?:now|file|anyway|link|here|for\s+free|with\s+free))?$|^(?:create|generate|get|prepare|unlock|open|start|begin|continue\s+to|proceed\s+to|click\s+(?:here\s+)?to|ready\s+to|access\s+to)\s+(?:free\s+|direct\s+|your\s+)?(?:download(?:\s+link)?|link|file)$|^(?:herunterladen|kostenloser\s+download|langsam(?:er)?\s+download|t[ée]l[ée]charger|t[ée]l[ée]chargement\s+gratuit|descargar|descarga\s+(?:gratuita|lenta|normal)|scarica|baixar|pobierz|скачать|ダウンロード|下载|다운로드)$/i;
  const DOWNLOAD_WITH_META_RE = /^(?:free\s+|direct\s+|slow\s+)?download(?:\s+(?:now|file|anyway))?(?:\s+[^\s]{1,60})?(?:\s*\([\d.,]+\s*[kmgtp]?i?b\))?$/i;
  const CONTINUE_STEP_RE = /^(?:continue|proceed|next\s*step|go\s+to\s+download|i\s+want\s+to\s+download|get\s+file|direct\s+link|click\s+here|restart\s+download|manual\s+download|mirror\s*1)$/i;
  const STRONG_ATTR_RE = /(?:^|[^a-z])(?:download[-_ ]?btn|dl[-_ ]?(?:btn|link|button|free)|btn[-_ ]?(?:download|dl|free)|method[-_ ]?free|free[-_ ]?download|slow[-_ ]?download|downloadbutton|downloadbtn|uc[-_ ]?download[-_ ]?link|create[-_ ]?link|generate[-_ ]?link|direct[-_ ]?download)(?:$|[^a-z])/i;
  const DOWNLOAD_HREF_HINT_RE = /(?:\/(?:d|dl|download|downloads|get|file-download|api\/files?|cgi-bin\/dl\.cgi)\/|[?&](?:download|dl|attachment|token|key)=)/i;
  const FILE_FORM_HIDDEN_RE = /^(?:op|id|file_id|fileid|file|hash|rand|token|_token|method_free|dl|key|code|fname)$/i;

  const isDownloadPostForm = (form) => {
    if (!form) return false;
    const method = String(form.getAttribute('method') || '').toLowerCase();
    if (method && method !== 'post' && method !== 'get') return false;
    if (form.querySelector) {
      if (form.querySelector('input[type="search"], input[name="q"], input[name="search"], input[name="email"], input[name="username"], textarea')) {
        return false;
      }
      const hiddens = form.querySelectorAll('input[type="hidden"]');
      for (let i = 0; i < hiddens.length; i++) {
        const hn = String(hiddens[i].getAttribute('name') || '');
        if (FILE_FORM_HIDDEN_RE.test(hn)) return true;
      }
    }
    const fMeta = (String(form.id || '') + ' ' + String(form.className || '') + ' ' + String(form.getAttribute('action') || '')).toLowerCase();
    return fMeta.includes('download') || fMeta.includes('dl-') || fMeta.includes('dl_');
  };

  const scoreCandidate = (el) => {
    const tag = (el.tagName || '').toUpperCase();
    const label = getElementLabel(el);
    const variants = getCtaLabelVariants(el);
    const normLbl = label.replace(/\s+/g, ' ').trim();
    const lowLbl = normLbl.toLowerCase();
    const rawHref = getElementHref(el);
    const idClsName = (
      String(el.id || '') + ' ' +
      String((typeof el.className === 'string' ? el.className : '') || (el.getAttribute && el.getAttribute('class')) || '') + ' ' +
      String((el.getAttribute && el.getAttribute('name')) || '')
    );
    const onclickAttr = String((el.getAttribute && el.getAttribute('onclick')) || '');
    const hasDownloadAttr = !!(el.hasAttribute && (el.hasAttribute('download') || el.hasAttribute('data-download') || el.hasAttribute('data-download-url')));
    const form = el.closest ? el.closest('form') : null;
    const inDlForm = isDownloadPostForm(form);
    const inDlContainer = !!(
      inDlForm ||
      (el.closest && el.closest('main, article, [id*="download" i], [class*="download" i], [class*="file-info" i], [class*="fileinfo" i], [class*="file-box" i]'))
    );

    let score = 0;
    let reason = 'cta';
    let hasDirectLink = false;
    let hasHrefHint = false;

    if (normLbl.length > 95) {
      score -= 80;
    }

    // 1. Direct binary/attachment link signals (strongest final-step indicator)
    if (hasDownloadAttr) {
      score += 125;
      reason = 'download_attr';
      hasDirectLink = true;
    }
    if (rawHref && !rawHref.startsWith('#') && !rawHref.toLowerCase().startsWith('javascript:')) {
      try {
        const u = resolveUrl(rawHref, (el.ownerDocument && el.ownerDocument.URL) || locHref);
        const pLow = (u.pathname || '/').toLowerCase();
        if (DIRECT_BIN_EXT_RE.test(pLow)) {
          score += 120;
          reason = 'direct_bin_href';
          hasDirectLink = true;
        } else if (DOWNLOAD_HREF_HINT_RE.test(pLow + (u.search || ''))) {
          score += 60;
          reason = 'download_href';
          hasHrefHint = true;
        }
        if (CDN_DOMAINS.some((d) => u.hostname === d || u.hostname.endsWith('.' + d))) {
          score += 55;
        }
      } catch (_) {}
    }

    // 2. Semantic CTA text scoring across full + primary-line + metadata-stripped variants (English + multilingual)
    if (variants.some((v) => STRONG_CTA_RE.test(v))) {
      score += 100;
      reason = 'strong_label';
    } else if (variants.some((v) => DOWNLOAD_WITH_META_RE.test(v))) {
      score += 85;
      reason = 'download_label';
    } else if (variants.some((v) => CONTINUE_STEP_RE.test(v)) && (inDlContainer || hasHrefHint || hasDirectLink)) {
      score += 75;
      reason = 'continue_step';
    } else if (
      lowLbl &&
      lowLbl.length <= 48 &&
      (lowLbl.includes('download') || lowLbl.includes('herunterladen') || lowLbl.includes('télécharger') || lowLbl.includes('descargar'))
    ) {
      score += 50;
      reason = 'contains_download';
    }

    // 3. Structural attribute / form / HTMX signals
    if (STRONG_ATTR_RE.test(idClsName)) {
      score += 55;
    }
    if ((el.getAttribute && (el.getAttribute('hx-get') || el.getAttribute('hx-post') || '')).toLowerCase().includes('download')) {
      score += 50;
    }
    if (onclickAttr && /download|getlink|createlink|startdl|location\.href/i.test(onclickAttr)) {
      score += 40;
    }
    if (inDlForm && (
      (tag === 'INPUT' && ((el.getAttribute('type') || '').toLowerCase() === 'submit')) ||
      (tag === 'BUTTON' && ((el.getAttribute('type') || 'submit').toLowerCase() !== 'reset'))
    )) {
      score += 45;
    }
    if (inDlContainer) {
      score += 15;
    }

    // 4. Visual prominence bonus (real CTA button vs tiny inline text link)
    try {
      if (typeof el.getBoundingClientRect === 'function') {
        const r = el.getBoundingClientRect();
        if (r && r.width >= 80 && r.height >= 26) {
          score += 15;
        }
      }
    } catch (_) {}

    return { score, reason, hasDirectLink };
  };

  // First check for any active countdown timer (standalone node OR disabled/waiting high-scoring download CTA)
  const genericSecs = readCountdownSeconds();
  const dynamicCands = queryAllDeep(
    'a, button, input[type="submit"], input[type="button"], [role="button"], [hx-get], [hx-post], [data-download], [data-download-url], [data-href], [data-url], [onclick]',
    320
  );

  let bestEl = null;
  let bestScore = 0;
  let bestReason = 'cta';
  let bestHasDirectLink = false;
  let disabledCountdownSecs = 0;
  let sawDisabledHighCta = false;
  let sawInProgressCta = false;

  for (let i = 0; i < dynamicCands.length; i++) {
    const el = dynamicCands[i];
    if (isInsideSiteChrome(el) || isPlaceholderAnchor(el) || isLargeWrapper(el) || isShareTabControl(el)) continue;

    const elLabel = getElementLabel(el);

    if (isElementDisabled(el)) {
      if (isSafeFreeElement(el, { allowDisabled: true })) {
        const dRes = scoreCandidate(el);
        if (dRes.score >= 55) {
          sawDisabledHighCta = true;
          const ds = /^\d{1,3}$/.test(elLabel) ? extractSecondsFromText(elLabel) : getLabelEmbeddedSeconds(el);
          if (ds > disabledCountdownSecs) disabledCountdownSecs = ds;
          if (IN_PROGRESS_LABEL_RE.test(elLabel)) sawInProgressCta = true;
        }
      }
      continue;
    }

    // Check enabled CTA buttons whose label itself shows a live countdown (e.g. "Wait 12s", "Download (10s)")
    if (elLabel && elLabel.length <= 60 && isSafeFreeElement(el, { allowDisabled: true })) {
      const kwMatch = elLabel.length <= 45 ? elLabel.match(EMBEDDED_WAIT_KEYWORD_RE) : null;
      const parenMatch = !kwMatch ? elLabel.match(EMBEDDED_WAIT_PAREN_RE) : null;
      if (kwMatch || (parenMatch && (scoreCandidate(el).score >= 45 || el.getAttribute('data-aether-clicked') === '1'))) {
        const ws = parseInt(((kwMatch && kwMatch[1]) || (parenMatch && parenMatch[1]) || '0'), 10);
        if (ws > 0 && ws <= 600) {
          if (ws > disabledCountdownSecs) disabledCountdownSecs = ws;
          continue;
        }
      }
    }

    // Detect active AJAX/preparing button text without double-clicking
    if (elLabel && IN_PROGRESS_LABEL_RE.test(elLabel.trim()) && isSafeFreeElement(el, { allowDisabled: true })) {
      const pRes = scoreCandidate(el);
      if (pRes.score >= 45 || el.getAttribute('data-aether-clicked') === '1') {
        sawInProgressCta = true;
      }
      continue;
    }

    if (!isSafeFreeElement(el)) continue;
    const res = scoreCandidate(el);
    if (res.score >= 70 && res.score > bestScore) {
      const sig = getClickSignature(el);
      if (isElementAlreadyClicked(el, sig)) {
        sawAlreadyClicked = true;
        continue;
      }
      bestScore = res.score;
      bestEl = el;
      bestReason = res.reason;
      bestHasDirectLink = !!res.hasDirectLink;
    }
  }

  // Step E.1: Check for a Terms-of-Service checkbox (STRICTLY NEVER any human/captcha/bot checkbox!)
  // when a download CTA is disabled waiting for TOS agreement.
  const getCheckboxLabelText = (cb) => {
    const parts = [];
    try {
      if (cb.labels && cb.labels.length > 0) {
        for (let l = 0; l < cb.labels.length; l++) {
          parts.push(String(cb.labels[l].innerText || cb.labels[l].textContent || ''));
        }
      }
    } catch (_) {}
    if (parts.length === 0 && cb.closest) {
      const wrapLabel = cb.closest('label');
      if (wrapLabel) parts.push(String(wrapLabel.innerText || wrapLabel.textContent || ''));
    }
    if (parts.length === 0 && cb.id) {
      const oDoc = cb.ownerDocument || document;
      try {
        const allLbls = oDoc.querySelectorAll ? oDoc.querySelectorAll('label[for]') : [];
        for (let l = 0; l < allLbls.length; l++) {
          if (String(allLbls[l].getAttribute('for') || '') === String(cb.id)) {
            parts.push(String(allLbls[l].innerText || allLbls[l].textContent || ''));
          }
        }
      } catch (_) {}
    }
    if (parts.length === 0 && cb.parentElement) {
      const pInputs = cb.parentElement.querySelectorAll ? cb.parentElement.querySelectorAll('input') : [];
      if (pInputs.length <= 1) {
        parts.push(String(cb.parentElement.innerText || cb.parentElement.textContent || ''));
      }
    }
    return parts.join(' ').replace(/\s+/g, ' ').trim();
  };

  if (sawDisabledHighCta && !bestEl && disabledCountdownSecs === 0 && genericSecs === 0) {
    const tosForbiddenRe = /human|robot|captcha|verify|cloudflare|turnstile|bot|challenge|newsletter|marketing|subscribe|email|notify|remember|account|login|register|premium|promo|offer/i;
    const tosAllowRe = /\b(?:terms|tos|conditions|agree|accept\s+(?:the\s+)?terms|rules|policy)\b/i;
    const cbs = queryAllDeep('input[type="checkbox"]', 30);
    for (let i = 0; i < cbs.length; i++) {
      const cb = cbs[i];
      if (!isVisible(cb) || isElementDisabled(cb) || cb.checked || cb.getAttribute('data-aether-clicked') === '1') continue;
      const lblTxt = getCheckboxLabelText(cb);
      const fullMeta = (
        String(cb.name || '') + ' ' +
        String(cb.id || '') + ' ' +
        String((cb.getAttribute && cb.getAttribute('aria-label')) || '') + ' ' +
        lblTxt
      );
      if (tosForbiddenRe.test(fullMeta)) continue;
      if (tosAllowRe.test(fullMeta)) {
        cb.setAttribute('data-aether-clicked', '1');
        cb.setAttribute('data-aether-click-count', '1');
        cb.click();
        return JSON.stringify({ state: 'clicked', step: 'dynamic_tos_checkbox', url: locHref });
      }
    }
  }

  // If a countdown is actively ticking and no direct final file link is ready yet, wait patiently!
  const effectiveCountdown = disabledCountdownSecs || genericSecs;
  if (effectiveCountdown > 0 && !bestHasDirectLink) {
    return JSON.stringify({ state: 'countdown', seconds: effectiveCountdown, host_key: hostKey, url: locHref });
  }

  if (bestEl) {
    const clicked = tryClickElement(bestEl, 'dynamic_' + bestReason);
    if (clicked) return clicked;
  }

  // Check visible body text for short countdown messages (English + multilingual) or disabled/preparing CTAs
  // BEFORE attempting tab switches or modal dismissals (so an active download modal countdown is never closed).
  const bodyWaitMatch = bodyTextRaw.match(/(?:please\s+wait|wait|ready\s+in|download\s+(?:will\s+start|available|ready)\s+in|bitte\s+warten(?:\s+sie)?|veuillez\s+patienter|espere|aguarde|подождите)\s*[:\s]*(\d{1,3})\s*(?:s|sec|secs|seconds?|sekunden|secondes|segundos|секунд)\b/i);
  if (bodyWaitMatch) {
    const bSecs = parseInt(bodyWaitMatch[1], 10);
    if (bSecs > 0 && bSecs <= 600) {
      return JSON.stringify({ state: 'countdown', seconds: bSecs, host_key: hostKey, url: locHref });
    }
  }
  if (sawInProgressCta || sawDisabledHighCta) {
    return JSON.stringify({ state: 'in_progress', reason: 'preparing_link', url: locHref });
  }

  // Step E.2: Free/Slow tab or radio selector (e.g., pages showing "Premium" vs "Free Download" tabs before revealing the CTA)
  const isTabOrRadioActive = (tEl) => {
    if (!tEl) return false;
    if (tEl.getAttribute('aria-selected') === 'true' || tEl.getAttribute('aria-current') === 'true' || tEl.checked) {
      return true;
    }
    const cls = String((typeof tEl.className === 'string' ? tEl.className : '') || (tEl.getAttribute && tEl.getAttribute('class')) || '');
    if (/(?:^|\s)(?:active|is-active|selected|is-selected|current)(?:\s|$)/i.test(cls)) {
      return true;
    }
    const tag = String(tEl.tagName || '').toUpperCase();
    if (tag === 'LABEL') {
      if (tEl.control && tEl.control.checked) return true;
      if (tEl.querySelector && tEl.querySelector('input:checked')) return true;
      const forId = String(tEl.getAttribute('for') || '').trim();
      if (forId) {
        const oDoc = tEl.ownerDocument || document;
        const target = oDoc && typeof oDoc.getElementById === 'function' ? oDoc.getElementById(forId) : null;
        if (target && target.checked) return true;
      }
    }
    return false;
  };

  {
    const tabSelectors = queryAllDeep('[role="tab"], input[type="radio"], label, .tab, .nav-link', 80);
    const freeTabRe = /^(?:free|slow|regular|standard|basic)\s*(?:download|user|access|mode)?$/i;
    for (let i = 0; i < tabSelectors.length; i++) {
      const tEl = tabSelectors[i];
      if (isInsideSiteChrome(tEl) || !isVisible(tEl) || isElementDisabled(tEl)) continue;
      if (isTabOrRadioActive(tEl)) continue;
      const tLbl = getElementLabel(tEl);
      if (freeTabRe.test(tLbl) && isSafeFreeElement(tEl)) {
        const res = tryClickElement(tEl, 'dynamic_free_tab');
        if (res) return res;
      }
    }
  }

  // Step E.3: Non-CAPTCHA, non-auth, non-download dismissible overlay/modal notice blocking the page (prefer Reject/Close; never auto-Accept cookies)
  {
    const modals = queryAllDeep('[role="dialog"], .modal, .popup, [class*="cookie" i], [class*="consent" i]', 20);
    const rejectDismissRe = /^(?:reject\s+all|reject|decline|deny|close|dismiss|no\s+thanks|not\s+now|×|x)$/i;
    const softDismissRe = /^(?:continue|ok|got\s+it)$/i;
    for (let m = 0; m < modals.length; m++) {
      const dlg = modals[m];
      if (!isVisible(dlg)) continue;
      if (dlg.querySelector && dlg.querySelector('input[type="password"], input[type="email"]')) continue;
      const dTxt = String(dlg.innerText || dlg.textContent || '').toLowerCase();
      if (/captcha|verify you are human|sign in|log in|login|register/.test(dTxt)) continue;
      if (/\b\d{1,3}\s*(?:s|sec|secs|seconds?|sekunden|secondes|segundos)\b/i.test(dTxt)) continue;
      const btns = dlg.querySelectorAll ? dlg.querySelectorAll('button, a, [role="button"]') : [];
      let hasDownloadCtaInModal = false;
      for (let b = 0; b < btns.length; b++) {
        if (isVisible(btns[b]) && isSafeFreeElement(btns[b], { allowDisabled: true }) && scoreCandidate(btns[b]).score >= 70) {
          hasDownloadCtaInModal = true;
          break;
        }
      }
      if (hasDownloadCtaInModal) continue;
      const dlgMeta = (String(dlg.id || '') + ' ' + String((typeof dlg.className === 'string' ? dlg.className : '') || (dlg.getAttribute && dlg.getAttribute('class')) || '') + ' ' + dTxt.slice(0, 200)).toLowerCase();
      const isConsentBanner = /(?:cookie|consent|gdpr|privacy)/.test(dlgMeta);
      // Pass 1: Strictly prefer Reject / Decline / Close / Dismiss
      for (let b = 0; b < btns.length; b++) {
        const btn = btns[b];
        if (!isVisible(btn) || isElementDisabled(btn)) continue;
        const bLbl = getElementLabel(btn);
        if (rejectDismissRe.test(bLbl) && isSafeFreeElement(btn)) {
          const res = tryClickElement(btn, 'dynamic_dismiss_modal');
          if (res) return res;
        }
      }
      // Pass 2: For non-consent promo/notice modals only, allow Continue / OK / Got it
      if (!isConsentBanner) {
        for (let b = 0; b < btns.length; b++) {
          const btn = btns[b];
          if (!isVisible(btn) || isElementDisabled(btn)) continue;
          const bLbl = getElementLabel(btn);
          if (softDismissRe.test(bLbl) && isSafeFreeElement(btn)) {
            const res = tryClickElement(btn, 'dynamic_dismiss_modal');
            if (res) return res;
          }
        }
      }
    }
  }

  if (sawAlreadyClicked) {
    return JSON.stringify({ state: 'already_clicked', reason: 'waiting_for_step', url: locHref });
  }
  return JSON.stringify({ state: 'idle', reason: 'no_matching_step', url: locHref });
})();
