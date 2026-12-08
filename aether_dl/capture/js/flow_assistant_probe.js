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

  // Discover Light DOM + open Shadow DOM roots ONCE per probe tick for fast, low-overhead deep queries.
  const _probeRoots = [document];
  try {
    const _rootSeen = typeof Set === 'function' ? new Set([document]) : null;
    for (let rIdx = 0; rIdx < _probeRoots.length && _probeRoots.length < 32; rIdx++) {
      const r = _probeRoots[rIdx];
      const all = r && r.querySelectorAll ? r.querySelectorAll('*') : [];
      for (let i = 0; i < all.length && _probeRoots.length < 32; i++) {
        const sr = all[i] && all[i].shadowRoot;
        if (sr && (!_rootSeen || !_rootSeen.has(sr))) {
          if (_rootSeen) _rootSeen.add(sr);
          _probeRoots.push(sr);
        }
      }
    }
  } catch (_) {}

  const queryAllDeep = (selector, maxNodes = 400) => {
    const out = [];
    const seen = typeof Set === 'function' ? new Set() : null;
    for (let rIdx = 0; rIdx < _probeRoots.length && out.length < maxNodes; rIdx++) {
      const root = _probeRoots[rIdx];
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

  // ---- Step A: Strict Human-Gate Check FIRST (NEVER solve, click, wait out, or bypass!) ----
  // Ignore unrevealed Step-2 modals hidden with display:none/visibility:hidden/[hidden] so Step-1
  // non-CAPTCHA buttons ('Slow Download' / 'Free Download') can advance normally; any non-hidden
  // CAPTCHA/Turnstile/anti-bot element (even 0x0 loading frames) halts immediately with 0 clicks.
  const strictGateSelectors = GATE_BASE_SELECTORS.concat(['input[type="password"]']).join(',');

  const gateNodes = queryAllDeep(strictGateSelectors, 120);
  for (let i = 0; i < gateNodes.length; i++) {
    if (isNotDisplayHidden(gateNodes[i])) {
      return JSON.stringify({ state: 'human_gate', reason: 'gate_selector', url: locHref });
    }
  }
  try {
    const turnstileEls = queryAllDeep('input[name="cf-turnstile-response"], [id^="cf-chl-widget-"]', 60);
    for (let i = 0; i < turnstileEls.length; i++) {
      const tel = turnstileEls[i];
      const checkNode = (tel.tagName === 'INPUT' && (tel.getAttribute('type') || tel.type || '').toLowerCase() === 'hidden')
        ? (tel.parentElement || tel)
        : tel;
      if (isNotDisplayHidden(checkNode)) {
        return JSON.stringify({ state: 'human_gate', reason: 'turnstile_widget', url: locHref });
      }
    }
  } catch (_) {}
  try {
    const attrGates = queryAllDeep('img[src*="captcha" i], input[name*="captcha" i]', 60);
    for (let i = 0; i < attrGates.length; i++) {
      if (isNotDisplayHidden(attrGates[i])) {
        return JSON.stringify({ state: 'human_gate', reason: 'captcha_attr_selector', url: locHref });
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
      return JSON.stringify({ state: 'human_gate', reason: 'captcha_image', url: locHref });
    }
  }

  const inputs = queryAllDeep('input', 200);
  for (let i = 0; i < inputs.length; i++) {
    const inp = inputs[i];
    if (!isNotDisplayHidden(inp)) continue;
    const tp = (inp.getAttribute('type') || inp.type || '').toLowerCase();
    if (tp === 'password') {
      return JSON.stringify({ state: 'human_gate', reason: 'password_input', url: locHref });
    }
    const nm = (inp.getAttribute('name') || '').toLowerCase();
    const meta = (
      nm + ' ' +
      (inp.getAttribute('id') || '') + ' ' +
      (inp.getAttribute('class') || '') + ' ' +
      (inp.getAttribute('placeholder') || '')
    ).toLowerCase();
    if (meta.includes('captcha') || (tp !== 'hidden' && nm === 'code')) {
      return JSON.stringify({ state: 'human_gate', reason: 'captcha_input', url: locHref });
    }
  }

  const bodyTextRaw = getVisibleBodyText(12000);
  const fullTextLow = ((document.title || '') + '\n' + bodyTextRaw).toLowerCase();
  const gatePhrases = [
    'verify you are human',
    'are you a human',
    'checking your browser',
    'just a moment',
    'complete the captcha',
    'security check',
    'solve the captcha',
    'enter the captcha',
    'confirm you are human',
    'human verification'
  ];
  for (let i = 0; i < gatePhrases.length; i++) {
    if (fullTextLow.includes(gatePhrases[i])) {
      return JSON.stringify({ state: 'human_gate', reason: gatePhrases[i], url: locHref });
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
  const hasXfsOp1 = !!document.querySelector('form input[name="op"][value="download1"], input[name="op"][value="download1"]');
  const hasXfsOp2 = !!document.querySelector('form input[name="op"][value="download2"], input[name="op"][value="download2"]');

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
      if (hasXfsOp2 && waitSecs > 0 && waitSecs <= 120 && !/delay\s+between|hourly|daily|limit|between\s+downloads/i.test(snippet)) {
        continue;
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
  const DIRECT_BIN_EXT_RE = /\.(?:zip|rar|7z|tar|gz|tgz|xz|txz|bz2|zst|iso|dmg|exe|msi|deb|rpm|apk|appimage|bin|pkg|mp4|mkv|webm|avi|mov|mp3|flac|wav|m4a|pdf|epub|\d{3}|r\d{2})$/i;
  const DISALLOWED_PATH_RE = /^\/(?:report|report_file|abuse|dmca|login|signin|sign-in|register|signup|sign-up|premium|pricing|plans|upgrade|upload|faq|help|terms|privacy|tos|contact|about|account|user|users|profile|donate|affiliate|reseller|voucher|earn|money|dmca-policy)(?:\/|$|\?)|^\/download\/(?:wait|captcha|index|limit|error|premium|fast)(?:\/|$|\?)/i;

  const isAllowedDownloadUrl = (rawHref) => {
    const clean = String(rawHref || '').trim();
    if (!clean || clean === '#' || clean.toLowerCase().startsWith('javascript:')) return true;
    try {
      const u = resolveUrl(clean, locHref);
      const scheme = (u.protocol || '').toLowerCase();
      if (scheme !== 'http:' && scheme !== 'https:') return false;
      const th = (u.hostname || '').toLowerCase();
      if (!th || isAdHost(th)) return false;
      const pLow = (u.pathname || '/').toLowerCase();
      if (DISALLOWED_PATH_RE.test(pLow)) return false;
      if (sameFamily(th, locHost)) return true;
      if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(th) && /^\/(?:d|dl|files|download)(?:\/|$)/.test(pLow)) {
        return true;
      }
      if (CDN_DOMAINS.some((d) => th === d || th.endsWith('.' + d))) return true;
      // Allow cross-domain storage nodes when URL clearly ends in a binary file extension or has download disposition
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

  const isVisible = (el) => {
    if (!el || (el.hasAttribute && el.hasAttribute('hidden'))) return false;
    let cur = el;
    while (cur && (cur.nodeType === 1 || cur._isElement)) {
      if (cur.hasAttribute && cur.hasAttribute('hidden')) return false;
      const inlineStyle = String((cur.getAttribute && cur.getAttribute('style')) || '').toLowerCase();
      if (/display\s*:\s*none|visibility\s*:\s*hidden/.test(inlineStyle)) return false;
      try {
        const st = window.getComputedStyle ? window.getComputedStyle(cur) : null;
        if (st && (st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity === '' || st.opacity === undefined ? '1' : st.opacity) === 0)) {
          return false;
        }
      } catch (_) {}
      cur = cur.parentElement || (cur.getRootNode && cur.getRootNode().host) || null;
    }
    return true;
  };

  const isElementDisabled = (el) => {
    if (!el) return true;
    if (el.disabled || (el.hasAttribute && el.hasAttribute('disabled')) || el.getAttribute('aria-disabled') === 'true') {
      return true;
    }
    const cls = String(el.className || (el.getAttribute && el.getAttribute('class')) || '').toLowerCase();
    if (/(?:^|\s)(?:disabled|is-disabled|btn-disabled)(?:\s|$)/.test(cls)) return true;
    try {
      const st = window.getComputedStyle ? window.getComputedStyle(el) : null;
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
  const IN_PROGRESS_LABEL_RE = /^(?:downloading|preparing|loading|generating|starting|waiting|please\s+wait|processing)\b|\.{2,}$|…$/i;

  const getElementLabel = (el) => {
    if (!el) return '';
    const tag = (el.tagName || '').toUpperCase();
    if (tag === 'INPUT') return String(el.value || el.getAttribute('value') || '').trim();
    const txt = String(el.innerText || el.textContent || '').replace(/\s+/g, ' ').trim();
    if (txt) return txt;
    return String(el.getAttribute('aria-label') || el.getAttribute('title') || '').trim();
  };

  const isSafeFreeElement = (el, { allowDisabled = false } = {}) => {
    if (!el || !isVisible(el)) return false;
    const tag = (el.tagName || '').toUpperCase();
    if (tag === 'INPUT' && (el.getAttribute('type') || '').toLowerCase() === 'hidden') return false;
    if (!allowDisabled && isElementDisabled(el)) return false;

    const label = getElementLabel(el);
    const cls = String(el.className || (el.getAttribute && el.getAttribute('class')) || '');
    const id = String(el.id || (el.getAttribute && el.getAttribute('id')) || '');
    const nameAttr = String((el.getAttribute && el.getAttribute('name')) || '');
    const rawHref = String(
      (el.getAttribute && (el.getAttribute('href') || el.getAttribute('hx-get') || el.getAttribute('hx-post') || el.getAttribute('formaction'))) || ''
    ).trim();
    let hrefInspect = rawHref;
    if (rawHref && !rawHref.startsWith('#') && !rawHref.toLowerCase().startsWith('javascript:')) {
      try {
        const u = resolveUrl(rawHref, locHref);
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
    const rawHay = (label + ' ' + cls + ' ' + id + ' ' + nameAttr + ' ' + hrefInspect).replace(/([a-z])([A-Z])/g, '$1 $2');
    const hay = rawHay.toLowerCase();
    for (let i = 0; i < BANNED_SUBSTRINGS.length; i++) {
      if (hay.includes(BANNED_SUBSTRINGS[i])) return false;
    }
    if (BANNED_TOKEN_RE.test(hay)) return false;
    if (label && BANNED_LABEL_RE.test(label.toLowerCase())) return false;
    if (!allowDisabled && label && IN_PROGRESS_LABEL_RE.test(label.trim())) return false;
    if (rawHref && !isAllowedDownloadUrl(rawHref)) return false;
    const form = el.closest ? el.closest('form') : null;
    if (form) {
      const action = String(form.getAttribute('action') || '').trim();
      if (action && !isAllowedDownloadUrl(action)) return false;
    }
    return true;
  };

  const getClickSignature = (el) => {
    const lbl = getElementLabel(el).toLowerCase().slice(0, 80);
    const href = String((el.getAttribute && (el.getAttribute('href') || el.getAttribute('hx-get') || el.getAttribute('hx-post') || el.getAttribute('formaction'))) || '').trim();
    const form = el.closest ? el.closest('form') : null;
    const fAct = form ? String(form.getAttribute('action') || '').trim() : '';
    const opIn = form && form.querySelector ? form.querySelector('input[name="op"]') : null;
    const opVal = opIn ? String(opIn.value || opIn.getAttribute('value') || '') : '';
    return lbl + '|' + href + '|' + fAct + '|' + opVal;
  };

  const isElementAlreadyClicked = (el, sig) => {
    if (!el || el.getAttribute('data-aether-clicked') !== '1') return false;
    const clicks = parseInt(el.getAttribute('data-aether-click-count') || '1', 10) || 1;
    if (clicks >= 2) return true;
    const prevSig = el.getAttribute('data-aether-clicked-sig');
    return prevSig === null || prevSig === '' || prevSig === sig;
  };

  let sawAlreadyClicked = false;
  const tryClickElement = (el, step) => {
    if (!isSafeFreeElement(el)) return null;
    const sig = getClickSignature(el);
    if (isElementAlreadyClicked(el, sig)) {
      sawAlreadyClicked = true;
      return null;
    }
    const nextClicks = (parseInt(el.getAttribute('data-aether-click-count') || '0', 10) || 0) + 1;
    el.setAttribute('data-aether-clicked', '1');
    el.setAttribute('data-aether-clicked-sig', sig);
    el.setAttribute('data-aether-click-count', String(nextClicks));
    window.__aetherLastClickedEl = el;
    if (window.__aetherCdpTrustedClick === true && typeof el.getBoundingClientRect === 'function' && typeof document.elementFromPoint === 'function') {
      try {
        if (typeof el.scrollIntoView === 'function') {
          el.scrollIntoView({ block: 'center', inline: 'center' });
        }
        const rect = el.getBoundingClientRect();
        const vw = window.innerWidth || (document.documentElement ? document.documentElement.clientWidth : 0) || 0;
        const vh = window.innerHeight || (document.documentElement ? document.documentElement.clientHeight : 0) || 0;
        if (rect && rect.width >= 2 && rect.height >= 2 && vw > 4 && vh > 4) {
          const cx = Math.max(1, Math.min(vw - 2, rect.left + rect.width / 2));
          const cy = Math.max(1, Math.min(vh - 2, rect.top + rect.height / 2));
          const hit = document.elementFromPoint(cx, cy);
          const hitTag = hit ? String(hit.tagName || '').toUpperCase() : '';
          if (hit && hitTag !== 'IFRAME' && (hit === el || (typeof el.contains === 'function' && el.contains(hit)))) {
            return JSON.stringify({ state: 'cdp_click', step: step, x: Math.round(cx), y: Math.round(cy), url: locHref });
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

  const extractSecondsFromText = (text) => {
    const t = String(text || '').trim();
    if (!t || t.length > 140) return 0;
    const mmss = t.match(/\b(\d{1,2}):(\d{2})\b/);
    if (mmss) {
      const total = parseInt(mmss[1], 10) * 60 + parseInt(mmss[2], 10);
      if (total > 0 && total <= 600) return total;
    }
    const m = t.match(/(\d{1,3})\s*(?:s|sec|secs|seconds?)?\b/i);
    if (m) {
      const n = parseInt(m[1], 10);
      if (n > 0 && n <= 600) return n;
    }
    return 0;
  };

  const readCountdownSeconds = () => {
    const cdNodes = queryAllDeep(
      '#countdown, .countdown, #countdown_str, #seconds, .seconds, .w-seconds, #dlw, #timer, .timer, #wait_time, #wait, [data-countdown], [data-seconds], [id*="countdown" i], [class*="countdown" i]',
      60
    );
    for (let i = 0; i < cdNodes.length; i++) {
      const node = cdNodes[i];
      if (!isVisible(node)) continue;
      const ds = node.getAttribute && (node.getAttribute('data-seconds') || node.getAttribute('data-countdown'));
      if (ds && /^\d{1,3}$/.test(ds.trim())) {
        const dn = parseInt(ds.trim(), 10);
        if (dn > 0 && dn <= 600) return dn;
      }
      const n = extractSecondsFromText(node.innerText || node.textContent || '');
      if (n > 0) return n;
    }
    return 0;
  };

  const isRapidgator = hostKey === 'rapidgator';
  const is1Fichier = hostKey === '1fichier';
  const isXfsHost = (
    hasXfsOp1 ||
    hasXfsOp2 ||
    !!document.querySelector('a#dl_link') ||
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
    const rgCands = document.querySelectorAll('a, button, input[type="button"], input[type="submit"]');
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
      ['a#dl_link', 'a.download-btn', 'a[href*="/d/"]'],
      'xfs_final_link',
      (el) => {
        const href = (el.getAttribute('href') || '').trim();
        return !!href && !href.startsWith('#');
      }
    );
    if (xfsFinal) return xfsFinal;

    if (hasXfsOp2) {
      const op2Input = document.querySelector('form input[name="op"][value="download2"], input[name="op"][value="download2"]');
      const op2Form = (op2Input && op2Input.closest) ? op2Input.closest('form') : document.querySelector('form');
      const dlBtn = document.querySelector('#downloadbtn, button#downloadbtn, input#downloadbtn') ||
        (op2Form ? op2Form.querySelector('button[type="submit"], input[type="submit"], button:not([type="button"])') : null);
      const cdSecs = readCountdownSeconds();
      if (dlBtn && isElementDisabled(dlBtn)) {
        return JSON.stringify({ state: 'countdown', seconds: cdSecs, host_key: hostKey, url: locHref });
      }
      if (cdSecs > 0 && (!dlBtn || !isVisible(dlBtn))) {
        return JSON.stringify({ state: 'countdown', seconds: cdSecs, host_key: hostKey, url: locHref });
      }
      if (dlBtn) {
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
    const f1Submits = document.querySelectorAll('form.alc input[type="submit"], form.alc button[type="submit"], form input[type="submit"]');
    for (let i = 0; i < f1Submits.length; i++) {
      const el = f1Submits[i];
      const val = getElementLabel(el).toLowerCase();
      const inAlc = !!(el.closest && el.closest('form.alc'));
      if (inAlc || val.includes('access to download') || val === 'download') {
        if (isElementDisabled(el)) {
          return JSON.stringify({ state: 'countdown', seconds: f1Secs, host_key: hostKey, url: locHref });
        }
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
      el.hasAttribute('data-url')
    )) {
      return false;
    }
    const href = String(el.getAttribute('href') || '').trim().toLowerCase();
    return !href || href === '#' || href.startsWith('#') || href === 'javascript:void(0)' || href === 'javascript:;';
  };

  const isLargeWrapper = (el) => {
    const tag = (el.tagName || '').toUpperCase();
    if (tag === 'A' || tag === 'BUTTON' || tag === 'INPUT') return false;
    try {
      if (el.querySelectorAll && el.querySelectorAll('a, button, input').length > 1) return true;
      if (typeof el.getBoundingClientRect === 'function') {
        const r = el.getBoundingClientRect();
        const vw = window.innerWidth || 1040;
        const vh = window.innerHeight || 760;
        if (r && r.width > 0 && r.height > 0 && (r.width * r.height) > (vw * vh * 0.45)) return true;
      }
    } catch (_) {}
    return false;
  };

  const STRONG_CTA_RE = /^(?:(?:free|slow|slow\s+speed|regular|normal|standard|basic|direct|manual|alternative|mirror|primary)\s+)?(?:download|get\s+file|save\s+file)(?:\s+(?:now|file|anyway|link|here|for\s+free|with\s+free))?$|^(?:create|generate|get|prepare|unlock|open|start|begin|continue\s+to|proceed\s+to|click\s+(?:here\s+)?to|ready\s+to|access\s+to)\s+(?:free\s+|direct\s+|your\s+)?(?:download(?:\s+link)?|link|file)$|^(?:herunterladen|kostenloser\s+download|langsam(?:er)?\s+download|t[ée]l[ée]charger|t[ée]l[ée]chargement\s+gratuit|descargar|descarga\s+(?:gratuita|lenta|normal)|scarica|baixar|pobierz|скачать|ダウンロード|下载|다운로드)$/i;
  const DOWNLOAD_WITH_META_RE = /^(?:free\s+|direct\s+|slow\s+)?download(?:\s+(?:now|file|anyway))?(?:\s+[^\s]{1,60})?(?:\s*\([\d.,]+\s*[kmgtp]?i?b\))?$/i;
  const CONTINUE_STEP_RE = /^(?:continue|proceed|next\s*step|go\s+to\s+download|i\s+want\s+to\s+download|get\s+file)$/i;
  const STRONG_ATTR_RE = /(?:^|[^a-z])(?:download[-_ ]?btn|dl[-_ ]?(?:btn|link|button|free)|btn[-_ ]?(?:download|dl|free)|method[-_ ]?free|free[-_ ]?download|slow[-_ ]?download|downloadbutton|downloadbtn|uc[-_ ]?download[-_ ]?link|create[-_ ]?link|generate[-_ ]?link|direct[-_ ]?download)(?:$|[^a-z])/i;
  const DOWNLOAD_HREF_HINT_RE = /(?:\/(?:d|dl|download|downloads|get|file-download|api\/files?)\/|[?&](?:download|dl|attachment|token|key)=)/i;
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
    const normLbl = label.replace(/\s+/g, ' ').trim();
    const lowLbl = normLbl.toLowerCase();
    const rawHref = String(
      (el.getAttribute && (el.getAttribute('href') || el.getAttribute('hx-get') || el.getAttribute('hx-post') || el.getAttribute('formaction'))) || ''
    ).trim();
    const idClsName = (
      String(el.id || '') + ' ' +
      String(el.className || (el.getAttribute && el.getAttribute('class')) || '') + ' ' +
      String((el.getAttribute && el.getAttribute('name')) || '')
    );
    const onclickAttr = String((el.getAttribute && el.getAttribute('onclick')) || '');
    const hasDownloadAttr = !!(el.hasAttribute && (el.hasAttribute('download') || el.hasAttribute('data-download')));
    const form = el.closest ? el.closest('form') : null;
    const inDlForm = isDownloadPostForm(form);
    const inDlContainer = !!(
      inDlForm ||
      (el.closest && el.closest('main, article, [id*="download" i], [class*="download" i], [class*="file-info" i], [class*="fileinfo" i], [class*="file-box" i]'))
    );

    let score = 0;
    let reason = 'cta';
    let hasDirectLink = false;

    if (normLbl.length > 85) {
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
        const u = resolveUrl(rawHref, locHref);
        const pLow = (u.pathname || '/').toLowerCase();
        if (DIRECT_BIN_EXT_RE.test(pLow)) {
          score += 120;
          reason = 'direct_bin_href';
          hasDirectLink = true;
        } else if (DOWNLOAD_HREF_HINT_RE.test(pLow + (u.search || ''))) {
          score += 60;
          reason = 'download_href';
        }
        if (CDN_DOMAINS.some((d) => u.hostname === d || u.hostname.endsWith('.' + d))) {
          score += 55;
        }
      } catch (_) {}
    }

    // 2. Semantic CTA text scoring (English + multilingual)
    if (normLbl && STRONG_CTA_RE.test(normLbl)) {
      score += 100;
      reason = 'strong_label';
    } else if (normLbl && DOWNLOAD_WITH_META_RE.test(normLbl)) {
      score += 85;
      reason = 'download_label';
    } else if (normLbl && CONTINUE_STEP_RE.test(normLbl) && inDlContainer) {
      score += 75;
      reason = 'continue_step';
    } else if (
      lowLbl &&
      lowLbl.length <= 42 &&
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
    if (onclickAttr && /download|getlink|createlink|startdl/i.test(onclickAttr)) {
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

  // First check for any active countdown timer (standalone node OR disabled high-scoring download CTA)
  const genericSecs = readCountdownSeconds();
  const dynamicCands = queryAllDeep(
    'a, button, input[type="submit"], input[type="button"], [role="button"], [hx-get], [hx-post], [data-download], [onclick]',
    300
  );

  let bestEl = null;
  let bestScore = 0;
  let bestReason = 'cta';
  let bestHasDirectLink = false;
  let disabledCountdownSecs = 0;
  let sawDisabledHighCta = false;

  for (let i = 0; i < dynamicCands.length; i++) {
    const el = dynamicCands[i];
    if (isInsideSiteChrome(el) || isPlaceholderAnchor(el) || isLargeWrapper(el)) continue;

    if (isElementDisabled(el)) {
      if (isSafeFreeElement(el, { allowDisabled: true })) {
        const dRes = scoreCandidate(el);
        if (dRes.score >= 55) {
          sawDisabledHighCta = true;
          const ds = extractSecondsFromText(getElementLabel(el));
          if (ds > disabledCountdownSecs) disabledCountdownSecs = ds;
        }
      }
      continue;
    }

    if (!isSafeFreeElement(el)) continue;
    const res = scoreCandidate(el);
    if (res.score >= 70 && res.score > bestScore) {
      // Skip already-clicked unchanged candidates when selecting the best clickable target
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

  // If a countdown is actively ticking and no direct final file link is ready yet, wait patiently!
  const effectiveCountdown = disabledCountdownSecs || genericSecs;
  if (effectiveCountdown > 0 && !bestHasDirectLink) {
    return JSON.stringify({ state: 'countdown', seconds: effectiveCountdown, host_key: hostKey, url: locHref });
  }

  if (bestEl) {
    const clicked = tryClickElement(bestEl, 'dynamic_' + bestReason);
    if (clicked) return clicked;
  }

  // Check visible body text for short countdown messages if no button was clickable yet
  if (!bestEl) {
    const bodyWaitMatch = bodyTextRaw.match(/(?:please\s+wait|wait|ready\s+in|download\s+(?:will\s+start|available)\s+in)\s+(\d{1,3})\s*(?:s|sec|secs|seconds?)\b/i);
    if (bodyWaitMatch) {
      const bSecs = parseInt(bodyWaitMatch[1], 10);
      if (bSecs > 0 && bSecs <= 600) {
        return JSON.stringify({ state: 'countdown', seconds: bSecs, host_key: hostKey, url: locHref });
      }
    }
    if (sawDisabledHighCta) {
      return JSON.stringify({ state: 'countdown', seconds: 1, host_key: hostKey, url: locHref });
    }
  }

  if (sawAlreadyClicked) {
    return JSON.stringify({ state: 'already_clicked', reason: 'waiting_for_step', url: locHref });
  }
  return JSON.stringify({ state: 'idle', reason: 'no_matching_step', url: locHref });
})();
