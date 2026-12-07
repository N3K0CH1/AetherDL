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

  // ---- Step A: Strict Human-Gate Check FIRST (NEVER solve, click, wait out, or bypass!) ----
  // Ignore unrevealed Step-2 modals hidden with display:none/visibility:hidden/[hidden] so Step-1
  // non-CAPTCHA buttons ('Slow Download' / 'Free Download') can advance normally; any non-hidden
  // CAPTCHA/Turnstile/anti-bot element (even 0x0 loading frames) halts immediately with 0 clicks.
  const isNotDisplayHidden = (el) => {
    if (!el || (el.hasAttribute && el.hasAttribute('hidden'))) return false;
    let cur = el;
    while (cur && (cur.nodeType === 1 || cur._isElement)) {
      if (cur.hasAttribute && cur.hasAttribute('hidden')) return false;
      const inlineStyle = String((cur.getAttribute && cur.getAttribute('style')) || '').toLowerCase();
      if (/display\s*:\s*none|visibility\s*:\s*hidden/.test(inlineStyle)) return false;
      try {
        const st = window.getComputedStyle ? window.getComputedStyle(cur) : null;
        if (st && (st.display === 'none' || st.visibility === 'hidden')) {
          return false;
        }
      } catch (_) {}
      cur = cur.parentElement;
    }
    return true;
  };

  const strictGateSelectors = [
    'iframe[src*="challenges.cloudflare.com"]',
    'iframe[src*="turnstile"]',
    'iframe[src*="hcaptcha"]',
    'iframe[src*="recaptcha"]',
    'iframe[src*="arkoselabs"]',
    'iframe[src*="funcaptcha"]',
    'iframe[src*="geetest"]',
    'iframe[src*="friendlycaptcha"]',
    '.cf-turnstile',
    '#turnstile-wrapper',
    '.h-captcha',
    '.g-recaptcha',
    '.frc-captcha',
    'altcha-widget',
    '#cf-challenge-running',
    '#challenge-running',
    '#challenge-stage',
    '.captcha_code',
    'input[type="password"]'
  ].join(',');

  const gateNodes = document.querySelectorAll(strictGateSelectors);
  for (let i = 0; i < gateNodes.length; i++) {
    if (isNotDisplayHidden(gateNodes[i])) {
      return JSON.stringify({ state: 'human_gate', reason: 'gate_selector', url: locHref });
    }
  }
  try {
    const turnstileEls = document.querySelectorAll('input[name="cf-turnstile-response"], [id^="cf-chl-widget-"]');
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
    const attrGates = document.querySelectorAll('img[src*="captcha" i], input[name*="captcha" i]');
    for (let i = 0; i < attrGates.length; i++) {
      if (isNotDisplayHidden(attrGates[i])) {
        return JSON.stringify({ state: 'human_gate', reason: 'captcha_attr_selector', url: locHref });
      }
    }
  } catch (_) {}

  const imgs = document.querySelectorAll('img');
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

  const inputs = document.querySelectorAll('input');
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

  const getVisibleBodyText = () => {
    if (!document.body) return '';
    if (typeof document.body.innerText === 'string' && document.body.innerText.trim().length > 0) {
      return document.body.innerText.slice(0, 12000);
    }
    const out = [];
    const skipTags = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE']);
    const walk = (node) => {
      if (!node || out.join('').length > 12000) return;
      if (node.nodeType === 3) {
        if (node.nodeValue) out.push(node.nodeValue);
        return;
      }
      if (node._isElement || node.nodeType === 1) {
        if (skipTags.has((node.tagName || '').toUpperCase())) return;
        if (!isNotDisplayHidden(node)) return;
        if (typeof node._textContent === 'string' && node._textContent) {
          out.push(node._textContent);
        }
        const ch = node.childNodes || node.children || [];
        for (let i = 0; i < ch.length; i++) walk(ch[i]);
      }
    };
    walk(document.body);
    return out.join(' ').slice(0, 12000);
  };

  const bodyTextRaw = getVisibleBodyText();
  const fullTextLow = ((document.title || '') + '\n' + bodyTextRaw).toLowerCase();
  const gatePhrases = [
    'verify you are human',
    'are you a human',
    'checking your browser',
    'just a moment',
    'complete the captcha',
    'security check',
    'solve the captcha',
    'enter the captcha'
  ];
  for (let i = 0; i < gatePhrases.length; i++) {
    if (fullTextLow.includes(gatePhrases[i])) {
      return JSON.stringify({ state: 'human_gate', reason: gatePhrases[i] });
    }
  }

  // ---- Helper: Host Identification ----
  const regDomain = (host) => {
    const h = (host || '').toLowerCase().replace(/\.$/, '');
    if (!h || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(h)) return h;
    const parts = h.split('.').filter(Boolean);
    if (parts.length <= 2) return h;
    const tail2 = parts.slice(-2).join('.');
    if (['co.uk', 'org.uk', 'com.au', 'co.jp', 'com.br', 'com.sg', 'us.to'].includes(tail2) && parts.length >= 3) {
      return parts.slice(-3).join('.');
    }
    return tail2;
  };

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

  // ---- Step C: Safe Per-Hoster Non-CAPTCHA Step Recipes ----
  const AD_DOMAINS = [
    'popads.net', 'popcash.net', 'propellerads.com', 'exoclick.com',
    'hilltopads.net', 'monetag.com', 'acscdn.com', 'onclickalgo.com',
    'doubleclick.net', 'googlesyndication.com', 'adnxs.com',
    'juicyads.com', 'trafficjunky.com'
  ];
  const CDN_DOMAINS = [
    'drive.usercontent.google.com', 'objects.githubusercontent.com',
    'real-debrid.com', 'rdeb.io', 'alldebrid.com', 'torbox.app',
    'debrid-link.com', 'premiumize.me', 'energycdn.com', 'r2.dev',
    'r2.cloudflarestorage.com', 'backblazeb2.com', 's3.amazonaws.com',
    'b-cdn.net', 'fikper-cdn.net', 'fikper-cdn.com'
  ];
  const ALIAS_GROUPS = [
    ['rg.to', 'rapidgator.net'],
    ['ddl.to', 'ddownload.com'],
    ['k2s.cc', 'keep2share.cc'],
    ['send.cm', 'send.now'],
    ['buzzheavier.com', 'bzzhr.co'],
    ['katfile.com', 'katfile.cloud', 'katfile.online', 'katfile.biz', 'katfile.cc']
  ];

  const isAdHost = (h) => {
    const low = (h || '').toLowerCase();
    if (!low) return false;
    if (AD_DOMAINS.some((d) => low === d || low.endsWith('.' + d))) return true;
    return /(?:^|\.)[a-z0-9]{7,}\.(?:shop|click|top|buzz)$/i.test(low);
  };

  const sameFamily = (a, b) => {
    const ra = regDomain(a);
    const rb = regDomain(b);
    if (!ra || !rb || ra === rb) return true;
    return ALIAS_GROUPS.some((g) => g.includes(ra) && g.includes(rb));
  };

  const resolveUrl = (raw, base) => {
    const s = String(raw || '').trim();
    if (typeof URL === 'function') {
      return new URL(s, base);
    }
    let full = s;
    if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(s)) {
      const bm = String(base || '').match(/^([a-zA-Z][a-zA-Z0-9+.-]*:)\/\/([^/?#]+)(\/[^?#]*)?/);
      if (!bm) throw new Error('Invalid base URL');
      if (s.startsWith('//')) full = bm[1] + s;
      else if (s.startsWith('/')) full = bm[1] + '//' + bm[2] + s;
      else {
        const dir = (bm[3] || '/').replace(/[^/]*$/, '');
        full = bm[1] + '//' + bm[2] + dir + s;
      }
    }
    const m = full.match(/^([a-zA-Z][a-zA-Z0-9+.-]*:)\/\/([^/?#]+)(\/[^?#]*)?(\?[^#]*)?(#.*)?$/);
    if (!m) throw new Error('Invalid URL');
    const hostPort = m[2].replace(/^.*@/, '');
    const hostname = hostPort.startsWith('[')
      ? hostPort.slice(0, hostPort.indexOf(']') + 1)
      : hostPort.split(':')[0];
    const pathname = m[3] || '/';
    const search = m[4] || '';
    const hash = m[5] || '';
    return { protocol: m[1].toLowerCase(), hostname: hostname.toLowerCase(), pathname, search, hash, href: full };
  };

  const isAllowedDownloadUrl = (rawHref) => {
    const clean = String(rawHref || '').trim();
    if (!clean || clean === '#' || clean.toLowerCase().startsWith('javascript:')) return true;
    try {
      const u = resolveUrl(clean, locHref);
      const scheme = (u.protocol || '').toLowerCase();
      if (scheme !== 'http:' && scheme !== 'https:') return false;
      const th = (u.hostname || '').toLowerCase();
      if (!th || isAdHost(th)) return false;
      if (sameFamily(th, locHost)) return true;
      const pLow = (u.pathname || '').toLowerCase();
      if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(th) && /^\/(?:d|dl|files|download)(?:\/|$)/.test(pLow)) {
        return true;
      }
      if (CDN_DOMAINS.some((d) => th === d || th.endsWith('.' + d))) return true;
      return false;
    } catch (_) {
      return false;
    }
  };

  const isVisible = (el) => {
    if (!el || (el.hasAttribute && el.hasAttribute('hidden'))) return false;
    let cur = el;
    while (cur && (cur.nodeType === 1 || cur._isElement)) {
      try {
        const st = window.getComputedStyle ? window.getComputedStyle(cur) : null;
        if (st && (st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity === '' || st.opacity === undefined ? '1' : st.opacity) === 0)) {
          return false;
        }
      } catch (_) {}
      cur = cur.parentElement;
    }
    return true;
  };

  const BANNED_SUBSTRINGS = [
    'premium', 'high speed', 'high-speed', 'upgrade', 'sign up', 'signup'
  ];
  const BANNED_TOKEN_RE = /(?:^|[^a-z0-9])(?:premium|fast|high[-_ ]?speed|turbo|vip|pro|upgrade|register|sign[-_ ]?up|vpn)(?:$|[^a-z0-9])|(?:fast|turbo|vip|pro|vpn)[-_ ]?(?:download|dl|speed|access|member|account|plan|btn|link)/i;

  const getElementLabel = (el) => {
    if (!el) return '';
    const tag = (el.tagName || '').toUpperCase();
    if (tag === 'INPUT') return String(el.value || el.getAttribute('value') || '').trim();
    return String(el.innerText || el.textContent || '').trim();
  };

  const isSafeFreeElement = (el) => {
    if (!el || !isVisible(el)) return false;
    const tag = (el.tagName || '').toUpperCase();
    if (tag === 'INPUT' && (el.getAttribute('type') || '').toLowerCase() === 'hidden') return false;
    if (el.disabled || (el.hasAttribute && el.hasAttribute('disabled')) || el.getAttribute('aria-disabled') === 'true') {
      return false;
    }
    const label = getElementLabel(el);
    const cls = String(el.className || el.getAttribute('class') || '');
    const id = String(el.id || el.getAttribute('id') || '');
    const rawHref = String(el.getAttribute('href') || el.getAttribute('hx-get') || el.getAttribute('formaction') || '').trim();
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
    const rawHay = (label + ' ' + cls + ' ' + id + ' ' + hrefInspect).replace(/([a-z])([A-Z])/g, '$1 $2');
    const hay = rawHay.toLowerCase();
    for (let i = 0; i < BANNED_SUBSTRINGS.length; i++) {
      if (hay.includes(BANNED_SUBSTRINGS[i])) return false;
    }
    if (BANNED_TOKEN_RE.test(hay)) return false;
    if (rawHref && !isAllowedDownloadUrl(rawHref)) return false;
    const form = el.closest ? el.closest('form') : null;
    if (form) {
      const action = String(form.getAttribute('action') || '').trim();
      if (action && !isAllowedDownloadUrl(action)) return false;
    }
    return true;
  };

  let sawAlreadyClicked = false;
  const tryClickElement = (el, step) => {
    if (!isSafeFreeElement(el)) return null;
    if (el.getAttribute('data-aether-clicked') === '1') {
      sawAlreadyClicked = true;
      return null;
    }
    el.setAttribute('data-aether-clicked', '1');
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
      const list = document.querySelectorAll(selectors[s]);
      for (let i = 0; i < list.length; i++) {
        const el = list[i];
        if (extraPred && !extraPred(el)) continue;
        const res = tryClickElement(el, step);
        if (res) return res;
      }
    }
    return null;
  };

  const readCountdownSeconds = () => {
    const cdNodes = document.querySelectorAll('#countdown, .countdown, #countdown_str, .seconds, .w-seconds, #dlw, #timer, .timer, #wait_time, #wait');
    for (let i = 0; i < cdNodes.length; i++) {
      const node = cdNodes[i];
      if (!isVisible(node)) continue;
      const t = (node.innerText || node.textContent || '').trim();
      const m = t.match(/(\d{1,4})/);
      if (m) {
        const n = parseInt(m[1], 10);
        if (n > 0 && n <= 600) return n;
      }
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
      'datanodes', 'uploady', 'clicknupload', 'ddownload', 'mexashare'
    ].includes(hostKey)
  );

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
      return JSON.stringify({ state: 'countdown', seconds: rgSecs, host_key: hostKey });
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

  // 2. XFileSharing (XFS) Family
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
        (op2Form ? op2Form.querySelector('button[type="submit"], input[type="submit"]') : null);
      const cdSecs = readCountdownSeconds();
      if (dlBtn && (dlBtn.disabled || (dlBtn.hasAttribute && dlBtn.hasAttribute('disabled')))) {
        return JSON.stringify({ state: 'countdown', seconds: cdSecs, host_key: hostKey });
      }
      if (cdSecs > 0 && (!dlBtn || !isVisible(dlBtn))) {
        return JSON.stringify({ state: 'countdown', seconds: cdSecs, host_key: hostKey });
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
        if (el.disabled || (el.hasAttribute && el.hasAttribute('disabled'))) {
          return JSON.stringify({ state: 'countdown', seconds: f1Secs, host_key: hostKey });
        }
        const res = tryClickElement(el, '1fichier_submit');
        if (res) return res;
      }
    }
  }

  // 4. Workupload / Krakenfiles / Buzzheavier / Nitroflare / Turbobit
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
    if (nfSecs > 0) return JSON.stringify({ state: 'countdown', seconds: nfSecs, host_key: 'nitroflare' });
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

  // 5. Generic Safe Free-Download & Countdown Fallback (strictly filtered by isSafeFreeElement)
  const genericSecs = readCountdownSeconds();
  if (genericSecs > 0) {
    return JSON.stringify({ state: 'countdown', seconds: genericSecs, host_key: hostKey, url: locHref });
  }
  const hasDedicatedHostRecipe = (
    isRapidgator ||
    isXfsHost ||
    is1Fichier ||
    hostKey === 'workupload' ||
    hostKey === 'krakenfiles' ||
    hostKey === 'buzzheavier' ||
    locHost.includes('nitroflare.com') ||
    locHost.includes('turbobit.net') ||
    locHost.includes('hitfile.net') ||
    hostKey === 'mediafire' ||
    locHost === 'drive.google.com' ||
    locHost.endsWith('.drive.google.com') ||
    locHost === 'drive.usercontent.google.com'
  );
  const isInsideSiteChrome = (el) => !!(
    el &&
    el.closest &&
    el.closest('nav, header, footer, aside, [role="navigation"], [role="banner"], [role="contentinfo"], [role="menubar"]')
  );
  const isPlaceholderAnchor = (el) => {
    if ((el.tagName || '').toUpperCase() !== 'A') return false;
    if (el.hasAttribute && (el.hasAttribute('onclick') || el.hasAttribute('hx-get'))) return false;
    const href = String(el.getAttribute('href') || '').trim().toLowerCase();
    return !href || href === '#' || href.startsWith('#') || href === 'javascript:void(0)' || href === 'javascript:;';
  };
  if (!hasDedicatedHostRecipe) {
    const genericPriority = tryClickSelectors(
      [
        'a[hx-get*="/download"], button[hx-get*="/download"]',
        'a#downloadButton, button#downloadButton, a#download-btn, button#download-btn, a#dl-btn, button#dl-btn, a#uc-download-link',
        'a[download]',
        'form#download-form button[type="submit"], form#download-form input[type="submit"]'
      ],
      'generic_priority_download',
      (el) => !isInsideSiteChrome(el) && !isPlaceholderAnchor(el)
    );
    if (genericPriority) return genericPriority;

    const genericSafeLabels = new Set([
      'download',
      'download now',
      'download file',
      'free download',
      'slow download',
      'slow speed download',
      'regular download',
      'direct download',
      'download anyway',
      'continue to download',
      'start download'
    ]);
    const genericSafeSizeRe = /^(?:free\s+|direct\s+)?download(?:\s+(?:now|file|anyway))?\s*\([\d.,]+\s*[kmgtp]?i?b\)$/i;
    const genericCands = document.querySelectorAll('a, button, input[type="button"], input[type="submit"]');
    for (let i = 0; i < genericCands.length; i++) {
      const el = genericCands[i];
      if (isInsideSiteChrome(el) || isPlaceholderAnchor(el)) continue;
      const normLbl = getElementLabel(el).replace(/\s+/g, ' ').trim().toLowerCase();
      if (!genericSafeLabels.has(normLbl) && !genericSafeSizeRe.test(normLbl)) continue;
      const res = tryClickElement(el, 'generic_label_download');
      if (res) return res;
    }
  }

  if (sawAlreadyClicked) {
    return JSON.stringify({ state: 'already_clicked', reason: 'waiting_for_step', url: locHref });
  }
  return JSON.stringify({ state: 'idle', reason: 'no_matching_step', url: locHref });
})();
