/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 N3K0CH1
 * Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.
 */

  const AD_DOMAINS = [
    'popads.net', 'popcash.net', 'propellerads.com', 'exoclick.com',
    'hilltopads.net', 'monetag.com', 'acscdn.com', 'onclickalgo.com',
    'doubleclick.net', 'googlesyndication.com', 'adnxs.com',
    'juicyads.com', 'trafficjunky.com'
  ];
  const AUTH_DOMAINS = [
    'cloudflare.com', 'challenges.cloudflare.com', 'hcaptcha.com',
    'recaptcha.net', 'ddos-guard.net', 'geetest.com', 'arkoselabs.com',
    'friendlycaptcha.com', 'google.com', 'gstatic.com', 'googleapis.com',
    'googleusercontent.com', 'microsoftonline.com', 'live.com'
  ];
  const CDN_DOMAINS = [
    'drive.usercontent.google.com', 'objects.githubusercontent.com',
    'real-debrid.com', 'rdeb.io', 'alldebrid.com', 'debrid.it',
    'torbox.app', 'tb-cdn.st', 'debrid-link.com', 'debrid.link',
    'premiumize.me', 'energycdn.com', 'r2.dev',
    'r2.cloudflarestorage.com', 'backblazeb2.com', 's3.amazonaws.com',
    'b-cdn.net', 'fikper-cdn.net', 'fikper-cdn.com'
  ];
  const ALIAS_GROUPS = [
    ['rg.to', 'rapidgator.net'],
    ['ddl.to', 'ddownload.com'],
    ['k2s.cc', 'keep2share.cc'],
    ['send.cm', 'send.now'],
    ['yadi.sk', 'yandex.com', 'yandex.ru'],
    ['katfile.com', 'katfile.cloud', 'katfile.online', 'katfile.biz', 'katfile.cc'],
    ['vikingfile.com', 'vik1ngf1le.online', 'vik1ngf1le.site', 'vikingf1le.us.to', 'vikingfile.org'],
    ['qiwi.gg', 'spyderrock.com', 'qiwi.lol'],
    ['buzzheavier.com', 'bzzhr.co'],
    ['1drv.ms', 'live.com', 'sharepoint.com', 'onedrive.com'],
    ['dropbox.com', 'dropboxusercontent.com'],
    ['box.com', 'boxcloud.com'],
    [
      'bunkr.si', 'bunkr.sk', 'bunkr.cr', 'bunkr.la', 'bunkr.ph', 'bunkr.black',
      'bunkr.red', 'bunkr.ru', 'bunkr.ac', 'bunkr.cat', 'bunkr.fi', 'bunkr.is',
      'bunkr.pk', 'bunkr.ps', 'bunkr.ws', 'bunkrr.su', 'bunkr-albums.io'
    ],
    ['cyberdrop.me', 'cyberdrop.cr', 'cyberdrop.cc', 'cyberdrop.to']
  ];
  const GATE_BASE_SELECTORS = [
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
    '.captcha_code'
  ];
  const GATE_SEL = GATE_BASE_SELECTORS.concat([
    'input[name="cf-turnstile-response"]',
    '[id^="cf-chl-widget-"]'
  ]).join(',');
  const DIRECT_BIN_EXT_RE = /\.(?:zip|rar|7z|tar|gz|tgz|xz|txz|bz2|zst|iso|dmg|exe|msi|deb|rpm|apk|appimage|bin|pkg|mp4|mkv|webm|avi|mov|mp3|flac|wav|m4a|pdf|epub|\d{3}|r\d{2})$/i;

  // Embedded CAPTCHA widgets whose hidden response field proves the user already solved them.
  // Full-page interstitials (#challenge-*, "just a moment") and image/text captchas NEVER count as verified,
  // and unknown widget vendors (Arkose/FunCaptcha/GeeTest) stay gated. We only READ the token; never solve/click.
  const GATE_INTERSTITIAL_SEL = '#cf-challenge-running, #challenge-running, #challenge-stage, .captcha_code';
  const GATE_WIDGET_KINDS = [
    {
      kind: 'turnstile',
      sel: 'iframe[src*="challenges.cloudflare.com"], iframe[src*="turnstile"], .cf-turnstile, #turnstile-wrapper, input[name="cf-turnstile-response"], [id^="cf-chl-widget-"]',
      field: 'input[name="cf-turnstile-response"]'
    },
    {
      kind: 'recaptcha',
      sel: 'iframe[src*="recaptcha"], .g-recaptcha, textarea[name="g-recaptcha-response"], input[name="g-recaptcha-response"]',
      field: 'textarea[name="g-recaptcha-response"], input[name="g-recaptcha-response"]'
    },
    { kind: 'hcaptcha', sel: 'iframe[src*="hcaptcha"], .h-captcha, textarea[name="h-captcha-response"], input[name="h-captcha-response"]', field: 'textarea[name="h-captcha-response"], input[name="h-captcha-response"]' },
    { kind: 'friendlycaptcha', sel: 'iframe[src*="friendlycaptcha"], .frc-captcha, input[name="frc-captcha-solution"]', field: 'input[name="frc-captcha-solution"]' },
    { kind: 'altcha', sel: 'altcha-widget, input[name="altcha"]', field: 'input[name="altcha"]' }
  ];
  const GATE_WIDGET_FIELD_NAME_RE = /^(?:cf-turnstile-response|g-recaptcha-response|h-captcha-response|frc-captcha-solution|altcha)$/i;
  const FRC_STATUS_MARKER_RE = /^\.?(?:UNSTARTED|UNFINISHED|FETCHING|SOLVING|EXPIRED|ERROR|RESET|HEADLESS_ERROR)\b/i;

  const _gateMatches = (el, sel) => {
    try {
      return !!(el && typeof el.matches === 'function' && el.matches(sel));
    } catch (_) {
      return false;
    }
  };

  const _gateQuery = (root, sel) => {
    try {
      if (root && typeof root.querySelectorAll === 'function') return Array.prototype.slice.call(root.querySelectorAll(sel) || []);
    } catch (_) {}
    return [];
  };

  const isGateFieldSolved = (field, kind) => {
    if (!field) return false;
    let val = '';
    try {
      const rawVal = field.value || (field.getAttribute && field.getAttribute('value')) ||
        (String(field.tagName || '').toUpperCase() === 'TEXTAREA' ? field.textContent : '');
      val = String(rawVal || '').trim();
    } catch (_) {
      val = '';
    }
    if (kind === 'friendlycaptcha') return val.length > 0 && !FRC_STATUS_MARKER_RE.test(val);
    if (kind === 'altcha') return val.length > 0;
    return val.length >= 20;
  };

  // Per-widget/form-scoped verification: the response field inside the widget, else in the same form,
  // else in a nearby container (up to 4 ancestors), else the single document-level field of that vendor.
  const isGateWidgetVerified = (el, deepQuery) => {
    if (!el) return false;
    if (_gateMatches(el, GATE_INTERSTITIAL_SEL)) return false;
    let spec = null;
    for (let i = 0; i < GATE_WIDGET_KINDS.length; i++) {
      if (_gateMatches(el, GATE_WIDGET_KINDS[i].sel)) {
        spec = GATE_WIDGET_KINDS[i];
        break;
      }
    }
    if (!spec) return false;
    let field = null;
    if (_gateMatches(el, spec.field)) {
      field = el;
    }
    if (!field) {
      const inner = _gateQuery(el, spec.field);
      if (inner.length > 0) field = inner[0];
    }
    if (!field) {
      let form = null;
      try { form = el.form || (typeof el.closest === 'function' ? el.closest('form') : null); } catch (_) { form = null; }
      const inForm = form ? _gateQuery(form, spec.field) : [];
      if (inForm.length === 1) field = inForm[0];
      else if (inForm.length > 1) return false;
    }
    if (!field) {
      let cur = el.parentElement || null;
      for (let depth = 0; cur && depth < 4 && !field; depth++) {
        const near = _gateQuery(cur, spec.field);
        if (near.length === 1) field = near[0];
        else if (near.length > 1) return false;
        cur = cur.parentElement || null;
      }
    }
    if (!field) {
      let all = [];
      try {
        all = typeof deepQuery === 'function' ? (deepQuery(spec.field, 8) || []) : _gateQuery(document, spec.field);
      } catch (_) {
        all = [];
      }
      if (all.length > 1) {
        // Ignore hidden login-modal widgets when checking document-level fallback fields.
        const vis = all.filter((f) => isNotDisplayHidden((f && f.parentElement) || f));
        if (vis.length > 0) all = vis;
      }
      if (all.length === 1) field = all[0];
    }
    return isGateFieldSolved(field, spec.kind);
  };

  const isNotDisplayHidden = (el) => {
    if (!el || (el.hasAttribute && el.hasAttribute('hidden'))) return false;
    let cur = el;
    while (cur && (cur.nodeType === 1 || cur._isElement)) {
      if (cur.hasAttribute && cur.hasAttribute('hidden')) return false;
      const inlineStyle = String((cur.getAttribute && cur.getAttribute('style')) || '').toLowerCase();
      if (/display\s*:\s*none|visibility\s*:\s*hidden/.test(inlineStyle)) return false;
      try {
        const view = (cur.ownerDocument && cur.ownerDocument.defaultView) || window;
        const st = view && view.getComputedStyle ? view.getComputedStyle(cur) : null;
        if (st && (st.display === 'none' || st.visibility === 'hidden')) {
          return false;
        }
      } catch (_) {}
      cur = cur.parentElement || (cur.getRootNode && cur.getRootNode().host) || null;
    }
    return true;
  };

  const getVisibleBodyText = (maxChars = 12000) => {
    if (!document.body) return '';
    if (typeof document.body.innerText === 'string' && document.body.innerText.trim().length > 0) {
      return document.body.innerText.slice(0, maxChars);
    }
    const out = [];
    const skipTags = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE']);
    const walk = (node) => {
      if (!node || out.join('').length > maxChars) return;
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
    return out.join(' ').slice(0, maxChars);
  };

  const matchesDomainList = (host, list) => {
    const h = (host || '').toLowerCase();
    return list.some((d) => h === d || h.endsWith('.' + d));
  };

  const isAdHost = (host) => {
    const h = (host || '').toLowerCase();
    if (!h) return false;
    if (matchesDomainList(h, AD_DOMAINS)) return true;
    return /(?:^|\.)(?=[a-z0-9]*[a-z])(?=[a-z0-9]*\d)(?:(?=[a-z0-9]{12,}\.)|(?=(?:[a-z0-9]*\d){2}))[a-z0-9]{8,}\.(?:shop|click|top|buzz)$/i.test(h);
  };

  const regDomain = (host) => {
    const h = (host || '').toLowerCase().replace(/\.$/, '');
    if (!h || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(h)) return h;
    const parts = h.split('.').filter(Boolean);
    if (parts.length <= 2) return h;
    const tail2 = parts.slice(-2).join('.');
    const MULTI_LABEL_TLDS = [
      'co.uk', 'org.uk', 'ac.uk', 'gov.uk',
      'com.au', 'net.au', 'org.au',
      'co.jp', 'ne.jp', 'or.jp',
      'com.br', 'net.br', 'org.br',
      'co.nz', 'co.za', 'co.in', 'com.cn', 'com.tw', 'com.hk', 'com.sg',
      'com.mx', 'com.ar', 'com.tr', 'com.ua', 'com.pl',
      'us.to'
    ];
    if (MULTI_LABEL_TLDS.includes(tail2) && parts.length >= 3) {
      return parts.slice(-3).join('.');
    }
    return tail2;
  };

  const GENERIC_SLD_NAMES = new Set([
    'files', 'file', 'cloud', 'drive', 'download', 'downloads', 'media',
    'video', 'share', 'data', 'cdn', 'link', 'links', 'site', 'page',
    'host', 'server', 'storage', 'upload', 'uploads', 'free', 'direct',
    'example', 'localhost', 'test', 'app', 'web', 'content', 'static'
  ]);

  const AD_SLD_FALLBACK_TLDS = new Set([
    'shop', 'click', 'top', 'buzz', 'xyz', 'icu', 'cfd', 'sbs', 'cyou',
    'pw', 'rest', 'fun', 'monster', 'bar', 'quest', 'autos', 'bond',
    'hair', 'beauty', 'skin', 'makeup', 'boats', 'homes'
  ]);

  const sameFamily = (a, b) => {
    const ra = regDomain(a);
    const rb = regDomain(b);
    if (!ra || !rb) return false;
    if (ra === rb) return true;
    if (ALIAS_GROUPS.some((g) => g.includes(ra) && g.includes(rb))) return true;
    // Domains with curated alias groups must not cross-match unrelated TLDs (e.g. dropbox.com vs dropbox.xyz)
    if (ALIAS_GROUPS.some((g) => g.includes(ra) || g.includes(rb))) return false;
    const dotA = ra.indexOf('.');
    const dotB = rb.indexOf('.');
    const sldA = dotA > 0 ? ra.slice(0, dotA) : '';
    const sldB = dotB > 0 ? rb.slice(0, dotB) : '';
    const tldA = dotA > 0 ? ra.slice(dotA + 1) : '';
    const tldB = dotB > 0 ? rb.slice(dotB + 1) : '';
    if (
      sldA &&
      sldA === sldB &&
      sldA.length >= 4 &&
      !GENERIC_SLD_NAMES.has(sldA) &&
      !AD_SLD_FALLBACK_TLDS.has(tldA) &&
      !AD_SLD_FALLBACK_TLDS.has(tldB) &&
      !isAdHost(a) &&
      !isAdHost(b)
    ) {
      return true;
    }
    return false;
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
