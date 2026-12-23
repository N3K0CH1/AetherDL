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

  const _isInternalIpv4Octets = (a, b, c, d) => {
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  };

  const _parseIpv4Shorthand = (raw) => {
    const parts = raw.split('.');
    if (parts.length < 1 || parts.length > 4) return null;
    const nums = [];
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i];
      if (!p) return null;
      let v;
      if (/^0x[0-9a-f]+$/i.test(p)) v = parseInt(p.slice(2), 16);
      else if (/^0[0-7]+$/.test(p)) v = parseInt(p, 8);
      else if (/^\d+$/.test(p)) v = parseInt(p, 10);
      else return null;
      if (!Number.isFinite(v) || v < 0) return null;
      nums.push(v);
    }
    let ip32 = 0;
    if (nums.length === 1) {
      if (nums[0] > 0xffffffff) return null;
      ip32 = nums[0];
    } else if (nums.length === 2) {
      if (nums[0] > 255 || nums[1] > 0xffffff) return null;
      ip32 = (nums[0] * 16777216) + nums[1];
    } else if (nums.length === 3) {
      if (nums[0] > 255 || nums[1] > 255 || nums[2] > 0xffff) return null;
      ip32 = (nums[0] * 16777216) + (nums[1] * 65536) + nums[2];
    } else {
      if (nums[0] > 255 || nums[1] > 255 || nums[2] > 255 || nums[3] > 255) return null;
      ip32 = (nums[0] * 16777216) + (nums[1] * 65536) + (nums[2] * 256) + nums[3];
    }
    return [(ip32 >>> 24) & 255, (ip32 >>> 16) & 255, (ip32 >>> 8) & 255, ip32 & 255];
  };

  const _parseIpv6Groups = (raw) => {
    let s = raw.split('%')[0];
    if (!s || !s.includes(':')) return null;
    const lastColon = s.lastIndexOf(':');
    const tail = s.slice(lastColon + 1);
    if (tail.includes('.')) {
      const v4 = _parseIpv4Shorthand(tail);
      if (!v4) return null;
      s = s.slice(0, lastColon + 1) + (((v4[0] << 8) | v4[1]).toString(16)) + ':' + (((v4[2] << 8) | v4[3]).toString(16));
    }
    const halves = s.split('::');
    if (halves.length > 2) return null;
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (halves.length === 1 ? missing !== 0 : missing < 0) return null;
    const groups = [];
    const pushHex = (arr) => {
      for (let i = 0; i < arr.length; i++) {
        if (!/^[0-9a-f]{1,4}$/i.test(arr[i])) return false;
        groups.push(parseInt(arr[i], 16));
      }
      return true;
    };
    if (!pushHex(left)) return null;
    for (let i = 0; i < missing; i++) groups.push(0);
    if (!pushHex(right)) return null;
    return groups.length === 8 ? groups : null;
  };

  const isInternalHost = (host) => {
    const h = String(host || '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
    if (!h) return false;
    if (h === 'localhost' || h.endsWith('.localhost')) return true;
    const v4 = _parseIpv4Shorthand(h);
    if (v4) return _isInternalIpv4Octets(v4[0], v4[1], v4[2], v4[3]);
    const g = _parseIpv6Groups(h);
    if (g) {
      const zero6 = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0;
      if (zero6 && g[6] === 0 && (g[7] === 0 || g[7] === 1)) return true;
      if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff) {
        return _isInternalIpv4Octets((g[6] >> 8) & 255, g[6] & 255, (g[7] >> 8) & 255, g[7] & 255);
      }
      if ((g[0] & 0xfe00) === 0xfc00) return true;
      if ((g[0] & 0xffc0) === 0xfe80) return true;
      if ((g[0] & 0xffc0) === 0xfec0) return true;
      if ((g[0] & 0xff00) === 0xff00) return true;
    }
    return false;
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
