/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 N3K0CH1
 * Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.
 */

(() => {
  if (window.__aetherOverlayGuardInstalled) return;
  window.__aetherOverlayGuardInstalled = true;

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
  const GATE_SEL = [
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
    'input[name="cf-turnstile-response"]',
    '[id^="cf-chl-widget-"]'
  ].join(',');

  const hasHumanGate = () => {
    try {
      if (document.querySelector(GATE_SEL)) return true;
      const imgs = document.querySelectorAll('img');
      for (const im of imgs) {
        if ((im.getAttribute('src') || '').toLowerCase().includes('captcha')) return true;
      }
      const inps = document.querySelectorAll('input');
      for (const inp of inps) {
        if ((inp.getAttribute('name') || '').toLowerCase().includes('captcha')) return true;
      }
    } catch (_) {}
    return false;
  };

  const matchesDomainList = (host, list) => {
    const h = (host || '').toLowerCase();
    return list.some((d) => h === d || h.endsWith('.' + d));
  };

  const isAdHost = (host) => {
    const h = (host || '').toLowerCase();
    if (!h) return false;
    if (matchesDomainList(h, AD_DOMAINS)) return true;
    return /(?:^|\.)[a-z0-9]{7,}\.(?:shop|click|top|buzz)$/i.test(h);
  };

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

  const origOpen = window.open;
  if (typeof origOpen === 'function') {
    window.open = function(url, target, features) {
      try {
        const raw = String(url || '').trim();
        if (raw && !raw.startsWith('about:') && !raw.startsWith('blob:') && !raw.startsWith('data:')) {
          const u = resolveUrl(raw, window.location.href);
          const h = (u.hostname || '').toLowerCase();
          if (isAdHost(h)) return null;
          const p = (u.pathname || '').toLowerCase();
          const allowCdn = matchesDomainList(h, CDN_DOMAINS) || /\/(?:dl|d|download)\b/.test(p);
          const allowAuth = matchesDomainList(h, AUTH_DOMAINS);
          if (h && !allowAuth && !allowCdn && !sameFamily(h, window.location.hostname)) {
            return null;
          }
        }
      } catch (_) {
        return null;
      }
      return origOpen.call(window, url, target, features);
    };
  }

  const PROTECTED_RE = /turnstile|recaptcha|hcaptcha|funcaptcha|friendlycaptcha|frc-captcha|captcha|securimage|cf-challenge|challenge-running|challenge-stage|arkose|geetest|altcha|consent|onetrust|qc-cmp|didomi|osano/i;

  const isProtectedOverlay = (el) => {
    let cur = el;
    while (cur && cur.nodeType === 1) {
      const tag = (cur.tagName || '').toUpperCase();
      if (tag === 'FORM' || tag === 'IFRAME') return true;
      const meta = (cur.id || '') + ' ' + String(cur.className || '');
      if (PROTECTED_RE.test(meta)) return true;
      cur = cur.parentElement;
    }
    try {
      if (el.querySelector('form, input, button, select, textarea, iframe, altcha-widget')) return true;
    } catch (_) {}
    return false;
  };

  const hasVisibleChildren = (el) => {
    const txt = (el.innerText || el.textContent || '').trim();
    if (txt.length > 0) return true;
    const chs = el.children || [];
    for (let i = 0; i < chs.length; i++) {
      const ch = chs[i];
      try {
        const st = window.getComputedStyle(ch);
        if (st && st.display !== 'none' && st.visibility !== 'hidden' && parseFloat(st.opacity || '1') >= 0.05) {
          const r = ch.getBoundingClientRect();
          if (r.width > 2 && r.height > 2) return true;
        }
      } catch (_) {
        return true;
      }
    }
    return false;
  };

  const neutralizeOverlays = () => {
    if (hasHumanGate()) return;
    const vw = window.innerWidth || (document.documentElement ? document.documentElement.clientWidth : 0) || 0;
    const vh = window.innerHeight || (document.documentElement ? document.documentElement.clientHeight : 0) || 0;
    if (vw <= 0 || vh <= 0) return;
    const nodes = document.querySelectorAll('a, div');
    const limit = Math.min(nodes.length, 300);
    for (let i = 0; i < limit; i++) {
      const el = nodes[i];
      if (!el || el.getAttribute('data-aether-overlay-neutralized') === '1') continue;
      if (isProtectedOverlay(el)) continue;
      let st;
      try { st = window.getComputedStyle(el); } catch (_) { continue; }
      if (!st || st.position !== 'fixed' || st.pointerEvents === 'none') continue;
      if (st.display === 'none' || st.visibility === 'hidden') continue;
      const z = parseInt(st.zIndex, 10);
      if (!(z > 999)) continue;
      const op = parseFloat(st.opacity === '' || st.opacity === undefined ? '1' : st.opacity);
      if (!(op < 0.05)) continue;
      if ((el.tagName || '').toUpperCase() === 'A') {
        const href = (el.getAttribute('href') || '').trim();
        if (href && !href.startsWith('#') && !href.toLowerCase().startsWith('javascript:')) {
          try {
            const u = resolveUrl(href, window.location.href);
            if (!isAdHost(u.hostname) && sameFamily(u.hostname, window.location.hostname)) continue;
          } catch (_) {}
        }
      }
      let rect;
      try { rect = el.getBoundingClientRect(); } catch (_) { continue; }
      if (rect.width < vw * 0.85 || rect.height < vh * 0.85) continue;
      if (hasVisibleChildren(el)) continue;
      try {
        el.style.setProperty('pointer-events', 'none', 'important');
        el.setAttribute('data-aether-overlay-neutralized', '1');
      } catch (_) {}
    }
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', neutralizeOverlays, { once: true });
  } else {
    neutralizeOverlays();
  }
  setTimeout(neutralizeOverlays, 600);
  setTimeout(neutralizeOverlays, 1800);
})();
