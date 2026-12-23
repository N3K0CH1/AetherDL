/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 N3K0CH1
 * Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.
 */

(() => {
  if (window.__aetherOverlayGuardInstalled) return;
  window.__aetherOverlayGuardInstalled = true;

  // Lock __aetherUnwrapMode to one-way downgrade (true -> false) so untrusted page scripts
  // cannot set window.__aetherUnwrapMode = true to weaken the JS window.open popup guard.
  let _unwrapModeFlag = window.__aetherUnwrapMode === true;
  try {
    Object.defineProperty(window, '__aetherUnwrapMode', {
      configurable: false,
      enumerable: false,
      get() { return _unwrapModeFlag; },
      set(v) { if (!v) _unwrapModeFlag = false; }
    });
  } catch (_) {}

  /* __AETHER_CAP_PRELUDE__ */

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

  const markPopupBlocked = () => {
    try {
      const now = Date.now();
      window.__aetherPopupBlockedAt = now;
      window.__aetherPopupBlockedCount = (Number(window.__aetherPopupBlockedCount || 0) || 0) + 1;
      if (document.documentElement && typeof document.documentElement.setAttribute === 'function') {
        document.documentElement.setAttribute('data-aether-popup-blocked-at', String(now));
      }
    } catch (_) {}
  };

  const origOpen = window.open;
  if (typeof origOpen === 'function') {
    window.open = function(url, target, features) {
      try {
        const raw = String(url || '').trim();
        const rawLow = raw.toLowerCase();
        if (rawLow.startsWith('data:') || rawLow.startsWith('blob:') || rawLow.startsWith('javascript:')) {
          markPopupBlocked();
          return null;
        }
        if (raw && rawLow !== 'about:blank') {
          const u = resolveUrl(raw, window.location.href);
          const scheme = String(u.protocol || '').toLowerCase();
          if (
            (scheme && scheme !== 'http:' && scheme !== 'https:') ||
            (!scheme && /^[a-z][a-z0-9+.-]*:/i.test(rawLow) && !rawLow.startsWith('http://') && !rawLow.startsWith('https://'))
          ) {
            markPopupBlocked();
            return null;
          }
          const h = (u.hostname || '').toLowerCase();
          if (isAdHost(h) || (isInternalHost(h) && !isInternalHost(window.location.hostname))) {
            markPopupBlocked();
            return null;
          }
          // Ad-shortener unwrap sessions: the cross-domain popup IS the destination (mega.nz, 1fichier...),
          // so only ad networks are blocked; the native unwrap handlers decide what happens next.
          if (_unwrapModeFlag) {
            return origOpen.call(window, url, target, features);
          }
          const p = (u.pathname || '').toLowerCase();
          const q = (u.search || '').toLowerCase();
          const allowAuth = matchesDomainList(h, AUTH_DOMAINS);
          const isAttachmentQuery = q.includes('content-disposition=attachment') || q.includes('response-content-disposition=attachment');
          const allowCdn = (
            matchesDomainList(h, CDN_DOMAINS) ||
            /\/(?:dl|d|download)\b/.test(p) ||
            ((DIRECT_BIN_EXT_RE.test(p) || isAttachmentQuery) && !allowAuth)
          );
          if (h && !allowAuth && !allowCdn && !sameFamily(h, window.location.hostname)) {
            markPopupBlocked();
            return null;
          }
        }
      } catch (_) {
        markPopupBlocked();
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
    const indices = [];
    const headLimit = Math.min(nodes.length, 300);
    for (let i = 0; i < headLimit; i++) indices.push(i);
    const tailStart = Math.max(headLimit, nodes.length - 150);
    for (let i = tailStart; i < nodes.length; i++) indices.push(i);
    for (let k = 0; k < indices.length; k++) {
      const el = nodes[indices[k]];
      if (!el || el.getAttribute('data-aether-overlay-neutralized') === '1') continue;
      if (isProtectedOverlay(el)) continue;
      let st;
      try { st = window.getComputedStyle(el); } catch (_) { continue; }
      if (!st || (st.position !== 'fixed' && st.position !== 'absolute') || st.pointerEvents === 'none') continue;
      if (st.display === 'none' || st.visibility === 'hidden') continue;
      const z = parseInt(st.zIndex, 10);
      if (!(z > 999)) continue;
      const op = parseFloat(st.opacity === '' || st.opacity === undefined ? '1' : st.opacity);
      const bg = String(st.backgroundColor || '').toLowerCase();
      const isTransparent = op < 0.05 || bg === 'transparent' || bg === 'rgba(0, 0, 0, 0)';
      if (!isTransparent) continue;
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
