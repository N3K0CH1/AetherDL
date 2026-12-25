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
  const _initNumber = Number;
  let _unwrapModeFlag = window.__aetherUnwrapMode === true;
  let _popupBlockedAt = _initNumber(window.__aetherPopupBlockedAt || 0) || 0;
  let _popupBlockedCount = _initNumber(window.__aetherPopupBlockedCount || 0) || 0;
  try {
    Object.defineProperty(window, '__aetherUnwrapMode', {
      __proto__: null,
      configurable: false,
      enumerable: false,
      get() { return _unwrapModeFlag; },
      set(v) { if (!v) _unwrapModeFlag = false; }
    });
  } catch (_) {}
  try {
    Object.defineProperty(window, '__aetherPopupBlockedAt', {
      __proto__: null,
      configurable: true,
      enumerable: false,
      get() { return _popupBlockedAt; },
      set(v) { _popupBlockedAt = _initNumber(v || 0) || 0; }
    });
    Object.defineProperty(window, '__aetherPopupBlockedCount', {
      __proto__: null,
      configurable: true,
      enumerable: false,
      get() { return _popupBlockedCount; },
      set(v) { _popupBlockedCount = _initNumber(v || 0) || 0; }
    });
  } catch (_) {}

  /* __AETHER_CAP_PRELUDE__ */

  const _nativeGetComputedStyle = typeof window.getComputedStyle === 'function'
    ? window.getComputedStyle
    : null;
  const _safeComputedStyle = (el) => {
    if (_nativeGetComputedStyle) return _safeCall(_nativeGetComputedStyle, window, [el]);
    return window.getComputedStyle ? window.getComputedStyle(el) : null;
  };
  const _nativeElGetBoundingClientRect = _captureDomMethod(_domElementCtor, 'getBoundingClientRect');
  const _safeGetBoundingClientRect = (el) => {
    if (_nativeElGetBoundingClientRect) return _safeCall(_nativeElGetBoundingClientRect, el, []);
    return el.getBoundingClientRect();
  };

  const _GUARD_SCHEME_PREFIX_RE = /^[a-z][a-z0-9+.-]*:/i;
  const _GUARD_DOWNLOAD_PATH_RE = /\/(?:dl|d|download)\b/;

  const resolveGuardBaseUrl = (node) => {
    const fallback = _safeLocationHref();
    const readBase = (target) => {
      if (!target) return '';
      try {
        return _safeTrim(_safeBaseURI(target));
      } catch (_) {
        return '';
      }
    };
    const cands = [readBase(node), readBase(document), fallback];
    for (let i = 0; i < cands.length; i++) {
      const c = cands[i];
      if (c && !_safeStartsWith(_safeLower(c), 'about:')) return c;
    }
    return fallback;
  };

  const hasHumanGate = () => {
    try {
      if (_safeDocQs(document, GATE_SEL)) {
        const gates = _safeDocQsa(document, GATE_SEL);
        for (let i = 0; i < gates.length; i++) {
          const g = gates[i];
          if (!g) continue;
          const checkNode = (_safeTagName(g) === 'INPUT' && _safeLower(_safeGetAttrRaw(g, 'type') || '') === 'hidden')
            ? (_safeParentElement(g) || g)
            : g;
          if (isNotDisplayHidden(checkNode)) return true;
        }
      }
      const imgs = _safeDocQsa(document, 'img');
      for (let i = 0; i < imgs.length; i++) {
        if (_safeIncludes(_safeLower(_safeGetAttrRaw(imgs[i], 'src') || ''), 'captcha') && isNotDisplayHidden(imgs[i])) return true;
      }
      const inps = _safeDocQsa(document, 'input');
      for (let i = 0; i < inps.length; i++) {
        const inp = inps[i];
        if (_safeIncludes(_safeLower(_safeGetAttrRaw(inp, 'name') || ''), 'captcha')) {
          const checkNode = _safeLower(_safeGetAttrRaw(inp, 'type') || '') === 'hidden'
            ? (_safeParentElement(inp) || inp)
            : inp;
          if (isNotDisplayHidden(checkNode)) return true;
        }
      }
      return false;
    } catch (_) {
      return true;
    }
  };

  const markPopupBlocked = () => {
    let now = 0;
    try {
      now = _nativeDateNow();
    } catch (_) {
      now = 0;
    }
    _popupBlockedAt = now;
    _popupBlockedCount += 1;
    try {
      const docEl = _safeDocElement(document);
      if (docEl) {
        _safeSetAttr(docEl, 'data-aether-popup-blocked-at', _safeStr(now));
      }
    } catch (_) {}
  };

  const origOpen = window.open;
  if (typeof origOpen === 'function') {
    const invokeOrigOpen = (argCount, safeUrl, target, features) => {
      const args = argCount === 0
        ? []
        : (argCount === 1 ? [safeUrl] : (argCount === 2 ? [safeUrl, target] : [safeUrl, target, features]));
      return _safeCall(origOpen, window, args);
    };
    window.open = function(url, target, features) {
      const argCount = arguments.length;
      let safeUrl;
      let safeTarget;
      let safeFeatures;
      try {
        const hasUrlArg = url !== undefined;
        const raw = hasUrlArg ? _safeTrim(url) : '';
        safeUrl = hasUrlArg ? raw : undefined;
        // Coerce target and features BEFORE resolving document.baseURI so hostile toString()/valueOf()
        // callbacks cannot mutate <base href> between URL validation and native window.open().
        safeTarget = argCount >= 2 && target !== undefined ? _safeStr(target) : target;
        safeFeatures = argCount >= 3 && features !== undefined ? (features === null ? '' : _safeStr(features)) : features;
        const rawLow = _safeLower(raw);
        const rawCleanLow = _safeLower(_stripUrlCtrlAndTrim(raw));
        if (_safeStartsWith(rawCleanLow, 'data:') || _safeStartsWith(rawCleanLow, 'blob:') || _safeStartsWith(rawCleanLow, 'javascript:')) {
          markPopupBlocked();
          return null;
        }
        if (raw && rawLow !== 'about:blank') {
          if (_unwrapModeFlag && _safeStartsWith(rawCleanLow, 'magnet:')) {
            return invokeOrigOpen(argCount, safeUrl, safeTarget, safeFeatures);
          }
          const u = resolveUrl(raw, resolveGuardBaseUrl(document));
          const scheme = _safeLower(u.protocol || '');
          if (
            (scheme && scheme !== 'http:' && scheme !== 'https:') ||
            (!scheme && _safeRegexTest(_GUARD_SCHEME_PREFIX_RE, rawCleanLow) && !_safeStartsWith(rawCleanLow, 'http://') && !_safeStartsWith(rawCleanLow, 'https://'))
          ) {
            markPopupBlocked();
            return null;
          }
          const h = _safeLower(u.hostname || '');
          const pageHost = _safeLocationHostname();
          if (isAdHost(h) || (isInternalHost(h) && !isInternalHost(pageHost))) {
            markPopupBlocked();
            return null;
          }
          // Ad-shortener unwrap sessions: the cross-domain popup IS the destination (mega.nz, 1fichier...),
          // so only ad networks are blocked; the native unwrap handlers decide what happens next.
          if (_unwrapModeFlag) {
            safeUrl = u.href || raw;
            return invokeOrigOpen(argCount, safeUrl, safeTarget, safeFeatures);
          }
          const p = _safeLower(u.pathname || '');
          const q = _safeLower(u.search || '');
          const allowAuth = matchesDomainList(h, AUTH_DOMAINS);
          const isAttachmentQuery = (
            _safeIncludes(q, 'content-disposition=attachment') ||
            _safeIncludes(q, 'response-content-disposition=attachment')
          );
          const allowCdn = (
            matchesDomainList(h, CDN_DOMAINS) ||
            _safeRegexTest(_GUARD_DOWNLOAD_PATH_RE, p) ||
            ((_safeRegexTest(DIRECT_BIN_EXT_RE, p) || isAttachmentQuery) && !allowAuth)
          );
          if (h && !allowAuth && !allowCdn && !sameFamily(h, pageHost)) {
            markPopupBlocked();
            return null;
          }
          safeUrl = u.href || raw;
        }
      } catch (_) {
        markPopupBlocked();
        return null;
      }
      return invokeOrigOpen(argCount, safeUrl, safeTarget, safeFeatures);
    };
  }

  const PROTECTED_RE = /turnstile|recaptcha|hcaptcha|funcaptcha|friendlycaptcha|frc-captcha|captcha|securimage|cf-challenge|challenge-running|challenge-stage|arkose|geetest|altcha|consent|onetrust|qc-cmp|didomi|osano/i;

  const isProtectedOverlay = (el) => {
    const visited = _nativeSet ? new _nativeSet() : null;
    let cur = el;
    let guard = 0;
    while (cur && _safeIsElement(cur)) {
      if (guard >= 256) return true;
      if (visited) {
        if (_safeSetHas(visited, cur)) return true;
        _safeSetAdd(visited, cur);
      }
      guard++;
      const tag = _safeTagName(cur);
      if (tag === 'FORM' || tag === 'IFRAME') return true;
      const idStr = _safeElId(cur);
      const clsStr = _safeElClass(cur);
      const meta = _safeStr(idStr) + ' ' + _safeStr(clsStr);
      if (_safeRegexTest(PROTECTED_RE, meta)) return true;
      cur = _safeComposedParent(cur);
    }
    try {
      const protectedDesc = _safeQsa(el, 'form, input, button, select, textarea, iframe, altcha-widget');
      if (protectedDesc && protectedDesc.length > 0) return true;
    } catch (_) {
      return true;
    }
    return false;
  };

  const hasVisibleChildren = (el) => {
    const txt = _safeTrim(_safeReadText(el));
    if (txt.length > 0) return true;
    const chs = _safeChildren(el);
    for (let i = 0; i < chs.length; i++) {
      const ch = chs[i];
      try {
        const st = _safeComputedStyle(ch);
        if (st && st.display !== 'none' && st.visibility !== 'hidden' && _nativeParseFloat(st.opacity || '1') >= 0.05) {
          const r = _safeGetBoundingClientRect(ch);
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
    const docEl = _safeDocElement(document);
    const vw = window.innerWidth || (docEl ? docEl.clientWidth : 0) || 0;
    const vh = window.innerHeight || (docEl ? docEl.clientHeight : 0) || 0;
    if (vw <= 0 || vh <= 0) return;
    let nodes;
    try {
      nodes = _safeDocQsa(document, 'a, div');
    } catch (_) {
      return;
    }
    const indices = [];
    const headLimit = _nativeMathMin(nodes.length, 300);
    for (let i = 0; i < headLimit; i++) _safeAppend(indices, i);
    const tailStart = _nativeMathMax(headLimit, nodes.length - 150);
    for (let i = tailStart; i < nodes.length; i++) _safeAppend(indices, i);
    const pageHost = _safeLocationHostname();
    for (let k = 0; k < indices.length; k++) {
      const el = nodes[indices[k]];
      if (!el || _safeGetAttrRaw(el, 'data-aether-overlay-neutralized') === '1') continue;
      if (isProtectedOverlay(el)) continue;
      let st;
      try { st = _safeComputedStyle(el); } catch (_) { continue; }
      if (!st || (st.position !== 'fixed' && st.position !== 'absolute') || st.pointerEvents === 'none') continue;
      if (st.display === 'none' || st.visibility === 'hidden') continue;
      const z = _nativeParseInt(st.zIndex, 10);
      if (!(z > 999)) continue;
      const op = _nativeParseFloat(st.opacity === '' || st.opacity === undefined ? '1' : st.opacity);
      const bg = _safeLower(st.backgroundColor || '');
      const isTransparent = op < 0.05 || bg === 'transparent' || bg === 'rgba(0, 0, 0, 0)';
      if (!isTransparent) continue;
      if (_safeTagName(el) === 'A') {
        const href = _safeTrim(_safeGetAttrRaw(el, 'href') || '');
        if (href && !_safeStartsWith(href, '#') && !_safeStartsWith(_safeLower(href), 'javascript:')) {
          try {
            const u = resolveUrl(href, resolveGuardBaseUrl(el));
            if (!isAdHost(u.hostname) && sameFamily(u.hostname, pageHost)) continue;
          } catch (_) {}
        }
      }
      let rect;
      try { rect = _safeGetBoundingClientRect(el); } catch (_) { continue; }
      if (rect.width < vw * 0.85 || rect.height < vh * 0.85) continue;
      if (hasVisibleChildren(el)) continue;
      try {
        el.style.setProperty('pointer-events', 'none', 'important');
        _safeSetAttr(el, 'data-aether-overlay-neutralized', '1');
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
