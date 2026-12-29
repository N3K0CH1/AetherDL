/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 N3K0CH1
 * Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.
 */

(() => {
  /* __AETHER_CAP_PRELUDE__ */
  const locHref = String((window.location && window.location.href) || '');
  const locHost = String((window.location && window.location.hostname) || '').toLowerCase();

  // Discover Light DOM + open Shadow DOM roots + accessible same-origin iframe documents ONCE.
  const _hpRoots = [{ root: document, doc: document }];
  try {
    const _rootSeen = typeof Set === 'function' ? new Set([document]) : null;
    for (let rIdx = 0; rIdx < _hpRoots.length && _hpRoots.length < 32; rIdx++) {
      const entry = _hpRoots[rIdx];
      const all = _safeQsa(entry.root, '*');
      for (let i = 0; i < all.length && _hpRoots.length < 32; i++) {
        const node = all[i];
        if (!node) continue;
        const sr = _safeShadowRoot(node);
        if (sr && (!_rootSeen || !_rootSeen.has(sr))) {
          if (_rootSeen) _rootSeen.add(sr);
          _hpRoots.push({ root: sr, doc: entry.doc });
        }
        if (_safeTagName(node) === 'IFRAME' && isNotDisplayHidden(node)) {
          try {
            const cdoc = node.contentDocument || (node.contentWindow && node.contentWindow.document);
            if (cdoc && (!_rootSeen || !_rootSeen.has(cdoc))) {
              if (_rootSeen) _rootSeen.add(cdoc);
              _hpRoots.push({ root: cdoc, doc: cdoc });
            }
          } catch (_) {}
        }
      }
    }
  } catch (_) {}

  // Embedded widgets the user already solved (filled response token) are skipped; any unsolved visible
  // widget, interstitial or image/text captcha reveals the window with ZERO clicks.
  let sawVerifiedGate = false;
  const _hpDeepQuery = (sel, maxCount = 60) => {
    const out = [];
    const seen = typeof Set === 'function' ? new Set() : null;
    for (let rIdx = 0; rIdx < _hpRoots.length && out.length < maxCount; rIdx++) {
      const root = _hpRoots[rIdx].root;
      try {
        const hits = _safeQsa(root, sel);
        for (let i = 0; i < hits.length && out.length < maxCount; i++) {
          const n = hits[i];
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

  const _HP_SKIP_TEXT_TAGS = { SCRIPT: 1, STYLE: 1, NOSCRIPT: 1, TEMPLATE: 1 };
  const _hpCollectRootText = (root, maxChars) => {
    const out = [];
    let len = 0;
    const walk = (node, depth) => {
      if (!node || len >= maxChars || depth > 40) return;
      if (_safeNodeType(node) === 3) {
        const v = _safeNodeValue(node);
        if (_safeTrim(v)) {
          out.push(v);
          len += v.length;
        }
        return;
      }
      const isEl = _safeIsElement(node);
      const tag = isEl ? _safeTagName(node) : '';
      if (tag && _HP_SKIP_TEXT_TAGS[tag]) return;
      if (isEl && !isNotDisplayHidden(node)) return;
      const ch = _safeChildNodes(node);
      if (!ch.length && isEl) {
        const tv = _safeTextContent(node);
        if (_safeTrim(tv)) {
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

  const _hpGetAllVisibleBodyText = (maxChars = 8000) => {
    let acc = getVisibleBodyText(maxChars);
    for (let rIdx = 1; rIdx < _hpRoots.length && acc.length < maxChars; rIdx++) {
      const entry = _hpRoots[rIdx];
      try {
        let subTxt = '';
        if (entry.root === entry.doc && entry.doc && entry.doc !== document) {
          const rawTitle = _safeDocTitle(entry.doc);
          const titlePart = rawTitle ? rawTitle + ' ' : '';
          const b = _safeDocBody(entry.doc);
          const bInner = b ? _safeTrim(_safeInnerText(b)) : '';
          const bodyPart = b
            ? (bInner || _hpCollectRootText(b, maxChars - acc.length))
            : '';
          subTxt = (titlePart + bodyPart).trim();
        } else if (entry.root && entry.root !== entry.doc) {
          const host = _safeShadowHost(entry.root);
          if (!host || isNotDisplayHidden(host)) {
            subTxt = _hpCollectRootText(entry.root, maxChars - acc.length);
          }
        }
        if (subTxt) acc += '\n' + subTxt.slice(0, Math.max(0, maxChars - acc.length));
      } catch (_) {}
    }
    return acc.slice(0, maxChars);
  };

  const getOwnerForm = (el) => {
    if (!el) return null;
    try {
      const tag = _safeTagName(el);
      if (tag === 'BUTTON' || tag === 'INPUT' || tag === 'SELECT' || tag === 'TEXTAREA' || tag === 'FIELDSET' || tag === 'OBJECT') {
        if (el.form && _safeTagName(el.form) === 'FORM') return el.form;
        const rawFormId = _safeGetAttrRaw(el, 'form');
        const formId = rawFormId === null ? '' : rawFormId.trim();
        if (formId) {
          const root = _safeGetRootNode(el) || _safeOwnerDoc(el) || document;
          const byRoot = _safeGetById(root, formId);
          if (byRoot && _safeTagName(byRoot) === 'FORM') return byRoot;
          const oDoc = _safeOwnerDoc(el) || document;
          if (oDoc && oDoc !== root) {
            const byDoc = _safeGetById(oDoc, formId);
            if (byDoc && _safeTagName(byDoc) === 'FORM') return byDoc;
          }
          if (document && document !== oDoc && document !== root) {
            const byTop = _safeGetById(document, formId);
            if (byTop && _safeTagName(byTop) === 'FORM') return byTop;
          }
        }
      }
      return _safeClosest(el, 'form');
    } catch (_) {
      return null;
    }
  };

  const gateNodes = _hpDeepQuery(GATE_BASE_SELECTORS.join(','), 120);
  for (let i = 0; i < gateNodes.length; i++) {
    if (!isNotDisplayHidden(gateNodes[i])) continue;
    if (isGateWidgetVerified(gateNodes[i], _hpDeepQuery)) {
      sawVerifiedGate = true;
      continue;
    }
    return JSON.stringify({ state: 'human_gate', reason: 'human_verification' });
  }
  try {
    const turnstileEls = _hpDeepQuery('input[name="cf-turnstile-response"], [id^="cf-chl-widget-"]', 60);
    for (let i = 0; i < turnstileEls.length; i++) {
      const tel = turnstileEls[i];
      const checkNode = (_safeTagName(tel) === 'INPUT' && _safeLower(_safeGetAttrRaw(tel, 'type') || tel.type || '') === 'hidden')
        ? (_safeParentElement(tel) || tel)
        : tel;
      if (!isNotDisplayHidden(checkNode)) continue;
      if (isGateWidgetVerified(tel, _hpDeepQuery)) {
        sawVerifiedGate = true;
        continue;
      }
      return JSON.stringify({ state: 'human_gate', reason: 'human_verification' });
    }
  } catch (_) {}
  try {
    const attrGates = _hpDeepQuery('img[src*="captcha" i], input[name*="captcha" i]', 60);
    for (let i = 0; i < attrGates.length; i++) {
      const ag = attrGates[i];
      if (GATE_WIDGET_FIELD_NAME_RE.test(String(_safeGetAttrRaw(ag, 'name') || ''))) continue;
      if (isNotDisplayHidden(ag)) {
        return JSON.stringify({ state: 'human_gate', reason: 'human_verification' });
      }
    }
  } catch (_) {}
  const imgs = _hpDeepQuery('img', 200);
  for (let i = 0; i < imgs.length; i++) {
    const im = imgs[i];
    if (!isNotDisplayHidden(im)) continue;
    const meta = (
      (_safeGetAttrRaw(im, 'src') || '') + ' ' +
      (_safeGetAttrRaw(im, 'id') || '') + ' ' +
      (_safeGetAttrRaw(im, 'class') || '') + ' ' +
      (_safeGetAttrRaw(im, 'alt') || '')
    ).toLowerCase();
    if (meta.includes('captcha') || meta.includes('securimage')) {
      return JSON.stringify({ state: 'human_gate', reason: 'human_verification' });
    }
  }
  const inputs = _hpDeepQuery('input', 200);
  for (let i = 0; i < inputs.length; i++) {
    const inp = inputs[i];
    if (!isNotDisplayHidden(inp)) continue;
    const tp = (_safeGetAttrRaw(inp, 'type') || inp.type || '').toLowerCase();
    if (tp === 'password') {
      const pForm = getOwnerForm(inp);
      const fMeta = pForm ? ((_safeGetAttrRaw(pForm, 'action') || '') + ' ' + _safeElId(pForm) + ' ' + _safeElClass(pForm)) : '';
      const inpMeta = (
        (_safeGetAttrRaw(inp, 'name') || '') + ' ' +
        _safeElId(inp) + ' ' +
        (_safeGetAttrRaw(inp, 'placeholder') || '')
      ).toLowerCase();
      let inChromeNav = false;
      try {
        inChromeNav = !!(_safeClosest(inp, 'header, nav, footer, aside, .navbar, .topbar, .sidebar, .site-header, .site-footer, .login-modal, .auth-modal, [class*="login" i], [id*="login" i], [class*="signin" i], [class*="sign-in" i]'));
      } catch (_) { inChromeNav = false; }
      let isLoginForm = false;
      try {
        isLoginForm = !!(pForm && (
          /(?:^|[^a-z])(?:login|log-in|signin|sign-in|auth)(?:$|[^a-z])/i.test(fMeta) ||
          _safeQsa(pForm, 'input[name="login"], input[name="username"], input[name="user"], input[name="email"], input[type="email"], input[name="op"][value="login"]').length > 0
        ));
      } catch (_) { isLoginForm = false; }
      const isDownloadPw = /(?:^|[^a-z])(?:download|file|link|archive|unlock|extract|decryption|dl[_-]?pass)(?:$|[^a-z])/i.test(inpMeta);
      if ((!inChromeNav && !isLoginForm) || (isDownloadPw && !isLoginForm)) {
        return JSON.stringify({ state: 'human_gate', reason: 'human_verification' });
      }
      continue;
    }
    const nm = (_safeGetAttrRaw(inp, 'name') || '').toLowerCase();
    if (tp === 'hidden' && GATE_WIDGET_FIELD_NAME_RE.test(nm)) continue;
    const meta = (
      nm + ' ' +
      _safeElId(inp) + ' ' +
      _safeElClass(inp) + ' ' +
      (_safeGetAttrRaw(inp, 'placeholder') || '')
    ).toLowerCase();
    if (meta.includes('captcha') || (tp !== 'hidden' && nm === 'code')) {
      return JSON.stringify({ state: 'human_gate', reason: 'human_verification' });
    }
  }
  const txt = (_safeDocTitle(document) + '\n' + _hpGetAllVisibleBodyText(8000)).toLowerCase();
  const widgetPromptPhrases = new Set(['verify you are human', 'are you a human', 'complete the captcha', 'security check', 'solve the captcha']);
  const gatePhrases = [
    'verify you are human',
    'are you a human',
    'checking your browser',
    'just a moment',
    'complete the captcha',
    'security check',
    'solve the captcha',
    'enter the captcha',
    'too many users have viewed',
    'download quota exceeded',
    'sign in with google',
    'you need access'
  ];
  for (const phrase of gatePhrases) {
    if (sawVerifiedGate && widgetPromptPhrases.has(phrase)) continue;
    if (txt.includes(phrase)) {
      return JSON.stringify({ state: 'human_gate', reason: 'human_verification' });
    }
  }
  if (window.__aetherAutoClicked) {
    return JSON.stringify({ state: 'already_clicked', reason: 'waiting_for_download' });
  }
  const resolveBaseUrl = (el, doc) => {
    const d = doc || _safeOwnerDoc(el) || document;
    const cands = [];
    try { const b = _safeBaseURI(el); if (b) cands.push(b); } catch (_) {}
    try { const b = _safeBaseURI(d); if (b) cands.push(b); } catch (_) {}
    try { if (d && typeof d.URL === 'string' && d.URL) cands.push(d.URL); } catch (_) {}
    cands.push(locHref);
    for (let i = 0; i < cands.length; i++) {
      const c = String(cands[i] || '').trim();
      if (c && !c.toLowerCase().startsWith('about:')) return c;
    }
    return locHref;
  };
  const URL_TARGET_ATTRS = [
    'href',
    'xlink:href',
    'hx-get',
    'hx-post',
    'hx-put',
    'hx-patch',
    'hx-delete',
    'formaction',
    'data-href',
    'data-url',
    'data-download-url',
    'data-file-url',
    'data-link'
  ];
  const INLINE_CLICK_EVENT_ATTRS = [
    'onclick',
    'onauxclick',
    'onmousedown',
    'onmouseup',
    'onpointerdown',
    'onpointerup',
    'onchange',
    'oninput',
    'onfocus',
    'onfocusin',
    'onmouseover',
    'onmouseenter',
    'onpointerover',
    'onpointerenter',
    'onmousemove',
    'onpointermove',
    'oninvalid',
    'ontoggle',
    'onbeforetoggle',
    'oncommand',
    'onclose',
    'onsubmit',
    'onformdata',
    'onreset'
  ];
  const DISALLOWED_PATH_RE = /^\/(?:report|report_file|abuse|dmca|login|signin|sign-in|register|signup|sign-up|premium|pricing|plans|upgrade|upload|faq|help|terms|privacy|tos|contact|about|account|user|users|profile|donate|affiliate|reseller|voucher|earn|money|dmca-policy)(?:\/|$|\?)|^\/download\/(?:wait|captcha|index|limit|error|premium|fast)(?:\/|$|\?)/i;
  const HIDDEN_BANNED_TOKEN_RE = /(?:^|[^a-z0-9])(?:premium|fast|high[-_ ]?speed|turbo|vip|pro|upgrade|register|sign[-_ ]?up|sign[-_ ]?in|login|log[-_ ]?in|vpn|pricing|plans|voucher|reseller|purchase|subscribe|dmca|abuse|affiliate|sponsor|extension|idm)(?:$|[^a-z0-9])|(?:fast|turbo|vip|pro|vpn)[-_ ]?(?:download|dl|speed|access|member|account|plan|btn|link)/i;
  const INLINE_JS_OBFUSCATION_RE = /(?:(?:^|[^\w$])(?:eval|Function|atob|fromCharCode|fromCodePoint)\s*(?:\)|\??\.\s*(?:call|apply|bind))?\s*(?:\?\.\s*)?\(|\[\s*['"`](?:eval|Function|atob|fromCharCode|fromCodePoint)['"`]\s*\])/i;
  const INLINE_JS_NAV_HINT_RE = /\b(?:location|href|open|assign|replace|fetch|url|redirect|goto|navigate|submit|action)\b/i;

  const getComposedParent = _safeComposedParent;
  const _nativeFormElementsGet = (() => {
    try {
      return (typeof HTMLFormElement === 'function' && HTMLFormElement.prototype)
        ? (_nativeGetOwnPropertyDescriptor(HTMLFormElement.prototype, 'elements')?.get || null)
        : null;
    } catch (_) {
      return null;
    }
  })();
  const _hpGetAttrRaw = _safeGetAttrRaw;
  const _hpQsaSafe = _safeQsa;
  const _hpGetAttr = (node, name) => {
    const raw = _hpGetAttrRaw(node, name);
    return raw === null ? '' : raw.trim();
  };
  const _hpHasAttr = _safeHasAttr;
  const hasPopoverOrCommandAttr = (node) => (
    _hpHasAttr(node, 'popovertarget') || _hpHasAttr(node, 'commandfor')
  );
  const hasAnyUrlTargetAttr = (node) => {
    if (!_safeIsElement(node)) return false;
    if (_hpHasAttr(node, 'ping')) return true;
    for (let i = 0; i < URL_TARGET_ATTRS.length; i++) {
      const attr = URL_TARGET_ATTRS[i];
      const raw = _hpGetAttrRaw(node, attr);
      if (raw === null) continue;
      if (raw.trim() || attr === 'href' || attr === 'xlink:href' || (attr === 'formaction' && raw.length > 0)) {
        return true;
      }
    }
    return false;
  };
  const hasAnyInlineClickAttr = (node) => {
    if (!node) return false;
    for (let i = 0; i < INLINE_CLICK_EVENT_ATTRS.length; i++) {
      if (_hpHasAttr(node, INLINE_CLICK_EVENT_ATTRS[i])) return true;
    }
    return false;
  };
  const getLabelControl = (labelEl) => {
    if (!labelEl) return null;
    try {
      if (labelEl.control) return labelEl.control;
    } catch (_) {}
    const forId = _hpGetAttr(labelEl, 'for');
    if (forId) {
      try {
        const root = _safeGetRootNode(labelEl);
        if (root) {
          const byRoot = _safeGetById(root, forId);
          if (byRoot) return byRoot;
        }
      } catch (_) {}
      try {
        const oDoc = _safeOwnerDoc(labelEl) || document;
        if (oDoc) {
          const byDoc = _safeGetById(oDoc, forId);
          if (byDoc) return byDoc;
        }
      } catch (_) {}
      try {
        if (document) {
          const byTop = _safeGetById(document, forId);
          if (byTop) return byTop;
        }
      } catch (_) {}
    }
    try {
      const inner = _hpQsaSafe(labelEl, 'input, button, select, textarea');
      if (inner && inner.length > 0) return inner[0];
    } catch (_) {}
    return null;
  };
  const isVisible = (el) => {
    if (!isNotDisplayHidden(el)) return false;
    const visited = _nativeSet ? new _nativeSet() : null;
    let cur = el;
    let guard = 0;
    while (cur && _safeIsElement(cur)) {
      if (guard >= 256) return false;
      if (visited) {
        if (_safeSetHas(visited, cur)) return false;
        _safeSetAdd(visited, cur);
      }
      guard++;
      try {
        const oDoc = _safeOwnerDoc(cur);
        const view = _safeDefaultView(oDoc) || window;
        const style = view && view.getComputedStyle ? view.getComputedStyle(cur) : null;
        if (style && Number(style.opacity === '' || style.opacity === undefined ? '1' : style.opacity) === 0) return false;
      } catch (_) {}
      cur = getComposedParent(cur);
    }
    return true;
  };
  const isSafeTargetUrl = (raw, baseUrl, allowNonNav = false) => {
    const val = String(raw || '').trim();
    if (allowNonNav && val.toLowerCase().startsWith('javascript:')) {
      return true;
    }
    try {
      const u = resolveUrl(val, baseUrl || resolveBaseUrl(null, document));
      if (allowNonNav && val.startsWith('#')) {
        if (locHref) {
          const locU = resolveUrl(locHref, locHref);
          const uNoHash = _stripUrlHash(u.href);
          const locNoHash = _stripUrlHash(locU.href);
          if (uNoHash && uNoHash === locNoHash) return true;
        }
      }
      const scheme = String(u.protocol || '').toLowerCase();
      if (scheme !== 'http:' && scheme !== 'https:') return false;
      const targetHost = (u.hostname || '').toLowerCase();
      if (!targetHost || !locHost) return false;
      if (isAdHost(targetHost)) return false;
      if (isInternalHost(targetHost) && !isInternalHost(locHost)) return false;
      const pLow = String(u.pathname || '/').toLowerCase();
      if (DISALLOWED_PATH_RE.test(pLow)) return false;
      return sameFamily(targetHost, locHost) || matchesDomainList(targetHost, CDN_DOMAINS);
    } catch (_) {
      return false;
    }
  };
  const formatUrlForInspect = (rawUrl, baseUrl) => {
    const clean = String(rawUrl || '').trim();
    if (!clean) return '';
    if (clean.startsWith('#') || clean.toLowerCase().startsWith('javascript:')) {
      return clean;
    }
    try {
      const u = resolveUrl(clean, baseUrl || resolveBaseUrl(null, document));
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
      return hostPrefix + pathForInspect + (u.search || '') + (u.hash || '');
    } catch (_) {
      return clean;
    }
  };
  const inspectInlineJsHandler = (rawCode, baseUrl, inspectedUrlsOut) => {
    const code = String(rawCode || '').trim();
    if (!code) return true;
    if (INLINE_JS_OBFUSCATION_RE.test(code)) return false;

    const extractedUrls = [];
    const absRe = /(?:https?|ftp|file|data|blob|vbscript):[^\s'"`<>)]+/gi;
    let m;
    while ((m = absRe.exec(code)) !== null) {
      extractedUrls.push(m[0]);
    }
    const quotedJsRe = /['"`]\s*(javascript:[^'"`]*)['"`]/gi;
    while ((m = quotedJsRe.exec(code)) !== null) {
      extractedUrls.push(m[1]);
    }
    const protoRelRe = /['"`](\/\/[^'"`\s<>]+)['"`]/g;
    while ((m = protoRelRe.exec(code)) !== null) {
      extractedUrls.push(m[1]);
    }
    if (INLINE_JS_NAV_HINT_RE.test(code)) {
      const relPathRe = /['"`](\/(?!\/)[^'"`\s<>]*)['"`]/g;
      while ((m = relPathRe.exec(code)) !== null) {
        extractedUrls.push(m[1]);
      }
    }
    for (let i = 0; i < extractedUrls.length; i++) {
      const uStr = extractedUrls[i];
      if (!isSafeTargetUrl(uStr, baseUrl, false)) return false;
      if (inspectedUrlsOut) inspectedUrlsOut.push(formatUrlForInspect(uStr, baseUrl));
    }

    const openObfuscatedRe = /(?:(?:^|[^\w$])open\s*\??\.\s*(?:call|apply|bind)\s*(?:\?\.\s*)?\(|(?:^|[^\w$.])open\s*\?\.\s*\(|\(\s*(?:[^()]*,\s*)?(?:[\w$.?\s]+\??\.\s*)?open\s*\)\s*(?:\?\.\s*)?\(|\??\.\s*open\s*\??\.\s*(?:call|apply|bind)\s*(?:\?\.\s*)?\(|\??\.\s*open\s*\?\.\s*\(|(?:^|[^\w$])(?:frames|defaultView)\s*\??\.\s*open\s*(?:\?\.\s*)?\(|\)\s*\[\s*['"`]open['"`]\s*\]|(?:^|[^\w$])(?!(?:window|self|top|parent|globalThis)\s*\[\s*['"`]open['"`]\s*\]\s*\()[\w$.?]+\s*\[\s*['"`]open['"`]\s*\]\s*(?:\??\.\s*(?:call|apply|bind)\s*)?(?:\?\.\s*)?\(|(?:^|[^\w$])(?:window|self|top|parent|globalThis)\s*\[\s*['"`]open['"`]\s*\]\s*(?:\??\.\s*(?:call|apply|bind)\s*)?\?\.\s*\(|(?:^|[^\w$])(?:window|self|top|parent|globalThis)\s*\[\s*['"`]open['"`]\s*\]\s*\??\.\s*(?:call|apply|bind)\s*\()/i;
    if (openObfuscatedRe.test(code)) return false;

    const openCallRe = /(?:^|[^\w$.])open\s*(?:\?\.\s*)?\(|\??\.\s*open\s*(?:\?\.\s*)?\(|(?:window|self|top|parent|globalThis)\s*\[\s*['"`]open['"`]\s*\]\s*(?:\?\.\s*)?\(/gi;
    let om;
    while ((om = openCallRe.exec(code)) !== null) {
      const afterParen = code.slice(om.index + om[0].length);
      const argMatch = afterParen.match(/^\s*(['"`])([^'"`\\${]+)\1\s*(?:,|\))/);
      if (!argMatch || !argMatch[2] || !isSafeTargetUrl(argMatch[2].trim(), baseUrl, false)) {
        return false;
      }
    }

    const codeNoFilename = code.replace(/\b[\w.-]+\.(?:zip|rar|7z|tar|gz|xz|zst|iso|exe|msi|dmg|deb|rpm|apk|mp4|mkv|webm|mp3|flac|pdf|epub|bin)\b/gi, ' ');
    const codeHay = codeNoFilename.replace(/([a-z])([A-Z])/g, '$1 $2').toLowerCase();
    if (HIDDEN_BANNED_TOKEN_RE.test(codeHay)) return false;
    return true;
  };
  const isPingAttrSafe = (node, baseUrl, inspectedOut) => {
    const rawPing = _hpGetAttrRaw(node, 'ping');
    if (rawPing === null) return true;
    const tokens = _safeSplitAsciiWs(rawPing);
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (!isSafeTargetUrl(tok, baseUrl, false)) return false;
      if (inspectedOut) inspectedOut.push(formatUrlForInspect(tok, baseUrl));
    }
    return true;
  };
  const checkHiddenFormControlsOnInvalid = (formEl, inspectedOut) => {
    try {
      const seen = typeof Set === 'function' ? new Set() : null;
      const inspectCtrl = (ctrl) => {
        if (!ctrl || ctrl === formEl) return true;
        if (seen) {
          if (seen.has(ctrl)) return true;
          seen.add(ctrl);
        }
        const inv = _hpGetAttr(ctrl, 'oninvalid');
        if (inv && !inspectInlineJsHandler(inv, resolveBaseUrl(ctrl), inspectedOut)) {
          return false;
        }
        return true;
      };

      const elems = _nativeFormElementsGet
        ? _safeCall(_nativeFormElementsGet, formEl, [])
        : formEl.elements;
      if (elems && typeof elems.length === 'number') {
        for (let i = 0; i < elems.length; i++) {
          if (!inspectCtrl(elems[i])) return false;
        }
      }

      const desc = _hpQsaSafe(formEl, '[oninvalid]');
      for (let i = 0; i < desc.length; i++) {
        if (!inspectCtrl(desc[i])) return false;
      }

      const formId = _safeElId(formEl);
      if (formId) {
        const formIdTrim = formId.trim();
        const rawRoot = _safeGetRootNode(formEl);
        const rawRootNt = rawRoot ? _safeNodeType(rawRoot) : 0;
        const oDoc = _safeOwnerDoc(formEl);
        const oDocNt = oDoc ? _safeNodeType(oDoc) : 0;
        const searchRoot = (rawRoot && rawRoot !== formEl && (rawRootNt === 9 || rawRootNt === 11 || typeof rawRoot.querySelectorAll === 'function'))
          ? rawRoot
          : ((oDoc && (oDocNt === 9 || typeof oDoc.querySelectorAll === 'function'))
              ? oDoc
              : document);
        if (searchRoot) {
          const ext = _hpQsaSafe(searchRoot, '[form][oninvalid]');
          for (let i = 0; i < ext.length; i++) {
            const ctrl = ext[i];
            const ctrlForm = _hpGetAttrRaw(ctrl, 'form');
            if (ctrlForm !== null && (ctrlForm === formId || (formIdTrim && ctrlForm.trim() === formIdTrim))) {
              if (!inspectCtrl(ctrl)) return false;
            }
          }
        }
      }
      return true;
    } catch (_) {
      return false;
    }
  };
  const checkDetailsNameGroupSafe = (detailsEl, inspectedOut = null) => {
    try {
      const groupName = _hpGetAttrRaw(detailsEl, 'name');
      if (groupName === null || groupName === '') return true;
      const rawRoot = _safeGetRootNode(detailsEl);
      const rawRootNt = rawRoot ? _safeNodeType(rawRoot) : 0;
      const oDoc = _safeOwnerDoc(detailsEl);
      const oDocNt = oDoc ? _safeNodeType(oDoc) : 0;
      const searchRoot = (rawRoot && rawRoot !== detailsEl && (rawRootNt === 9 || rawRootNt === 11 || typeof rawRoot.querySelectorAll === 'function'))
        ? rawRoot
        : ((oDoc && (oDocNt === 9 || typeof oDoc.querySelectorAll === 'function'))
            ? oDoc
            : document);
      if (!searchRoot) return false;
      const peers = _hpQsaSafe(searchRoot, 'details[name]');
      for (let i = 0; i < peers.length; i++) {
        const peer = peers[i];
        if (!peer) continue;
        const peerName = _hpGetAttrRaw(peer, 'name');
        if (peerName !== groupName) continue;
        const peerBaseUrl = resolveBaseUrl(peer);
        const onToggle = _hpGetAttr(peer, 'ontoggle');
        if (onToggle && !inspectInlineJsHandler(onToggle, peerBaseUrl, inspectedOut)) {
          return false;
        }
        const onBeforeToggle = _hpGetAttr(peer, 'onbeforetoggle');
        if (onBeforeToggle && !inspectInlineJsHandler(onBeforeToggle, peerBaseUrl, inspectedOut)) {
          return false;
        }
      }
      return true;
    } catch (_) {
      return false;
    }
  };
  const checkHiddenFormAncestorDialogsSafe = (formEl, inspectedOut) => {
    try {
      const visited = _nativeSet ? new _nativeSet() : null;
      if (visited) _safeSetAdd(visited, formEl);
      const formBubbleAttrs = ['onsubmit', 'onformdata', 'onreset'];
      const dialogAttrs = ['onclose', 'ontoggle', 'onbeforetoggle', 'oncommand'];
      let anc = getComposedParent(formEl);
      for (let guard = 0; anc && guard < 256; guard++) {
        if (visited) {
          if (_safeSetHas(visited, anc)) return false;
          _safeSetAdd(visited, anc);
        }
        const ancBaseUrl = resolveBaseUrl(anc);
        for (let i = 0; i < formBubbleAttrs.length; i++) {
          const handler = _hpGetAttr(anc, formBubbleAttrs[i]);
          if (handler && !inspectInlineJsHandler(handler, ancBaseUrl, inspectedOut)) {
            return false;
          }
        }
        if (_safeTagName(anc) === 'DIALOG') {
          for (let i = 0; i < dialogAttrs.length; i++) {
            const handler = _hpGetAttr(anc, dialogAttrs[i]);
            if (handler && !inspectInlineJsHandler(handler, ancBaseUrl, inspectedOut)) {
              return false;
            }
          }
        }
        anc = getComposedParent(anc);
      }
      if (anc) return false;
      return true;
    } catch (_) {
      return false;
    }
  };
  const isSafeHiddenForm = (formEl) => {
    if (!formEl) return true;
    const formBaseUrl = resolveBaseUrl(formEl);
    const inspected = [];
    const rawAction = _hpGetAttrRaw(formEl, 'action');
    if (rawAction !== null && rawAction.length > 0) {
      const action = rawAction.trim();
      if (!isSafeTargetUrl(action, formBaseUrl, false)) return false;
      if (action) inspected.push(formatUrlForInspect(action, formBaseUrl));
    }
    if (!isPingAttrSafe(formEl, formBaseUrl, inspected)) return false;
    for (let i = 0; i < URL_TARGET_ATTRS.length; i++) {
      const attr = URL_TARGET_ATTRS[i];
      const rawAttr = _hpGetAttrRaw(formEl, attr);
      if (rawAttr === null) continue;
      const val = rawAttr.trim();
      const isPresentNav = (attr === 'href' || attr === 'xlink:href');
      const isWhitespaceFormAction = (attr === 'formaction' && rawAttr.length > 0);
      if (!val && !isPresentNav && !isWhitespaceFormAction) continue;
      if (!isSafeTargetUrl(val, formBaseUrl, false)) return false;
      if (val) inspected.push(formatUrlForInspect(val, formBaseUrl));
    }
    for (let i = 0; i < INLINE_CLICK_EVENT_ATTRS.length; i++) {
      const handler = _hpGetAttr(formEl, INLINE_CLICK_EVENT_ATTRS[i]);
      if (handler && !inspectInlineJsHandler(handler, formBaseUrl, inspected)) return false;
    }
    if (!checkHiddenFormControlsOnInvalid(formEl, inspected)) return false;
    if (!checkHiddenFormAncestorDialogsSafe(formEl, inspected)) return false;
    const fId = _safeElId(formEl);
    const fCls = _safeElClass(formEl);
    const fName = _hpGetAttr(formEl, 'name');
    const fHay = (fId + ' ' + fCls + ' ' + fName + ' ' + inspected.join(' '))
      .replace(/([a-z])([A-Z])/g, '$1 $2')
      .toLowerCase();
    if (HIDDEN_BANNED_TOKEN_RE.test(fHay)) return false;
    return true;
  };
  const isSafeHiddenNode = (node, { checkLabel = true } = {}) => {
    if (!node) return false;
    const tag = _safeTagName(node);
    if ((tag === 'BUTTON' || tag === 'INPUT') && _hpGetAttr(node, 'type').toLowerCase() === 'reset') {
      return false;
    }
    if (hasPopoverOrCommandAttr(node)) return false;
    const elBaseUrl = resolveBaseUrl(node);
    const inspectedUrls = [];
    if (!isPingAttrSafe(node, elBaseUrl, inspectedUrls)) return false;
    const pingDesc = _hpQsaSafe(node, '[ping]');
    for (let i = 0; i < pingDesc.length; i++) {
      if (!isPingAttrSafe(pingDesc[i], resolveBaseUrl(pingDesc[i]), inspectedUrls)) return false;
    }
    for (let i = 0; i < URL_TARGET_ATTRS.length; i++) {
      const attr = URL_TARGET_ATTRS[i];
      const rawAttr = _hpGetAttrRaw(node, attr);
      if (rawAttr === null) continue;
      const val = rawAttr.trim();
      const isPresentNav = (attr === 'href' || attr === 'xlink:href');
      const isWhitespaceFormAction = (attr === 'formaction' && rawAttr.length > 0);
      if (!val && !isPresentNav && !isWhitespaceFormAction) continue;
      const allowNonNav = (attr === 'href' && tag === 'A' && val.length > 0);
      if (!isSafeTargetUrl(val, elBaseUrl, allowNonNav)) return false;
      if (allowNonNav && /^javascript:/i.test(val)) {
        const parsedJs = _parseJavascriptUrlBodies(val);
        if (!parsedJs || !parsedJs.ok) return false;
        for (let j = 0; j < parsedJs.bodies.length; j++) {
          if (!inspectInlineJsHandler(parsedJs.bodies[j], elBaseUrl, inspectedUrls)) return false;
        }
      }
      if (val) inspectedUrls.push(formatUrlForInspect(val, elBaseUrl));
    }
    for (let i = 0; i < INLINE_CLICK_EVENT_ATTRS.length; i++) {
      const handler = _hpGetAttr(node, INLINE_CLICK_EVENT_ATTRS[i]);
      if (handler && !inspectInlineJsHandler(handler, elBaseUrl, inspectedUrls)) return false;
    }
    if (tag === 'DETAILS' && !checkDetailsNameGroupSafe(node, inspectedUrls)) return false;
    const form = getOwnerForm(node);
    if (form && !isSafeHiddenForm(form)) return false;
    const rawNodeText = checkLabel
      ? (tag === 'INPUT'
          ? String(node.value || _hpGetAttrRaw(node, 'value') || '')
          : (_safeReadText(node) || _hpGetAttrRaw(node, 'value') || ''))
      : '';
    const labelNoFilename = rawNodeText
      ? rawNodeText.replace(/\b[\w.-]+\.(?:zip|rar|7z|tar|gz|xz|zst|iso|exe|msi|dmg|deb|rpm|apk|mp4|mkv|webm|mp3|flac|pdf|epub|bin)\b/gi, ' ')
      : '';
    const cls = _safeElClass(node);
    const id = _safeElId(node);
    const nameAttr = _hpGetAttr(node, 'name');
    const hay = (labelNoFilename + ' ' + cls + ' ' + id + ' ' + nameAttr + ' ' + inspectedUrls.join(' '))
      .replace(/([a-z])([A-Z])/g, '$1 $2')
      .toLowerCase();
    if (HIDDEN_BANNED_TOKEN_RE.test(hay)) return false;
    return true;
  };
  const hasUnsafeHiddenAncestor = (el) => {
    if (!el) return false;
    const visited = _nativeSet ? new _nativeSet() : null;
    if (visited) _safeSetAdd(visited, el);
    let anc = getComposedParent(el);
    for (let guard = 0; anc && guard < 256; guard++) {
      if (visited) {
        if (_safeSetHas(visited, anc)) return true;
        _safeSetAdd(visited, anc);
      }
      const tag = _safeTagName(anc);
      if (tag === 'FORM') {
        if (!isSafeHiddenForm(anc)) return true;
        const role = _hpGetAttr(anc, 'role').toLowerCase();
        if (role === 'button' || role === 'link') {
          if (!isSafeHiddenNode(anc, { checkLabel: true })) return true;
        }
      } else if (tag === 'LABEL') {
        const ctrl = getLabelControl(anc);
        const forId = _hpGetAttr(anc, 'for');
        if ((ctrl && ctrl !== el) || (forId && (!ctrl || ctrl !== el))) {
          return true;
        }
        if (!isSafeHiddenNode(anc, { checkLabel: true })) return true;
      } else {
        if (tag === 'DETAILS' && !checkDetailsNameGroupSafe(anc)) return true;
        const role = _hpGetAttr(anc, 'role').toLowerCase();
        const isInteractiveControl = (tag === 'A' || tag === 'BUTTON' || role === 'button' || role === 'link');
        if (isInteractiveControl || hasAnyUrlTargetAttr(anc) || hasAnyInlineClickAttr(anc) || hasPopoverOrCommandAttr(anc)) {
          if (!isSafeHiddenNode(anc, { checkLabel: isInteractiveControl })) return true;
        }
      }
      anc = getComposedParent(anc);
    }
    if (anc) return true;
    return false;
  };
  const sameSite = (el) => {
    if (!el) return false;
    if (!isSafeHiddenNode(el, { checkLabel: true })) return false;
    if (hasUnsafeHiddenAncestor(el)) return false;
    return true;
  };
  const isSafeHiddenClick = (el) => {
    if (!el || _safeElDisabled(el)) {
      return false;
    }
    return isVisible(el) && sameSite(el);
  };
  const prioritySelectors = [
    'a[hx-get*="/download"], button[hx-get*="/download"]',
    'a#download-btn, a#downloadButton, button#download-btn, button#downloadButton, a.download-btn, a[download], a#uc-download-link',
    'form#download-form button[type="submit"], form#download-form input[type="submit"]'
  ];
  for (const sel of prioritySelectors) {
    const nodes = _hpQsaSafe(document, sel);
    for (const el of nodes) {
      if (isSafeHiddenClick(el)) {
        window.__aetherAutoClicked = true;
        _safeClick(el);
        return JSON.stringify({ state: 'clicked', reason: 'auto_clicked_download' });
      }
    }
  }
  const labels = new Set(['download', 'download now', 'download file', 'direct download', 'download anyway']);
  const candidates = _hpQsaSafe(document, 'a, button, input[type="button"], input[type="submit"]');
  for (const el of candidates) {
    const rawLabel = (_safeTagName(el) === 'INPUT' ? (el.value || _hpGetAttrRaw(el, 'value') || '') : _safeReadText(el)).trim().toLowerCase();
    if (labels.has(rawLabel) && isSafeHiddenClick(el)) {
      window.__aetherAutoClicked = true;
      _safeClick(el);
      return JSON.stringify({ state: 'clicked', reason: 'auto_clicked_download' });
    }
  }
  return JSON.stringify({ state: 'no_button', reason: 'no_download_button' });
})();
