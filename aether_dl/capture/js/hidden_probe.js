/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 N3K0CH1
 * Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.
 */

(() => {
  /* __AETHER_CAP_PRELUDE__ */
  // Embedded widgets the user already solved (filled response token) are skipped; any unsolved visible
  // widget, interstitial or image/text captcha reveals the window with ZERO clicks.
  let sawVerifiedGate = false;
  const _hpDeepQuery = (sel, maxCount = 60) => {
    const out = [];
    const seen = new Set();
    const visit = (root) => {
      if (!root || out.length >= maxCount) return;
      try {
        const hits = root.querySelectorAll ? root.querySelectorAll(sel) : [];
        for (let i = 0; i < hits.length && out.length < maxCount; i++) {
          if (!seen.has(hits[i])) {
            seen.add(hits[i]);
            out.push(hits[i]);
          }
        }
        const all = root.querySelectorAll ? root.querySelectorAll('*') : [];
        for (let i = 0; i < all.length && out.length < maxCount; i++) {
          const el = all[i];
          if (el.shadowRoot) visit(el.shadowRoot);
          if ((el.tagName || '').toUpperCase() === 'IFRAME') {
            try {
              const cd = el.contentDocument || (el.contentWindow && el.contentWindow.document);
              if (cd) visit(cd);
            } catch (_) {}
          }
        }
      } catch (_) {}
    };
    visit(document);
    return out;
  };
  const gateNodes = document.querySelectorAll(GATE_BASE_SELECTORS.join(','));
  for (let i = 0; i < gateNodes.length; i++) {
    if (!isNotDisplayHidden(gateNodes[i])) continue;
    if (isGateWidgetVerified(gateNodes[i], _hpDeepQuery)) {
      sawVerifiedGate = true;
      continue;
    }
    return JSON.stringify({ state: 'human_gate', reason: 'human_verification' });
  }
  try {
    const turnstileEls = document.querySelectorAll('input[name="cf-turnstile-response"], [id^="cf-chl-widget-"]');
    for (let i = 0; i < turnstileEls.length; i++) {
      const tel = turnstileEls[i];
      const checkNode = (tel.tagName === 'INPUT' && (tel.getAttribute('type') || tel.type || '').toLowerCase() === 'hidden')
        ? (tel.parentElement || tel)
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
    const attrGates = document.querySelectorAll('img[src*="captcha" i], input[name*="captcha" i]');
    for (let i = 0; i < attrGates.length; i++) {
      const ag = attrGates[i];
      if (GATE_WIDGET_FIELD_NAME_RE.test(String((ag.getAttribute && ag.getAttribute('name')) || ''))) continue;
      if (isNotDisplayHidden(ag)) {
        return JSON.stringify({ state: 'human_gate', reason: 'human_verification' });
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
      return JSON.stringify({ state: 'human_gate', reason: 'human_verification' });
    }
  }
  const inputs = document.querySelectorAll('input');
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
      try {
        inChromeNav = Boolean(inp.closest && inp.closest('header, nav, footer, aside, .navbar, .topbar, .sidebar, .site-header, .site-footer, .login-modal, .auth-modal, [class*="login" i], [id*="login" i], [class*="signin" i], [class*="sign-in" i]'));
      } catch (_) { inChromeNav = false; }
      let isLoginForm = false;
      try {
        isLoginForm = Boolean(pForm && (
          /(?:^|[^a-z])(?:login|log-in|signin|sign-in|auth)(?:$|[^a-z])/i.test(fMeta) ||
          (pForm.querySelector && pForm.querySelector('input[name="login"], input[name="username"], input[name="user"], input[name="email"], input[type="email"], input[name="op"][value="login"]'))
        ));
      } catch (_) { isLoginForm = false; }
      const isDownloadPw = /(?:^|[^a-z])(?:download|file|link|archive|unlock|extract|decryption|dl[_-]?pass)(?:$|[^a-z])/i.test(inpMeta);
      if ((!inChromeNav && !isLoginForm) || (isDownloadPw && !isLoginForm)) {
        return JSON.stringify({ state: 'human_gate', reason: 'human_verification' });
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
      return JSON.stringify({ state: 'human_gate', reason: 'human_verification' });
    }
  }
  const txt = ((document.title || '') + '\n' + getVisibleBodyText(8000)).toLowerCase();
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
  const isVisible = (el) => {
    if (!isNotDisplayHidden(el)) return false;
    let cur = el;
    while (cur && cur.nodeType === 1) {
      const style = window.getComputedStyle ? window.getComputedStyle(cur) : null;
      if (style && Number(style.opacity || '1') === 0) return false;
      cur = cur.parentElement;
    }
    return true;
  };
  const sameSite = (el) => {
    if (!el || el.tagName !== 'A') return true;
    const href = (el.getAttribute('href') || '').trim();
    if (!href || href.startsWith('#') || href.toLowerCase().startsWith('javascript:')) return true;
    try {
      const baseHref = String((window.location && window.location.href) || '');
      const u = resolveUrl(href, baseHref);
      const targetHost = (u.hostname || '').toLowerCase();
      const locHost = String((window.location && window.location.hostname) || '').toLowerCase();
      if (!targetHost || !locHost) return true;
      if (isAdHost(targetHost)) return false;
      return sameFamily(targetHost, locHost) || matchesDomainList(targetHost, CDN_DOMAINS);
    } catch (_) {
      return false;
    }
  };
  const isSafeHiddenClick = (el) => {
    if (!el || el.disabled || (el.hasAttribute && el.hasAttribute('disabled')) || el.getAttribute('aria-disabled') === 'true') {
      return false;
    }
    const hay = ((el.innerText || el.textContent || el.value || '') + ' ' + (el.className || '') + ' ' + (el.id || '') + ' ' + (el.getAttribute('href') || '')).toLowerCase();
    if (/(?:^|[^a-z0-9])(?:premium|upgrade|register|sign[-_ ]?up|vip)(?:$|[^a-z0-9])/.test(hay)) return false;
    return isVisible(el) && sameSite(el);
  };
  const prioritySelectors = [
    'a[hx-get*="/download"], button[hx-get*="/download"]',
    'a#download-btn, a#downloadButton, button#download-btn, button#downloadButton, a.download-btn, a[download], a#uc-download-link',
    'form#download-form button[type="submit"], form#download-form input[type="submit"]'
  ];
  for (const sel of prioritySelectors) {
    const nodes = document.querySelectorAll(sel);
    for (const el of nodes) {
      if (isSafeHiddenClick(el)) {
        window.__aetherAutoClicked = true;
        el.click();
        return JSON.stringify({ state: 'clicked', reason: 'auto_clicked_download' });
      }
    }
  }
  const labels = new Set(['download', 'download now', 'download file', 'direct download', 'download anyway']);
  const candidates = document.querySelectorAll('a, button, input[type="button"], input[type="submit"]');
  for (const el of candidates) {
    const rawLabel = (el.tagName === 'INPUT' ? (el.value || '') : (el.innerText || el.textContent || '')).trim().toLowerCase();
    if (labels.has(rawLabel) && isSafeHiddenClick(el)) {
      window.__aetherAutoClicked = true;
      el.click();
      return JSON.stringify({ state: 'clicked', reason: 'auto_clicked_download' });
    }
  }
  return JSON.stringify({ state: 'no_button', reason: 'no_download_button' });
})();
