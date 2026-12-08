/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 N3K0CH1
 * Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.
 */

(() => {
  /* __AETHER_CAP_PRELUDE__ */
  const strictGateSelector = GATE_BASE_SELECTORS.concat(['input[type="password"]']).join(',');
  const gateNodes = document.querySelectorAll(strictGateSelector);
  for (let i = 0; i < gateNodes.length; i++) {
    if (isNotDisplayHidden(gateNodes[i])) {
      return JSON.stringify({ state: 'human_gate', reason: 'human_verification' });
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
        return JSON.stringify({ state: 'human_gate', reason: 'human_verification' });
      }
    }
  } catch (_) {}
  try {
    const attrGates = document.querySelectorAll('img[src*="captcha" i], input[name*="captcha" i]');
    for (let i = 0; i < attrGates.length; i++) {
      if (isNotDisplayHidden(attrGates[i])) {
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
      const pMeta = (
        (inp.getAttribute('name') || '') + ' ' +
        (inp.getAttribute('id') || '') + ' ' +
        (inp.getAttribute('placeholder') || '') + ' ' +
        (inp.form ? ((inp.form.getAttribute('action') || '') + ' ' + (inp.form.getAttribute('id') || '') + ' ' + (inp.form.getAttribute('class') || '')) : '')
      ).toLowerCase();
      const inChromeNav = Boolean(inp.closest && inp.closest('header, nav, footer, .navbar, .topbar, .site-header, .site-footer, .login-modal, .auth-modal'));
      const isDownloadPw = /(?:download|file|link|archive|unlock|extract|decryption|dl[_-]?pass)/i.test(pMeta);
      if (!inChromeNav || isDownloadPw) {
        return JSON.stringify({ state: 'human_gate', reason: 'human_verification' });
      }
      continue;
    }
    const nm = (inp.getAttribute('name') || '').toLowerCase();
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
