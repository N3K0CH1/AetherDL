/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 N3K0CH1
 * Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.
 */

(() => {
  const gateSelector = [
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
    '[id^="cf-chl-widget-"]',
    'input[type="password"]'
  ].join(',');
  if (document.querySelector(gateSelector)) {
    return JSON.stringify({ state: 'human_gate', reason: 'human_verification' });
  }
  try {
    if (document.querySelector('img[src*="captcha" i], input[name*="captcha" i]')) {
      return JSON.stringify({ state: 'human_gate', reason: 'human_verification' });
    }
  } catch (_) {}
  const imgs = document.querySelectorAll('img');
  for (let i = 0; i < imgs.length; i++) {
    const im = imgs[i];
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
    const tp = (inp.getAttribute('type') || inp.type || '').toLowerCase();
    if (tp === 'password') {
      return JSON.stringify({ state: 'human_gate', reason: 'human_verification' });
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
  const txt = ((document.title || '') + '\n' + (document.body ? (document.body.innerText || '') : '').slice(0, 8000)).toLowerCase();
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
    if (!el || el.hasAttribute('hidden')) return false;
    let cur = el;
    while (cur && cur.nodeType === 1) {
      const style = window.getComputedStyle(cur);
      if (!style || style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity || '1') === 0) {
        return false;
      }
      cur = cur.parentElement;
    }
    return true;
  };
  const sameSite = (el) => {
    if (!el || el.tagName !== 'A') return true;
    const href = (el.getAttribute('href') || '').trim();
    if (!href || href.startsWith('#') || href.startsWith('javascript:')) return true;
    try {
      const u = new URL(href, window.location.href);
      const a = (u.hostname || '').toLowerCase();
      const b = (window.location.hostname || '').toLowerCase();
      if (!a || !b || a === b) return true;
      const tailA = a.split('.').slice(-2).join('.');
      const tailB = b.split('.').slice(-2).join('.');
      return tailA === tailB;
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
