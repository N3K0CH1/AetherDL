/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 N3K0CH1
 * Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.
 */

(() => {
  const hasHumanGate = () => !!document.querySelector(
    'iframe[src*="challenges.cloudflare.com"],iframe[src*="turnstile"],iframe[src*="hcaptcha"],iframe[src*="recaptcha"],iframe[src*="arkoselabs"],iframe[src*="funcaptcha"],iframe[src*="geetest"],iframe[src*="friendlycaptcha"],.cf-turnstile,.h-captcha,.g-recaptcha,.frc-captcha,altcha-widget,#cf-challenge-running,#challenge-running,#challenge-stage,.captcha_code,input[name="cf-turnstile-response"],[id^="cf-chl-widget-"]'
  );
  const clickReject = () => {
    if (hasHumanGate()) return true;
    const els = document.querySelectorAll('button, a, [role="button"]');
    for (const el of els) {
      const txt = (el.innerText || el.textContent || '').trim().toLowerCase();
      if (txt === 'do not consent' || txt === 'reject all' || txt === 'decline all') {
        try { el.click(); return true; } catch (_) {}
      }
    }
    return false;
  };
  if (!clickReject()) {
    setTimeout(clickReject, 400);
    setTimeout(clickReject, 1200);
  }
})();
