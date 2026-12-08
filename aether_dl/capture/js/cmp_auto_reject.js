/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 N3K0CH1
 * Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.
 */

(() => {
  /* __AETHER_CAP_PRELUDE__ */
  const hasHumanGate = () => !!document.querySelector(GATE_SEL);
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
