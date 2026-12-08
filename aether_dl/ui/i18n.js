/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 N3K0CH1
 * Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.
 */

/* ============================================================================
 * AetherDL Internationalization Engine (12 Languages + Auto System Detection)
 * Locale dictionaries are loaded from `ui/i18n/*.js` into `__AETHER_I18N_DATA`.
 * ============================================================================ */

(function (global) {
  "use strict";

  const SUPPORTED_LANGUAGES = [
  {
    "code": "en",
    "name": "English",
    "nativeName": "English"
  },
  {
    "code": "de",
    "name": "German",
    "nativeName": "Deutsch"
  },
  {
    "code": "es",
    "name": "Spanish",
    "nativeName": "Español"
  },
  {
    "code": "fr",
    "name": "French",
    "nativeName": "Français"
  },
  {
    "code": "pt",
    "name": "Portuguese",
    "nativeName": "Português"
  },
  {
    "code": "it",
    "name": "Italian",
    "nativeName": "Italiano"
  },
  {
    "code": "ru",
    "name": "Russian",
    "nativeName": "Русский"
  },
  {
    "code": "pl",
    "name": "Polish",
    "nativeName": "Polski"
  },
  {
    "code": "tr",
    "name": "Turkish",
    "nativeName": "Türkçe"
  },
  {
    "code": "ja",
    "name": "Japanese",
    "nativeName": "日本語"
  },
  {
    "code": "zh",
    "name": "Chinese (Simplified)",
    "nativeName": "简体中文"
  },
  {
    "code": "ko",
    "name": "Korean",
    "nativeName": "한국어"
  }
];
  const LANGUAGE_CODES = SUPPORTED_LANGUAGES.map((l) => l.code);
  const SUPPORTED_SET = new Set(LANGUAGE_CODES);
  const TRANSLATIONS = (global.__AETHER_I18N_DATA = global.__AETHER_I18N_DATA || {});

  function registerTranslations(lang, dict) {
    const code = String(lang || "").trim().toLowerCase();
    if (!code || !dict || typeof dict !== "object") return;
    TRANSLATIONS[code] = Object.assign(TRANSLATIONS[code] || {}, dict);
  }

  let currentSetting = "auto";

  function normalizeCode(raw) {
    const clean = String(raw || "").trim().toLowerCase();
    if (!clean) return "";
    if (SUPPORTED_SET.has(clean)) return clean;
    const base = clean.split(/[-_.@]/)[0];
    if (SUPPORTED_SET.has(base)) return base;
    return "";
  }

  function detectSystemLanguage() {
    try {
      const nav = typeof navigator !== "undefined" && navigator ? navigator : null;
      const candidates = [];
      if (nav && Array.isArray(nav.languages)) {
        for (let i = 0; i < nav.languages.length; i++) candidates.push(nav.languages[i]);
      }
      if (nav && nav.language) candidates.push(nav.language);
      if (nav && nav.userLanguage) candidates.push(nav.userLanguage);
      for (let i = 0; i < candidates.length; i++) {
        const matched = normalizeCode(candidates[i]);
        if (matched) return matched;
      }
    } catch (_) {
      // Ignore environment inspection errors in sandboxed contexts
    }
    return "en";
  }

  function getLanguage() {
    return currentSetting;
  }

  function getEffectiveLanguage() {
    if (currentSetting === "auto") return detectSystemLanguage();
    return SUPPORTED_SET.has(currentSetting) ? currentSetting : "en";
  }

  function interpolate(template, vars) {
    const str = String(template ?? "");
    if (!vars || typeof vars !== "object") return str;
    return str.replace(/\{([a-zA-Z0-9_]+)\}/g, (match, token) => {
      return Object.prototype.hasOwnProperty.call(vars, token) && vars[token] !== undefined && vars[token] !== null
        ? String(vars[token])
        : match;
    });
  }

  function t(key, varsOrFallback, maybeFallback) {
    let vars = null;
    let fallback = undefined;
    if (typeof varsOrFallback === "string") {
      fallback = varsOrFallback;
      if (maybeFallback && typeof maybeFallback === "object") vars = maybeFallback;
    } else if (varsOrFallback && typeof varsOrFallback === "object") {
      vars = varsOrFallback;
      if (typeof maybeFallback === "string") fallback = maybeFallback;
    }
    const eff = getEffectiveLanguage();
    const dict = TRANSLATIONS[eff] || TRANSLATIONS.en;
    let raw = dict && Object.prototype.hasOwnProperty.call(dict, key) ? dict[key] : undefined;
    if (raw === undefined && TRANSLATIONS.en && Object.prototype.hasOwnProperty.call(TRANSLATIONS.en, key)) {
      raw = TRANSLATIONS.en[key];
    }
    if (raw === undefined) {
      raw = fallback !== undefined ? fallback : String(key || "");
    }
    return interpolate(raw, vars);
  }

  function applyDomTranslations(root) {
    const scope = root || (typeof document !== "undefined" ? document : null);
    if (!scope || typeof scope.querySelectorAll !== "function") return;
    const eff = getEffectiveLanguage();
    if (typeof document !== "undefined" && document.documentElement) {
      if (document.documentElement.getAttribute("lang") !== eff) {
        document.documentElement.setAttribute("lang", eff);
      }
    }

    const textEls = scope.querySelectorAll("[data-i18n]");
    for (let i = 0; i < textEls.length; i++) {
      const el = textEls[i];
      const key = el.getAttribute("data-i18n");
      if (!key) continue;
      const val = t(key);
      if (el.children && el.children.length === 0) {
        if (el.textContent !== val) el.textContent = val;
      } else if (el.firstChild && el.firstChild.nodeType === 3) {
        if (el.firstChild.nodeValue !== val) el.firstChild.nodeValue = val;
      }
    }

    const phEls = scope.querySelectorAll("[data-i18n-placeholder]");
    for (let i = 0; i < phEls.length; i++) {
      const el = phEls[i];
      const key = el.getAttribute("data-i18n-placeholder");
      if (!key) continue;
      const val = t(key);
      if (el.getAttribute("placeholder") !== val) {
        el.setAttribute("placeholder", val);
        el.placeholder = val;
      }
    }

    const titleEls = scope.querySelectorAll("[data-i18n-title]");
    for (let i = 0; i < titleEls.length; i++) {
      const el = titleEls[i];
      const key = el.getAttribute("data-i18n-title");
      if (!key) continue;
      const val = t(key);
      if (el.getAttribute("title") !== val) {
        el.setAttribute("title", val);
        el.title = val;
      }
    }

    const ariaEls = scope.querySelectorAll("[data-i18n-aria]");
    for (let i = 0; i < ariaEls.length; i++) {
      const el = ariaEls[i];
      const key = el.getAttribute("data-i18n-aria");
      if (!key) continue;
      const val = t(key);
      if (el.getAttribute("aria-label") !== val) {
        el.setAttribute("aria-label", val);
      }
    }

    const selects = scope.querySelectorAll("select[data-custom-select='true']");
    for (let i = 0; i < selects.length; i++) {
      if (typeof selects[i]._syncCustomLabel === "function") {
        selects[i]._syncCustomLabel();
      }
    }
  }

  function setLanguage(lang) {
    const raw = String(lang || "auto").trim().toLowerCase();
    if (raw === "auto" || !raw) {
      currentSetting = "auto";
    } else {
      const matched = normalizeCode(raw);
      currentSetting = matched || "auto";
    }
    if (typeof document !== "undefined" && document) {
      applyDomTranslations(document);
    }
    return getEffectiveLanguage();
  }

  global.AetherI18n = {
    SUPPORTED_LANGUAGES,
    LANGUAGE_CODES,
    TRANSLATIONS,
    registerTranslations,
    detectSystemLanguage,
    setLanguage,
    getLanguage,
    getEffectiveLanguage,
    t,
    applyDomTranslations,
  };
})(typeof globalThis !== "undefined" ? globalThis : window);
