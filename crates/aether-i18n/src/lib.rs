// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Internationalization catalog for AetherDL (12 complete languages, 641 keys each).

use std::collections::HashMap;
use std::sync::OnceLock;

/// Supported language codes (excluding `"auto"`).
pub const SUPPORTED_LANGUAGES: &[(&str, &str)] = &[
    ("en", "English"),
    ("de", "Deutsch"),
    ("es", "Español"),
    ("fr", "Français"),
    ("pt", "Português"),
    ("it", "Italiano"),
    ("ru", "Русский"),
    ("pl", "Polski"),
    ("tr", "Türkçe"),
    ("ja", "日本語"),
    ("zh", "简体中文"),
    ("ko", "한국어"),
];

pub const VALID_LANGUAGE_SETTINGS: &[&str] = &[
    "auto", "en", "de", "es", "fr", "pt", "it", "ru", "pl", "tr", "ja", "zh", "ko",
];

static CATALOG: OnceLock<HashMap<&'static str, HashMap<String, String>>> = OnceLock::new();

fn catalog() -> &'static HashMap<&'static str, HashMap<String, String>> {
    CATALOG.get_or_init(|| {
        let raw: &[(&'static str, &'static str)] = &[
            ("en", include_str!("../locales/en.json")),
            ("de", include_str!("../locales/de.json")),
            ("es", include_str!("../locales/es.json")),
            ("fr", include_str!("../locales/fr.json")),
            ("pt", include_str!("../locales/pt.json")),
            ("it", include_str!("../locales/it.json")),
            ("ru", include_str!("../locales/ru.json")),
            ("pl", include_str!("../locales/pl.json")),
            ("tr", include_str!("../locales/tr.json")),
            ("ja", include_str!("../locales/ja.json")),
            ("zh", include_str!("../locales/zh.json")),
            ("ko", include_str!("../locales/ko.json")),
        ];
        let mut map = HashMap::with_capacity(raw.len());
        for (code, json_str) in raw {
            let parsed: HashMap<String, String> =
                serde_json::from_str(json_str).expect("embedded locale json must be valid");
            map.insert(*code, parsed);
        }
        map
    })
}

/// Normalize a BCP-47 locale tag (e.g. `"de-DE"`, `"zh_CN"`) into a supported AetherDL code.
pub fn normalize_language_tag(tag: &str) -> &'static str {
    let lower = tag.trim().to_ascii_lowercase().replace('_', "-");
    let primary = lower.split('-').next().unwrap_or("");
    for (code, _) in SUPPORTED_LANGUAGES {
        if *code == primary {
            return code;
        }
    }
    "en"
}

/// Detect the operating system locale and resolve it to one of the 12 supported codes.
pub fn detect_system_language() -> &'static str {
    if let Some(loc) = sys_locale::get_locale() {
        return normalize_language_tag(&loc);
    }
    for env_key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(val) = std::env::var(env_key) {
            let cleaned = val.split('.').next().unwrap_or("").trim();
            if !cleaned.is_empty() && cleaned != "C" && cleaned != "POSIX" {
                return normalize_language_tag(cleaned);
            }
        }
    }
    "en"
}

/// Resolve a user setting (`"auto"` or explicit code) to a concrete supported code.
pub fn resolve_language(setting: &str) -> &'static str {
    let trimmed = setting.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
        detect_system_language()
    } else {
        normalize_language_tag(trimmed)
    }
}

/// Active translator bound to a resolved language code.
#[derive(Debug, Clone, Copy)]
pub struct Translator {
    lang: &'static str,
}

impl Translator {
    pub fn new(setting: &str) -> Self {
        Self {
            lang: resolve_language(setting),
        }
    }

    pub fn from_resolved(code: &'static str) -> Self {
        Self { lang: code }
    }

    pub fn lang(&self) -> &'static str {
        self.lang
    }

    /// Look up a translation key, falling back to English and then `key` itself.
    pub fn get<'a>(&self, key: &'a str) -> &'a str
    where
        'static: 'a,
    {
        let cat = catalog();
        if let Some(table) = cat.get(self.lang)
            && let Some(val) = table.get(key)
        {
            return val.as_str();
        }
        if let Some(en) = cat.get("en")
            && let Some(val) = en.get(key)
        {
            return val.as_str();
        }
        key
    }

    /// Look up a translation key and return an owned `String`, falling back to `fallback`.
    pub fn t_or(&self, key: &str, fallback: &str) -> String {
        let cat = catalog();
        if let Some(table) = cat.get(self.lang)
            && let Some(val) = table.get(key)
        {
            return val.clone();
        }
        if let Some(en) = cat.get("en")
            && let Some(val) = en.get(key)
        {
            return val.clone();
        }
        fallback.to_string()
    }

    /// Look up a translation key and substitute `{token}` placeholders.
    pub fn fmt(&self, key: &str, vars: &[(&str, &str)]) -> String {
        let mut out = self.get(key).to_string();
        for (k, v) in vars {
            let needle = format!("{{{k}}}");
            if out.contains(&needle) {
                out = out.replace(&needle, v);
            }
        }
        out
    }

    /// Look up a translation key with a custom fallback and substitute `{token}` placeholders.
    pub fn fmt_or(&self, key: &str, fallback: &str, vars: &[(&str, &str)]) -> String {
        let mut out = self.t_or(key, fallback);
        for (k, v) in vars {
            let needle = format!("{{{k}}}");
            if out.contains(&needle) {
                out = out.replace(&needle, v);
            }
        }
        out
    }
}

/// Return the raw translation dictionary for a given language code.
pub fn locale_map(code: &str) -> Option<&'static HashMap<String, String>> {
    catalog().get(normalize_language_tag(code))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn extract_placeholders(s: &str) -> BTreeSet<String> {
        let mut set = BTreeSet::new();
        let bytes = s.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'{'
                && let Some(end) = s[i + 1..].find('}')
            {
                let token = &s[i + 1..i + 1 + end];
                if !token.is_empty()
                    && token
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    set.insert(token.to_string());
                    i += end + 2;
                    continue;
                }
            }
            i += 1;
        }
        set
    }

    #[test]
    fn all_12_locales_have_exact_key_and_placeholder_parity() {
        let cat = catalog();
        assert_eq!(cat.len(), 12);
        let en = cat.get("en").expect("en locale missing");
        assert!(en.len() >= 640, "expected >=640 keys, got {}", en.len());
        let en_keys: BTreeSet<&String> = en.keys().collect();

        for (code, _) in SUPPORTED_LANGUAGES {
            let tbl = cat.get(code).unwrap_or_else(|| panic!("missing {code}"));
            let keys: BTreeSet<&String> = tbl.keys().collect();
            assert_eq!(keys, en_keys, "key mismatch for locale {code}");
            for (k, en_val) in en {
                let loc_val = tbl.get(k).unwrap();
                assert!(
                    !loc_val.trim().is_empty(),
                    "empty translation for {code}:{k}"
                );
                let en_ph = extract_placeholders(en_val);
                let loc_ph = extract_placeholders(loc_val);
                assert_eq!(
                    loc_ph, en_ph,
                    "placeholder mismatch for {code}:{k}: en={en_ph:?} loc={loc_ph:?}"
                );
            }
        }
    }

    #[test]
    fn normalize_and_interpolate() {
        assert_eq!(normalize_language_tag("de-DE"), "de");
        assert_eq!(normalize_language_tag("zh_CN"), "zh");
        assert_eq!(normalize_language_tag("xx-YY"), "en");
        let tr = Translator::new("de");
        assert_eq!(tr.lang(), "de");
        let formatted = tr.fmt("cap.pill.countdown_continue", &[("time", "12s"), ("host", "fileq.net")]);
        assert!(formatted.contains("12s"));
        assert!(formatted.contains("fileq.net"));
    }
}
