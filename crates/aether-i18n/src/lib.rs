// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Internationalization catalog for AetherDL (12 complete languages, lazily parsed per locale).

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

const LOCALE_COUNT: usize = 12;

const LOCALE_SOURCES: [(&str, &str); LOCALE_COUNT] = [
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

struct LocaleCatalog {
    slots: [OnceLock<HashMap<String, String>>; LOCALE_COUNT],
}

impl LocaleCatalog {
    const fn new() -> Self {
        Self {
            slots: [const { OnceLock::new() }; LOCALE_COUNT],
        }
    }

    fn index_of(code: &str) -> Option<usize> {
        match code {
            "en" => Some(0),
            "de" => Some(1),
            "es" => Some(2),
            "fr" => Some(3),
            "pt" => Some(4),
            "it" => Some(5),
            "ru" => Some(6),
            "pl" => Some(7),
            "tr" => Some(8),
            "ja" => Some(9),
            "zh" => Some(10),
            "ko" => Some(11),
            _ => None,
        }
    }

    fn get_table(&self, code: &str) -> Option<&HashMap<String, String>> {
        let idx = Self::index_of(code)?;
        let (_, raw) = LOCALE_SOURCES[idx];
        Some(self.slots[idx].get_or_init(|| {
            serde_json::from_str(raw).expect("embedded locale json must be valid")
        }))
    }

    fn lookup(&self, lang: &str, key: &str) -> Option<&str> {
        if let Some(table) = self.get_table(lang)
            && let Some(val) = table.get(key)
        {
            return Some(val.as_str());
        }
        if lang != "en"
            && let Some(en) = self.get_table("en")
            && let Some(val) = en.get(key)
        {
            return Some(val.as_str());
        }
        None
    }

    #[cfg(test)]
    fn is_loaded(&self, code: &str) -> bool {
        Self::index_of(code)
            .map(|idx| self.slots[idx].get().is_some())
            .unwrap_or(false)
    }

    #[cfg(test)]
    fn loaded_count(&self) -> usize {
        self.slots.iter().filter(|s| s.get().is_some()).count()
    }
}

static CATALOG: LocaleCatalog = LocaleCatalog::new();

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
        CATALOG.lookup(self.lang, key).unwrap_or(key)
    }

    /// Look up a translation key and return an owned `String`, falling back to `fallback`.
    pub fn t_or(&self, key: &str, fallback: &str) -> String {
        CATALOG
            .lookup(self.lang, key)
            .map(str::to_owned)
            .unwrap_or_else(|| fallback.to_string())
    }

    /// Look up a translation key and substitute `{token}` placeholders in a single pass.
    pub fn fmt(&self, key: &str, vars: &[(&str, &str)]) -> String {
        interpolate_single_pass(self.get(key), vars)
    }

    /// Look up a translation key with a custom fallback and substitute `{token}` placeholders in a single pass.
    pub fn fmt_or(&self, key: &str, fallback: &str, vars: &[(&str, &str)]) -> String {
        let template = CATALOG.lookup(self.lang, key).unwrap_or(fallback);
        interpolate_single_pass(template, vars)
    }
}

/// Perform a single-pass `{token}` substitution so replacement values containing
/// other `{placeholder}` markers are never double-expanded.
fn interpolate_single_pass(template: &str, vars: &[(&str, &str)]) -> String {
    if vars.is_empty() || !template.contains('{') {
        return template.to_string();
    }
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after_open = &rest[open + 1..];
        if let Some(close) = after_open.find('}') {
            let token = &after_open[..close];
            if let Some((_, val)) = vars.iter().find(|(k, _)| *k == token) {
                out.push_str(val);
                rest = &after_open[close + 1..];
                continue;
            }
        }
        out.push('{');
        rest = after_open;
    }
    out.push_str(rest);
    out
}

/// Return the raw translation dictionary for a given language code.
pub fn locale_map(code: &str) -> Option<&'static HashMap<String, String>> {
    CATALOG.get_table(normalize_language_tag(code))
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
    fn lazy_loading_parses_only_requested_locales() {
        let cat = LocaleCatalog::new();
        assert_eq!(cat.loaded_count(), 0);

        // Existing key in Japanese parses ONLY `ja.json` (not even `en.json`).
        let title = cat.lookup("ja", "about.title");
        assert!(title.is_some());
        assert!(cat.is_loaded("ja"));
        assert!(!cat.is_loaded("en"));
        assert_eq!(cat.loaded_count(), 1);

        // Missing key in Japanese checks `en.json` as fallback, leaving the other 10 unloaded.
        let missing = cat.lookup("ja", "__nonexistent_test_key__");
        assert!(missing.is_none());
        assert!(cat.is_loaded("ja"));
        assert!(cat.is_loaded("en"));
        assert!(!cat.is_loaded("de"));
        assert!(!cat.is_loaded("fr"));
        assert_eq!(cat.loaded_count(), 2);

        // Looking up English directly doesn't parse anything else.
        assert!(cat.lookup("en", "about.title").is_some());
        assert_eq!(cat.loaded_count(), 2);
    }

    #[test]
    fn all_12_locales_have_exact_key_and_placeholder_parity() {
        assert_eq!(SUPPORTED_LANGUAGES.len(), LOCALE_COUNT);
        assert_eq!(LOCALE_SOURCES.len(), LOCALE_COUNT);

        let en = locale_map("en").expect("en locale missing");
        assert!(en.len() >= 700, "expected >=700 keys, got {}", en.len());
        let en_keys: BTreeSet<&String> = en.keys().collect();

        for (code, _) in SUPPORTED_LANGUAGES {
            let tbl = locale_map(code).unwrap_or_else(|| panic!("missing {code}"));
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
        let formatted = tr.fmt(
            "cap.pill.countdown_continue",
            &[("time", "12s"), ("host", "fileq.net")],
        );
        assert!(formatted.contains("12s"));
        assert!(formatted.contains("fileq.net"));
    }

    #[test]
    fn single_pass_interpolation_never_double_expands_substituted_values() {
        let tr = Translator::from_resolved("en");

        // `fmt` with `{host}` appearing inside the value of `time` (and vice versa)
        let s1 = tr.fmt(
            "cap.pill.countdown_continue",
            &[("time", "{host}"), ("host", "evil.example")],
        );
        assert_eq!(s1, "Continuing in {host} • evil.example");

        let s2 = tr.fmt(
            "cap.pill.countdown_continue",
            &[("host", "{time}"), ("time", "99s")],
        );
        assert_eq!(s2, "Continuing in 99s • {time}");

        // `fmt_or` with custom fallback, self-reference, unknown placeholder, and nested/unclosed braces
        let s3 = tr.fmt_or(
            "__missing_single_pass_key__",
            "Hello {a} and {b} ({unknown}) {{a}} {unclosed {b}",
            &[("a", "{b}-{a}"), ("b", "SAFE")],
        );
        assert_eq!(s3, "Hello {b}-{a} and SAFE ({unknown}) {{b}-{a}} {unclosed SAFE");

        // Verify the 4 newly added keys resolve cleanly in `en` and another locale
        assert_eq!(
            tr.get("toast.start_downloads_failed"),
            "Failed to Start Downloads"
        );
        assert_eq!(
            tr.fmt("modal.batch.ready_count", &[("count", "10")]),
            "Ready to generate 10 URL(s)."
        );
        assert_eq!(
            tr.fmt("proxy.cooldown_prefix", &[("time", "30s")]),
            "Cooldown 30s"
        );
        assert_eq!(tr.get("settings.torrent.builtin"), "built-in");
    }
}
