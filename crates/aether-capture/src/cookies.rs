// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Netscape `cookies.txt` parser/writer (0o600), capture cookie fast-path, RFC 6265 scoping,
//! and native browser cookie extraction (Firefox SQLite & Chromium v10/v11/DPAPI/AES-GCM).

use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use aes::Aes128;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use cbc::cipher::{block_padding::Pkcs7, BlockModeDecrypt, KeyIvInit};
use chrono::Utc;
use hmac::Hmac;
use parking_lot::Mutex;
use pbkdf2::pbkdf2;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use tracing::{debug, warn};
use url::Url;
use uuid::Uuid;

use aether_core::fs_io::{
    enforce_private_permissions, safe_replace, safe_rmtree, safe_unlink, win_long_fs_path,
};
use aether_core::platform::app_data_dir;
use aether_core::security::{cookie_domain_matches, cookie_path_matches, normalize_host_dots};

use crate::policy::user_home_dir;
use crate::CaptureError;

pub const MAX_COOKIE_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Upper bound on parsed cookie expiry timestamps (year 9999 UTC).
pub const MAX_COOKIE_EXPIRY_UNIX: i64 = 253_402_300_799;
/// Offset in seconds between Chromium WebKit epoch (1601-01-01) and Unix epoch (1970-01-01).
const WEBKIT_TO_UNIX_EPOCH_SECS: i64 = 11_644_473_600;

static CAPTURE_COOKIE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn capture_cookie_lock() -> &'static Mutex<()> {
    CAPTURE_COOKIE_LOCK.get_or_init(|| Mutex::new(()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCookie {
    pub domain: String,
    pub include_subdomains: bool,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    /// Unix epoch seconds (`0` indicates a session cookie).
    pub expires: i64,
    pub name: String,
    pub value: String,
}

impl StoredCookie {
    /// Return true if this cookie is eligible to be sent to `target_url` under RFC 6265 rules.
    /// Enforces `Secure` (HTTPS only), expiration, domain scoping (via `aether_core::security`),
    /// and path matching.
    pub fn matches_url(&self, target_url: &str, now_unix: i64) -> bool {
        if self.name.trim().is_empty() || self.domain.trim().is_empty() {
            return false;
        }
        if self.expires > 0 && self.expires < now_unix {
            return false;
        }
        let Ok(parsed) = Url::parse(target_url.trim()) else {
            return false;
        };
        let scheme = parsed.scheme().to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return false;
        }
        if self.secure && scheme != "https" {
            return false;
        }
        let Some(req_host) = parsed.host_str() else {
            return false;
        };
        let cookie_dom = if self.include_subdomains || self.domain.starts_with('.') {
            format!(".{}", self.domain.trim_start_matches('.'))
        } else {
            self.domain.trim_start_matches('.').to_string()
        };
        if !cookie_domain_matches(&cookie_dom, req_host) {
            return false;
        }
        let req_path = if parsed.path().is_empty() {
            "/"
        } else {
            parsed.path()
        };
        cookie_path_matches(&self.path, req_path)
    }

    /// Return a sanitized copy with control characters stripped and safe defaults normalized.
    pub fn sanitized(&self) -> Option<Self> {
        let raw_dom = self.domain.trim();
        let raw_name = self.name.trim();
        if raw_dom.is_empty() || raw_name.is_empty() {
            return None;
        }
        if has_forbidden_cookie_ctl(raw_dom) || has_forbidden_cookie_ctl(raw_name) {
            return None;
        }
        let has_leading_dot = raw_dom.starts_with('.');
        let norm_dom = normalize_host_dots(raw_dom.trim_start_matches('.'));
        if norm_dom.is_empty() {
            return None;
        }
        let include_subdomains = self.include_subdomains || has_leading_dot;
        let domain = if include_subdomains {
            format!(".{norm_dom}")
        } else {
            norm_dom
        };
        let path_clean: String = self
            .path
            .chars()
            .filter(|c| !c.is_control() && *c != '\t')
            .collect();
        let path = if path_clean.trim().is_empty() {
            "/".to_string()
        } else if path_clean.starts_with('/') {
            path_clean.trim().to_string()
        } else {
            format!("/{}", path_clean.trim())
        };
        let value = sanitize_cookie_value(&self.value);
        let expires = if self.expires <= 0 {
            0
        } else {
            self.expires.min(MAX_COOKIE_EXPIRY_UNIX)
        };
        Some(Self {
            domain,
            include_subdomains,
            path,
            secure: self.secure,
            http_only: self.http_only,
            expires,
            name: raw_name.to_string(),
            value,
        })
    }
}

fn has_forbidden_cookie_ctl(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() || matches!(c, '\t' | '\r' | '\n' | ';' | ' '))
}

fn sanitize_cookie_value(raw: &str) -> String {
    raw.chars()
        .filter_map(|c| {
            if c == '\t' {
                Some(' ')
            } else if c.is_control() {
                None
            } else {
                Some(c)
            }
        })
        .collect()
}

/// Parse a Netscape cookie expiry token (integer, float, or malformed/non-finite string) safely.
pub fn parse_cookie_expiry(raw: &str) -> i64 {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "0" {
        return 0;
    }
    if let Ok(i) = trimmed.parse::<i64>() {
        return if i <= 0 {
            0
        } else {
            i.min(MAX_COOKIE_EXPIRY_UNIX)
        };
    }
    if let Ok(f) = trimmed.parse::<f64>() {
        if !f.is_finite() || f <= 0.0 {
            return 0;
        }
        if f >= (MAX_COOKIE_EXPIRY_UNIX as f64) {
            return MAX_COOKIE_EXPIRY_UNIX;
        }
        return (f.trunc() as i64).clamp(0, MAX_COOKIE_EXPIRY_UNIX);
    }
    0
}

/// Build an RFC 6265-compliant `Cookie` header value for `target_url` from a slice of cookies.
/// Sorts by longest path then longest domain and deduplicates by cookie name.
pub fn cookie_header_for_url(cookies: &[StoredCookie], target_url: &str) -> String {
    let now = Utc::now().timestamp();
    cookie_header_for_url_at(cookies, target_url, now)
}

pub fn cookie_header_for_url_at(
    cookies: &[StoredCookie],
    target_url: &str,
    now_unix: i64,
) -> String {
    let mut matched: Vec<(usize, usize, &str, &str)> = Vec::new();
    for c in cookies {
        if !c.matches_url(target_url, now_unix) {
            continue;
        }
        let dom_len = c.domain.trim_start_matches('.').len();
        matched.push((c.path.len(), dom_len, c.name.as_str(), c.value.as_str()));
    }
    matched.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let mut seen: HashSet<&str> = HashSet::new();
    let mut pairs: Vec<String> = Vec::with_capacity(matched.len());
    for (_, _, name, val) in matched {
        if seen.insert(name) {
            pairs.push(format!("{name}={val}"));
        }
    }
    pairs.join("; ")
}

/// Parse Netscape `cookies.txt` text into sanitized `StoredCookie` entries.
/// Handles `#HttpOnly_`, >7 tab columns, 6-column empty values, CRLF, and float/non-finite expiries.
pub fn parse_netscape_cookies(raw: &str) -> Vec<StoredCookie> {
    let mut out = Vec::new();
    for raw_line in raw.lines() {
        let mut line = raw_line.trim_end_matches(['\r', '\n']);
        let mut http_only = false;
        if let Some(rest) = line.strip_prefix("#HttpOnly_") {
            http_only = true;
            line = rest;
        }
        let stripped = line.trim();
        if stripped.is_empty() || stripped.starts_with('#') || stripped.starts_with('$') {
            continue;
        }
        let parts: Vec<&str> = line.splitn(7, '\t').collect();
        if parts.len() < 6 {
            continue;
        }
        let domain_raw = parts[0].trim();
        let include_sub_flag = parts[1].trim().eq_ignore_ascii_case("TRUE");
        let path_raw = parts[2].trim();
        let secure = parts[3].trim().eq_ignore_ascii_case("TRUE");
        let expires = parse_cookie_expiry(parts[4]);
        let name = parts[5].trim();
        let value = if parts.len() >= 7 { parts[6] } else { "" };

        let candidate = StoredCookie {
            domain: domain_raw.to_string(),
            include_subdomains: include_sub_flag || domain_raw.starts_with('.'),
            path: if path_raw.is_empty() {
                "/".to_string()
            } else {
                path_raw.to_string()
            },
            secure,
            http_only,
            expires,
            name: name.to_string(),
            value: value.to_string(),
        };
        if let Some(clean) = candidate.sanitized() {
            out.push(clean);
        }
    }
    out
}

/// Serialize `StoredCookie` entries to a sanitized Netscape `cookies.txt` payload.
pub fn format_netscape_cookies(cookies: &[StoredCookie]) -> String {
    let mut lines = Vec::with_capacity(cookies.len() + 1);
    lines.push("# Netscape HTTP Cookie File".to_string());
    for raw_c in cookies {
        let Some(c) = raw_c.sanitized() else {
            continue;
        };
        let dom_out = if c.http_only {
            format!("#HttpOnly_{}", c.domain)
        } else {
            c.domain.clone()
        };
        let sub_flag = if c.include_subdomains || c.domain.starts_with('.') {
            "TRUE"
        } else {
            "FALSE"
        };
        let sec_flag = if c.secure { "TRUE" } else { "FALSE" };
        lines.push(format!(
            "{dom_out}\t{sub_flag}\t{}\t{sec_flag}\t{}\t{}\t{}",
            c.path, c.expires, c.name, c.value
        ));
    }
    lines.push(String::new());
    lines.join("\n")
}

/// Read a Netscape `cookies.txt` file safely (enforcing 16 MiB size cap).
pub fn read_netscape_cookies_file(path: &Path) -> Result<Vec<StoredCookie>, CaptureError> {
    let meta = fs::metadata(win_long_fs_path(path)).map_err(|e| {
        CaptureError::Cookie(format!("cannot access cookies file {}: {e}", path.display()))
    })?;
    if !meta.is_file() {
        return Err(CaptureError::Cookie(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if meta.len() > MAX_COOKIE_FILE_BYTES {
        return Err(CaptureError::Cookie(
            "cookies.txt exceeds the 16 MiB size limit".into(),
        ));
    }
    let bytes = fs::read(win_long_fs_path(path))
        .map_err(|e| CaptureError::Cookie(format!("cannot read {}: {e}", path.display())))?;
    let text = String::from_utf8_lossy(&bytes);
    Ok(parse_netscape_cookies(&text))
}

/// Atomically write Netscape `cookies.txt` with private `0o600` permissions BEFORE rename.
pub fn write_netscape_cookies_file(
    path: &Path,
    cookies: &[StoredCookie],
) -> Result<(), CaptureError> {
    let parent = path
        .parent()
        .ok_or_else(|| CaptureError::Cookie("invalid cookies path without parent".into()))?;
    create_private_dir_all(parent)?;

    let payload = format_netscape_cookies(cookies);
    let tmp_name = format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("cookies"),
        &Uuid::new_v4().simple().to_string()[..8]
    );
    let tmp_path = parent.join(tmp_name);

    write_private_file(&tmp_path, payload.as_bytes())?;
    if let Err(err) = safe_replace(&tmp_path, path) {
        let _ = safe_unlink(&tmp_path);
        return Err(CaptureError::Io(err));
    }
    enforce_private_permissions(path, false);
    Ok(())
}

fn create_private_dir_all(dir: &Path) -> Result<(), CaptureError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(win_long_fs_path(dir))?;
    }
    enforce_private_permissions(dir, true);
    Ok(())
}

fn create_private_temp_dir(dir: &Path) -> Result<(), CaptureError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(dir)?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(win_long_fs_path(dir))?;
    }
    enforce_private_permissions(dir, true);
    Ok(())
}

fn copy_file_private(src: &Path, dst: &Path) -> Result<(), std::io::Error> {
    let mut reader = fs::File::open(win_long_fs_path(src))?;
    #[cfg(unix)]
    let mut writer = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dst)?
    };
    #[cfg(not(unix))]
    let mut writer = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(win_long_fs_path(dst))?;
    std::io::copy(&mut reader, &mut writer)?;
    enforce_private_permissions(dst, false);
    Ok(())
}

fn write_private_file(path: &Path, data: &[u8]) -> Result<(), CaptureError> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(data)?;
        f.flush()?;
    }
    #[cfg(not(unix))]
    {
        fs::write(win_long_fs_path(path), data)?;
    }
    enforce_private_permissions(path, false);
    Ok(())
}

// ---------------------------------------------------------------------------
// Capture cookies fast-path (<data_home>/aether-dl/capture-cookies.txt, 0o600)
// ---------------------------------------------------------------------------

/// Canonical path to persisted in-app capture cookies (`<data_home>/aether-dl/capture-cookies.txt`).
pub fn capture_cookies_path() -> PathBuf {
    app_data_dir().join("capture-cookies.txt")
}

/// Load persisted capture cookies from `<data_home>/aether-dl/capture-cookies.txt`.
pub fn load_capture_cookies() -> Vec<StoredCookie> {
    let _guard = capture_cookie_lock().lock();
    let path = capture_cookies_path();
    if !path.is_file() {
        return Vec::new();
    }
    let now = Utc::now().timestamp();
    read_netscape_cookies_file(&path)
        .unwrap_or_default()
        .into_iter()
        .filter(|c| c.expires == 0 || c.expires >= now)
        .collect()
}

/// Load persisted capture cookies filtered to `target_url` via RFC 6265 rules.
pub fn load_capture_cookies_for_url(target_url: &str) -> Vec<StoredCookie> {
    let now = Utc::now().timestamp();
    load_capture_cookies()
        .into_iter()
        .filter(|c| c.matches_url(target_url, now))
        .collect()
}

/// Merge and persist captured cookies atomically at `capture_cookies_path()` (`0o600`).
pub fn save_capture_cookies(cookies: &[StoredCookie]) -> Result<(), CaptureError> {
    if cookies.is_empty() {
        return Ok(());
    }
    let _guard = capture_cookie_lock().lock();
    let path = capture_cookies_path();
    save_capture_cookies_at(&path, cookies)
}

pub(crate) fn save_capture_cookies_at(
    path: &Path,
    cookies: &[StoredCookie],
) -> Result<(), CaptureError> {
    let now = Utc::now().timestamp();
    let mut merged: HashMap<(String, String, String), StoredCookie> = HashMap::new();
    if path.is_file()
        && let Ok(existing) = read_netscape_cookies_file(path) {
            for c in existing {
                if c.expires > 0 && c.expires < now {
                    continue;
                }
                merged.insert((c.domain.clone(), c.path.clone(), c.name.clone()), c);
            }
        }
    for raw in cookies {
        let Some(clean) = raw.sanitized() else {
            continue;
        };
        let key = (clean.domain.clone(), clean.path.clone(), clean.name.clone());
        if clean.expires > 0 && clean.expires < now {
            merged.remove(&key);
            continue;
        }
        merged.insert(key, clean);
    }
    let mut list: Vec<StoredCookie> = merged.into_values().collect();
    list.sort_by(|a, b| {
        a.domain
            .cmp(&b.domain)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.name.cmp(&b.name))
    });
    write_netscape_cookies_file(path, &list)
}

/// Delete persisted in-app capture cookies.
pub fn clear_capture_cookies() -> Result<(), CaptureError> {
    let _guard = capture_cookie_lock().lock();
    let path = capture_cookies_path();
    safe_unlink(&path)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Browser Cookie DB Detection & Extraction (Firefox + Chromium)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CookieBrowserInfo {
    pub id: String,
    pub label: String,
    pub profile_path: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BrowserEngine {
    Firefox,
    Chromium,
}

struct CookieBrowserDef {
    id: &'static str,
    label: &'static str,
    engine: BrowserEngine,
    #[cfg_attr(windows, allow(dead_code))]
    keyring_services: &'static [&'static str],
    #[cfg_attr(windows, allow(dead_code))]
    keyring_users: &'static [&'static str],
}

const COOKIE_BROWSER_DEFS: &[CookieBrowserDef] = &[
    CookieBrowserDef {
        id: "firefox",
        label: "Firefox",
        engine: BrowserEngine::Firefox,
        keyring_services: &[],
        keyring_users: &[],
    },
    CookieBrowserDef {
        id: "librewolf",
        label: "LibreWolf",
        engine: BrowserEngine::Firefox,
        keyring_services: &[],
        keyring_users: &[],
    },
    CookieBrowserDef {
        id: "waterfox",
        label: "Waterfox",
        engine: BrowserEngine::Firefox,
        keyring_services: &[],
        keyring_users: &[],
    },
    CookieBrowserDef {
        id: "chrome",
        label: "Google Chrome",
        engine: BrowserEngine::Chromium,
        keyring_services: &["Chrome Safe Storage", "chrome"],
        keyring_users: &["Chrome", "chrome"],
    },
    CookieBrowserDef {
        id: "chromium",
        label: "Chromium",
        engine: BrowserEngine::Chromium,
        keyring_services: &["Chromium Safe Storage", "chromium"],
        keyring_users: &["Chromium", "chromium"],
    },
    CookieBrowserDef {
        id: "brave",
        label: "Brave",
        engine: BrowserEngine::Chromium,
        keyring_services: &["Brave Safe Storage", "brave"],
        keyring_users: &["Brave", "brave"],
    },
    CookieBrowserDef {
        id: "edge",
        label: "Microsoft Edge",
        engine: BrowserEngine::Chromium,
        keyring_services: &["Microsoft Edge Safe Storage", "edge", "Chromium Safe Storage"],
        keyring_users: &["Microsoft Edge", "Chromium", "edge"],
    },
    CookieBrowserDef {
        id: "vivaldi",
        label: "Vivaldi",
        engine: BrowserEngine::Chromium,
        keyring_services: &["Vivaldi Safe Storage", "Chromium Safe Storage", "vivaldi"],
        keyring_users: &["Vivaldi", "Chromium", "vivaldi"],
    },
    CookieBrowserDef {
        id: "opera",
        label: "Opera",
        engine: BrowserEngine::Chromium,
        keyring_services: &["Opera Safe Storage", "Chromium Safe Storage", "opera"],
        keyring_users: &["Opera", "Chromium", "opera"],
    },
];

fn candidate_browser_roots(browser_id: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let home = user_home_dir().unwrap_or_else(|| PathBuf::from("."));

    #[cfg(windows)]
    {
        let roaming = env::var("APPDATA")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join("AppData").join("Roaming"));
        let local = env::var("LOCALAPPDATA")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join("AppData").join("Local"));
        match browser_id {
            "firefox" => {
                out.push(roaming.join("Mozilla").join("Firefox"));
                out.push(
                    local
                        .join("Packages")
                        .join("Mozilla.Firefox_n80bbvh6b1yt2")
                        .join("LocalCache")
                        .join("Roaming")
                        .join("Mozilla")
                        .join("Firefox"),
                );
            }
            "librewolf" => {
                out.push(roaming.join("librewolf"));
                out.push(roaming.join("LibreWolf"));
            }
            "waterfox" => out.push(roaming.join("Waterfox")),
            "chrome" => out.push(local.join("Google").join("Chrome").join("User Data")),
            "chromium" => out.push(local.join("Chromium").join("User Data")),
            "brave" => out.push(
                local
                    .join("BraveSoftware")
                    .join("Brave-Browser")
                    .join("User Data"),
            ),
            "edge" => out.push(local.join("Microsoft").join("Edge").join("User Data")),
            "vivaldi" => out.push(local.join("Vivaldi").join("User Data")),
            "opera" => {
                out.push(roaming.join("Opera Software").join("Opera Stable"));
                out.push(roaming.join("Opera Software").join("Opera GX Stable"));
                out.push(local.join("Opera Software").join("Opera Stable"));
            }
            _ => {}
        }
    }

    #[cfg(not(windows))]
    {
        let cfg = env::var("XDG_CONFIG_HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"));
        let var = home.join(".var").join("app");
        let snap = home.join("snap");
        match browser_id {
            "firefox" => {
                out.push(cfg.join("mozilla").join("firefox"));
                out.push(
                    var.join("org.mozilla.firefox")
                        .join("config")
                        .join("mozilla")
                        .join("firefox"),
                );
                out.push(home.join(".mozilla").join("firefox"));
                out.push(
                    var.join("org.mozilla.firefox")
                        .join(".mozilla")
                        .join("firefox"),
                );
                out.push(
                    snap.join("firefox")
                        .join("common")
                        .join(".mozilla")
                        .join("firefox"),
                );
            }
            "librewolf" => {
                out.push(cfg.join("librewolf").join("librewolf"));
                out.push(
                    var.join("io.gitlab.librewolf-community")
                        .join("config")
                        .join("librewolf")
                        .join("librewolf"),
                );
                out.push(home.join(".librewolf"));
                out.push(
                    var.join("io.gitlab.librewolf-community")
                        .join(".librewolf"),
                );
            }
            "waterfox" => {
                out.push(home.join(".waterfox"));
                out.push(var.join("net.waterfox.waterfox").join(".waterfox"));
            }
            "chrome" => {
                out.push(cfg.join("google-chrome"));
                out.push(
                    var.join("com.google.Chrome")
                        .join("config")
                        .join("google-chrome"),
                );
                out.push(
                    var.join("com.google.ChromeDev")
                        .join("config")
                        .join("google-chrome-unstable"),
                );
            }
            "chromium" => {
                out.push(cfg.join("chromium"));
                out.push(
                    var.join("org.chromium.Chromium")
                        .join("config")
                        .join("chromium"),
                );
                out.push(
                    var.join("io.github.ungoogled_software.ungoogled_chromium")
                        .join("config")
                        .join("chromium"),
                );
                out.push(snap.join("chromium").join("common").join("chromium"));
            }
            "brave" => {
                out.push(cfg.join("BraveSoftware").join("Brave-Browser"));
                out.push(
                    var.join("com.brave.Browser")
                        .join("config")
                        .join("BraveSoftware")
                        .join("Brave-Browser"),
                );
            }
            "edge" => {
                out.push(cfg.join("microsoft-edge"));
                out.push(
                    var.join("com.microsoft.Edge")
                        .join("config")
                        .join("microsoft-edge"),
                );
            }
            "vivaldi" => {
                out.push(cfg.join("vivaldi"));
                out.push(var.join("com.vivaldi.Vivaldi").join("config").join("vivaldi"));
            }
            "opera" => {
                out.push(cfg.join("opera"));
                out.push(var.join("com.opera.Opera").join("config").join("opera"));
            }
            _ => {}
        }
    }
    out
}

fn find_cookie_dbs_under(root: &Path, engine: BrowserEngine) -> Vec<(PathBuf, u64)> {
    let target_name = match engine {
        BrowserEngine::Firefox => "cookies.sqlite",
        BrowserEngine::Chromium => "Cookies",
    };
    let mut found = Vec::new();
    let mut probe_dirs = vec![root.to_path_buf()];
    if let Ok(entries) = fs::read_dir(root) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                probe_dirs.push(p.clone());
                let net_sub = p.join("Network");
                if net_sub.is_dir() {
                    probe_dirs.push(net_sub);
                }
            }
        }
    }
    let root_net = root.join("Network");
    if root_net.is_dir() {
        probe_dirs.push(root_net);
    }
    if engine == BrowserEngine::Firefox {
        let profiles_dir = root.join("Profiles");
        if profiles_dir.is_dir()
            && let Ok(entries) = fs::read_dir(&profiles_dir)
        {
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir() {
                    probe_dirs.push(p);
                }
            }
        }
    }
    for dir in probe_dirs {
        let cand = dir.join(target_name);
        if let Ok(meta) = fs::metadata(&cand)
            && meta.is_file() {
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                found.push((cand, mtime));
            }
    }
    found.sort_by_key(|a| std::cmp::Reverse(a.1));
    found
}

/// Detect installed desktop browsers that have an accessible cookie database.
pub fn detect_cookie_browsers() -> Vec<CookieBrowserInfo> {
    let mut out = Vec::new();
    for def in COOKIE_BROWSER_DEFS {
        let mut best: Option<(PathBuf, u64)> = None;
        for root in candidate_browser_roots(def.id) {
            if !root.is_dir() {
                continue;
            }
            if let Some(top) = find_cookie_dbs_under(&root, def.engine).into_iter().next()
                && best.as_ref().map(|b| top.1 > b.1).unwrap_or(true) {
                    best = Some((root, top.1));
                }
        }
        if let Some((profile_path, _)) = best {
            out.push(CookieBrowserInfo {
                id: def.id.into(),
                label: def.label.into(),
                profile_path,
            });
        }
    }
    out
}

/// Load browser cookies from `"none"`, `"file"`, Firefox-family, or Chromium-family browsers.
/// When `target_url` is `Some(u)`, filters results strictly using RFC 6265 domain/path/secure/expiry rules.
pub fn load_browser_cookies(
    browser: &str,
    custom_file: Option<&Path>,
    target_url: Option<&str>,
) -> Result<Vec<StoredCookie>, CaptureError> {
    let key = browser.trim().to_ascii_lowercase();
    let cookies = match key.as_str() {
        "" | "none" => Vec::new(),
        "file" => {
            let p = custom_file.ok_or_else(|| {
                CaptureError::Cookie("cookies.txt file path is required for 'file' source".into())
            })?;
            read_netscape_cookies_file(p)?
        }
        other => {
            let def = COOKIE_BROWSER_DEFS
                .iter()
                .find(|d| d.id == other)
                .ok_or_else(|| CaptureError::Cookie(format!("unknown cookie browser: {other}")))?;
            extract_browser_def_cookies(def)?
        }
    };

    let now = Utc::now().timestamp();
    if let Some(url) = target_url {
        Ok(cookies
            .into_iter()
            .filter(|c| c.matches_url(url, now))
            .collect())
    } else {
        Ok(cookies
            .into_iter()
            .filter(|c| c.expires == 0 || c.expires >= now)
            .collect())
    }
}

fn extract_browser_def_cookies(def: &CookieBrowserDef) -> Result<Vec<StoredCookie>, CaptureError> {
    let mut candidates: Vec<(PathBuf, PathBuf, u64)> = Vec::new();
    for root in candidate_browser_roots(def.id) {
        if !root.is_dir() {
            continue;
        }
        for (db_path, mtime) in find_cookie_dbs_under(&root, def.engine) {
            candidates.push((root.clone(), db_path, mtime));
        }
    }
    candidates.sort_by_key(|a| std::cmp::Reverse(a.2));
    if candidates.is_empty() {
        return Err(CaptureError::Cookie(format!(
            "no {} cookie database found",
            def.label
        )));
    }
    let mut last_err = None;
    for (root, db_path, _) in candidates {
        let res = match def.engine {
            BrowserEngine::Firefox => read_firefox_cookies_db(&db_path),
            BrowserEngine::Chromium => read_chromium_cookies_db(&db_path, &root, def),
        };
        match res {
            Ok(list) if !list.is_empty() => return Ok(list),
            Ok(_) => {}
            Err(e) => {
                debug!(browser = def.id, err = %e, "cookie DB candidate failed");
                last_err = Some(e);
            }
        }
    }
    if let Some(err) = last_err {
        Err(err)
    } else {
        Ok(Vec::new())
    }
}

/// Copy a live SQLite DB (+ `-wal` and `-shm` siblings if present) into a private temporary dir
/// so reading never contends with an open browser's SQLite lock.
struct TempSqliteCopy {
    dir: PathBuf,
    db_path: PathBuf,
}

impl TempSqliteCopy {
    fn copy_from(src_db: &Path) -> Result<Self, CaptureError> {
        let base_tmp = env::temp_dir().join(format!(
            "aether-ck-{}",
            &Uuid::new_v4().simple().to_string()[..12]
        ));
        create_private_temp_dir(&base_tmp)?;

        let db_name = src_db
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("cookies.sqlite");
        let dst_db = base_tmp.join(db_name);
        if let Err(err) = copy_file_private(src_db, &dst_db) {
            let _ = safe_rmtree(&base_tmp);
            return Err(CaptureError::Cookie(format!(
                "could not copy cookie DB {}: {err}",
                src_db.display()
            )));
        }
        for suffix in ["-wal", "-shm"] {
            let mut side_src = src_db.as_os_str().to_os_string();
            side_src.push(suffix);
            let side_p = PathBuf::from(side_src);
            if side_p.is_file() {
                let mut side_dst = dst_db.as_os_str().to_os_string();
                side_dst.push(suffix);
                let _ = copy_file_private(&side_p, &PathBuf::from(&side_dst));
            }
        }
        Ok(Self {
            dir: base_tmp,
            db_path: dst_db,
        })
    }
}

impl Drop for TempSqliteCopy {
    fn drop(&mut self) {
        let _ = safe_rmtree(&self.dir);
    }
}

/// Read cookies from a Firefox/LibreWolf/Waterfox `cookies.sqlite` file (copied to temp first).
pub fn read_firefox_cookies_db(db_path: &Path) -> Result<Vec<StoredCookie>, CaptureError> {
    let copied = TempSqliteCopy::copy_from(db_path)?;
    let conn = Connection::open_with_flags(&copied.db_path, OpenFlags::SQLITE_OPEN_READ_WRITE)
        .map_err(|e| CaptureError::Cookie(format!("SQLite open failed: {e}")))?;

    let mut stmt = conn
        .prepare("SELECT host, path, isSecure, isHttpOnly, expiry, name, value FROM moz_cookies")
        .map_err(|e| CaptureError::Cookie(format!("Firefox moz_cookies query failed: {e}")))?;

    let rows = stmt
        .query_map([], |row| {
            let host: String = row.get(0)?;
            let path: String = row.get(1)?;
            let is_secure: i64 = row.get(2)?;
            let is_http_only: i64 = row.get(3)?;
            let expiry_raw: i64 = row.get(4).unwrap_or(0);
            let name: String = row.get(5)?;
            let value: String = row.get(6)?;
            Ok((host, path, is_secure, is_http_only, expiry_raw, name, value))
        })
        .map_err(|e| CaptureError::Cookie(format!("Firefox query iteration failed: {e}")))?;

    let mut out = Vec::new();
    for item in rows.flatten() {
        let (host, path, is_secure, is_http_only, expiry_raw, name, value) = item;
        // Handle both seconds and millisecond timestamps cleanly
        let expires = if expiry_raw <= 0 {
            0
        } else if expiry_raw > 10_000_000_000 {
            (expiry_raw / 1000).min(MAX_COOKIE_EXPIRY_UNIX)
        } else {
            expiry_raw.min(MAX_COOKIE_EXPIRY_UNIX)
        };
        let ck = StoredCookie {
            include_subdomains: host.starts_with('.'),
            domain: host,
            path,
            secure: is_secure != 0,
            http_only: is_http_only != 0,
            expires,
            name,
            value,
        };
        if let Some(clean) = ck.sanitized() {
            out.push(clean);
        }
    }
    Ok(out)
}

/// Strip Chromium >= 130 (cookie DB meta version >= 24) 32-byte `SHA256(host_key)` prefix if present.
pub fn strip_chromium_v24_domain_hash<'a>(
    plaintext: &'a [u8],
    host_key: &str,
    meta_version: i64,
) -> &'a [u8] {
    if meta_version >= 24 && plaintext.len() >= 32 {
        let expected = Sha256::digest(host_key.as_bytes());
        if plaintext[..32] == expected[..] {
            return &plaintext[32..];
        }
    }
    plaintext
}

/// Derive a 16-byte AES-128 key for Chromium Linux v10/v11 using PBKDF2-HMAC-SHA1 (`saltysalt`, 1 iter).
pub fn derive_chromium_linux_key(password: &[u8]) -> [u8; 16] {
    let mut key = [0u8; 16];
    let _ = pbkdf2::<Hmac<Sha1>>(password, b"saltysalt", 1, &mut key);
    key
}

/// Decrypt a Chromium Linux `v10` or `v11` AES-128-CBC encrypted cookie blob (IV = 16 ASCII spaces).
pub fn decrypt_chromium_linux_value(
    encrypted: &[u8],
    password: &[u8],
    host_key: &str,
    meta_version: i64,
) -> Option<String> {
    if encrypted.len() < 3 + 16 {
        return None;
    }
    let prefix = &encrypted[..3];
    if prefix != b"v10" && prefix != b"v11" {
        return None;
    }
    let ciphertext = &encrypted[3..];
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return None;
    }
    let key = derive_chromium_linux_key(password);
    let iv = [b' '; 16];
    let mut buf = ciphertext.to_vec();
    let plain = cbc::Decryptor::<Aes128>::new(&key.into(), &iv.into())
        .decrypt_padded::<Pkcs7>(&mut buf)
        .ok()?;
    let trimmed = strip_chromium_v24_domain_hash(plain, host_key, meta_version);
    std::str::from_utf8(trimmed).ok().map(str::to_string)
}

/// Decrypt a Chromium Windows `v10`/`v11` AES-256-GCM encrypted cookie blob
/// (`3-byte version || 12-byte nonce || ciphertext || 16-byte tag`).
pub fn decrypt_chromium_windows_gcm_value(
    encrypted: &[u8],
    master_key: &[u8],
    host_key: &str,
    meta_version: i64,
) -> Option<String> {
    if master_key.len() != 32 || encrypted.len() < 3 + 12 + 16 {
        return None;
    }
    let prefix = &encrypted[..3];
    if prefix != b"v10" && prefix != b"v11" {
        return None;
    }
    let nonce_bytes = &encrypted[3..15];
    let ciphertext = &encrypted[15..];
    let cipher = Aes256Gcm::new_from_slice(master_key).ok()?;
    let nonce_arr: [u8; 12] = nonce_bytes.try_into().ok()?;
    let nonce = Nonce::from(nonce_arr);
    let plain = cipher.decrypt(&nonce, ciphertext).ok()?;
    let trimmed = strip_chromium_v24_domain_hash(&plain, host_key, meta_version);
    std::str::from_utf8(trimmed).ok().map(str::to_string)
}

/// Compute a short SHA-256 hex digest for cache/file signatures.
pub fn cookie_path_fingerprint(path: &Path) -> String {
    let digest = Sha256::digest(path.to_string_lossy().as_bytes());
    hex::encode(&digest[..6])
}

/// Parse Chromium `Local State` JSON and extract the base64-decoded DPAPI-wrapped master key blob.
pub fn extract_local_state_dpapi_blob(local_state_json: &str) -> Option<Vec<u8>> {
    let val: serde_json::Value = serde_json::from_str(local_state_json).ok()?;
    let b64 = val
        .get("os_crypt")
        .and_then(|o| o.get("encrypted_key"))
        .and_then(|v| v.as_str())?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .ok()?;
    raw.strip_prefix(b"DPAPI").map(|s| s.to_vec())
}

#[cfg(windows)]
fn dpapi_unprotect(dpapi_blob: &[u8]) -> Option<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptUnprotectData, CRYPT_INTEGER_BLOB};

    if dpapi_blob.is_empty() {
        return None;
    }
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: dpapi_blob.len() as u32,
        pbData: dpapi_blob.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return None;
    }
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let res = slice.to_vec();
    unsafe {
        let _ = LocalFree(out_blob.pbData as _);
    }
    Some(res)
}

#[cfg(not(windows))]
fn dpapi_unprotect(_dpapi_blob: &[u8]) -> Option<Vec<u8>> {
    None
}

fn load_windows_chromium_master_key(profile_root: &Path) -> Option<Vec<u8>> {
    let local_state = profile_root.join("Local State");
    let text = fs::read_to_string(win_long_fs_path(&local_state)).ok()?;
    let dpapi_blob = extract_local_state_dpapi_blob(&text)?;
    let key = dpapi_unprotect(&dpapi_blob)?;
    if key.len() == 32 {
        Some(key)
    } else {
        None
    }
}

fn load_linux_chromium_v11_secret(def: &CookieBrowserDef) -> Option<Vec<u8>> {
    #[cfg(not(windows))]
    {
        for service in def.keyring_services {
            for user in def.keyring_users {
                if let Ok(entry) = keyring::Entry::new(service, user) {
                    if let Ok(secret) = entry.get_password()
                        && !secret.is_empty() {
                            return Some(secret.into_bytes());
                        }
                    if let Ok(secret) = entry.get_secret()
                        && !secret.is_empty() {
                            return Some(secret);
                        }
                }
            }
        }
        None
    }
    #[cfg(windows)]
    {
        let _ = def;
        None
    }
}

fn webkit_utc_to_unix(expires_utc: i64) -> i64 {
    if expires_utc <= 0 {
        return 0;
    }
    let unix_secs = (expires_utc / 1_000_000) - WEBKIT_TO_UNIX_EPOCH_SECS;
    if unix_secs <= 0 {
        0
    } else {
        unix_secs.min(MAX_COOKIE_EXPIRY_UNIX)
    }
}

fn read_chromium_cookies_db(
    db_path: &Path,
    profile_root: &Path,
    def: &CookieBrowserDef,
) -> Result<Vec<StoredCookie>, CaptureError> {
    let copied = TempSqliteCopy::copy_from(db_path)?;
    let conn = Connection::open_with_flags(&copied.db_path, OpenFlags::SQLITE_OPEN_READ_WRITE)
        .map_err(|e| CaptureError::Cookie(format!("Chromium SQLite open failed: {e}")))?;

    let meta_version: i64 = conn
        .query_row("SELECT value FROM meta WHERE key = 'version'", [], |row| {
            let v: String = row.get(0)?;
            Ok(v.parse::<i64>().unwrap_or(0))
        })
        .unwrap_or(0);

    let win_master_key = if cfg!(windows) {
        load_windows_chromium_master_key(profile_root)
    } else {
        None
    };
    let mut linux_v11_secret: Option<Option<Vec<u8>>> = None;

    let mut stmt = conn
        .prepare(
            "SELECT host_key, path, is_secure, is_httponly, expires_utc, name, value, encrypted_value FROM cookies",
        )
        .map_err(|e| CaptureError::Cookie(format!("Chromium cookies query failed: {e}")))?;

    let rows = stmt
        .query_map([], |row| {
            let host_key: String = row.get(0)?;
            let path: String = row.get(1)?;
            let is_secure: i64 = row.get(2)?;
            let is_http_only: i64 = row.get(3)?;
            let expires_utc: i64 = row.get(4).unwrap_or(0);
            let name: String = row.get(5)?;
            let value: String = row.get(6).unwrap_or_default();
            let encrypted: Vec<u8> = row.get(7).unwrap_or_default();
            Ok((
                host_key,
                path,
                is_secure,
                is_http_only,
                expires_utc,
                name,
                value,
                encrypted,
            ))
        })
        .map_err(|e| CaptureError::Cookie(format!("Chromium query iteration failed: {e}")))?;

    let mut out = Vec::new();
    let mut failed_decrypt = 0usize;
    for item in rows.flatten() {
        let (host_key, path, is_secure, is_http_only, expires_utc, name, value, encrypted) = item;
        let final_val = if !value.is_empty() {
            Some(value)
        } else if encrypted.is_empty() {
            Some(String::new())
        } else if cfg!(windows) {
            if let Some(ref mk) = win_master_key {
                decrypt_chromium_windows_gcm_value(&encrypted, mk, &host_key, meta_version)
            } else {
                dpapi_unprotect(&encrypted)
                    .and_then(|b| String::from_utf8(b).ok())
            }
        } else if encrypted.starts_with(b"v10") {
            decrypt_chromium_linux_value(&encrypted, b"peanuts", &host_key, meta_version)
        } else if encrypted.starts_with(b"v11") {
            let secret = linux_v11_secret
                .get_or_insert_with(|| load_linux_chromium_v11_secret(def))
                .as_deref();
            match secret {
                Some(pw) => decrypt_chromium_linux_value(&encrypted, pw, &host_key, meta_version),
                None => decrypt_chromium_linux_value(&encrypted, b"peanuts", &host_key, meta_version),
            }
        } else {
            None
        };

        let Some(val) = final_val else {
            failed_decrypt += 1;
            continue;
        };
        let ck = StoredCookie {
            include_subdomains: host_key.starts_with('.'),
            domain: host_key,
            path,
            secure: is_secure != 0,
            http_only: is_http_only != 0,
            expires: webkit_utc_to_unix(expires_utc),
            name,
            value: val,
        };
        if let Some(clean) = ck.sanitized() {
            out.push(clean);
        }
    }

    if out.is_empty() && failed_decrypt > 0 {
        warn!(
            browser = def.id,
            failed_decrypt, "Chromium cookies present but could not be decrypted"
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::Aead;
    use cbc::cipher::BlockModeEncrypt;
    use tempfile::tempdir;

    #[test]
    fn netscape_cookie_sanitization_float_expiry_clamping_and_rfc6265_scoping() {
        let raw = concat!(
            "# Netscape HTTP Cookie File\n",
            "#HttpOnly_.example.com\tTRUE\t/app\tTRUE\t1893456000.75\tsid\tval\textra_tab\r\n",
            "hostonly.example.com\tFALSE\t/\tFALSE\tInfinity\tsess\tok\n",
            ".example.com\tTRUE\t/\tTRUE\tNaN\tnan_exp\tsafe\n",
            ".example.com\tTRUE\t/\tFALSE\t1e500\thuge_exp\tsafe2\n",
            ".example.com\tTRUE\t/\tFALSE\t-100\tneg_exp\tsafe3\n",
            "bad\rdomain.com\tFALSE\t/\tFALSE\t0\tx\ty\n",
            ".github.io\tTRUE\t/\tFALSE\t0\tpub_suf\tblocked\n",
            ".co.uk\tTRUE\t/\tFALSE\t0\tpub_suf2\tblocked\n",
        );
        let cookies = parse_netscape_cookies(raw);
        assert_eq!(cookies.len(), 7);

        let sid = cookies.iter().find(|c| c.name == "sid").unwrap();
        assert!(sid.http_only);
        assert!(sid.secure);
        assert_eq!(sid.expires, 1_893_456_000);
        assert_eq!(sid.value, "val extra_tab", "extra tab sanitized to space");

        let sess = cookies.iter().find(|c| c.name == "sess").unwrap();
        assert_eq!(sess.expires, 0, "Infinity expiry clamped to session cookie 0");

        let nan_c = cookies.iter().find(|c| c.name == "nan_exp").unwrap();
        assert_eq!(nan_c.expires, 0);

        let neg_c = cookies.iter().find(|c| c.name == "neg_exp").unwrap();
        assert_eq!(neg_c.expires, 0);

        // RFC 6265 checks:
        let now = 1_700_000_000;
        // Secure cookie MUST match https:// and MUST NOT match http://
        assert!(sid.matches_url("https://sub.example.com/app/dl", now));
        assert!(!sid.matches_url("http://sub.example.com/app/dl", now));
        // Path boundary: /app must NOT match /app2
        assert!(!sid.matches_url("https://sub.example.com/app2", now));
        // Host-only cookie MUST NOT match subdomain
        assert!(sess.matches_url("http://hostonly.example.com/", now));
        assert!(!sess.matches_url("http://sub.hostonly.example.com/", now));
        // Public suffix cookies MUST NOT match arbitrary tenant subdomains
        let gh = cookies.iter().find(|c| c.name == "pub_suf").unwrap();
        assert!(!gh.matches_url("https://victim.github.io/", now));
        let uk = cookies.iter().find(|c| c.name == "pub_suf2").unwrap();
        assert!(!uk.matches_url("https://bank.co.uk/", now));

        // Header builder enforces RFC 6265 and longest-path ordering
        let hdr = cookie_header_for_url_at(&cookies, "https://sub.example.com/app/file", now);
        assert!(hdr.starts_with("sid=val extra_tab"), "longest path cookie first: {hdr}");
        assert!(!hdr.contains("sess="));
    }

    #[test]
    fn netscape_writer_enforces_0600_and_roundtrips() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("capture-cookies.txt");
        let input = vec![StoredCookie {
            domain: ".filehost.test".into(),
            include_subdomains: true,
            path: "/dl".into(),
            secure: true,
            http_only: true,
            expires: 2_000_000_000,
            name: "auth".into(),
            value: "tok123".into(),
        }];
        save_capture_cookies_at(&file, &input).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "cookies file must be mode 0o600");
        }
        let loaded = load_browser_cookies("file", Some(&file), Some("https://cdn.filehost.test/dl/x"))
            .unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].name, "auth");
        assert_eq!(loaded[0].value, "tok123");

        // HTTP must NOT receive secure cookie
        let loaded_http =
            load_browser_cookies("file", Some(&file), Some("http://cdn.filehost.test/dl/x"))
                .unwrap();
        assert!(loaded_http.is_empty());

        // "none" returns empty cleanly
        assert!(load_browser_cookies("none", None, None).unwrap().is_empty());
    }

    #[test]
    fn firefox_sqlite_extraction_copies_db_and_reads_cookies() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("cookies.sqlite");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "CREATE TABLE moz_cookies (host TEXT, path TEXT, isSecure INTEGER, isHttpOnly INTEGER, expiry INTEGER, name TEXT, value TEXT)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO moz_cookies VALUES ('.example.org', '/', 1, 1, 2000000000, 'cf_clearance', 'abc123')",
            [],
        )
        .unwrap();
        drop(conn);

        let cookies = read_firefox_cookies_db(&db_path).unwrap();
        assert_eq!(cookies.len(), 1);
        assert_eq!(cookies[0].name, "cf_clearance");
        assert_eq!(cookies[0].value, "abc123");
        assert!(cookies[0].secure);
        assert!(cookies[0].http_only);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let copied = TempSqliteCopy::copy_from(&db_path).unwrap();
            let dir_mode = fs::metadata(&copied.dir).unwrap().permissions().mode() & 0o777;
            let file_mode = fs::metadata(&copied.db_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700, "temp sqlite copy dir must be mode 0o700");
            assert_eq!(file_mode, 0o600, "temp sqlite copy file must be mode 0o600");
        }
    }

    #[test]
    fn chromium_linux_cbc_and_windows_gcm_decryption_with_v24_domain_hash() {
        // 1. Linux v10 AES-128-CBC (PBKDF2-HMAC-SHA1 "peanuts") + v24 32-byte SHA-256(host_key) prefix
        let host_key = ".example.com";
        let secret_val = b"session_token_v10";
        let mut plain_v24 = Sha256::digest(host_key.as_bytes()).to_vec();
        plain_v24.extend_from_slice(secret_val);

        let key = derive_chromium_linux_key(b"peanuts");
        let iv = [b' '; 16];
        let mut buf = vec![0u8; plain_v24.len() + 16];
        buf[..plain_v24.len()].copy_from_slice(&plain_v24);
        let ct = cbc::Encryptor::<Aes128>::new(&key.into(), &iv.into())
            .encrypt_padded::<Pkcs7>(&mut buf, plain_v24.len())
            .unwrap();
        let mut blob_v10 = b"v10".to_vec();
        blob_v10.extend_from_slice(ct);

        let dec_linux = decrypt_chromium_linux_value(&blob_v10, b"peanuts", host_key, 24);
        assert_eq!(dec_linux.as_deref(), Some("session_token_v10"));

        // 2. Windows v10 AES-256-GCM + v24 32-byte SHA-256(host_key) prefix
        let master_key = [0x42u8; 32];
        let nonce_bytes = [0x11u8; 12];
        let cipher = Aes256Gcm::new_from_slice(&master_key).unwrap();
        let nonce = Nonce::from(nonce_bytes);
        let gcm_ct = cipher.encrypt(&nonce, plain_v24.as_slice()).unwrap();
        let mut win_blob = b"v10".to_vec();
        win_blob.extend_from_slice(&nonce_bytes);
        win_blob.extend_from_slice(&gcm_ct);

        let dec_win = decrypt_chromium_windows_gcm_value(&win_blob, &master_key, host_key, 24);
        assert_eq!(dec_win.as_deref(), Some("session_token_v10"));

        // Local State DPAPI extraction
        let mut raw_dpapi = b"DPAPI".to_vec();
        raw_dpapi.extend_from_slice(b"wrapped_key_bytes");
        let b64 = base64::engine::general_purpose::STANDARD.encode(&raw_dpapi);
        let ls_json = serde_json::json!({ "os_crypt": { "encrypted_key": b64 } }).to_string();
        assert_eq!(
            extract_local_state_dpapi_blob(&ls_json),
            Some(b"wrapped_key_bytes".to_vec())
        );
    }

    #[test]
    fn firefox_profiles_subdir_discovery_finds_windows_style_profile_dbs() {
        let dir = tempdir().unwrap();
        let prof_dir = dir
            .path()
            .join("Profiles")
            .join("ab12cd34.default-release");
        fs::create_dir_all(&prof_dir).unwrap();
        let db = prof_dir.join("cookies.sqlite");
        fs::write(&db, b"stub").unwrap();

        let found = find_cookie_dbs_under(dir.path(), BrowserEngine::Firefox);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, db);

        // Chromium search should NOT treat arbitrary Profiles/ subdirs as Firefox profiles
        let found_chr = find_cookie_dbs_under(dir.path(), BrowserEngine::Chromium);
        assert!(found_chr.is_empty());
    }

    #[test]
    fn sqlite_wal_uncheckpointed_copy_reads_live_firefox_and_chromium_dbs() {
        // Firefox WAL DB with uncheckpointed rows (open writer + missing -shm sibling)
        let dir_ff = tempdir().unwrap();
        let ff_db = dir_ff.path().join("cookies.sqlite");
        let conn_ff = Connection::open(&ff_db).unwrap();
        conn_ff
            .execute_batch(
                "PRAGMA journal_mode=WAL;
                 PRAGMA wal_autocheckpoint=0;
                 CREATE TABLE moz_cookies (host TEXT, path TEXT, isSecure INTEGER, isHttpOnly INTEGER, expiry INTEGER, name TEXT, value TEXT);
                 INSERT INTO moz_cookies VALUES ('.wal-test.org', '/', 1, 1, 2000000000, 'wal_ck', 'from_wal');",
            )
            .unwrap();
        // Copy only main DB + -wal (omitting -shm) into a snapshot dir to force SQLite WAL recovery
        let snap_ff = tempdir().unwrap();
        let snap_ff_db = snap_ff.path().join("cookies.sqlite");
        fs::copy(&ff_db, &snap_ff_db).unwrap();
        let ff_wal = PathBuf::from(format!("{}-wal", ff_db.display()));
        assert!(ff_wal.is_file(), "WAL file must exist for uncheckpointed DB");
        fs::copy(&ff_wal, PathBuf::from(format!("{}-wal", snap_ff_db.display()))).unwrap();

        let ff_cookies = read_firefox_cookies_db(&snap_ff_db).unwrap();
        assert_eq!(ff_cookies.len(), 1);
        assert_eq!(ff_cookies[0].name, "wal_ck");
        assert_eq!(ff_cookies[0].value, "from_wal");
        drop(conn_ff);

        // Chromium WAL DB with uncheckpointed rows (omitting -shm)
        let dir_ch = tempdir().unwrap();
        let ch_db = dir_ch.path().join("Cookies");
        let conn_ch = Connection::open(&ch_db).unwrap();
        conn_ch
            .execute_batch(
                "PRAGMA journal_mode=WAL;
                 PRAGMA wal_autocheckpoint=0;
                 CREATE TABLE meta (key TEXT, value TEXT);
                 INSERT INTO meta VALUES ('version', '23');
                 CREATE TABLE cookies (host_key TEXT, path TEXT, is_secure INTEGER, is_httponly INTEGER, expires_utc INTEGER, name TEXT, value TEXT, encrypted_value BLOB);
                 INSERT INTO cookies VALUES ('.chr-wal.org', '/', 1, 0, 0, 'chr_ck', 'plain_wal', X'');",
            )
            .unwrap();
        let snap_ch = tempdir().unwrap();
        let snap_ch_db = snap_ch.path().join("Cookies");
        fs::copy(&ch_db, &snap_ch_db).unwrap();
        let ch_wal = PathBuf::from(format!("{}-wal", ch_db.display()));
        assert!(ch_wal.is_file(), "Chromium WAL file must exist");
        fs::copy(&ch_wal, PathBuf::from(format!("{}-wal", snap_ch_db.display()))).unwrap();

        let chrome_def = COOKIE_BROWSER_DEFS
            .iter()
            .find(|d| d.id == "chrome")
            .unwrap();
        let ch_cookies = read_chromium_cookies_db(&snap_ch_db, snap_ch.path(), chrome_def).unwrap();
        assert_eq!(ch_cookies.len(), 1);
        assert_eq!(ch_cookies[0].name, "chr_ck");
        assert_eq!(ch_cookies[0].value, "plain_wal");
        drop(conn_ch);
    }
}
