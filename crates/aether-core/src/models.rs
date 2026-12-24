// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Domain data models, validation bounds, and UI snapshot structures.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::platform::default_download_dir;
use crate::security::{redact_proxy_secrets, sanitize_filename};

pub const VALID_COOKIES_BROWSERS: &[&str] = &[
    "none",
    "file",
    "firefox",
    "librewolf",
    "waterfox",
    "chrome",
    "chromium",
    "brave",
    "edge",
    "vivaldi",
    "opera",
];

pub const VALID_TORRENT_ENGINES: &[&str] = &[
    "auto",
    "native",
    "libtorrent",
    "qbittorrent",
    "transmission",
    "rtorrent",
    "aria2c",
];

pub const VALID_CAPTURE_BROWSERS: &[&str] = &[
    "auto", "chrome", "chromium", "brave", "vivaldi", "edge", "opera",
];

pub const VALID_DEBRID_PROVIDERS: &[&str] = &[
    "none",
    "realdebrid",
    "alldebrid",
    "torbox",
    "debridlink",
    "premiumize",
];

pub const VALID_LANGUAGES: &[&str] = &[
    "auto", "en", "de", "es", "fr", "pt", "it", "ru", "pl", "tr", "ja", "zh", "ko",
];

pub const VALID_PROXY_MODES: &[&str] = &["off", "auto_rotate", "always_proxy"];

pub const VALID_THEMES: &[&str] = &["dark", "light"];
pub const VALID_GLOW_INTENSITIES: &[&str] = &["none", "subtle", "vivid", "ultra"];
pub const VALID_CARD_DENSITIES: &[&str] = &["comfortable", "compact"];
pub const VALID_QUALITIES: &[&str] = &[
    "best",
    "2160p",
    "1440p",
    "1080p",
    "720p",
    "480p",
    "360p",
    "audio_mp3",
    "audio_flac",
];

pub fn unix_now_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

pub fn new_short_id() -> String {
    let hex = Uuid::new_v4().simple().to_string();
    hex[..12].to_string()
}

/// Sanitize a display route label, stripping any embedded credentials.
pub fn sanitize_route_label(label: &str) -> String {
    let clean = redact_proxy_secrets(label.trim(), &[]);
    if clean.len() > 80 {
        let mut end = 80;
        while end > 0 && !clean.is_char_boundary(end) {
            end -= 1;
        }
        clean[..end].to_string()
    } else {
        clean
    }
}

/// Infer a canonical AetherDL category from a filename extension or MIME type.
pub fn infer_category(filename: &str, mime: &str) -> String {
    let lower_name = filename.to_ascii_lowercase();
    let lower_mime = mime.to_ascii_lowercase();

    if lower_mime.starts_with("video/") {
        return "video".into();
    }
    if lower_mime.starts_with("audio/") {
        return "audio".into();
    }
    if lower_mime.starts_with("image/") {
        return "image".into();
    }

    let ext = lower_name.rsplit('.').next().unwrap_or("");
    match ext {
        "mp4" | "mkv" | "webm" | "avi" | "mov" | "flv" | "wmv" | "m4v" | "ts" | "m2ts"
        | "mpg" | "mpeg" | "ogv" => "video".into(),
        "mp3" | "flac" | "wav" | "ogg" | "opus" | "m4a" | "aac" | "wma" | "aiff" | "alac" => {
            "audio".into()
        }
        "zip" | "rar" | "7z" | "tar" | "gz" | "tgz" | "xz" | "txz" | "bz2" | "tbz2" | "zst"
        | "tzst" | "lz4" | "cab" | "001" | "r00" | "z01" => "archive".into(),
        "exe" | "msi" | "appimage" | "deb" | "rpm" | "dmg" | "pkg" | "apk" | "ipa" | "iso"
        | "img" | "bin" | "run" | "sh" | "flatpak" | "snap" | "jar" | "dll" | "so" => {
            "software".into()
        }
        "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "odt" | "ods" | "odp"
        | "txt" | "md" | "rtf" | "csv" | "epub" | "mobi" | "azw3" | "djvu" | "json" | "xml" => {
            "document".into()
        }
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "avif" | "svg" | "bmp" | "ico" | "tiff"
        | "tif" | "heic" | "heif" | "psd" | "raw" | "cr2" | "nef" => "image".into(),
        _ => "other".into(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DownloadStatus {
    #[default]
    Queued,
    Downloading,
    Paused,
    Extracting,
    Completed,
    Failed,
    Seeding,
}

impl DownloadStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Downloading => "downloading",
            Self::Paused => "paused",
            Self::Extracting => "extracting",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Seeding => "seeding",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "queued" => Self::Queued,
            "downloading" => Self::Downloading,
            "paused" => Self::Paused,
            "extracting" => Self::Extracting,
            "completed" => Self::Completed,
            "failed" => Self::Failed,
            "seeding" => Self::Seeding,
            _ => Self::Queued,
        }
    }

    pub fn is_active(self) -> bool {
        matches!(self, Self::Downloading | Self::Extracting | Self::Seeding)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChunkState {
    pub id: u32,
    pub start: u64,
    pub end: u64,
    pub current: u64,
}

impl ChunkState {
    pub fn total_bytes(&self) -> u64 {
        if self.end >= self.start {
            (self.end - self.start).saturating_add(1)
        } else {
            0
        }
    }

    pub fn downloaded_bytes(&self) -> u64 {
        if self.end < self.start {
            return 0;
        }
        let clamped = self.current.clamp(self.start, self.end.saturating_add(1));
        clamped.saturating_sub(self.start)
    }

    pub fn is_complete(&self) -> bool {
        self.current > self.end
    }
}

/// Validate a saved chunk slice array. If ANY entry is invalid, returns `None`
/// (signaling the caller to discard corrupt chunks and reset `downloaded_bytes = 0`).
pub fn clean_chunks(raw: &[ChunkState]) -> Option<Vec<ChunkState>> {
    if raw.is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::with_capacity(raw.len());
    for c in raw {
        if c.end == u64::MAX || c.end < c.start {
            return None;
        }
        let current = c.current.clamp(c.start, c.end.saturating_add(1));
        out.push(ChunkState {
            id: c.id,
            start: c.start,
            end: c.end,
            current,
        });
    }
    Some(out)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadItem {
    pub id: String,
    pub url: String,
    pub resolved_url: String,
    pub filename: String,
    pub package_name: String,
    pub save_dir: String,
    pub engine: String,
    pub format_id: String,
    pub quality_label: String,
    pub category: String,
    pub thumbnail: String,
    pub total_bytes: u64,
    pub downloaded_bytes: u64,
    pub speed_bps: f64,
    pub eta_seconds: u64,
    pub status: DownloadStatus,
    pub error: String,
    pub chunks: Vec<ChunkState>,
    pub supports_range: bool,
    pub created_at: f64,
    pub completed_at: Option<f64>,
    pub auto_extract: bool,
    pub priority: i32,
    pub sha256: String,
    pub bitrate_kbps: u32,
    pub is_live: bool,
    pub live_from_start: bool,
    pub container: String,
    pub codec: String,
    pub ydl_format_spec: String,
    pub extra_headers: HashMap<String, String>,
    pub host_key: String,
    pub quota_reset_at: f64,
    pub seeders: u32,
    pub peers: u32,
    pub upload_bps: f64,
    pub share_ratio: f64,
    pub torrent_gid: String,
    pub etag: String,
    pub last_modified: String,
    pub password_protected: bool,
    pub uploaded_bytes: u64,
    pub seeding_elapsed_secs: f64,
    pub route_id: String,
    pub route_label: String,
    pub extracted_dir: String,
}

impl DownloadItem {
    pub fn new(url: String, filename: String, save_dir: String) -> Self {
        let safe_name = sanitize_filename(&filename);
        let category = infer_category(&safe_name, "");
        Self {
            id: new_short_id(),
            url,
            resolved_url: String::new(),
            filename: safe_name,
            package_name: "Direct Downloads".into(),
            save_dir: if save_dir.trim().is_empty() {
                default_download_dir().to_string_lossy().into_owned()
            } else {
                save_dir
            },
            engine: "http".into(),
            format_id: "best".into(),
            quality_label: "Original".into(),
            category,
            thumbnail: String::new(),
            total_bytes: 0,
            downloaded_bytes: 0,
            speed_bps: 0.0,
            eta_seconds: 0,
            status: DownloadStatus::Queued,
            error: String::new(),
            chunks: Vec::new(),
            supports_range: false,
            created_at: unix_now_f64(),
            completed_at: None,
            auto_extract: true,
            priority: 0,
            sha256: String::new(),
            bitrate_kbps: 0,
            is_live: false,
            live_from_start: false,
            container: "auto".into(),
            codec: "auto".into(),
            ydl_format_spec: String::new(),
            extra_headers: HashMap::new(),
            host_key: String::new(),
            quota_reset_at: 0.0,
            seeders: 0,
            peers: 0,
            upload_bps: 0.0,
            share_ratio: 0.0,
            torrent_gid: String::new(),
            etag: String::new(),
            last_modified: String::new(),
            password_protected: false,
            uploaded_bytes: 0,
            seeding_elapsed_secs: 0.0,
            route_id: "direct".into(),
            route_label: String::new(),
            extracted_dir: String::new(),
        }
    }

    /// Return a sanitized copy suitable for UI display (strips secrets, auth headers, and raw `torrent-b64://`).
    pub fn sanitized_for_ui(&self) -> Self {
        let mut copy = self.clone();
        if copy.resolved_url.starts_with("torrent-b64://") {
            copy.resolved_url.clear();
        }
        copy.extra_headers.clear();
        copy.error = redact_proxy_secrets(&copy.error, &[]);
        copy.route_label = if copy.route_id == "direct" {
            String::new()
        } else {
            sanitize_route_label(&copy.route_label)
        };
        if !copy.speed_bps.is_finite() || copy.speed_bps < 0.0 {
            copy.speed_bps = 0.0;
        }
        if !copy.upload_bps.is_finite() || copy.upload_bps < 0.0 {
            copy.upload_bps = 0.0;
        }
        if !copy.share_ratio.is_finite() || copy.share_ratio < 0.0 {
            copy.share_ratio = 0.0;
        }
        copy
    }

    pub fn strip_sensitive_headers(&mut self) {
        self.extra_headers.retain(|k, _| {
            let kl = k.to_ascii_lowercase();
            kl != "cookie" && kl != "authorization" && kl != "proxy-authorization"
        });
    }

    pub fn progress_ratio(&self) -> f32 {
        if self.status == DownloadStatus::Completed || self.status == DownloadStatus::Seeding {
            return 1.0;
        }
        if self.total_bytes == 0 {
            return 0.0;
        }
        (self.downloaded_bytes as f64 / self.total_bytes as f64).clamp(0.0, 1.0) as f32
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaStreamInfo {
    pub format_id: String,
    pub ext: String,
    pub height: u32,
    pub fps: u32,
    pub vcodec: String,
    pub acodec: String,
    pub filesize: u64,
    pub tbr_kbps: u32,
    pub is_direct_https: bool,
    pub has_audio: bool,
    pub has_video: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrabbedItem {
    pub id: String,
    pub url: String,
    pub resolved_url: String,
    pub filename: String,
    pub package_name: String,
    pub size_bytes: u64,
    pub engine: String,
    pub category: String,
    pub thumbnail: String,
    pub duration: u64,
    pub uploader: String,
    pub formats: Vec<String>,
    pub selected_format: String,
    pub selected: bool,
    pub status: String, // "ready" | "analyzing" | "error"
    pub error: String,
    pub supports_range: bool,
    pub save_dir: String,
    pub size_by_format: HashMap<String, u64>,
    pub size_estimated: bool,
    pub bitrate_kbps: u32,
    pub fps: u32,
    pub is_live: bool,
    pub was_live: bool,
    pub live_from_start: bool,
    pub selected_container: String,
    pub selected_codec: String,
    pub available_containers: Vec<String>,
    pub available_codecs: Vec<String>,
    pub media_streams: Vec<MediaStreamInfo>,
    pub audio_streams: Vec<MediaStreamInfo>,
    pub resolved_format_spec: String,
    pub extra_headers: HashMap<String, String>,
    pub host_key: String,
    pub can_open_browser: bool,
    pub speed_tier: String, // "debrid" | "fast" | "standard" | "throttled" | ""
    pub route_id: String,
    pub route_label: String,
}

impl GrabbedItem {
    pub fn ready(url: String, filename: String) -> Self {
        let safe_name = sanitize_filename(&filename);
        let category = infer_category(&safe_name, "");
        Self {
            id: new_short_id(),
            url,
            resolved_url: String::new(),
            filename: safe_name,
            package_name: "Grabbed Links".into(),
            size_bytes: 0,
            engine: "http".into(),
            category,
            thumbnail: String::new(),
            duration: 0,
            uploader: String::new(),
            formats: Vec::new(),
            selected_format: "best".into(),
            selected: true,
            status: "ready".into(),
            error: String::new(),
            supports_range: false,
            save_dir: String::new(),
            size_by_format: HashMap::new(),
            size_estimated: false,
            bitrate_kbps: 0,
            fps: 0,
            is_live: false,
            was_live: false,
            live_from_start: false,
            selected_container: "auto".into(),
            selected_codec: "auto".into(),
            available_containers: Vec::new(),
            available_codecs: Vec::new(),
            media_streams: Vec::new(),
            audio_streams: Vec::new(),
            resolved_format_spec: String::new(),
            extra_headers: HashMap::new(),
            host_key: String::new(),
            can_open_browser: false,
            speed_tier: String::new(),
            route_id: "direct".into(),
            route_label: String::new(),
        }
    }

    pub fn error(url: String, message: String, can_open_browser: bool) -> Self {
        let mut item = Self::ready(url.clone(), url);
        item.status = "error".into();
        item.selected = false;
        item.error = redact_proxy_secrets(&message, &[]);
        item.can_open_browser = can_open_browser;
        item
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    pub download_dir: String,
    pub max_concurrent: u32,
    pub chunks_per_download: u32,
    pub speed_limit_kbps: u64,
    pub theme: String,
    pub glow_intensity: String,
    pub card_density: String,
    pub clipboard_monitor: bool,
    pub auto_extract: bool,
    pub archive_passwords: Vec<String>,
    pub deep_page_scan: bool,
    pub auto_start_direct: bool,
    pub auto_open_capture: bool,
    pub capture_browser: String,
    pub default_quality: String,
    pub cookies_browser: String,
    pub cookies_file: String,
    pub debrid_provider: String,
    pub debrid_api_key: String,
    pub premium_multi_chunk: bool,
    pub quota_auto_resume: bool,
    pub torrent_engine: String,
    pub torrent_upload_limit_kbps: u64,
    pub torrent_seed_ratio: f64,
    pub torrent_seed_time_mins: u32,
    pub torrent_max_peers: u32,
    pub torrent_listen_port: u16,
    pub torrent_enable_dht: bool,
    pub torrent_require_encryption: bool,
    pub torrent_sequential: bool,
    pub show_speed_graph: bool,
    pub notifications: bool,
    pub language: String,
    pub proxy_mode: String,
    pub proxy_bypass_debrid: bool,
    pub proxy_capture_affinity: bool,
    pub proxy_hosts_filter: String,
    pub dual_stack_failover: bool,
    pub auto_discover_local_proxies: bool,
    pub capture_auto_advance: bool,
    pub reconnect_enabled: bool,
    pub reconnect_command: String,
    pub reconnect_wait_for_active: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            download_dir: default_download_dir().to_string_lossy().into_owned(),
            max_concurrent: 3,
            chunks_per_download: 8,
            speed_limit_kbps: 0,
            theme: "dark".into(),
            glow_intensity: "vivid".into(),
            card_density: "comfortable".into(),
            clipboard_monitor: true,
            auto_extract: true,
            archive_passwords: Vec::new(),
            deep_page_scan: true,
            auto_start_direct: false,
            auto_open_capture: false,
            capture_browser: "auto".into(),
            default_quality: "best".into(),
            cookies_browser: "none".into(),
            cookies_file: String::new(),
            debrid_provider: "none".into(),
            debrid_api_key: String::new(),
            premium_multi_chunk: false,
            quota_auto_resume: true,
            torrent_engine: "auto".into(),
            torrent_upload_limit_kbps: 0,
            torrent_seed_ratio: 0.0,
            torrent_seed_time_mins: 0,
            torrent_max_peers: 200,
            torrent_listen_port: 6881,
            torrent_enable_dht: true,
            torrent_require_encryption: false,
            torrent_sequential: false,
            show_speed_graph: true,
            notifications: true,
            language: "auto".into(),
            proxy_mode: "off".into(),
            proxy_bypass_debrid: true,
            proxy_capture_affinity: true,
            proxy_hosts_filter: String::new(),
            dual_stack_failover: true,
            auto_discover_local_proxies: true,
            capture_auto_advance: true,
            reconnect_enabled: false,
            reconnect_command: String::new(),
            reconnect_wait_for_active: true,
        }
    }
}

impl AppSettings {
    /// Enforce all validation bounds and enum memberships matching v1.8.14 contracts.
    pub fn sanitize(&mut self) {
        if self.download_dir.trim().is_empty() {
            self.download_dir = default_download_dir().to_string_lossy().into_owned();
        }
        self.max_concurrent = self.max_concurrent.clamp(1, 10);
        self.chunks_per_download = self.chunks_per_download.clamp(1, 32);
        if !VALID_THEMES.contains(&self.theme.as_str()) {
            self.theme = "dark".into();
        }
        if !VALID_GLOW_INTENSITIES.contains(&self.glow_intensity.as_str()) {
            self.glow_intensity = "vivid".into();
        }
        if !VALID_CARD_DENSITIES.contains(&self.card_density.as_str()) {
            self.card_density = "comfortable".into();
        }
        if !VALID_CAPTURE_BROWSERS.contains(&self.capture_browser.as_str()) {
            self.capture_browser = "auto".into();
        }
        if !VALID_QUALITIES.contains(&self.default_quality.as_str()) {
            self.default_quality = "best".into();
        }
        if !VALID_COOKIES_BROWSERS.contains(&self.cookies_browser.as_str()) {
            self.cookies_browser = "none".into();
        }
        if !VALID_DEBRID_PROVIDERS.contains(&self.debrid_provider.as_str()) {
            self.debrid_provider = "none".into();
        }
        self.debrid_api_key = self.debrid_api_key.trim().to_string();
        if !VALID_TORRENT_ENGINES.contains(&self.torrent_engine.as_str()) {
            self.torrent_engine = "auto".into();
        }
        if !self.torrent_seed_ratio.is_finite() || self.torrent_seed_ratio < 0.0 {
            self.torrent_seed_ratio = 0.0;
        }
        self.torrent_max_peers = self.torrent_max_peers.clamp(10, 500);
        self.torrent_listen_port = self.torrent_listen_port.clamp(1024, 65535);
        if !VALID_LANGUAGES.contains(&self.language.as_str()) {
            self.language = "auto".into();
        }
        if !VALID_PROXY_MODES.contains(&self.proxy_mode.as_str()) {
            self.proxy_mode = "off".into();
        }
        self.reconnect_command = self.reconnect_command.trim().to_string();
        self.proxy_hosts_filter = self.proxy_hosts_filter.trim().to_string();

        // Dedupe archive passwords preserving insertion order and stripping CR/LF
        let mut seen = Vec::with_capacity(self.archive_passwords.len());
        for raw in std::mem::take(&mut self.archive_passwords) {
            for line in raw.lines() {
                let clean = line.trim_matches(|c| c == '\r' || c == '\n').to_string();
                if !clean.is_empty() && !seen.contains(&clean) {
                    seen.push(clean);
                }
            }
        }
        self.archive_passwords = seen;
    }

    pub fn from_kv_map(map: &HashMap<String, serde_json::Value>) -> Self {
        let mut s = Self::default();
        let get_str = |k: &str, cur: &mut String| {
            if let Some(v) = map.get(k)
                && let Some(st) = v.as_str() {
                    *cur = st.to_string();
                }
        };
        let get_bool = |k: &str, cur: &mut bool| {
            if let Some(v) = map.get(k) {
                if let Some(b) = v.as_bool() {
                    *cur = b;
                } else if let Some(st) = v.as_str() {
                    match st.trim().to_ascii_lowercase().as_str() {
                        "true" | "1" | "yes" | "on" => *cur = true,
                        "false" | "0" | "no" | "off" | "" => *cur = false,
                        _ => {}
                    }
                } else if let Some(n) = v.as_i64() {
                    *cur = n != 0;
                }
            }
        };
        let get_u64 = |k: &str, cur: &mut u64| {
            if let Some(v) = map.get(k) {
                if let Some(n) = v.as_u64() {
                    *cur = n;
                } else if let Some(n) = v.as_i64() {
                    if n >= 0 {
                        *cur = n as u64;
                    }
                } else if let Some(f) = v.as_f64() {
                    if f.is_finite() && f >= 0.0 {
                        *cur = f as u64;
                    }
                } else if let Some(st) = v.as_str()
                    && let Ok(n) = st.trim().parse::<u64>() {
                        *cur = n;
                    }
            }
        };
        let get_u32 = |k: &str, cur: &mut u32| {
            let mut tmp = *cur as u64;
            get_u64(k, &mut tmp);
            *cur = tmp.min(u32::MAX as u64) as u32;
        };

        get_str("download_dir", &mut s.download_dir);
        get_u32("max_concurrent", &mut s.max_concurrent);
        get_u32("chunks_per_download", &mut s.chunks_per_download);
        get_u64("speed_limit_kbps", &mut s.speed_limit_kbps);
        get_str("theme", &mut s.theme);
        get_str("glow_intensity", &mut s.glow_intensity);
        get_str("card_density", &mut s.card_density);
        get_bool("clipboard_monitor", &mut s.clipboard_monitor);
        get_bool("auto_extract", &mut s.auto_extract);
        if let Some(v) = map.get("archive_passwords") {
            if let Some(arr) = v.as_array() {
                s.archive_passwords = arr
                    .iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect();
            } else if let Some(st) = v.as_str() {
                s.archive_passwords = st.lines().map(str::to_string).collect();
            }
        }
        get_bool("deep_page_scan", &mut s.deep_page_scan);
        get_bool("auto_start_direct", &mut s.auto_start_direct);
        get_bool("auto_open_capture", &mut s.auto_open_capture);
        get_str("capture_browser", &mut s.capture_browser);
        get_str("default_quality", &mut s.default_quality);
        get_str("cookies_browser", &mut s.cookies_browser);
        get_str("cookies_file", &mut s.cookies_file);
        get_str("debrid_provider", &mut s.debrid_provider);
        get_str("debrid_api_key", &mut s.debrid_api_key);
        get_bool("premium_multi_chunk", &mut s.premium_multi_chunk);
        get_bool("quota_auto_resume", &mut s.quota_auto_resume);
        get_str("torrent_engine", &mut s.torrent_engine);
        get_u64("torrent_upload_limit_kbps", &mut s.torrent_upload_limit_kbps);
        if let Some(v) = map.get("torrent_seed_ratio") {
            if let Some(f) = v.as_f64() {
                if f.is_finite() && f >= 0.0 {
                    s.torrent_seed_ratio = f;
                }
            } else if let Some(st) = v.as_str()
                && let Ok(f) = st.trim().parse::<f64>()
                    && f.is_finite() && f >= 0.0 {
                        s.torrent_seed_ratio = f;
                    }
        }
        get_u32("torrent_seed_time_mins", &mut s.torrent_seed_time_mins);
        get_u32("torrent_max_peers", &mut s.torrent_max_peers);
        let mut port_u32 = s.torrent_listen_port as u32;
        get_u32("torrent_listen_port", &mut port_u32);
        s.torrent_listen_port = port_u32.clamp(1024, 65535) as u16;
        get_bool("torrent_enable_dht", &mut s.torrent_enable_dht);
        get_bool("torrent_require_encryption", &mut s.torrent_require_encryption);
        get_bool("torrent_sequential", &mut s.torrent_sequential);
        get_bool("show_speed_graph", &mut s.show_speed_graph);
        get_bool("notifications", &mut s.notifications);
        get_str("language", &mut s.language);
        get_str("proxy_mode", &mut s.proxy_mode);
        get_bool("proxy_bypass_debrid", &mut s.proxy_bypass_debrid);
        get_bool("proxy_capture_affinity", &mut s.proxy_capture_affinity);
        get_str("proxy_hosts_filter", &mut s.proxy_hosts_filter);
        get_bool("dual_stack_failover", &mut s.dual_stack_failover);
        get_bool("auto_discover_local_proxies", &mut s.auto_discover_local_proxies);
        get_bool("capture_auto_advance", &mut s.capture_auto_advance);
        get_bool("reconnect_enabled", &mut s.reconnect_enabled);
        get_str("reconnect_command", &mut s.reconnect_command);
        get_bool("reconnect_wait_for_active", &mut s.reconnect_wait_for_active);

        s.sanitize();
        s
    }

    pub fn to_kv_map(&self) -> HashMap<String, serde_json::Value> {
        let val = serde_json::to_value(self).expect("AppSettings serializes to JSON object");
        match val {
            serde_json::Value::Object(obj) => obj.into_iter().collect(),
            _ => HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyEntry {
    pub id: String,
    pub label: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    pub enabled: bool,
    pub tor_isolate: bool,
    pub priority: i32,
    pub last_ip: String,
    pub last_latency_ms: Option<u32>,
    pub last_ok_at: f64,
    pub last_error: String,
    pub created_at: f64,
}

impl ProxyEntry {
    pub fn has_auth(&self) -> bool {
        !self.username.is_empty() || !self.password.is_empty()
    }

    pub fn is_rotating(&self) -> bool {
        self.tor_isolate
            || self.username.contains("{session}")
            || self.password.contains("{session}")
            || self.host.contains("{session}")
    }

    pub fn is_auto_discovered(&self) -> bool {
        self.id.starts_with("auto_")
    }

    pub fn redacted_url(&self) -> String {
        let host_fmt = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.has_auth() {
            format!("{}://***@{}:{}", self.scheme, host_fmt, self.port)
        } else {
            format!("{}://{}:{}", self.scheme, host_fmt, self.port)
        }
    }

    pub fn display_label(&self) -> String {
        if !self.label.trim().is_empty() {
            sanitize_route_label(&self.label)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyUiStatus {
    pub id: String,
    pub label: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub has_auth: bool,
    pub enabled: bool,
    pub tor_isolate: bool,
    pub rotating: bool,
    pub priority: i32,
    pub redacted_url: String,
    pub last_ip: String,
    pub last_latency_ms: Option<u32>,
    pub last_ok_at: f64,
    pub last_error: String,
    pub created_at: f64,
    pub quarantined: bool,
    pub quarantined_until: f64,
    pub quarantine_remaining: f64,
    pub healthy: bool,
    pub auto_discovered: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProxySummary {
    pub mode: String,
    pub total_proxies: usize,
    pub enabled_proxies: usize,
    pub healthy_proxies: usize,
    pub quarantined_proxies: usize,
    pub auto_discovered_proxies: usize,
    pub dual_stack_available: bool,
    pub dual_stack_failover: bool,
    pub auto_discover_local_proxies: bool,
}

#[derive(Debug, Clone)]
pub struct RouteSpec {
    pub route_id: String,
    pub label: String,
    pub proxy_url: Option<String>,
    pub redacted_url: String,
    pub is_direct: bool,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub local_address: Option<String>,
}

impl RouteSpec {
    pub fn direct() -> Self {
        Self {
            route_id: "direct".into(),
            label: String::new(),
            proxy_url: None,
            redacted_url: String::new(),
            is_direct: true,
            scheme: String::new(),
            host: String::new(),
            port: 0,
            username: String::new(),
            password: String::new(),
            local_address: None,
        }
    }

    pub fn direct_ipv4() -> Self {
        Self {
            route_id: "direct_ipv4".into(),
            label: "Direct (IPv4)".into(),
            local_address: Some("0.0.0.0".into()),
            ..Self::direct()
        }
    }

    pub fn direct_ipv6() -> Self {
        Self {
            route_id: "direct_ipv6".into(),
            label: "Direct (IPv6)".into(),
            local_address: Some("::".into()),
            ..Self::direct()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureActivity {
    pub active: bool,
    pub state: String, // "idle" | "probing" | "advancing" | "countdown" | "human_gate" | "streaming"
    pub host: String,
    pub label: String,
    pub countdown_seconds: u32,
    pub countdown_total: u32,
    pub browser_visible: bool,
}

impl Default for CaptureActivity {
    fn default() -> Self {
        Self {
            active: false,
            state: "idle".into(),
            host: String::new(),
            label: String::new(),
            countdown_seconds: 0,
            countdown_total: 0,
            browser_visible: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineStatusRow {
    pub id: String,
    pub name: String,
    pub role: String,
    pub available: bool,
    pub version: String,
    pub install_hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureBrowserOption {
    pub id: String,
    pub label: String,
    pub available: bool,
    pub path: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateItemRow {
    pub name: String,
    pub role: String,
    pub current_version: String,
    pub latest_version: String,
    pub status: String, // "up_to_date" | "update_available" | "not_installed" | "bundled" | "error"
    pub update_available: bool,
    pub error: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_sanitize_clamps_bounds() {
        let mut s = AppSettings {
            max_concurrent: 99,
            chunks_per_download: 0,
            theme: "invalid".into(),
            proxy_mode: "bogus".into(),
            torrent_max_peers: 2,
            torrent_listen_port: 80,
            torrent_seed_ratio: f64::NAN,
            archive_passwords: vec!["pass1\r\npass2".into(), "pass1".into(), "".into()],
            ..Default::default()
        };
        s.sanitize();
        assert_eq!(s.max_concurrent, 10);
        assert_eq!(s.chunks_per_download, 1);
        assert_eq!(s.theme, "dark");
        assert_eq!(s.proxy_mode, "off");
        assert_eq!(s.torrent_max_peers, 10);
        assert_eq!(s.torrent_listen_port, 1024);
        assert_eq!(s.torrent_seed_ratio, 0.0);
        assert_eq!(s.archive_passwords, vec!["pass1", "pass2"]);
    }

    #[test]
    fn clean_chunks_rejects_corrupt_range() {
        let bad = vec![ChunkState {
            id: 0,
            start: 100,
            end: 50,
            current: 100,
        }];
        assert!(clean_chunks(&bad).is_none());

        let ok = vec![ChunkState {
            id: 0,
            start: 0,
            end: 99,
            current: 150,
        }];
        let cleaned = clean_chunks(&ok).unwrap();
        assert_eq!(cleaned[0].current, 100);
    }

    #[test]
    fn chunk_state_and_clean_chunks_handle_u64_max_without_overflow() {
        let full = ChunkState {
            id: 0,
            start: 0,
            end: u64::MAX,
            current: 0,
        };
        assert_eq!(full.total_bytes(), u64::MAX);
        assert!(clean_chunks(&[full]).is_none());

        let tail = ChunkState {
            id: 1,
            start: u64::MAX,
            end: u64::MAX,
            current: u64::MAX,
        };
        assert_eq!(tail.total_bytes(), 1);
        assert!(clean_chunks(&[tail]).is_none());

        let inverted = ChunkState {
            id: 2,
            start: 10,
            end: 5,
            current: 10,
        };
        assert_eq!(inverted.total_bytes(), 0);
        assert_eq!(inverted.downloaded_bytes(), 0);

        let max_valid = ChunkState {
            id: 3,
            start: 0,
            end: u64::MAX - 1,
            current: u64::MAX,
        };
        assert_eq!(max_valid.total_bytes(), u64::MAX);
        let cleaned = clean_chunks(&[max_valid]).unwrap();
        assert_eq!(cleaned[0].current, u64::MAX);
    }

    #[test]
    fn chunk_state_downloaded_bytes_handles_inverted_range_without_panic() {
        let inverted = ChunkState {
            id: 2,
            start: 10,
            end: 5,
            current: 10,
        };
        assert_eq!(inverted.downloaded_bytes(), 0);

        let inverted_low_cur = ChunkState {
            id: 3,
            start: 10,
            end: 5,
            current: 0,
        };
        assert_eq!(inverted_low_cur.downloaded_bytes(), 0);

        let off_by_one = ChunkState {
            id: 4,
            start: 100,
            end: 99,
            current: 100,
        };
        assert_eq!(off_by_one.downloaded_bytes(), 0);

        let valid = ChunkState {
            id: 5,
            start: 10,
            end: 19,
            current: 15,
        };
        assert_eq!(valid.downloaded_bytes(), 5);
    }

    #[test]
    fn clean_chunks_rejects_off_by_one_inverted_chunk() {
        let off_by_one = [ChunkState {
            id: 0,
            start: 100,
            end: 99,
            current: 100,
        }];
        assert!(clean_chunks(&off_by_one).is_none());

        let single_byte = [ChunkState {
            id: 1,
            start: 100,
            end: 100,
            current: 105,
        }];
        let cleaned = clean_chunks(&single_byte).unwrap();
        assert_eq!(cleaned[0].current, 101);
        assert_eq!(cleaned[0].downloaded_bytes(), 1);
    }
}
