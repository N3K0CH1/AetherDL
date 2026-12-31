// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! AetherDL & `yt-dlp` GitHub Releases update checker (respecting `always_proxy` fail-closed),
//! verified SHA-256 app installer downloader, authenticated `yt-dlp -U` self-updater, and
//! cross-platform local tool version detector (`yt-dlp`, `ffmpeg`, `deno`, `7z`, `unrar`,
//! `aria2c`, `qbittorrent`) using in-process Windows PE version queries when running on Windows
//! to avoid spawning GUI modals.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use aether_core::fs_io::{
    enforce_private_permissions, ensure_disk_space, is_enospc, safe_replace_async,
    safe_unlink_async, win_long_fs_path,
};
use aether_core::models::{AppSettings, EngineStatusRow, RouteSpec, UpdateItemRow, unix_now_f64};
use aether_core::platform::{
    ChildProcessTreeGuard, configure_async_background_command, configure_background_command,
    find_binary, read_windows_pe_file_version, spawn_async_command_retry_busy,
    spawn_command_retry_busy,
};
use aether_core::proxy::{
    LocalSocksHttpRelay, ProxyManager, is_debrid_cdn_url, normalize_proxy_url,
};
use aether_core::quotas::QuotaTracker;
use aether_core::security::{is_loopback_url, redact_proxy_secrets};
use aether_core::{APP_NAME, APP_VERSION, RELEASES_URL};
use futures::StreamExt;
use http::Method;
use percent_encoding::percent_decode_str;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::adapters::{AMBIENT_PROXY_ENV_VARS, TempYtdlpConfigGuard};
use crate::client::{
    HttpClientConfig, RedirectHopGuard, StreamDecompressor, get_or_build_http_client,
    send_with_redirects_guarded,
};
use crate::http_engine::{StopOrTimeout, wait_for_stop_signal, wait_or_cancel};
use crate::{CancelToken, NetError, NetResult};

pub const GITHUB_LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/N3K0CH1/AetherDL/releases/latest";
pub const YTDLP_LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/yt-dlp/yt-dlp/releases/latest";

const GITHUB_RELEASE_DOWNLOAD_BASE: &str = "https://github.com/N3K0CH1/AetherDL/releases/download";
const YTDLP_RELEASES_URL: &str = "https://github.com/yt-dlp/yt-dlp/releases";
const MAX_SHA256SUMS_BYTES: usize = 256 * 1024;
const MAX_RELEASE_JSON_BYTES: usize = 1024 * 1024;
const UPDATER_WRITE_BUF_BYTES: usize = 256 * 1024;
const YTDLP_UPDATE_TIMEOUT: Duration = Duration::from_secs(180);

/// Progress callback `(downloaded_bytes, total_bytes)` for verified app update downloads.
pub type UpdateProgressCallback = Arc<dyn Fn(u64, u64) + Send + Sync>;

/// Aggregated update and local engine diagnostic report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCheckReport {
    pub checked_at: f64,
    pub current_app_version: String,
    pub latest_app_version: String,
    pub app_update_available: bool,
    pub release_url: String,
    pub items: Vec<UpdateItemRow>,
    pub engines: Vec<EngineStatusRow>,
    pub error: String,
}

/// Parse calver / semver strings like `v2.0.1`, `2026.11.23`, or `2.1.0-rc1` into numeric tuples.
pub fn parse_version_tuple(version_str: &str) -> Vec<u64> {
    let trimmed = version_str.trim().trim_start_matches(['v', 'V']);
    let mut parts = Vec::new();
    for tok in trimmed.split('.') {
        let digits: String = tok.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            break;
        }
        if let Ok(n) = digits.parse::<u64>() {
            parts.push(n);
        } else {
            break;
        }
    }
    parts
}

/// Return true if `latest` represents a strictly newer release than `current`.
pub fn is_newer_version(latest: &str, current: &str) -> bool {
    static PRE_RE: OnceLock<Regex> = OnceLock::new();
    let lat = latest.trim().trim_start_matches(['v', 'V']);
    let cur = current.trim().trim_start_matches(['v', 'V']);
    if lat.is_empty() || cur.is_empty() {
        return false;
    }
    let lt = parse_version_tuple(lat);
    let ct = parse_version_tuple(cur);
    if lt.is_empty() || ct.is_empty() {
        return lat != cur;
    }
    let max_len = lt.len().max(ct.len());
    for i in 0..max_len {
        let a = lt.get(i).copied().unwrap_or(0);
        let b = ct.get(i).copied().unwrap_or(0);
        if a != b {
            return a > b;
        }
    }
    let pre_re =
        PRE_RE.get_or_init(|| Regex::new(r"(?i)(?:[-.]?(?:a|b|alpha|beta|rc|dev)\d*)$").unwrap());
    let lat_pre = pre_re.is_match(lat);
    let cur_pre = pre_re.is_match(cur);
    !lat_pre && cur_pre
}

async fn fetch_github_latest_release(
    settings: &AppSettings,
    proxies: &ProxyManager,
    quotas: &QuotaTracker,
    target: &str,
    fallback_html_url: &str,
) -> Result<(String, String), String> {
    let route = proxies
        .pick_route(settings, quotas, target, "", "", &HashSet::new(), None)
        .map_err(|e| e.to_string())?;

    let mut cfg = HttpClientConfig::for_target(
        target,
        route.proxy_url.as_deref(),
        route.local_address.as_deref(),
    );
    cfg.connect_timeout = Duration::from_secs(6);
    cfg.read_timeout = Some(Duration::from_secs(10));
    cfg.timeout = Some(Duration::from_secs(12));
    cfg.identity_encoding = false;
    // Direct updater checks may honor system proxy when AetherDL's own proxy mode is off (never for loopback)
    cfg.trust_env_proxy =
        route.proxy_url.is_none() && settings.proxy_mode == "off" && !is_loopback_url(target);
    let client =
        get_or_build_http_client(&cfg).map_err(|e| redact_proxy_secrets(&e.to_string(), &[]))?;

    let mut hdrs = HashMap::new();
    hdrs.insert("Accept".into(), "application/vnd.github+json".into());
    hdrs.insert("User-Agent".into(), format!("{APP_NAME}/{APP_VERSION}"));

    let enforce_always_proxy =
        settings.proxy_mode.eq_ignore_ascii_case("always_proxy") && cfg.proxy_url.is_none();
    let bypass_debrid = settings.proxy_bypass_debrid;
    let hop_guard_fn = move |hop: &str| -> Result<(), String> {
        if is_loopback_url(hop) || (bypass_debrid && is_debrid_cdn_url(hop)) {
            Ok(())
        } else {
            Err(format!(
                "Always Use Proxy Pool blocked unproxied redirect hop to {hop}"
            ))
        }
    };
    let hop_guard: Option<RedirectHopGuard<'_>> =
        enforce_always_proxy.then_some(&hop_guard_fn as RedirectHopGuard<'_>);

    let rr = send_with_redirects_guarded(
        &client,
        Method::GET,
        target,
        &hdrs,
        false,
        cfg.proxy_url.as_deref(),
        None,
        hop_guard,
    )
    .await
    .map_err(|e| redact_proxy_secrets(&e.to_string(), &[]))?;

    let status = rr.response.status().as_u16();
    if status >= 400 {
        return Err(format!("GitHub Releases API returned HTTP {status}"));
    }
    let mut json_buf = Vec::with_capacity(8192);
    let mut json_stream = rr.response.bytes_stream();
    while let Some(item) = json_stream.next().await {
        let chunk = item.map_err(|e| format!("Failed reading GitHub Release JSON: {e}"))?;
        if json_buf.len().saturating_add(chunk.len()) > MAX_RELEASE_JSON_BYTES {
            return Err(format!(
                "GitHub Release JSON exceeded maximum size ({MAX_RELEASE_JSON_BYTES} bytes)"
            ));
        }
        json_buf.extend_from_slice(&chunk);
    }
    let payload: serde_json::Value = serde_json::from_slice(&json_buf)
        .map_err(|e| format!("Invalid GitHub Release JSON: {e}"))?;
    let tag = payload
        .get("tag_name")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().trim_start_matches(['v', 'V']).to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "GitHub Release response missing tag_name".to_string())?;
    let html_url = payload
        .get("html_url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
        .unwrap_or(fallback_html_url)
        .to_string();
    Ok((tag, html_url))
}

/// Query GitHub Releases for the latest AetherDL release tag, strictly respecting
/// `always_proxy` fail-closed via `ProxyManager::pick_route`.
pub async fn check_app_release_update(
    settings: &AppSettings,
    proxies: &ProxyManager,
    quotas: &QuotaTracker,
    api_url_override: Option<&str>,
) -> Result<(String, String, bool), String> {
    let target = api_url_override.unwrap_or(GITHUB_LATEST_RELEASE_API);
    let (tag, html_url) =
        fetch_github_latest_release(settings, proxies, quotas, target, RELEASES_URL).await?;
    let newer = is_newer_version(&tag, APP_VERSION);
    Ok((tag, html_url, newer))
}

/// Query GitHub Releases for the latest `yt-dlp` release tag, strictly respecting
/// `always_proxy` fail-closed via `ProxyManager::pick_route`.
pub async fn check_ytdlp_release_update(
    settings: &AppSettings,
    proxies: &ProxyManager,
    quotas: &QuotaTracker,
    api_url_override: Option<&str>,
) -> Result<(String, String), String> {
    let target = api_url_override.unwrap_or(YTDLP_LATEST_RELEASE_API);
    fetch_github_latest_release(settings, proxies, quotas, target, YTDLP_RELEASES_URL).await
}

struct ToolSpec {
    id: &'static str,
    name: &'static str,
    role: &'static str,
    candidates: &'static [&'static str],
    version_args: &'static [&'static str],
    prefer_pe_version_on_windows: bool,
    install_hint: &'static str,
}

const LOCAL_TOOLS: &[ToolSpec] = &[
    ToolSpec {
        id: "ytdlp",
        name: "yt-dlp",
        role: "Universal Media Extractor (1,000+ sites & playlists)",
        candidates: &["yt-dlp"],
        version_args: &["--version"],
        prefer_pe_version_on_windows: false,
        install_hint: "Install yt-dlp (winget install yt-dlp.yt-dlp / pip install yt-dlp)",
    },
    ToolSpec {
        id: "ffmpeg",
        name: "FFmpeg",
        role: "Media Remuxing & Audio Conversion (MP3 / FLAC)",
        candidates: &["ffmpeg"],
        version_args: &["-version"],
        prefer_pe_version_on_windows: false,
        install_hint: "Install ffmpeg via your package manager or winget install Gyan.FFmpeg",
    },
    ToolSpec {
        id: "deno",
        name: "Deno",
        role: "JavaScript Runtime for YouTube Extraction",
        candidates: &["deno"],
        version_args: &["--version"],
        prefer_pe_version_on_windows: false,
        install_hint: "Install Deno (https://deno.com)",
    },
    ToolSpec {
        id: "7z",
        name: "7-Zip",
        role: "Multi-Format & Encrypted Archive Extractor Fallback",
        candidates: &["7z", "7zz", "7za"],
        version_args: &["i"],
        prefer_pe_version_on_windows: true,
        install_hint: "Install 7-Zip (p7zip / 7zip)",
    },
    ToolSpec {
        id: "unrar",
        name: "UnRAR",
        role: "RAR4 / RAR5 & Encrypted Multi-Part RAR Extractor",
        candidates: &["unrar"],
        version_args: &["-?"],
        prefer_pe_version_on_windows: true,
        install_hint: "Install unrar or WinRAR",
    },
    ToolSpec {
        id: "aria2c",
        name: "aria2c",
        role: "External BitTorrent & Metalink Backend (Optional)",
        candidates: &["aria2c"],
        version_args: &["--version"],
        prefer_pe_version_on_windows: true,
        install_hint: "Install aria2 (optional; native librqbit is built-in)",
    },
    ToolSpec {
        id: "qbittorrent",
        name: "qBittorrent",
        role: "External BitTorrent Backend (Optional)",
        candidates: &["qbittorrent-nox", "qbittorrent"],
        version_args: &["--version"],
        prefer_pe_version_on_windows: true,
        install_hint: "Install qBittorrent (optional; native librqbit is built-in)",
    },
];

const MAX_PIPE_CAPTURE_BYTES: usize = 64 * 1024;

fn drain_pipe_bounded<R: Read + Send + 'static>(
    mut pipe: R,
    max_bytes: usize,
) -> std::sync::mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match pipe.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if out.len() < max_bytes {
                        let take = n.min(max_bytes - out.len());
                        out.extend_from_slice(&buf[..take]);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = tx.send(out);
    });
    rx
}

fn recv_pipe_bounded(
    rx: Option<std::sync::mpsc::Receiver<Vec<u8>>>,
    guard: &mut ChildProcessTreeGuard,
) -> Vec<u8> {
    let Some(rx) = rx else {
        return Vec::new();
    };
    match rx.recv_timeout(Duration::from_secs(2)) {
        Ok(bytes) => bytes,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            guard.terminate();
            rx.recv_timeout(Duration::from_millis(500))
                .unwrap_or_default()
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Vec::new(),
    }
}

struct AbortTaskGuard<T>(Option<tokio::task::JoinHandle<T>>);

impl<T> AbortTaskGuard<T> {
    fn new(handle: Option<tokio::task::JoinHandle<T>>) -> Self {
        Self(handle)
    }

    fn as_mut_handle(&mut self) -> Option<&mut tokio::task::JoinHandle<T>> {
        self.0.as_mut()
    }

    fn take(&mut self) -> Option<tokio::task::JoinHandle<T>> {
        self.0.take()
    }

    fn abort(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

impl<T> Drop for AbortTaskGuard<T> {
    fn drop(&mut self) {
        self.abort();
    }
}

fn drain_async_pipe_bounded<R: tokio::io::AsyncRead + Unpin + Send + 'static>(
    mut pipe: R,
    max_bytes: usize,
) -> tokio::task::JoinHandle<Vec<u8>> {
    tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match pipe.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if out.len() < max_bytes {
                        let take = n.min(max_bytes - out.len());
                        out.extend_from_slice(&buf[..take]);
                    }
                }
                Err(_) => break,
            }
        }
        out
    })
}

fn run_version_cmd_with_timeout(bin: &Path, args: &[&str], timeout: Duration) -> Option<String> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_background_command(&mut cmd);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = spawn_command_retry_busy(&mut cmd).ok()?;
    let mut proc_guard = ChildProcessTreeGuard::attach(child.id());
    // Drain stdout & stderr concurrently on bounded threads so verbose tools (e.g. `7z i`)
    // never fill the OS pipe buffer (4 KiB on Windows) and deadlock!
    let stdout_rx = child
        .stdout
        .take()
        .map(|so| drain_pipe_bounded(so, MAX_PIPE_CAPTURE_BYTES));
    let stderr_rx = child
        .stderr
        .take()
        .map(|se| drain_pipe_bounded(se, MAX_PIPE_CAPTURE_BYTES));
    let deadline = Instant::now() + timeout;

    loop {
        match child.try_wait() {
            Ok(Some(_status)) => {
                let so_bytes = recv_pipe_bounded(stdout_rx, &mut proc_guard);
                let se_bytes = recv_pipe_bounded(stderr_rx, &mut proc_guard);
                proc_guard.disarm();
                let out = String::from_utf8_lossy(&so_bytes).into_owned();
                if out.trim().is_empty() {
                    return Some(String::from_utf8_lossy(&se_bytes).into_owned());
                }
                return Some(out);
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    proc_guard.terminate();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(40));
            }
            Err(_) => {
                proc_guard.terminate();
                let _ = child.wait();
                return None;
            }
        }
    }
}

fn extract_version_string(tool_id: &str, raw_output: &str) -> Option<String> {
    static VER_RE: OnceLock<Regex> = OnceLock::new();
    let first_lines: String = raw_output.lines().take(4).collect::<Vec<_>>().join(" ");
    let trimmed = first_lines.trim();
    if trimmed.is_empty() {
        return None;
    }
    if tool_id == "ytdlp" {
        let tok = trimmed.split_whitespace().next()?;
        if tok
            .chars()
            .next()
            .map(|c| c.is_ascii_digit())
            .unwrap_or(false)
        {
            return Some(tok.to_string());
        }
    }
    let re = VER_RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:v|version\s+)?(\d{1,4}\.\d+(?:\.\d+){0,2}(?:[-.][A-Za-z0-9]+)?)\b")
            .unwrap()
    });
    re.captures(trimmed)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
}

fn find_first_binary(names: &[&str]) -> Option<PathBuf> {
    names.iter().find_map(|n| find_binary(n))
}

fn detect_single_tool(spec: &ToolSpec) -> (UpdateItemRow, EngineStatusRow) {
    let Some(bin) = find_first_binary(spec.candidates) else {
        return (
            UpdateItemRow {
                name: spec.name.into(),
                role: spec.role.into(),
                current_version: String::new(),
                latest_version: String::new(),
                status: "missing".into(),
                update_available: false,
                error: String::new(),
            },
            EngineStatusRow {
                id: spec.id.into(),
                name: spec.name.into(),
                role: spec.role.into(),
                available: false,
                version: String::new(),
                install_hint: spec.install_hint.into(),
            },
        );
    };

    // On Windows, prefer reading PE VS_FIXEDFILEINFO in-process for GUI/PE tools (e.g. qbittorrent.exe)
    // so we NEVER spawn a Qt GUI modal error box!
    let mut version = if cfg!(windows) && spec.prefer_pe_version_on_windows {
        read_windows_pe_file_version(&bin)
    } else {
        None
    };

    // Avoid spawning GUI `qbittorrent.exe --version` on Windows if PE lookup already ran
    let skip_spawn_on_win = cfg!(windows)
        && spec.id == "qbittorrent"
        && !bin.to_string_lossy().to_ascii_lowercase().contains("nox");
    if version.is_none()
        && !skip_spawn_on_win
        && let Some(raw) =
            run_version_cmd_with_timeout(&bin, spec.version_args, Duration::from_secs(3))
    {
        version = extract_version_string(spec.id, &raw);
    }

    let ver_str = version.unwrap_or_else(|| "installed".into());
    (
        UpdateItemRow {
            name: spec.name.into(),
            role: spec.role.into(),
            current_version: ver_str.clone(),
            latest_version: String::new(),
            status: "installed".into(),
            update_available: false,
            error: String::new(),
        },
        EngineStatusRow {
            id: spec.id.into(),
            name: spec.name.into(),
            role: spec.role.into(),
            available: true,
            version: ver_str,
            install_hint: String::new(),
        },
    )
}

/// Detect all local external tools (`yt-dlp`, `ffmpeg`, `deno`, `7z`, `unrar`, `aria2c`, `qbittorrent`).
pub fn detect_local_tools() -> (Vec<UpdateItemRow>, Vec<EngineStatusRow>) {
    let mut items = Vec::with_capacity(LOCAL_TOOLS.len() + 2);
    let mut engines = Vec::with_capacity(LOCAL_TOOLS.len() + 2);

    // Built-in Rust engines always available
    engines.push(EngineStatusRow {
        id: "http_wreq".into(),
        name: "Native HTTP/Chrome-TLS".into(),
        role: "Multi-Chunk & Stream-First HTTP/2 Engine (wreq)".into(),
        available: true,
        version: APP_VERSION.into(),
        install_hint: String::new(),
    });
    engines.push(EngineStatusRow {
        id: "librqbit".into(),
        name: "Native BitTorrent".into(),
        role: "Built-In Rust BitTorrent Engine (librqbit)".into(),
        available: true,
        version: APP_VERSION.into(),
        install_hint: String::new(),
    });

    for spec in LOCAL_TOOLS {
        let (u_row, e_row) = detect_single_tool(spec);
        items.push(u_row);
        engines.push(e_row);
    }

    (items, engines)
}

fn apply_ytdlp_release_status(
    items: &mut [UpdateItemRow],
    latest_res: Result<(String, String), String>,
) {
    let Some(row) = items
        .iter_mut()
        .find(|r| r.name.eq_ignore_ascii_case("yt-dlp"))
    else {
        return;
    };
    match latest_res {
        Ok((latest_ver, _html_url)) => {
            row.latest_version = latest_ver.clone();
            if row.status == "missing" || row.current_version.trim().is_empty() {
                row.status = "missing".into();
                row.update_available = false;
            } else if !parse_version_tuple(&row.current_version).is_empty()
                && is_newer_version(&latest_ver, &row.current_version)
            {
                row.update_available = true;
                row.status = "update_available".into();
            } else {
                row.update_available = false;
                row.status = "installed".into();
            }
        }
        Err(e) => {
            if row.error.is_empty() {
                row.error = e;
            }
        }
    }
}

/// Run the full AetherDL update check with optional endpoint overrides for AetherDL and `yt-dlp`
/// GitHub Release APIs.
pub async fn check_for_updates_with_overrides(
    settings: &AppSettings,
    proxies: &ProxyManager,
    quotas: &QuotaTracker,
    app_api_url_override: Option<&str>,
    ytdlp_api_url_override: Option<&str>,
) -> UpdateCheckReport {
    let (mut items, engines) = tokio::task::spawn_blocking(detect_local_tools)
        .await
        .unwrap_or_default();

    // Avoid hitting live api.github.com for yt-dlp when a caller passes only a local loopback
    // mock URL for the app check (e.g. offline tests).
    let should_check_ytdlp =
        ytdlp_api_url_override.is_some() || !app_api_url_override.is_some_and(is_loopback_url);

    let (app_res, ytdlp_res) = if should_check_ytdlp {
        let (a, y) = tokio::join!(
            check_app_release_update(settings, proxies, quotas, app_api_url_override),
            check_ytdlp_release_update(settings, proxies, quotas, ytdlp_api_url_override),
        );
        (a, Some(y))
    } else {
        (
            check_app_release_update(settings, proxies, quotas, app_api_url_override).await,
            None,
        )
    };

    if let Some(yr) = ytdlp_res {
        apply_ytdlp_release_status(&mut items, yr);
    }

    let (latest_ver, release_url, app_update, err_msg) = match app_res {
        Ok((lat, url, newer)) => (lat, url, newer, String::new()),
        Err(e) => (String::new(), RELEASES_URL.to_string(), false, e),
    };

    items.insert(
        0,
        UpdateItemRow {
            name: APP_NAME.into(),
            role: "AetherDL Desktop Application".into(),
            current_version: APP_VERSION.into(),
            latest_version: latest_ver.clone(),
            status: if !err_msg.is_empty() {
                "error".into()
            } else if app_update {
                "update_available".into()
            } else {
                "up_to_date".into()
            },
            update_available: app_update,
            error: err_msg.clone(),
        },
    );

    UpdateCheckReport {
        checked_at: unix_now_f64(),
        current_app_version: APP_VERSION.into(),
        latest_app_version: latest_ver,
        app_update_available: app_update,
        release_url,
        items,
        engines,
        error: err_msg,
    }
}

/// Run the full AetherDL update check: GitHub Releases check (app + `yt-dlp`) + local external
/// tool detection.
pub async fn check_for_updates(
    settings: &AppSettings,
    proxies: &ProxyManager,
    quotas: &QuotaTracker,
    api_url_override: Option<&str>,
) -> UpdateCheckReport {
    check_for_updates_with_overrides(settings, proxies, quotas, api_url_override, None).await
}

/// Self-update the installed `yt-dlp` binary via `yt-dlp -U`, strictly respecting the assigned
/// proxy route using a `0o600` `--config-locations` temp file (and `LocalSocksHttpRelay` for
/// authenticated SOCKS5), stripping ambient proxy env vars, and bounding stdout/stderr capture.
pub async fn update_ytdlp(route: &RouteSpec, cancel: &CancelToken) -> NetResult<String> {
    update_ytdlp_with_bin(route, cancel, None).await
}

async fn update_ytdlp_with_bin(
    route: &RouteSpec,
    cancel: &CancelToken,
    ytdlp_bin_override: Option<&Path>,
) -> NetResult<String> {
    if cancel.load(Ordering::Relaxed) {
        return Err(NetError::Cancelled);
    }
    let bin = match ytdlp_bin_override {
        Some(p) => p.to_path_buf(),
        None => find_binary("yt-dlp").ok_or_else(|| {
            NetError::Other("yt-dlp is not installed or could not be found on PATH".into())
        })?,
    };

    let mut extra_secrets: Vec<String> = Vec::new();
    if !route.password.is_empty() {
        extra_secrets.push(route.password.clone());
    }
    let mut _relay_guard: Option<LocalSocksHttpRelay> = None;
    let effective_proxy_arg = if let Some(ref raw_proxy) = route.proxy_url {
        let trimmed = raw_proxy.trim();
        if trimmed.is_empty() {
            String::new()
        } else {
            let norm = normalize_proxy_url(trimmed).ok_or_else(|| {
                NetError::ProxyTransport(redact_proxy_secrets(
                    &format!("Invalid proxy URL for yt-dlp update: {trimmed}"),
                    &extra_secrets,
                ))
            })?;
            let parsed = Url::parse(&norm).map_err(|e| {
                NetError::ProxyTransport(redact_proxy_secrets(
                    &format!("Failed parsing proxy URL for yt-dlp update: {e}"),
                    &extra_secrets,
                ))
            })?;
            if let Some(pw) = parsed.password()
                && !pw.is_empty()
            {
                let dec = percent_decode_str(pw).decode_utf8_lossy().into_owned();
                if !dec.is_empty() {
                    extra_secrets.push(dec);
                }
                extra_secrets.push(pw.to_string());
            }
            let scheme = parsed.scheme().to_ascii_lowercase();
            let has_auth = !parsed.username().is_empty() || parsed.password().is_some();
            if (scheme == "socks5" || scheme == "socks5h") && has_auth {
                let raw_host = parsed.host_str().unwrap_or("");
                let host = raw_host
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(raw_host)
                    .to_string();
                let port = parsed.port().unwrap_or(1080);
                let user = percent_decode_str(parsed.username())
                    .decode_utf8_lossy()
                    .into_owned();
                let pass = parsed
                    .password()
                    .map(|p| percent_decode_str(p).decode_utf8_lossy().into_owned())
                    .unwrap_or_default();
                let relay = LocalSocksHttpRelay::start(host, port, user, pass)
                    .await
                    .map_err(|e| {
                        NetError::ProxyTransport(redact_proxy_secrets(
                            &format!("Failed to start local SOCKS5 relay for yt-dlp update: {e}"),
                            &extra_secrets,
                        ))
                    })?;
                extra_secrets.push(relay.auth_password.clone());
                let relay_url = relay.proxy_url.clone();
                _relay_guard = Some(relay);
                relay_url
            } else {
                norm
            }
        }
    } else {
        String::new()
    };

    if !route.is_direct && effective_proxy_arg.is_empty() {
        return Err(NetError::ProxyRequired(
            "Proxy route required for yt-dlp update but proxy_url is empty".into(),
        ));
    }

    let mut args: Vec<String> = vec!["--ignore-config".into(), "-U".into(), "--no-color".into()];
    let mut _proxy_cfg_guard: Option<TempYtdlpConfigGuard> = None;
    if effective_proxy_arg.is_empty() {
        args.push("--proxy".into());
        args.push(String::new());
        if let Some(ref local) = route.local_address {
            let clean = local.trim();
            if !clean.is_empty() {
                args.push("--source-address".into());
                args.push(clean.to_string());
            }
        }
    } else {
        let guard = TempYtdlpConfigGuard::create_proxy_config(&effective_proxy_arg)?;
        args.push("--config-locations".into());
        args.push(guard.path.to_string_lossy().into_owned());
        _proxy_cfg_guard = Some(guard);
    }

    let mut cmd = tokio::process::Command::new(&bin);
    for var in AMBIENT_PROXY_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_async_background_command(&mut cmd);
    #[cfg(unix)]
    cmd.process_group(0);

    let mut child = spawn_async_command_retry_busy(&mut cmd)
        .await
        .map_err(|e| {
            NetError::Other(redact_proxy_secrets(
                &format!("Failed to spawn yt-dlp -U: {e}"),
                &extra_secrets,
            ))
        })?;
    let mut proc_guard = ChildProcessTreeGuard::attach(child.id().unwrap_or(0));

    let mut stdout_task = AbortTaskGuard::new(
        child
            .stdout
            .take()
            .map(|so| drain_async_pipe_bounded(so, MAX_PIPE_CAPTURE_BYTES)),
    );
    let mut stderr_task = AbortTaskGuard::new(
        child
            .stderr
            .take()
            .map(|se| drain_async_pipe_bounded(se, MAX_PIPE_CAPTURE_BYTES)),
    );

    let dummy_pause = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let status = tokio::select! {
        biased;
        _ = wait_for_stop_signal(&dummy_pause, cancel, None, None, None) => {
            proc_guard.terminate_async().await;
            let _ = child.wait().await;
            stdout_task.abort();
            stderr_task.abort();
            return Err(NetError::Cancelled);
        }
        _ = tokio::time::sleep(YTDLP_UPDATE_TIMEOUT) => {
            proc_guard.terminate_async().await;
            let _ = child.wait().await;
            stdout_task.abort();
            stderr_task.abort();
            return Err(NetError::Other(format!(
                "yt-dlp -U timed out after {}s",
                YTDLP_UPDATE_TIMEOUT.as_secs()
            )));
        }
        res = child.wait() => {
            res.map_err(|e| NetError::Other(format!("Failed waiting on yt-dlp -U: {e}")))?
        }
    };

    let stdout_bytes = match stdout_task.as_mut_handle() {
        Some(t) => match tokio::time::timeout(Duration::from_secs(2), t).await {
            Ok(Ok(bytes)) => {
                let _ = stdout_task.take();
                bytes
            }
            Ok(Err(_)) => {
                let _ = stdout_task.take();
                Vec::new()
            }
            Err(_) => {
                stdout_task.abort();
                proc_guard.terminate_async().await;
                Vec::new()
            }
        },
        None => Vec::new(),
    };
    let stderr_bytes = match stderr_task.as_mut_handle() {
        Some(t) => match tokio::time::timeout(Duration::from_secs(2), t).await {
            Ok(Ok(bytes)) => {
                let _ = stderr_task.take();
                bytes
            }
            Ok(Err(_)) => {
                let _ = stderr_task.take();
                Vec::new()
            }
            Err(_) => {
                stderr_task.abort();
                proc_guard.terminate_async().await;
                Vec::new()
            }
        },
        None => Vec::new(),
    };
    proc_guard.disarm();

    let stdout_s = String::from_utf8_lossy(&stdout_bytes);
    let stderr_s = String::from_utf8_lossy(&stderr_bytes);
    let combined = if stdout_s.trim().is_empty() {
        stderr_s.trim().to_string()
    } else if stderr_s.trim().is_empty() {
        stdout_s.trim().to_string()
    } else {
        format!("{}\n{}", stdout_s.trim(), stderr_s.trim())
    };
    let safe_out = redact_proxy_secrets(&combined, &extra_secrets);

    if !status.success() {
        let snippet: String = safe_out.chars().take(400).collect();
        let low = snippet.to_ascii_lowercase();
        if !effective_proxy_arg.is_empty()
            && (low.contains("proxy") || low.contains("tunnel") || low.contains("407"))
        {
            return Err(NetError::ProxyTransport(format!(
                "yt-dlp -U proxy error (exit {:?}): {snippet}",
                status.code()
            )));
        }
        return Err(NetError::Other(format!(
            "yt-dlp -U failed (exit {:?}): {snippet}",
            status.code()
        )));
    }

    if safe_out.is_empty() {
        Ok("yt-dlp updated successfully".into())
    } else {
        Ok(safe_out.chars().take(1024).collect())
    }
}

/// Normalize & strictly validate a release tag (`"v2.1.0"` or `"2.1.0"` -> `("2.1.0", "v2.1.0")`).
fn normalize_release_tag(release_tag: &str) -> NetResult<(String, String)> {
    let raw = release_tag.trim();
    let ver = raw.trim_start_matches(['v', 'V']);
    if ver.is_empty()
        || ver.len() > 64
        || ver.contains("..")
        || !ver.chars().next().is_some_and(|c| c.is_ascii_digit())
        || !ver
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(NetError::Other(format!(
            "Invalid release tag rejected: {raw}"
        )));
    }
    Ok((ver.to_string(), format!("v{ver}")))
}

fn platform_update_asset_names(version: &str) -> (String, &'static str) {
    #[cfg(windows)]
    {
        (
            format!("AetherDL-{version}-windows-x64-setup.exe"),
            "SHA256SUMS-windows.txt",
        )
    }
    #[cfg(not(windows))]
    {
        (
            format!("AetherDL-{version}-linux-installer.run"),
            "SHA256SUMS-linux.txt",
        )
    }
}

/// Parse a `SHA256SUMS-*.txt` manifest and return the lowercase 64-hex SHA-256 digest for `asset_name`.
fn parse_sha256_manifest(manifest: &str, asset_name: &str) -> NetResult<String> {
    let clean_manifest = manifest.strip_prefix('\u{FEFF}').unwrap_or(manifest);
    for raw_line in clean_manifest.lines() {
        let line = raw_line.trim_start_matches('\u{FEFF}').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, |c: char| c.is_ascii_whitespace());
        let Some(hash_tok) = parts.next() else {
            continue;
        };
        let Some(name_rest) = parts.next() else {
            continue;
        };
        let hash = hash_tok.trim();
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let clean_name = name_rest
            .trim()
            .trim_start_matches('*')
            .trim_start_matches("./");
        let base_name = clean_name.rsplit(['/', '\\']).next().unwrap_or(clean_name);
        if clean_name == asset_name || base_name == asset_name {
            return Ok(hash.to_ascii_lowercase());
        }
    }
    Err(NetError::Other(format!(
        "SHA-256 manifest does not contain a valid digest for {asset_name}"
    )))
}

struct TempPartCleanup {
    path: Option<PathBuf>,
}

impl Drop for TempPartCleanup {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = std::fs::remove_file(win_long_fs_path(&p));
        }
    }
}

/// Download the platform-appropriate AetherDL release installer and its `SHA256SUMS` manifest from
/// GitHub Releases (SSRF-safe and respecting `route` / `always_proxy`), verify the exact SHA-256
/// digest (failing closed on mismatch), set `0o700` on Linux `.run`, and return the verified path.
pub async fn download_and_verify_app_update(
    release_tag: &str,
    route: &RouteSpec,
    trust_env_proxy: bool,
    dest_dir: &Path,
    cancel: &CancelToken,
    on_progress: Option<UpdateProgressCallback>,
) -> NetResult<PathBuf> {
    download_and_verify_app_update_with_base(
        release_tag,
        route,
        trust_env_proxy,
        dest_dir,
        cancel,
        on_progress,
        None,
    )
    .await
}

async fn download_and_verify_app_update_with_base(
    release_tag: &str,
    route: &RouteSpec,
    trust_env_proxy: bool,
    dest_dir: &Path,
    cancel: &CancelToken,
    on_progress: Option<UpdateProgressCallback>,
    release_download_base_override: Option<&str>,
) -> NetResult<PathBuf> {
    if cancel.load(Ordering::Relaxed) {
        return Err(NetError::Cancelled);
    }
    let (ver, tag) = normalize_release_tag(release_tag)?;
    if !is_newer_version(&ver, APP_VERSION) {
        return Err(NetError::Other(format!(
            "Refusing app update to non-newer version {ver} (current {APP_VERSION})"
        )));
    }
    let (asset_name, sums_name) = platform_update_asset_names(&ver);

    if !route.is_direct && route.proxy_url.as_deref().unwrap_or("").trim().is_empty() {
        return Err(NetError::ProxyRequired(
            "App update download requires a valid proxy route".into(),
        ));
    }

    let base = release_download_base_override
        .map(|s| s.trim_end_matches('/'))
        .unwrap_or(GITHUB_RELEASE_DOWNLOAD_BASE);
    let sums_url = format!("{base}/{tag}/{sums_name}");
    let asset_url = format!("{base}/{tag}/{asset_name}");
    let is_local_test = is_loopback_url(&sums_url);

    let mut cfg = HttpClientConfig::for_target(
        &asset_url,
        route.proxy_url.as_deref(),
        route.local_address.as_deref(),
    );
    cfg.connect_timeout = Duration::from_secs(15);
    cfg.read_timeout = Some(Duration::from_secs(30));
    cfg.timeout = None;
    cfg.identity_encoding = false;
    cfg.trust_env_proxy = trust_env_proxy && route.proxy_url.is_none() && !is_local_test;
    let client = get_or_build_http_client(&cfg)?;

    let mut hdrs = HashMap::new();
    hdrs.insert("User-Agent".into(), format!("{APP_NAME}/{APP_VERSION}"));
    hdrs.insert("Accept".into(), "*/*".into());

    let enforce_https_only = !is_local_test;
    let is_github_release_host = |hop: &str| -> bool {
        url::Url::parse(hop)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
            .is_some_and(|h| {
                h == "github.com"
                    || h.ends_with(".github.com")
                    || h == "githubusercontent.com"
                    || h.ends_with(".githubusercontent.com")
                    || h == "githubassets.com"
                    || h.ends_with(".githubassets.com")
            })
    };
    let hop_guard_fn = move |hop: &str| -> Result<(), String> {
        if enforce_https_only {
            if !hop.starts_with("https://") {
                Err(format!(
                    "Update download blocked non-HTTPS redirect hop: {hop}"
                ))
            } else if !is_github_release_host(hop) {
                Err(format!(
                    "Update download blocked redirect outside GitHub release hosts: {hop}"
                ))
            } else {
                Ok(())
            }
        } else if is_loopback_url(hop) {
            Ok(())
        } else {
            Err(format!(
                "Local update test blocked off-loopback redirect: {hop}"
            ))
        }
    };
    let hop_guard: Option<RedirectHopGuard<'_>> = Some(&hop_guard_fn as RedirectHopGuard<'_>);
    let dummy_pause = Arc::new(std::sync::atomic::AtomicBool::new(false));

    // 1. Fetch & parse SHA256SUMS manifest first (fail closed if missing/unavailable)
    let sums_rr = match wait_or_cancel(
        send_with_redirects_guarded(
            &client,
            Method::GET,
            &sums_url,
            &hdrs,
            false,
            cfg.proxy_url.as_deref(),
            None,
            hop_guard,
        ),
        Some(Duration::from_secs(30)),
        &dummy_pause,
        cancel,
        None,
        None,
        None,
    )
    .await
    {
        StopOrTimeout::Ready(res) => res?,
        StopOrTimeout::TimedOut => {
            return Err(NetError::Other(
                "Timed out fetching SHA256SUMS manifest".into(),
            ));
        }
        StopOrTimeout::Stopped => return Err(NetError::Cancelled),
    };
    let sums_status = sums_rr.response.status().as_u16();
    if sums_status >= 400 {
        return Err(NetError::permanent_http(
            sums_status,
            format!("Failed fetching {sums_name} (HTTP {sums_status})"),
        ));
    }
    let mut sums_buf = Vec::new();
    let mut sums_stream = sums_rr.response.bytes_stream();
    while let Some(item) = match wait_or_cancel(
        sums_stream.next(),
        Some(Duration::from_secs(30)),
        &dummy_pause,
        cancel,
        None,
        None,
        None,
    )
    .await
    {
        StopOrTimeout::Ready(v) => v,
        StopOrTimeout::TimedOut => {
            return Err(NetError::Other(
                "Timed out reading SHA256SUMS manifest".into(),
            ));
        }
        StopOrTimeout::Stopped => return Err(NetError::Cancelled),
    } {
        let chunk =
            item.map_err(|e| NetError::Other(format!("Failed reading {sums_name}: {e}")))?;
        if sums_buf.len().saturating_add(chunk.len()) > MAX_SHA256SUMS_BYTES {
            return Err(NetError::Other(format!(
                "{sums_name} exceeded maximum manifest size ({MAX_SHA256SUMS_BYTES} bytes)"
            )));
        }
        sums_buf.extend_from_slice(&chunk);
    }
    let manifest_text = String::from_utf8_lossy(&sums_buf);
    let expected_sha256 = parse_sha256_manifest(&manifest_text, &asset_name)?;

    // 2. Stream platform installer to a unique `.part` file while hashing SHA-256
    tokio::fs::create_dir_all(win_long_fs_path(dest_dir))
        .await
        .map_err(|e| NetError::Other(format!("Failed creating update directory: {e}")))?;

    let part_file = dest_dir.join(format!(
        ".{asset_name}.{}.part",
        uuid::Uuid::new_v4().simple()
    ));
    let final_path = dest_dir.join(&asset_name);
    let mut part_guard = TempPartCleanup {
        path: Some(part_file.clone()),
    };

    let mut asset_cfg = cfg.clone();
    asset_cfg.identity_encoding = true;
    let asset_client = get_or_build_http_client(&asset_cfg)?;

    let asset_rr = match wait_or_cancel(
        send_with_redirects_guarded(
            &asset_client,
            Method::GET,
            &asset_url,
            &hdrs,
            true,
            asset_cfg.proxy_url.as_deref(),
            None,
            hop_guard,
        ),
        Some(Duration::from_secs(30)),
        &dummy_pause,
        cancel,
        None,
        None,
        None,
    )
    .await
    {
        StopOrTimeout::Ready(res) => res?,
        StopOrTimeout::TimedOut => {
            return Err(NetError::Other("Timed out requesting app installer".into()));
        }
        StopOrTimeout::Stopped => return Err(NetError::Cancelled),
    };
    let asset_status = asset_rr.response.status().as_u16();
    if asset_status >= 400 {
        return Err(NetError::permanent_http(
            asset_status,
            format!("Failed downloading {asset_name} (HTTP {asset_status})"),
        ));
    }
    let mut decompressor = StreamDecompressor::from_headers(asset_rr.response.headers())?;
    let is_encoded_stream = decompressor.is_active();
    let total_bytes = if is_encoded_stream {
        0
    } else {
        asset_rr.response.content_length().unwrap_or(0)
    };

    if total_bytes > 0 {
        ensure_disk_space(dest_dir, total_bytes, None).map_err(NetError::InsufficientDiskSpace)?;
    } else if is_encoded_stream {
        ensure_disk_space(dest_dir, 16 * 1024 * 1024, None)
            .map_err(NetError::InsufficientDiskSpace)?;
    }

    let part_open = part_file.clone();
    let mut file_opt = Some(
        tokio::task::spawn_blocking(move || -> std::io::Result<std::fs::File> {
            let mut oo = std::fs::OpenOptions::new();
            oo.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                oo.mode(0o600);
            }
            let f = oo.open(win_long_fs_path(&part_open))?;
            enforce_private_permissions(&part_open, false);
            Ok(f)
        })
        .await
        .map_err(|e| NetError::Other(format!("Update file task failed: {e}")))?
        .map_err(|e| {
            if is_enospc(&e) {
                NetError::InsufficientDiskSpace(
                    "Insufficient disk space creating update file".into(),
                )
            } else {
                NetError::Other(format!("Failed creating temporary update file: {e}"))
            }
        })?,
    );

    let mut hasher = Sha256::new();
    let mut downloaded: u64 = 0;
    let mut last_progress = Instant::now();
    let mut stream = asset_rr.response.bytes_stream();
    let mut decoded_scratch = Vec::new();
    let mut write_buf = Vec::with_capacity(UPDATER_WRITE_BUF_BYTES);

    async fn flush_updater_buf(
        file_opt: &mut Option<std::fs::File>,
        write_buf: &mut Vec<u8>,
    ) -> NetResult<()> {
        if write_buf.is_empty() {
            return Ok(());
        }
        let mut f = file_opt
            .take()
            .ok_or_else(|| NetError::Other("Internal update file handle missing".into()))?;
        let mut owned_buf = std::mem::take(write_buf);
        let (f_back, mut buf_back, io_res) = tokio::task::spawn_blocking(move || {
            let r = f.write_all(&owned_buf);
            owned_buf.clear();
            (f, owned_buf, r)
        })
        .await
        .map_err(|e| NetError::Other(format!("Update disk write task panicked: {e}")))?;
        *file_opt = Some(f_back);
        buf_back.clear();
        *write_buf = buf_back;
        if let Err(io_e) = io_res {
            if is_enospc(&io_e) {
                return Err(NetError::InsufficientDiskSpace(
                    "Disk became full while writing app update installer".into(),
                ));
            }
            return Err(NetError::Other(format!(
                "Failed writing update installer: {io_e}"
            )));
        }
        Ok(())
    }

    while let Some(item) = match wait_or_cancel(
        stream.next(),
        Some(Duration::from_secs(30)),
        &dummy_pause,
        cancel,
        None,
        None,
        None,
    )
    .await
    {
        StopOrTimeout::Ready(v) => v,
        StopOrTimeout::TimedOut => {
            return Err(NetError::Other(
                "Timed out streaming app update installer".into(),
            ));
        }
        StopOrTimeout::Stopped => return Err(NetError::Cancelled),
    } {
        let chunk = item.map_err(|e| {
            NetError::Other(redact_proxy_secrets(
                &format!("Stream error downloading {asset_name}: {e}"),
                &[],
            ))
        })?;
        if chunk.is_empty() {
            continue;
        }
        let data_slice: &[u8] = if is_encoded_stream {
            decoded_scratch.clear();
            decompressor.push(&chunk, &mut decoded_scratch)?;
            if decoded_scratch.is_empty() {
                continue;
            }
            &decoded_scratch
        } else {
            &chunk
        };
        hasher.update(data_slice);
        downloaded = downloaded.saturating_add(data_slice.len() as u64);
        write_buf.extend_from_slice(data_slice);

        if write_buf.len() >= UPDATER_WRITE_BUF_BYTES {
            flush_updater_buf(&mut file_opt, &mut write_buf).await?;
        }

        if let Some(ref cb) = on_progress
            && last_progress.elapsed() >= Duration::from_millis(80)
        {
            cb(downloaded, total_bytes);
            last_progress = Instant::now();
        }
    }

    if is_encoded_stream {
        decoded_scratch.clear();
        decompressor.finish(&mut decoded_scratch)?;
        if !decoded_scratch.is_empty() {
            hasher.update(&decoded_scratch);
            downloaded = downloaded.saturating_add(decoded_scratch.len() as u64);
            write_buf.extend_from_slice(&decoded_scratch);
        }
    }

    flush_updater_buf(&mut file_opt, &mut write_buf).await?;

    if let Some(mut f) = file_opt.take() {
        tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            f.flush()?;
            f.sync_data()?;
            Ok(())
        })
        .await
        .map_err(|e| NetError::Other(format!("Update file flush task failed: {e}")))?
        .map_err(|e| {
            if is_enospc(&e) {
                NetError::InsufficientDiskSpace(
                    "Disk became full while flushing app update installer".into(),
                )
            } else {
                NetError::Other(format!("Failed flushing update installer: {e}"))
            }
        })?;
    }

    if downloaded == 0 {
        let _ = safe_unlink_async(&part_file).await;
        part_guard.path = None;
        return Err(NetError::Other(format!(
            "Downloaded {asset_name} was empty (0 bytes)"
        )));
    }
    if total_bytes > 0 && downloaded != total_bytes {
        let _ = safe_unlink_async(&part_file).await;
        part_guard.path = None;
        return Err(NetError::Other(format!(
            "Truncated update download for {asset_name}: got {downloaded} of {total_bytes} bytes"
        )));
    }

    // 3. Strict SHA-256 verification (fail closed on mismatch!)
    let actual_sha256 = hex::encode(hasher.finalize());
    if actual_sha256 != expected_sha256 {
        let _ = safe_unlink_async(&part_file).await;
        part_guard.path = None;
        return Err(NetError::Other(format!(
            "SHA-256 checksum mismatch for {asset_name}: expected {expected_sha256}, got {actual_sha256}"
        )));
    }

    // 4. Set executable owner-only mode `0o700` on Linux `.run` installers before atomic promote
    #[cfg(unix)]
    if asset_name.ends_with(".run") {
        use std::os::unix::fs::PermissionsExt;
        let p_perm = part_file.clone();
        tokio::task::spawn_blocking(move || {
            std::fs::set_permissions(&p_perm, std::fs::Permissions::from_mode(0o700))
        })
        .await
        .map_err(|e| NetError::Other(format!("chmod task failed: {e}")))?
        .map_err(|e| NetError::Other(format!("Failed setting 0o700 on {asset_name}: {e}")))?;
    }

    safe_replace_async(&part_file, &final_path)
        .await
        .map_err(|e| NetError::Other(format!("Failed finalizing verified installer: {e}")))?;
    part_guard.path = None;

    if let Some(ref cb) = on_progress {
        cb(
            downloaded,
            if total_bytes > 0 {
                total_bytes
            } else {
                downloaded
            },
        );
    }
    Ok(final_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_core::database::Database;
    use std::sync::atomic::AtomicBool;
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn version_comparison_handles_semver_calver_and_prereleases() {
        assert!(is_newer_version("v2.1.0", "2.0.0"));
        assert!(!is_newer_version("2.0.0", "2.0.0"));
        assert!(!is_newer_version("1.9.9", "2.0.0"));
        assert!(is_newer_version("2.0.0", "2.0.0-rc1"));
        assert!(is_newer_version("2026.12.01", "2026.11.23"));
        assert_eq!(
            extract_version_string("ffmpeg", "ffmpeg version 7.1.1 Copyright (c) 2000-2025")
                .as_deref(),
            Some("7.1.1")
        );

        let unrar_spec = LOCAL_TOOLS.iter().find(|t| t.id == "unrar").unwrap();
        assert_eq!(unrar_spec.candidates, &["unrar"]);
    }

    #[tokio::test]
    async fn release_check_respects_always_proxy_and_parses_latest_tag() {
        let dir = tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("u.db")).unwrap());
        let pm = ProxyManager::new(db.clone());
        let qt = QuotaTracker::new(db);

        // always_proxy with empty pool MUST fail-closed on remote URL
        let s_ap = AppSettings {
            proxy_mode: "always_proxy".into(),
            ..Default::default()
        };
        let err = check_app_release_update(
            &s_ap,
            &pm,
            &qt,
            Some("https://api.github.com/repos/N3K0CH1/AetherDL/releases/latest"),
        )
        .await;
        assert!(err.is_err());

        // Mock local GitHub release endpoint
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let body = r#"{"tag_name":"v99.5.0","html_url":"https://github.com/N3K0CH1/AetherDL/releases/tag/v99.5.0"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let s_direct = AppSettings::default();
        let report = check_for_updates(
            &s_direct,
            &pm,
            &qt,
            Some(&format!("http://127.0.0.1:{port}/releases/latest")),
        )
        .await;
        assert!(report.app_update_available);
        assert_eq!(report.latest_app_version, "99.5.0");
        assert!(!report.engines.is_empty());
        assert_eq!(report.items[0].name, "AetherDL");
        assert_eq!(report.items[0].status, "update_available");
        // External tools must NEVER falsely report "bundled"
        for item in report.items.iter().skip(1) {
            assert_ne!(item.status, "bundled");
            assert!(
                matches!(
                    item.status.as_str(),
                    "installed" | "missing" | "update_available"
                ),
                "unexpected external tool status: {}",
                item.status
            );
        }
    }

    #[tokio::test]
    async fn ytdlp_release_check_respects_always_proxy_and_sets_accurate_statuses() {
        let dir = tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("u_yt.db")).unwrap());
        let pm = ProxyManager::new(db.clone());
        let qt = QuotaTracker::new(db);

        // always_proxy with empty pool MUST fail-closed on remote yt-dlp release URL
        let s_ap = AppSettings {
            proxy_mode: "always_proxy".into(),
            ..Default::default()
        };
        assert!(
            check_ytdlp_release_update(&s_ap, &pm, &qt, None)
                .await
                .is_err()
        );

        // Local mock GitHub release endpoint serving both app & yt-dlp latest tags
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let body = if path == "/ytdlp" {
                        r#"{"tag_name":"2099.12.31","html_url":"https://github.com/yt-dlp/yt-dlp/releases/tag/2099.12.31"}"#
                    } else {
                        r#"{"tag_name":"v2.1.0","html_url":"https://github.com/N3K0CH1/AetherDL/releases/tag/v2.1.0"}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let s_direct = AppSettings::default();
        let (yt_tag, yt_url) = check_ytdlp_release_update(
            &s_direct,
            &pm,
            &qt,
            Some(&format!("http://127.0.0.1:{port}/ytdlp")),
        )
        .await
        .expect("yt-dlp mock release check should succeed");
        assert_eq!(yt_tag, "2099.12.31");
        assert!(yt_url.contains("yt-dlp"));

        let report = check_for_updates_with_overrides(
            &s_direct,
            &pm,
            &qt,
            Some(&format!("http://127.0.0.1:{port}/app")),
            Some(&format!("http://127.0.0.1:{port}/ytdlp")),
        )
        .await;
        let ytdlp_row = report
            .items
            .iter()
            .find(|r| r.name == "yt-dlp")
            .expect("yt-dlp row present");
        assert_eq!(ytdlp_row.latest_version, "2099.12.31");
        assert!(matches!(
            ytdlp_row.status.as_str(),
            "missing" | "update_available" | "installed"
        ));

        // Directly verify status transitions for installed (outdated vs current) and missing
        let mut synthetic = vec![UpdateItemRow {
            name: "yt-dlp".into(),
            role: "extractor".into(),
            current_version: "2025.01.01".into(),
            latest_version: String::new(),
            status: "installed".into(),
            update_available: false,
            error: String::new(),
        }];
        apply_ytdlp_release_status(
            &mut synthetic,
            Ok(("2026.12.01".into(), YTDLP_RELEASES_URL.into())),
        );
        assert_eq!(synthetic[0].status, "update_available");
        assert!(synthetic[0].update_available);
        assert_eq!(synthetic[0].latest_version, "2026.12.01");

        synthetic[0].current_version = "2026.12.01".into();
        apply_ytdlp_release_status(
            &mut synthetic,
            Ok(("2026.12.01".into(), YTDLP_RELEASES_URL.into())),
        );
        assert_eq!(synthetic[0].status, "installed");
        assert!(!synthetic[0].update_available);

        synthetic[0].current_version.clear();
        synthetic[0].status = "missing".into();
        apply_ytdlp_release_status(
            &mut synthetic,
            Ok(("2026.12.01".into(), YTDLP_RELEASES_URL.into())),
        );
        assert_eq!(synthetic[0].status, "missing");
        assert!(!synthetic[0].update_available);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn update_ytdlp_uses_private_proxy_config_strips_env_and_redacts_errors() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let argv_dump = dir.path().join("argv.txt");
        let cfg_dump = dir.path().join("cfg.txt");
        let perm_dump = dir.path().join("perm.txt");
        let mock_bin = dir.path().join("mock-yt-dlp");
        let script = format!(
            "#!/bin/sh\n\
            printf '%s\\n' \"$@\" > '{}'\n\
            prev=''\n\
            for arg in \"$@\"; do\n\
              if [ \"$prev\" = '--config-locations' ]; then\n\
                cp \"$arg\" '{}'\n\
                stat -c '%a' \"$arg\" > '{}'\n\
              fi\n\
              prev=\"$arg\"\n\
            done\n\
            if [ -n \"$HTTP_PROXY\" ] || [ -n \"$HTTPS_PROXY\" ] || [ -n \"$all_proxy\" ]; then\n\
              echo 'LEAKED_ENV_PROXY' >&2\n\
              exit 9\n\
            fi\n\
            echo 'Updated yt-dlp to 2026.12.24'\n",
            argv_dump.display(),
            cfg_dump.display(),
            perm_dump.display()
        );
        std::fs::write(&mock_bin, script).unwrap();
        std::fs::set_permissions(&mock_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut route = RouteSpec::direct();
        route.is_direct = false;
        route.proxy_url = Some("http://upduser:SuperSecretUpdPw@127.0.0.1:8080".into());
        route.password = "SuperSecretUpdPw".into();
        let cancel = Arc::new(AtomicBool::new(false));

        let msg = update_ytdlp_with_bin(&route, &cancel, Some(&mock_bin))
            .await
            .expect("mock yt-dlp -U should succeed");
        assert!(msg.contains("Updated yt-dlp"));

        let argv_text = std::fs::read_to_string(&argv_dump).unwrap();
        assert!(argv_text.lines().any(|l| l == "-U"));
        assert!(argv_text.lines().any(|l| l == "--config-locations"));
        assert!(
            !argv_text.contains("SuperSecretUpdPw"),
            "proxy credentials must never appear in argv"
        );
        let cfg_text = std::fs::read_to_string(&cfg_dump).unwrap();
        assert!(cfg_text.contains("--proxy 'http://upduser:SuperSecretUpdPw@127.0.0.1:8080"));
        assert_eq!(std::fs::read_to_string(&perm_dump).unwrap().trim(), "600");
    }

    #[tokio::test]
    async fn download_and_verify_app_update_valid_passes_and_tampered_fails_closed() {
        let version = "99.5.0";
        let (asset_name, sums_name) = platform_update_asset_names(version);
        let payload = b"#!/bin/sh\necho AetherDL installer payload 99.5.0\n".to_vec();
        let good_sha256 = hex::encode(Sha256::digest(&payload));
        let good_manifest = format!("{good_sha256}  {asset_name}\n");
        let bad_manifest = format!("{}  {asset_name}\n", "0".repeat(64));

        let tampered_mode = Arc::new(AtomicBool::new(false));
        let tampered_srv = tampered_mode.clone();
        let asset_name_srv = asset_name.clone();
        let payload_srv = payload.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let tampered = tampered_srv.load(Ordering::SeqCst);
                let asset_name_c = asset_name_srv.clone();
                let payload_c = payload_srv.clone();
                let good_m = good_manifest.clone();
                let bad_m = bad_manifest.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let (body, ctype): (Vec<u8>, &str) = if path
                        == format!("/v{version}/{sums_name}")
                    {
                        let m = if tampered { bad_m } else { good_m };
                        (m.into_bytes(), "text/plain")
                    } else if path == format!("/v{version}/{asset_name_c}") {
                        (payload_c, "application/octet-stream")
                    } else {
                        let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                        return;
                    };
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                });
            }
        });

        let base = format!("http://127.0.0.1:{port}");
        let route = RouteSpec::direct();
        let cancel = Arc::new(AtomicBool::new(false));

        // 1. Valid SHA-256 download succeeds, fires progress, and sets 0o700 on Linux .run
        let dir_ok = tempdir().unwrap();
        let saw_progress = Arc::new(AtomicBool::new(false));
        let sp = saw_progress.clone();
        let progress_cb: UpdateProgressCallback = Arc::new(move |dl, tot| {
            if dl > 0 && dl == tot {
                sp.store(true, Ordering::SeqCst);
            }
        });
        let verified_path = download_and_verify_app_update_with_base(
            "v99.5.0",
            &route,
            false,
            dir_ok.path(),
            &cancel,
            Some(progress_cb),
            Some(&base),
        )
        .await
        .expect("valid SHA-256 update must succeed");
        assert_eq!(verified_path, dir_ok.path().join(&asset_name));
        assert_eq!(std::fs::read(&verified_path).unwrap(), payload);
        assert!(saw_progress.load(Ordering::SeqCst));
        #[cfg(unix)]
        if asset_name.ends_with(".run") {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&verified_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode, 0o700,
                "Linux .run installer must have 0o700 permissions"
            );
        }

        // 2. Tampered SHA-256 MUST fail closed and leave NO verified or .part file on disk
        tampered_mode.store(true, Ordering::SeqCst);
        let dir_bad = tempdir().unwrap();
        let err = download_and_verify_app_update_with_base(
            "99.5.0",
            &route,
            false,
            dir_bad.path(),
            &cancel,
            None,
            Some(&base),
        )
        .await
        .expect_err("tampered SHA-256 must fail closed");
        assert!(
            err.to_string().contains("SHA-256 checksum mismatch"),
            "unexpected mismatch error: {err}"
        );
        let remaining: Vec<_> = std::fs::read_dir(dir_bad.path()).unwrap().collect();
        assert!(
            remaining.is_empty(),
            "tampered update must leave no files behind, found: {remaining:?}"
        );

        // 3. Path traversal release tag fails closed immediately
        let err_tag = download_and_verify_app_update_with_base(
            "../evil",
            &route,
            false,
            dir_bad.path(),
            &cancel,
            None,
            Some(&base),
        )
        .await
        .expect_err("traversal release tag must be rejected");
        assert!(err_tag.to_string().contains("Invalid release tag"));

        // 4. Downgrade / non-newer release tag fails closed immediately (monotonic floor)
        let err_down = download_and_verify_app_update_with_base(
            "v1.0.0",
            &route,
            false,
            dir_bad.path(),
            &cancel,
            None,
            Some(&base),
        )
        .await
        .expect_err("downgrade release tag must be rejected");
        assert!(err_down.to_string().contains("non-newer version"));
    }

    #[cfg(unix)]
    #[test]
    fn version_cmd_drains_large_stdout_and_stderr_without_pipe_deadlock() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let script_path = dir.path().join("chatty-tool");
        // Emit >128 KiB to BOTH stdout and stderr (> Linux 64 KiB pipe buffer!)
        let script = "#!/bin/sh\n\
            echo 'chatty version 9.8.7'\n\
            awk 'BEGIN{for(i=0;i<3000;i++) printf \"0123456789abcdef0123456789abcdef0123456789abcdef\\n\"}'\n\
            awk 'BEGIN{for(i=0;i<3000;i++) printf \"ERR0123456789abcdef0123456789abcdef0123456789ab\\n\"}' >&2\n";
        std::fs::write(&script_path, script).unwrap();
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        let out = run_version_cmd_with_timeout(&script_path, &[], Duration::from_secs(3))
            .expect("must complete without pipe buffer deadlock");
        assert!(out.len() <= MAX_PIPE_CAPTURE_BYTES);
        assert_eq!(
            extract_version_string("tool", &out).as_deref(),
            Some("9.8.7")
        );
    }

    #[tokio::test]
    async fn release_check_always_proxy_blocks_loopback_redirect_to_third_party_host() {
        let dir = tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("u_redir.db")).unwrap());
        let pm = ProxyManager::new(db.clone());
        let qt = QuotaTracker::new(db);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let resp = if path == "/redir_remote" {
                        "HTTP/1.1 302 Found\r\nLocation: https://third-party.example/release\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    } else if path == "/redir_local" {
                        format!(
                            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port}/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                    } else {
                        let body = r#"{"tag_name":"v99.9.0","html_url":"https://github.com/N3K0CH1/AetherDL/releases/tag/v99.9.0"}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let s_ap = AppSettings {
            proxy_mode: "always_proxy".into(),
            ..Default::default()
        };

        // Loopback override redirecting to a third-party remote host MUST fail closed!
        let err = check_app_release_update(
            &s_ap,
            &pm,
            &qt,
            Some(&format!("http://127.0.0.1:{port}/redir_remote")),
        )
        .await
        .expect_err(
            "always_proxy must fail closed when loopback release endpoint redirects off-loopback",
        );
        assert!(
            err.to_ascii_lowercase().contains("proxy"),
            "expected proxy-required error, got: {err}"
        );

        // Loopback -> loopback redirect remains allowed under always_proxy
        let (tag, _, newer) = check_app_release_update(
            &s_ap,
            &pm,
            &qt,
            Some(&format!("http://127.0.0.1:{port}/redir_local")),
        )
        .await
        .expect("loopback -> loopback redirect should remain allowed");
        assert_eq!(tag, "99.9.0");
        assert!(newer);
    }

    #[tokio::test]
    async fn sha256_manifest_handles_utf8_bom_and_installer_requests_identity_encoding() {
        let digest = "a".repeat(64);
        let bom_manifest = format!("\u{FEFF}{digest}  AetherDL-2.5.0-linux-installer.run\n");
        assert_eq!(
            parse_sha256_manifest(&bom_manifest, "AetherDL-2.5.0-linux-installer.run").unwrap(),
            digest
        );
        let bom_second_line =
            format!("# comment\n\u{FEFF}{digest} *./AetherDL-2.5.0-windows-x64-setup.exe\r\n");
        assert_eq!(
            parse_sha256_manifest(&bom_second_line, "AetherDL-2.5.0-windows-x64-setup.exe")
                .unwrap(),
            digest
        );

        let (asset_name, sums_name) = platform_update_asset_names("99.6.0");
        let payload = b"#!/bin/sh\necho bom-and-identity-installer\n".repeat(128);
        let expected_sha = hex::encode(Sha256::digest(&payload));
        let manifest_body = format!("\u{FEFF}{expected_sha}  {asset_name}\n");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let saw_asset_accept_enc = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let saw_enc_srv = Arc::clone(&saw_asset_accept_enc);
        let payload_srv = payload.clone();
        let asset_srv = asset_name.clone();
        let sums_srv = sums_name.to_string();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let saw_enc_srv = Arc::clone(&saw_enc_srv);
                let payload_srv = payload_srv.clone();
                let manifest_body = manifest_body.clone();
                let asset_srv = asset_srv.clone();
                let sums_srv = sums_srv.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    if path.ends_with(&sums_srv) {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            manifest_body.len(),
                            manifest_body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if path.ends_with(&asset_srv) {
                        let ae = req
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("accept-encoding")
                                    .then(|| v.trim().to_ascii_lowercase())
                            })
                            .unwrap_or_default();
                        saw_enc_srv.lock().push(ae);
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload_srv.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.write_all(&payload_srv).await;
                    }
                });
            }
        });

        let dir = tempdir().unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let route = RouteSpec::direct();
        let base = format!("http://127.0.0.1:{port}/releases/download");
        let verified = download_and_verify_app_update_with_base(
            "v99.6.0",
            &route,
            false,
            dir.path(),
            &cancel,
            None,
            Some(&base),
        )
        .await
        .expect("BOM manifest + identity-encoded installer download must succeed");
        assert_eq!(std::fs::read(&verified).unwrap(), payload);
        let captured = saw_asset_accept_enc.lock().clone();
        assert_eq!(captured.len(), 1);
        assert!(
            captured[0].is_empty() || captured[0].contains("identity"),
            "installer download must not request gzip/br/zstd compression, saw Accept-Encoding={:?}",
            captured[0]
        );
    }

    #[tokio::test]
    async fn update_ytdlp_always_proxy_rejects_blank_or_whitespace_proxy_url() {
        let dir = tempdir().unwrap();
        let fake_bin = dir.path().join("yt-dlp-should-not-run");
        std::fs::write(&fake_bin, b"#!/bin/sh\nexit 0\n").unwrap();
        let cancel = Arc::new(AtomicBool::new(false));

        for raw_proxy in [Some("   ".to_string()), Some(String::new()), None] {
            let route = RouteSpec {
                is_direct: false,
                proxy_url: raw_proxy.clone(),
                ..RouteSpec::direct()
            };
            let err = update_ytdlp_with_bin(&route, &cancel, Some(&fake_bin))
                .await
                .expect_err("non-direct route with blank/empty proxy_url must fail closed");
            assert!(
                matches!(err, NetError::ProxyRequired(_)),
                "expected NetError::ProxyRequired for proxy_url={raw_proxy:?}, got: {err:?}"
            );
        }
    }
}
