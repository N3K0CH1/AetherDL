// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! AetherDL GitHub Releases update checker (respecting `always_proxy` fail-closed)
//! and cross-platform local tool version detector (`yt-dlp`, `ffmpeg`, `deno`, `7z`,
//! `unrar`, `aria2c`, `qbittorrent`) using in-process Windows PE version queries when
//! running on Windows to avoid spawning GUI modals.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use aether_core::models::{
    unix_now_f64, AppSettings, EngineStatusRow, UpdateItemRow,
};
use aether_core::platform::{
    configure_background_command, find_binary, kill_process_tree, read_windows_pe_file_version,
    spawn_command_retry_busy,
};
use aether_core::proxy::{is_debrid_cdn_url, ProxyManager};
use aether_core::quotas::QuotaTracker;
use aether_core::security::{is_loopback_url, redact_proxy_secrets};
use aether_core::{APP_NAME, APP_VERSION, RELEASES_URL};
use http::Method;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::client::{
    build_http_client, send_with_redirects_guarded, HttpClientConfig, RedirectHopGuard,
};

pub const GITHUB_LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/N3K0CH1/AetherDL/releases/latest";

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
    let trimmed = version_str
        .trim()
        .trim_start_matches(['v', 'V']);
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
    let pre_re = PRE_RE.get_or_init(|| Regex::new(r"(?i)(?:[-.]?(?:a|b|alpha|beta|rc|dev)\d*)$").unwrap());
    let lat_pre = pre_re.is_match(lat);
    let cur_pre = pre_re.is_match(cur);
    !lat_pre && cur_pre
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
    // Direct updater checks may honor system proxy when AetherDL's own proxy mode is off
    cfg.trust_env_proxy = route.proxy_url.is_none() && settings.proxy_mode == "off";
    let client = build_http_client(&cfg).map_err(|e| redact_proxy_secrets(&e.to_string(), &[]))?;

    let mut hdrs = HashMap::new();
    hdrs.insert("Accept".into(), "application/vnd.github+json".into());
    hdrs.insert(
        "User-Agent".into(),
        format!("{APP_NAME}/{APP_VERSION}"),
    );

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
    let payload: serde_json::Value = rr
        .response
        .json()
        .await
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
        .unwrap_or(RELEASES_URL)
        .to_string();
    let newer = is_newer_version(&tag, APP_VERSION);
    Ok((tag, html_url, newer))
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
) -> std::thread::JoinHandle<Vec<u8>> {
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
        out
    })
}

fn run_version_cmd_with_timeout(bin: &Path, args: &[&str], timeout: Duration) -> Option<String> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_background_command(&mut cmd);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = spawn_command_retry_busy(&mut cmd).ok()?;
    let pid = child.id();
    // Drain stdout & stderr concurrently on bounded threads so verbose tools (e.g. `7z i`)
    // never fill the OS pipe buffer (4 KiB on Windows) and deadlock!
    let stdout_handle = child
        .stdout
        .take()
        .map(|so| drain_pipe_bounded(so, MAX_PIPE_CAPTURE_BYTES));
    let stderr_handle = child
        .stderr
        .take()
        .map(|se| drain_pipe_bounded(se, MAX_PIPE_CAPTURE_BYTES));
    let deadline = Instant::now() + timeout;

    loop {
        match child.try_wait() {
            Ok(Some(_status)) => {
                let so_bytes = stdout_handle
                    .and_then(|h| h.join().ok())
                    .unwrap_or_default();
                let se_bytes = stderr_handle
                    .and_then(|h| h.join().ok())
                    .unwrap_or_default();
                let out = String::from_utf8_lossy(&so_bytes).into_owned();
                if out.trim().is_empty() {
                    return Some(String::from_utf8_lossy(&se_bytes).into_owned());
                }
                return Some(out);
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_process_tree(pid);
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(40));
            }
            Err(_) => {
                kill_process_tree(pid);
                let _ = child.wait();
                return None;
            }
        }
    }
}

fn extract_version_string(tool_id: &str, raw_output: &str) -> Option<String> {
    static VER_RE: OnceLock<Regex> = OnceLock::new();
    let first_lines: String = raw_output
        .lines()
        .take(4)
        .collect::<Vec<_>>()
        .join(" ");
    let trimmed = first_lines.trim();
    if trimmed.is_empty() {
        return None;
    }
    if tool_id == "ytdlp" {
        let tok = trimmed.split_whitespace().next()?;
        if tok.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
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
                status: "not_installed".into(),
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
    let skip_spawn_on_win = cfg!(windows) && spec.id == "qbittorrent" && !bin.to_string_lossy().to_ascii_lowercase().contains("nox");
    if version.is_none() && !skip_spawn_on_win
        && let Some(raw) = run_version_cmd_with_timeout(&bin, spec.version_args, Duration::from_secs(3)) {
            version = extract_version_string(spec.id, &raw);
        }

    let ver_str = version.unwrap_or_else(|| "installed".into());
    (
        UpdateItemRow {
            name: spec.name.into(),
            role: spec.role.into(),
            current_version: ver_str.clone(),
            latest_version: String::new(),
            status: "bundled".into(),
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

/// Run the full AetherDL update check: GitHub Releases check + local external tool detection.
pub async fn check_for_updates(
    settings: &AppSettings,
    proxies: &ProxyManager,
    quotas: &QuotaTracker,
    api_url_override: Option<&str>,
) -> UpdateCheckReport {
    let (mut items, engines) = tokio::task::spawn_blocking(detect_local_tools)
        .await
        .unwrap_or_default();

    let (latest_ver, release_url, app_update, err_msg) =
        match check_app_release_update(settings, proxies, quotas, api_url_override).await {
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

#[cfg(test)]
mod tests {
    use super::*;
    use aether_core::database::Database;
    use std::sync::Arc;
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
        let err = check_app_release_update(&s_ap, &pm, &qt, Some("https://api.github.com/repos/N3K0CH1/AetherDL/releases/latest")).await;
        assert!(err.is_err());

        // Mock local GitHub release endpoint
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let body = r#"{"tag_name":"v2.5.0","html_url":"https://github.com/N3K0CH1/AetherDL/releases/tag/v2.5.0"}"#;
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
        assert_eq!(report.latest_app_version, "2.5.0");
        assert!(!report.engines.is_empty());
        assert_eq!(report.items[0].name, "AetherDL");
        assert_eq!(report.items[0].status, "update_available");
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
                        let body = r#"{"tag_name":"v2.9.0","html_url":"https://github.com/N3K0CH1/AetherDL/releases/tag/v2.9.0"}"#;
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
        .expect_err("always_proxy must fail closed when loopback release endpoint redirects off-loopback");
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
        assert_eq!(tag, "2.9.0");
        assert!(newer);
    }
}
