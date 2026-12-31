// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! External BitTorrent engine discovery, authenticated loopback RPC managers
//! (`QBittorrentRpc`, `TransmissionRpc`, `Aria2Rpc`, Unix `RtorrentScgi`),
//! and unified `TorrentSession` / `TorrentSessionManager` facade defaulting to
//! embedded pure-Rust `librqbit` (while failing closed when forced MSE/PE peer
//! encryption is required and no encryption-capable RPC engine is available).

pub mod aria2;
pub mod qbittorrent;
#[cfg(unix)]
pub mod rtorrent;
pub mod transmission;

#[cfg(unix)]
pub use rtorrent as rtorrent_unix;

pub use aria2::{
    Aria2Rpc, aria2_public_dht_file_path, build_aria2_add_options,
    build_aria2_add_options_with_files, build_aria2_conf, build_aria2_launch_args,
};
pub use qbittorrent::{
    QBittorrentRpc, build_qbittorrent_conf, build_qbittorrent_prefs_update, qbittorrent_pbkdf2_hash,
};
#[cfg(unix)]
pub use rtorrent::RtorrentScgi;
pub use transmission::{
    TransmissionRpc, build_transmission_add_args, build_transmission_add_args_with_files,
    build_transmission_launch_args, build_transmission_settings,
};

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::Duration;

use aether_core::fs_io::{enforce_private_permissions, safe_rmtree, safe_unlink, win_long_fs_path};
use aether_core::models::{AppSettings, EngineStatusRow};
use aether_core::platform::{
    attach_child_to_kill_on_close_job, bind_exclusive_loopback, configure_background_command,
    find_binary, kill_process_tree, kill_process_tree_async, read_windows_pe_file_version,
};
use aether_net::client::{HttpClientConfig, build_http_client};
use futures::future::BoxFuture;
use parking_lot::Mutex as SyncMutex;
use regex::Regex;

use crate::bencode::{
    enrich_magnet_trackers, inject_trackers_into_torrent, is_raw_torrent_private,
    looks_like_private_magnet, normalize_infohash_hex, parse_magnet_url, parse_torrent_bytes,
    validate_magnet_uri,
};
use crate::torrent_native::{
    NATIVE_ENCRYPTION_UNSUPPORTED_ERR, NativeTorrentConfig, NativeTorrentManager, TorrentLiveStats,
};

// ── Engine Discovery ───────────────────────────────────────────────────────────────────────

pub(crate) fn find_qbittorrent_binary() -> Option<PathBuf> {
    if let Some(p) = find_binary("qbittorrent-nox") {
        return Some(p);
    }
    #[cfg(windows)]
    {
        find_binary("qbittorrent")
    }
    #[cfg(not(windows))]
    {
        None
    }
}

fn is_windows_gui_qbittorrent(path: &Path) -> bool {
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    cfg!(windows) && stem == "qbittorrent"
}

fn probe_binary_version(path: &Path, args: &[&str]) -> String {
    static VER_RE: OnceLock<Regex> = OnceLock::new();
    // NEVER spawn desktop Windows `qbittorrent.exe --version` (pops up a Qt modal error dialog!).
    if is_windows_gui_qbittorrent(path) {
        return read_windows_pe_file_version(path).unwrap_or_else(|| "Installed".into());
    }
    let mut cmd = Command::new(path);
    configure_background_command(&mut cmd);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let Ok(mut child) = cmd.spawn() else {
        return "Installed".into();
    };
    let pid = child.id();
    let _ = attach_child_to_kill_on_close_job(pid);

    let stdout_handle = child.stdout.take().map(|out| {
        std::thread::spawn(move || {
            use std::io::Read;
            let mut buf = Vec::new();
            let _ = out.take(64 * 1024).read_to_end(&mut buf);
            buf
        })
    });
    let stderr_handle = child.stderr.take().map(|err| {
        std::thread::spawn(move || {
            use std::io::Read;
            let mut buf = Vec::new();
            let _ = err.take(64 * 1024).read_to_end(&mut buf);
            buf
        })
    });

    let deadline = std::time::Instant::now() + Duration::from_millis(2500);
    let mut exited = false;
    while std::time::Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(_)) => {
                exited = true;
                break;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(_) => break,
        }
    }
    if !exited {
        kill_process_tree(pid);
        let _ = child.kill();
        let _ = child.wait();
        if let Some(h) = stdout_handle {
            let _ = h.join();
        }
        if let Some(h) = stderr_handle {
            let _ = h.join();
        }
        return "Installed".into();
    }

    let out_bytes = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let err_bytes = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let mut combined = String::from_utf8_lossy(&out_bytes).into_owned();
    combined.push('\n');
    combined.push_str(&String::from_utf8_lossy(&err_bytes));
    let re = VER_RE.get_or_init(|| Regex::new(r"(\d+\.\d+(?:\.\d+)*)").unwrap());
    if let Some(caps) = re.captures(&combined) {
        return caps[1].to_string();
    }
    combined
        .lines()
        .find(|l| !l.trim().is_empty())
        .map(|l| l.trim().chars().take(40).collect())
        .unwrap_or_else(|| "Installed".into())
}

pub(super) fn is_rpc_not_found_error(err: &str) -> bool {
    let low = err.to_ascii_lowercase();
    low.contains("not found")
        || low.contains("could not find")
        || low.contains("no such")
        || low.contains("already removed")
        || low.contains("unknown download")
        || low.contains("invalid gid")
}

/// Detect all supported BitTorrent engines in priority order:
/// `native` (built-in `librqbit`, always ready), `qbittorrent`, `transmission`, `rtorrent` (Unix only), `aria2c`.
pub fn detect_torrent_engines() -> Vec<EngineStatusRow> {
    let qb_bin = find_qbittorrent_binary();
    let tr_bin = find_binary("transmission-daemon");
    #[cfg(unix)]
    let rt_bin = find_binary("rtorrent");
    #[cfg(not(unix))]
    let rt_bin: Option<PathBuf> = None;
    let aria_bin = find_binary("aria2c");

    vec![
        EngineStatusRow {
            id: "native".into(),
            name: "Native BitTorrent (librqbit)".into(),
            role:
                "Built-in pure-Rust BitTorrent engine (DHT, PEX, uTP, zero external dependencies)"
                    .into(),
            available: true,
            version: format!("librqbit {}", NativeTorrentManager::version()),
            install_hint: "Built-in (always ready)".into(),
        },
        EngineStatusRow {
            id: "qbittorrent".into(),
            name: "qBittorrent (libtorrent-rasterbar)".into(),
            role:
                "Headless qBittorrent daemon powered by libtorrent-rasterbar (uTP, UPnP, DHT, PEX)"
                    .into(),
            available: qb_bin.is_some(),
            version: qb_bin
                .as_deref()
                .map(|p| probe_binary_version(p, &["--version"]))
                .unwrap_or_else(|| "Not installed".into()),
            install_hint: if cfg!(windows) {
                "winget install qBittorrent.qBittorrent".into()
            } else {
                "sudo pacman -S qbittorrent-nox / sudo apt install qbittorrent-nox".into()
            },
        },
        EngineStatusRow {
            id: "transmission".into(),
            name: "Transmission Daemon".into(),
            role: "Transmission JSON-RPC daemon with uTP, UPnP/NAT-PMP, DHT, and PEX".into(),
            available: tr_bin.is_some(),
            version: tr_bin
                .as_deref()
                .map(|p| probe_binary_version(p, &["--version"]))
                .unwrap_or_else(|| "Not installed".into()),
            install_hint: if cfg!(windows) {
                "winget install Transmission.Transmission".into()
            } else {
                "sudo pacman -S transmission-cli / sudo apt install transmission-daemon".into()
            },
        },
        EngineStatusRow {
            id: "rtorrent".into(),
            name: "rTorrent (libtorrent-rakshasa)".into(),
            role: if cfg!(windows) {
                "Not available on Windows (requires POSIX PTY & Unix domain SCGI sockets)".into()
            } else {
                "Native libtorrent-rakshasa engine via isolated rTorrent SCGI XML-RPC".into()
            },
            available: rt_bin.is_some(),
            version: rt_bin
                .as_deref()
                .map(|p| probe_binary_version(p, &["-h"]))
                .unwrap_or_else(|| "Not installed".into()),
            install_hint: if cfg!(windows) {
                "Linux / POSIX only".into()
            } else {
                "sudo pacman -S rtorrent / sudo apt install rtorrent / sudo dnf install rtorrent"
                    .into()
            },
        },
        EngineStatusRow {
            id: "aria2c".into(),
            name: "aria2c RPC".into(),
            role: "Lightweight aria2c BitTorrent JSON-RPC backend".into(),
            available: aria_bin.is_some(),
            version: aria_bin
                .as_deref()
                .map(|p| probe_binary_version(p, &["--version"]))
                .unwrap_or_else(|| "Not installed".into()),
            install_hint: if cfg!(windows) {
                "winget install Aria2.Aria2".into()
            } else {
                "sudo pacman -S aria2 / sudo apt install aria2 / sudo dnf install aria2".into()
            },
        },
    ]
}

// ── Shared Loopback & Daemon Lifecycle Helpers ─────────────────────────────────────────────

pub(super) fn pick_free_loopback_port() -> Result<u16, String> {
    let listener =
        bind_exclusive_loopback().map_err(|e| format!("Failed to pick loopback port: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("Failed to read bound port: {e}"))?
        .port();
    drop(listener);
    Ok(port)
}

pub(super) fn build_loopback_http_client(timeout_secs: u64) -> Result<wreq::Client, String> {
    let cfg = HttpClientConfig {
        connect_timeout: Duration::from_secs(3),
        read_timeout: Some(Duration::from_secs(timeout_secs)),
        timeout: Some(Duration::from_secs(timeout_secs)),
        chrome_tls: false,
        identity_encoding: false,
        pool_max_idle_per_host: 8,
        ..HttpClientConfig::default()
    };
    build_http_client(&cfg).map_err(|e| e.to_string())
}

pub(super) fn random_secret_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::fill(&mut buf[..]);
    hex::encode(buf)
}

pub(super) fn create_private_dir_all(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("Failed creating private dir: {e}"))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir).map_err(|e| format!("Failed creating private dir: {e}"))?;
    }
    enforce_private_permissions(dir, true);
    Ok(())
}

pub(super) fn make_temp_daemon_dir(prefix: &str) -> Result<PathBuf, String> {
    let base = std::env::temp_dir();
    let base_str = base.to_string_lossy();
    if base_str.chars().any(char::is_control) {
        return Err(
            "System temporary directory path contains disallowed control characters".into(),
        );
    }
    if base_str.trim_start().starts_with('$') {
        return Err("System temporary directory path must not start with '$'".into());
    }
    let dir = base.join(format!("{prefix}{}", uuid::Uuid::new_v4().simple()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|e| format!("Failed creating daemon temp dir: {e}"))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(&dir).map_err(|e| format!("Failed creating daemon temp dir: {e}"))?;
    }
    enforce_private_permissions(&dir, true);
    Ok(dir)
}

pub(super) fn write_private_file(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        create_private_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("Failed opening private config file: {e}"))?;
        f.write_all(data)
            .map_err(|e| format!("Failed writing config file: {e}"))?;
        f.flush()
            .map_err(|e| format!("Failed flushing config file: {e}"))?;
    }
    #[cfg(not(unix))]
    {
        fs::write(path, data).map_err(|e| format!("Failed writing config file: {e}"))?;
    }
    enforce_private_permissions(path, false);
    Ok(())
}

/// Prepare a `magnet:?` URI for external RPC daemons, gating public tracker enrichment
/// strictly on `!cfg.private_mode` and non-private trackers.
pub fn prepare_rpc_magnet_url(magnet_url: &str, cfg: &NativeTorrentConfig) -> (String, bool) {
    let clean = magnet_url.trim_matches(' ');
    let meta = parse_magnet_url(clean);
    let is_priv = cfg.private_mode || looks_like_private_magnet(&meta.trackers);
    let target = if is_priv {
        clean.to_string()
    } else {
        enrich_magnet_trackers(clean)
    };
    (target, is_priv)
}

/// Prepare raw `.torrent` bytes for external RPC daemons, gating public tracker injection
/// strictly on `!cfg.private_mode` and non-private torrent metadata.
pub fn prepare_rpc_torrent_bytes(raw: &[u8], cfg: &NativeTorrentConfig) -> (Vec<u8>, bool) {
    let is_priv = cfg.private_mode || is_raw_torrent_private(raw, &[]);
    let payload = if is_priv {
        raw.to_vec()
    } else {
        inject_trackers_into_torrent(raw, &[])
    };
    (payload, is_priv)
}

/// Derive a daemon-specific config for the public or private daemon slot.
///
/// For the private daemon slot, forces `private_mode = true`, `enable_dht = false`,
/// and shifts `listen_port` by `private_port_offset` so public and private daemons
/// always bind disjoint peer listening ports.
pub fn daemon_config_for_slot(
    cfg: &NativeTorrentConfig,
    is_private: bool,
    private_port_offset: u16,
) -> NativeTorrentConfig {
    let mut out = cfg.clone();
    if is_private || cfg.private_mode {
        out.private_mode = true;
        out.enable_dht = false;
        let base = out.listen_port.max(1024);
        out.listen_port = if base <= 65520u16.saturating_sub(private_port_offset) {
            base.saturating_add(private_port_offset)
        } else {
            base.saturating_sub(private_port_offset).max(1024)
        };
    }
    out
}

pub(super) fn stop_child(child: &mut Option<Child>) {
    if let Some(mut c) = child.take() {
        let pid = c.id();
        if c.try_wait().ok().flatten().is_none() {
            kill_process_tree(pid);
            let _ = c.wait();
        }
    }
}

pub(super) async fn stop_child_async(child: &mut Option<Child>) {
    if let Some(mut c) = child.take() {
        let pid = c.id();
        if c.try_wait().ok().flatten().is_none() {
            kill_process_tree_async(pid).await;
            let _ = tokio::task::spawn_blocking(move || {
                let _ = c.wait();
            })
            .await;
        }
    }
}

pub(super) async fn remove_dir_async(dir: PathBuf) {
    let _ = tokio::task::spawn_blocking(move || {
        let _ = safe_rmtree(&dir);
    })
    .await;
}

pub(super) fn child_is_alive(child: &mut Option<Child>) -> bool {
    if let Some(c) = child.as_mut() {
        c.try_wait().ok().flatten().is_none()
    } else {
        false
    }
}

/// Safely delete a downloaded file or directory ONLY when it is verified to reside strictly
/// inside `base_dir` (refusing `..` traversal, symlinks escaping `base_dir`, or deleting
/// `base_dir` itself).
pub(super) fn safe_delete_path_within_dir(target: &Path, base_dir: &Path) -> bool {
    if target.as_os_str().is_empty() || base_dir.as_os_str().is_empty() {
        return false;
    }
    if target
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    let Ok(canon_base) = fs::canonicalize(win_long_fs_path(base_dir)) else {
        return false;
    };
    if !canon_base.is_dir() {
        return false;
    }
    let long_target = win_long_fs_path(target);
    let Ok(meta) = fs::symlink_metadata(&long_target) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        let Some(parent) = target.parent() else {
            return false;
        };
        let Ok(canon_parent) = fs::canonicalize(win_long_fs_path(parent)) else {
            return false;
        };
        if !canon_parent.starts_with(&canon_base) {
            return false;
        }
        return safe_unlink(target).is_ok();
    }
    let Ok(canon_target) = fs::canonicalize(&long_target) else {
        return false;
    };
    if !canon_target.starts_with(&canon_base) || canon_target == canon_base {
        return false;
    }
    if meta.is_dir() {
        safe_rmtree(&canon_target).is_ok()
    } else {
        safe_unlink(&canon_target).is_ok()
    }
}

/// Remove empty ancestor subdirectories strictly inside `base_dir` (never removing `base_dir`).
pub(super) fn prune_empty_parent_dirs_within(mut dir: Option<&Path>, base_dir: &Path) {
    let Ok(canon_base) = fs::canonicalize(win_long_fs_path(base_dir)) else {
        return;
    };
    while let Some(cur) = dir {
        let Ok(canon_cur) = fs::canonicalize(win_long_fs_path(cur)) else {
            break;
        };
        if canon_cur == canon_base || !canon_cur.starts_with(&canon_base) {
            break;
        }
        if fs::remove_dir(win_long_fs_path(&canon_cur)).is_err() {
            break;
        }
        dir = cur.parent();
    }
}

// ── Unified `TorrentSession` / `TorrentSessionManager` / `TorrentManager` Facade ───────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TorrentEngineKind {
    Native,
    QBittorrent,
    Transmission,
    #[cfg(unix)]
    Rtorrent,
    Aria2c,
}

impl TorrentEngineKind {
    /// Resolve user's `torrent_engine` setting into a concrete available backend (defaulting to `Native`).
    pub fn from_preference(pref: &str) -> Self {
        Self::resolve_effective_kind(pref, false).unwrap_or(Self::Native)
    }

    /// Resolve the effective BitTorrent engine honoring `require_encryption`.
    ///
    /// When `require_encryption == true`:
    /// - `"auto"` (or empty preference) automatically selects the first installed
    ///   encryption-capable RPC backend in priority order:
    ///   `qbittorrent` -> `transmission` -> `aria2c` -> `rtorrent` (Unix).
    /// - If no encryption-capable RPC backend is installed, or if the user explicitly pinned
    ///   `native` (or an uninstalled RPC backend), this fails closed with an actionable error
    ///   and NEVER silently falls back to unencrypted `Native` (`librqbit`).
    pub fn resolve_effective_kind(pref: &str, require_encryption: bool) -> Result<Self, String> {
        let engines = detect_torrent_engines();
        Self::resolve_effective_kind_with_availability(pref, require_encryption, |id| {
            engines.iter().any(|e| e.id == id && e.available)
        })
    }

    pub(crate) fn resolve_effective_kind_with_availability(
        pref: &str,
        require_encryption: bool,
        is_avail: impl Fn(&str) -> bool,
    ) -> Result<Self, String> {
        let p = pref.trim().to_ascii_lowercase();

        if !require_encryption {
            return Ok(match p.as_str() {
                "qbittorrent" if is_avail("qbittorrent") => Self::QBittorrent,
                "transmission" if is_avail("transmission") => Self::Transmission,
                #[cfg(unix)]
                "rtorrent" if is_avail("rtorrent") => Self::Rtorrent,
                "aria2c" | "aria2" if is_avail("aria2c") => Self::Aria2c,
                _ => Self::Native,
            });
        }

        // Forced MSE/PE encryption enabled: NEVER select or fall back to unencrypted `Native`.
        match p.as_str() {
            "qbittorrent" => {
                if is_avail("qbittorrent") {
                    Ok(Self::QBittorrent)
                } else {
                    Err(NATIVE_ENCRYPTION_UNSUPPORTED_ERR.to_string())
                }
            }
            "transmission" => {
                if is_avail("transmission") {
                    Ok(Self::Transmission)
                } else {
                    Err(NATIVE_ENCRYPTION_UNSUPPORTED_ERR.to_string())
                }
            }
            "aria2c" | "aria2" => {
                if is_avail("aria2c") {
                    Ok(Self::Aria2c)
                } else {
                    Err(NATIVE_ENCRYPTION_UNSUPPORTED_ERR.to_string())
                }
            }
            #[cfg(unix)]
            "rtorrent" => {
                if is_avail("rtorrent") {
                    Ok(Self::Rtorrent)
                } else {
                    Err(NATIVE_ENCRYPTION_UNSUPPORTED_ERR.to_string())
                }
            }
            #[cfg(not(unix))]
            "rtorrent" => Err(NATIVE_ENCRYPTION_UNSUPPORTED_ERR.to_string()),
            "native" | "librqbit" | "libtorrent" => {
                Err(NATIVE_ENCRYPTION_UNSUPPORTED_ERR.to_string())
            }
            // "auto", "", or unknown preference: select first installed encryption-capable RPC engine.
            _ => {
                if is_avail("qbittorrent") {
                    Ok(Self::QBittorrent)
                } else if is_avail("transmission") {
                    Ok(Self::Transmission)
                } else if is_avail("aria2c") {
                    Ok(Self::Aria2c)
                } else {
                    #[cfg(unix)]
                    if is_avail("rtorrent") {
                        return Ok(Self::Rtorrent);
                    }
                    Err(NATIVE_ENCRYPTION_UNSUPPORTED_ERR.to_string())
                }
            }
        }
    }

    /// Resolve the effective BitTorrent engine honoring `require_encryption` and optional
    /// pre-start selective file filtering (`has_only_files`, `is_magnet`).
    ///
    /// When `pref` is `"auto"` (or empty) and BOTH `require_encryption` and `has_only_files`
    /// are requested, selects among installed RPC backends that support BOTH forced MSE/PE
    /// encryption and pre-start selective file filtering (`aria2c` for magnets; `transmission`
    /// -> `aria2c` for `.torrent` files), failing closed if none is installed. Never overrides
    /// an explicit non-`"auto"` backend preference.
    pub fn resolve_effective_kind_for_request(
        pref: &str,
        require_encryption: bool,
        has_only_files: bool,
        is_magnet: bool,
    ) -> Result<Self, String> {
        let engines = detect_torrent_engines();
        Self::resolve_effective_kind_for_request_with_availability(
            pref,
            require_encryption,
            has_only_files,
            is_magnet,
            |id| engines.iter().any(|e| e.id == id && e.available),
        )
    }

    pub(crate) fn resolve_effective_kind_for_request_with_availability(
        pref: &str,
        require_encryption: bool,
        has_only_files: bool,
        is_magnet: bool,
        is_avail: impl Fn(&str) -> bool,
    ) -> Result<Self, String> {
        if !require_encryption || !has_only_files {
            return Self::resolve_effective_kind_with_availability(
                pref,
                require_encryption,
                is_avail,
            );
        }
        let p = pref.trim().to_ascii_lowercase();
        let is_auto = p.is_empty() || p == "auto";
        if !is_auto {
            return Self::resolve_effective_kind_with_availability(pref, true, is_avail);
        }
        if is_magnet {
            if is_avail("aria2c") {
                Ok(Self::Aria2c)
            } else {
                Err(
                    "Selective magnet downloads with forced peer encryption require aria2c — install aria2c, disable 'Require peer encryption', or download all files.".into(),
                )
            }
        } else if is_avail("transmission") {
            Ok(Self::Transmission)
        } else if is_avail("aria2c") {
            Ok(Self::Aria2c)
        } else {
            Err(
                "Selective .torrent downloads with forced peer encryption require Transmission or aria2c — install one, disable 'Require peer encryption', or download all files.".into(),
            )
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::QBittorrent => "qbittorrent",
            Self::Transmission => "transmission",
            #[cfg(unix)]
            Self::Rtorrent => "rtorrent",
            Self::Aria2c => "aria2c",
        }
    }
}

/// Uniform lifecycle contract implemented by every BitTorrent backend (embedded `librqbit`
/// and all external loopback RPC daemons), eliminating repetitive multi-way `match` ladders
/// across [`TorrentSession`].
pub(crate) trait TorrentBackend: Send + Sync {
    #[cfg_attr(not(test), allow(dead_code))]
    fn kind(&self) -> TorrentEngineKind;

    fn add_magnet_with_files<'a>(
        &'a self,
        magnet_url: &'a str,
        save_dir: &'a Path,
        cfg: &'a NativeTorrentConfig,
        only_files: Option<Vec<usize>>,
    ) -> BoxFuture<'a, Result<String, String>>;

    fn add_torrent_bytes_with_files<'a>(
        &'a self,
        raw: &'a [u8],
        save_dir: &'a Path,
        cfg: &'a NativeTorrentConfig,
        only_files: Option<Vec<usize>>,
    ) -> BoxFuture<'a, Result<String, String>>;

    fn poll_stats<'a>(&'a self, gid: &'a str) -> BoxFuture<'a, Result<TorrentLiveStats, String>>;
    fn pause<'a>(&'a self, gid: &'a str) -> BoxFuture<'a, Result<(), String>>;
    fn resume<'a>(&'a self, gid: &'a str) -> BoxFuture<'a, Result<(), String>>;
    fn remove<'a>(&'a self, gid: &'a str, delete_files: bool) -> BoxFuture<'a, Result<(), String>>;
    fn update_limits<'a>(
        &'a self,
        dl_limit_kbps: u64,
        ul_limit_kbps: u64,
        max_peers: Option<u32>,
        sequential: Option<bool>,
    ) -> BoxFuture<'a, ()>;
    fn sync_dht<'a>(&'a self, enable_dht: bool) -> BoxFuture<'a, Result<(), String>>;
    fn shutdown<'a>(&'a self) -> BoxFuture<'a, ()>;
    fn take_evicted_gids(&self) -> Vec<String> {
        Vec::new()
    }
}

impl TorrentBackend for NativeTorrentManager {
    fn kind(&self) -> TorrentEngineKind {
        TorrentEngineKind::Native
    }

    fn add_magnet_with_files<'a>(
        &'a self,
        magnet_url: &'a str,
        save_dir: &'a Path,
        cfg: &'a NativeTorrentConfig,
        only_files: Option<Vec<usize>>,
    ) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(NativeTorrentManager::add_magnet_with_files(
            self, magnet_url, save_dir, cfg, only_files,
        ))
    }

    fn add_torrent_bytes_with_files<'a>(
        &'a self,
        raw: &'a [u8],
        save_dir: &'a Path,
        cfg: &'a NativeTorrentConfig,
        only_files: Option<Vec<usize>>,
    ) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(NativeTorrentManager::add_torrent_bytes_with_files(
            self, raw, save_dir, cfg, only_files,
        ))
    }

    fn poll_stats<'a>(&'a self, gid: &'a str) -> BoxFuture<'a, Result<TorrentLiveStats, String>> {
        let stats = NativeTorrentManager::poll_stats(self, gid);
        Box::pin(async move { Ok(stats) })
    }

    fn pause<'a>(&'a self, gid: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(NativeTorrentManager::pause(self, gid))
    }

    fn resume<'a>(&'a self, gid: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(NativeTorrentManager::resume(self, gid))
    }

    fn remove<'a>(&'a self, gid: &'a str, delete_files: bool) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(NativeTorrentManager::remove(self, gid, delete_files))
    }

    fn update_limits<'a>(
        &'a self,
        dl_limit_kbps: u64,
        ul_limit_kbps: u64,
        max_peers: Option<u32>,
        sequential: Option<bool>,
    ) -> BoxFuture<'a, ()> {
        Box::pin(NativeTorrentManager::update_limits_with_options(
            self,
            dl_limit_kbps,
            ul_limit_kbps,
            max_peers,
            sequential,
        ))
    }

    fn sync_dht<'a>(&'a self, enable_dht: bool) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(NativeTorrentManager::sync_dht(self, enable_dht))
    }

    fn shutdown<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(NativeTorrentManager::shutdown(self))
    }

    fn take_evicted_gids(&self) -> Vec<String> {
        NativeTorrentManager::take_evicted_gids(self)
    }
}

impl TorrentBackend for QBittorrentRpc {
    fn kind(&self) -> TorrentEngineKind {
        TorrentEngineKind::QBittorrent
    }

    fn add_magnet_with_files<'a>(
        &'a self,
        magnet_url: &'a str,
        save_dir: &'a Path,
        cfg: &'a NativeTorrentConfig,
        only_files: Option<Vec<usize>>,
    ) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            if only_files.is_some() {
                return Err(
                    "qBittorrent RPC cannot apply selective file downloads before metadata starts — use Native (librqbit) or aria2c for selective magnet downloads.".into(),
                );
            }
            QBittorrentRpc::add_magnet(self, magnet_url, save_dir, cfg).await
        })
    }

    fn add_torrent_bytes_with_files<'a>(
        &'a self,
        raw: &'a [u8],
        save_dir: &'a Path,
        cfg: &'a NativeTorrentConfig,
        only_files: Option<Vec<usize>>,
    ) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            if only_files.is_some() {
                return Err(
                    "qBittorrent RPC does not support pre-start selective file filtering — switch to Native (librqbit), Transmission, or aria2c for selective file downloads.".into(),
                );
            }
            QBittorrentRpc::add_torrent_bytes(self, raw, save_dir, cfg).await
        })
    }

    fn poll_stats<'a>(&'a self, gid: &'a str) -> BoxFuture<'a, Result<TorrentLiveStats, String>> {
        Box::pin(QBittorrentRpc::poll_stats(self, gid))
    }

    fn pause<'a>(&'a self, gid: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(QBittorrentRpc::pause(self, gid))
    }

    fn resume<'a>(&'a self, gid: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(QBittorrentRpc::resume(self, gid))
    }

    fn remove<'a>(&'a self, gid: &'a str, delete_files: bool) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(QBittorrentRpc::remove(self, gid, delete_files))
    }

    fn update_limits<'a>(
        &'a self,
        dl_limit_kbps: u64,
        ul_limit_kbps: u64,
        max_peers: Option<u32>,
        sequential: Option<bool>,
    ) -> BoxFuture<'a, ()> {
        Box::pin(QBittorrentRpc::update_limits(
            self,
            dl_limit_kbps,
            ul_limit_kbps,
            max_peers,
            sequential,
        ))
    }

    fn sync_dht<'a>(&'a self, enable_dht: bool) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(QBittorrentRpc::sync_dht(self, enable_dht))
    }

    fn shutdown<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(QBittorrentRpc::shutdown(self))
    }

    fn take_evicted_gids(&self) -> Vec<String> {
        QBittorrentRpc::take_evicted_gids(self)
    }
}

impl TorrentBackend for TransmissionRpc {
    fn kind(&self) -> TorrentEngineKind {
        TorrentEngineKind::Transmission
    }

    fn add_magnet_with_files<'a>(
        &'a self,
        magnet_url: &'a str,
        save_dir: &'a Path,
        cfg: &'a NativeTorrentConfig,
        only_files: Option<Vec<usize>>,
    ) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            if only_files.is_some() {
                return Err(
                    "Transmission RPC cannot apply selective file downloads to magnet links before metadata is fetched — use a .torrent file or the Native (librqbit) / aria2c engine.".into(),
                );
            }
            TransmissionRpc::add_magnet(self, magnet_url, save_dir, cfg).await
        })
    }

    fn add_torrent_bytes_with_files<'a>(
        &'a self,
        raw: &'a [u8],
        save_dir: &'a Path,
        cfg: &'a NativeTorrentConfig,
        only_files: Option<Vec<usize>>,
    ) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            TransmissionRpc::add_torrent_bytes_with_files(
                self,
                raw,
                save_dir,
                cfg,
                only_files.as_deref(),
            )
            .await
        })
    }

    fn poll_stats<'a>(&'a self, gid: &'a str) -> BoxFuture<'a, Result<TorrentLiveStats, String>> {
        Box::pin(TransmissionRpc::poll_stats(self, gid))
    }

    fn pause<'a>(&'a self, gid: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(TransmissionRpc::pause(self, gid))
    }

    fn resume<'a>(&'a self, gid: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(TransmissionRpc::resume(self, gid))
    }

    fn remove<'a>(&'a self, gid: &'a str, delete_files: bool) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(TransmissionRpc::remove(self, gid, delete_files))
    }

    fn update_limits<'a>(
        &'a self,
        dl_limit_kbps: u64,
        ul_limit_kbps: u64,
        max_peers: Option<u32>,
        sequential: Option<bool>,
    ) -> BoxFuture<'a, ()> {
        Box::pin(TransmissionRpc::update_limits(
            self,
            dl_limit_kbps,
            ul_limit_kbps,
            max_peers,
            sequential,
        ))
    }

    fn sync_dht<'a>(&'a self, enable_dht: bool) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(TransmissionRpc::sync_dht(self, enable_dht))
    }

    fn shutdown<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(TransmissionRpc::shutdown(self))
    }

    fn take_evicted_gids(&self) -> Vec<String> {
        TransmissionRpc::take_evicted_gids(self)
    }
}

impl TorrentBackend for Aria2Rpc {
    fn kind(&self) -> TorrentEngineKind {
        TorrentEngineKind::Aria2c
    }

    fn add_magnet_with_files<'a>(
        &'a self,
        magnet_url: &'a str,
        save_dir: &'a Path,
        cfg: &'a NativeTorrentConfig,
        only_files: Option<Vec<usize>>,
    ) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            Aria2Rpc::add_magnet_with_files(self, magnet_url, save_dir, cfg, only_files.as_deref())
                .await
        })
    }

    fn add_torrent_bytes_with_files<'a>(
        &'a self,
        raw: &'a [u8],
        save_dir: &'a Path,
        cfg: &'a NativeTorrentConfig,
        only_files: Option<Vec<usize>>,
    ) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            Aria2Rpc::add_torrent_bytes_with_files(self, raw, save_dir, cfg, only_files.as_deref())
                .await
        })
    }

    fn poll_stats<'a>(&'a self, gid: &'a str) -> BoxFuture<'a, Result<TorrentLiveStats, String>> {
        Box::pin(Aria2Rpc::poll_stats(self, gid))
    }

    fn pause<'a>(&'a self, gid: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(Aria2Rpc::pause(self, gid))
    }

    fn resume<'a>(&'a self, gid: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(Aria2Rpc::resume(self, gid))
    }

    fn remove<'a>(&'a self, gid: &'a str, delete_files: bool) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(Aria2Rpc::remove(self, gid, delete_files))
    }

    fn update_limits<'a>(
        &'a self,
        dl_limit_kbps: u64,
        ul_limit_kbps: u64,
        max_peers: Option<u32>,
        sequential: Option<bool>,
    ) -> BoxFuture<'a, ()> {
        Box::pin(Aria2Rpc::update_limits(
            self,
            dl_limit_kbps,
            ul_limit_kbps,
            max_peers,
            sequential,
        ))
    }

    fn sync_dht<'a>(&'a self, enable_dht: bool) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(Aria2Rpc::sync_dht(self, enable_dht))
    }

    fn shutdown<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(Aria2Rpc::shutdown(self))
    }

    fn take_evicted_gids(&self) -> Vec<String> {
        Aria2Rpc::take_evicted_gids(self)
    }
}

#[cfg(unix)]
impl TorrentBackend for RtorrentScgi {
    fn kind(&self) -> TorrentEngineKind {
        TorrentEngineKind::Rtorrent
    }

    fn add_magnet_with_files<'a>(
        &'a self,
        magnet_url: &'a str,
        save_dir: &'a Path,
        cfg: &'a NativeTorrentConfig,
        only_files: Option<Vec<usize>>,
    ) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            if only_files.is_some() {
                return Err(
                    "rTorrent SCGI does not support selective file downloads on magnet links — use Native (librqbit) or aria2c.".into(),
                );
            }
            RtorrentScgi::add_magnet(self, magnet_url, save_dir, cfg).await
        })
    }

    fn add_torrent_bytes_with_files<'a>(
        &'a self,
        raw: &'a [u8],
        save_dir: &'a Path,
        cfg: &'a NativeTorrentConfig,
        only_files: Option<Vec<usize>>,
    ) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            if only_files.is_some() {
                return Err(
                    "rTorrent SCGI does not support pre-start selective file filtering — switch to Native (librqbit), Transmission, or aria2c for selective file downloads.".into(),
                );
            }
            RtorrentScgi::add_torrent_bytes(self, raw, save_dir, cfg).await
        })
    }

    fn poll_stats<'a>(&'a self, gid: &'a str) -> BoxFuture<'a, Result<TorrentLiveStats, String>> {
        Box::pin(RtorrentScgi::poll_stats(self, gid))
    }

    fn pause<'a>(&'a self, gid: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(RtorrentScgi::pause(self, gid))
    }

    fn resume<'a>(&'a self, gid: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(RtorrentScgi::resume(self, gid))
    }

    fn remove<'a>(&'a self, gid: &'a str, delete_files: bool) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(RtorrentScgi::remove(self, gid, delete_files))
    }

    fn update_limits<'a>(
        &'a self,
        dl_limit_kbps: u64,
        ul_limit_kbps: u64,
        max_peers: Option<u32>,
        sequential: Option<bool>,
    ) -> BoxFuture<'a, ()> {
        Box::pin(RtorrentScgi::update_limits(
            self,
            dl_limit_kbps,
            ul_limit_kbps,
            max_peers,
            sequential,
        ))
    }

    fn sync_dht<'a>(&'a self, enable_dht: bool) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(RtorrentScgi::sync_dht(self, enable_dht))
    }

    fn shutdown<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(RtorrentScgi::shutdown(self))
    }

    fn take_evicted_gids(&self) -> Vec<String> {
        RtorrentScgi::take_evicted_gids(self)
    }
}

struct SessionInfohashGuard<'a> {
    session: &'a TorrentSession,
    key: String,
}

impl SessionInfohashGuard<'_> {
    fn commit(self, normalized_gid: &str, kind: TorrentEngineKind) {
        self.session
            .active_engines
            .lock()
            .insert(normalized_gid.to_string(), kind);
        {
            let mut active_ih = self.session.active_infohashes.lock();
            active_ih
                .entry(self.key.clone())
                .and_modify(|(gids, k)| {
                    gids.insert(normalized_gid.to_string());
                    *k = kind;
                })
                .or_insert_with(|| {
                    let mut gids = HashSet::new();
                    gids.insert(normalized_gid.to_string());
                    (gids, kind)
                });
        }
        self.session
            .gid_to_infohash
            .lock()
            .insert(normalized_gid.to_string(), self.key.clone());
        // Drop releases the in-flight reservation AFTER active maps are committed.
    }
}

impl Drop for SessionInfohashGuard<'_> {
    fn drop(&mut self) {
        let mut inflight = self.session.inflight_infohashes.lock();
        if let Some((_, count)) = inflight.get_mut(&self.key) {
            if *count <= 1 {
                inflight.remove(&self.key);
            } else {
                *count -= 1;
            }
        }
    }
}

/// Unified BitTorrent facade dispatching cleanly to embedded `native` (`librqbit`) by default
/// or any user-selected / encryption-required external RPC backend (`qbittorrent`, `transmission`,
/// `rtorrent`, `aria2c`).
pub struct TorrentSession {
    native: NativeTorrentManager,
    qb: QBittorrentRpc,
    tr: TransmissionRpc,
    aria2: Aria2Rpc,
    #[cfg(unix)]
    rt: RtorrentScgi,
    active_engines: SyncMutex<HashMap<String, TorrentEngineKind>>,
    active_infohashes: SyncMutex<HashMap<String, (HashSet<String>, TorrentEngineKind)>>,
    gid_to_infohash: SyncMutex<HashMap<String, String>>,
    inflight_infohashes: SyncMutex<HashMap<String, (TorrentEngineKind, usize)>>,
}

/// Alias matching `TorrentManager` naming convention.
pub type TorrentManager = TorrentSession;
/// Alias matching `TorrentSessionManager` naming convention.
pub type TorrentSessionManager = TorrentSession;

impl Default for TorrentSession {
    fn default() -> Self {
        Self::new()
    }
}

impl TorrentSession {
    pub fn new() -> Self {
        Self {
            native: NativeTorrentManager::new(),
            qb: QBittorrentRpc::new(),
            tr: TransmissionRpc::new(),
            aria2: Aria2Rpc::new(),
            #[cfg(unix)]
            rt: RtorrentScgi::new(),
            active_engines: SyncMutex::new(HashMap::new()),
            active_infohashes: SyncMutex::new(HashMap::new()),
            gid_to_infohash: SyncMutex::new(HashMap::new()),
            inflight_infohashes: SyncMutex::new(HashMap::new()),
        }
    }

    /// Create a `TorrentSession` whose native `librqbit` fast-resume persistence lives under `root`.
    pub fn with_persistence_root(root: PathBuf) -> Self {
        Self {
            native: NativeTorrentManager::with_persistence_root(root),
            qb: QBittorrentRpc::new(),
            tr: TransmissionRpc::new(),
            aria2: Aria2Rpc::new(),
            #[cfg(unix)]
            rt: RtorrentScgi::new(),
            active_engines: SyncMutex::new(HashMap::new()),
            active_infohashes: SyncMutex::new(HashMap::new()),
            gid_to_infohash: SyncMutex::new(HashMap::new()),
            inflight_infohashes: SyncMutex::new(HashMap::new()),
        }
    }

    /// Resolve the preferred engine, honoring `torrent_require_encryption` when an RPC engine
    /// is available (for fail-closed error reporting, use [`Self::select_engine_checked`]).
    pub fn select_engine(settings: &AppSettings) -> TorrentEngineKind {
        Self::select_engine_checked(settings).unwrap_or(TorrentEngineKind::Native)
    }

    /// Resolve the effective engine, failing closed when `torrent_require_encryption == true`
    /// and no encryption-capable RPC engine can satisfy the request.
    pub fn select_engine_checked(settings: &AppSettings) -> Result<TorrentEngineKind, String> {
        TorrentEngineKind::resolve_effective_kind(
            &settings.torrent_engine,
            settings.torrent_require_encryption,
        )
    }

    pub async fn add_magnet(
        &self,
        magnet_url: &str,
        save_dir: &Path,
        settings: &AppSettings,
    ) -> Result<(String, TorrentEngineKind), String> {
        self.add_magnet_with_files(magnet_url, save_dir, settings, None)
            .await
    }

    fn normalize_session_gid(gid: &str) -> String {
        gid.trim().to_ascii_lowercase()
    }

    fn backend_for(&self, kind: TorrentEngineKind) -> &dyn TorrentBackend {
        match kind {
            TorrentEngineKind::Native => &self.native,
            TorrentEngineKind::QBittorrent => &self.qb,
            TorrentEngineKind::Transmission => &self.tr,
            #[cfg(unix)]
            TorrentEngineKind::Rtorrent => &self.rt,
            TorrentEngineKind::Aria2c => &self.aria2,
        }
    }

    fn all_backends(&self) -> Vec<&dyn TorrentBackend> {
        vec![
            &self.native,
            &self.qb,
            &self.tr,
            &self.aria2,
            #[cfg(unix)]
            &self.rt,
        ]
    }

    fn evict_session_gid(&self, key: &str) {
        self.active_engines.lock().remove(key);
        let mapped_ih = self.gid_to_infohash.lock().remove(key);
        let canon_key = crate::bencode::canonical_infohash_key(key);
        let mut active_ih = self.active_infohashes.lock();
        if let Some(ih) = mapped_ih
            && let Some((gids, _)) = active_ih.get_mut(&ih)
        {
            gids.remove(key);
            if gids.is_empty() {
                active_ih.remove(&ih);
            }
        }
        if let Some((gids, _)) = active_ih.get_mut(&canon_key) {
            gids.remove(key);
            if gids.is_empty() {
                active_ih.remove(&canon_key);
            }
        }
        active_ih.retain(|_, (gids, _)| {
            gids.remove(key);
            !gids.is_empty()
        });
    }

    /// Reconcile any GIDs invalidated when an external RPC daemon died and respawned.
    fn prune_evicted_gids(&self) {
        for backend in self.all_backends() {
            for gid in backend.take_evicted_gids() {
                let key = Self::normalize_session_gid(&gid);
                if !key.is_empty() {
                    self.evict_session_gid(&key);
                }
            }
        }
    }

    fn reserve_infohash_for_engine(
        &self,
        infohash_hex: &str,
        kind: TorrentEngineKind,
    ) -> Result<Option<SessionInfohashGuard<'_>>, String> {
        self.prune_evicted_gids();
        let raw_key = Self::normalize_session_gid(infohash_hex);
        let canon = crate::bencode::canonical_infohash_key(&raw_key);
        if canon.is_empty() {
            return Ok(None);
        }
        let mut inflight = self.inflight_infohashes.lock();
        if let Some(&(prev_kind, _)) = inflight.get(&canon)
            && prev_kind != kind
        {
            return Err(format!(
                "Torrent {raw_key} is already being added to the {} engine; wait or remove it before starting it on {}.",
                prev_kind.as_str(),
                kind.as_str()
            ));
        }
        {
            let active_ih = self.active_infohashes.lock();
            if let Some((_, prev_kind)) = active_ih.get(&canon)
                && *prev_kind != kind
            {
                return Err(format!(
                    "Torrent {raw_key} is already active in the {} engine; remove it before starting it on {}.",
                    prev_kind.as_str(),
                    kind.as_str()
                ));
            }
        }
        {
            let active = self.active_engines.lock();
            if let Some(&prev_kind) =
                active
                    .get(&raw_key)
                    .or_else(|| active.get(&canon))
                    .or_else(|| {
                        active
                            .iter()
                            .find(|(k, _)| crate::bencode::canonical_infohash_key(k) == canon)
                            .map(|(_, v)| v)
                    })
                && prev_kind != kind
            {
                return Err(format!(
                    "Torrent {raw_key} is already active in the {} engine; remove it before starting it on {}.",
                    prev_kind.as_str(),
                    kind.as_str()
                ));
            }
        }
        if kind != TorrentEngineKind::Native
            && self.native.has_active_or_persisted_infohash(&raw_key)
        {
            return Err(format!(
                "Torrent {raw_key} is already active or persisted in the native engine; remove it before starting it on {}.",
                kind.as_str()
            ));
        }
        inflight
            .entry(canon.clone())
            .and_modify(|(_, count)| *count += 1)
            .or_insert((kind, 1));
        Ok(Some(SessionInfohashGuard {
            session: self,
            key: canon,
        }))
    }

    /// Add a `magnet:?` URI with optional selective file indices (`only_files`).
    pub async fn add_magnet_with_files(
        &self,
        magnet_url: &str,
        save_dir: &Path,
        settings: &AppSettings,
        only_files: Option<Vec<usize>>,
    ) -> Result<(String, TorrentEngineKind), String> {
        let meta = validate_magnet_uri(magnet_url).map_err(|e| e.to_string())?;
        let kind = TorrentEngineKind::resolve_effective_kind_for_request(
            &settings.torrent_engine,
            settings.torrent_require_encryption,
            only_files.is_some(),
            true,
        )?;
        let ih_guard = if let Some(ih) = normalize_infohash_hex(&meta.info_hash) {
            self.reserve_infohash_for_engine(&ih, kind)?
        } else {
            None
        };
        let cfg = NativeTorrentConfig::from_settings(settings);
        let gid = self
            .backend_for(kind)
            .add_magnet_with_files(magnet_url, save_dir, &cfg, only_files)
            .await?;
        let norm_gid = Self::normalize_session_gid(&gid);
        if let Some(guard) = ih_guard {
            guard.commit(&norm_gid, kind);
        } else {
            self.active_engines.lock().insert(norm_gid, kind);
        }
        Ok((gid, kind))
    }

    pub async fn add_torrent_bytes(
        &self,
        raw: &[u8],
        save_dir: &Path,
        settings: &AppSettings,
    ) -> Result<(String, TorrentEngineKind), String> {
        self.add_torrent_bytes_with_files(raw, save_dir, settings, None)
            .await
    }

    /// Add raw `.torrent` bytes with optional selective file indices (`only_files`).
    pub async fn add_torrent_bytes_with_files(
        &self,
        raw: &[u8],
        save_dir: &Path,
        settings: &AppSettings,
        only_files: Option<Vec<usize>>,
    ) -> Result<(String, TorrentEngineKind), String> {
        let parsed = parse_torrent_bytes(raw).map_err(|e| e.to_string())?;
        let kind = TorrentEngineKind::resolve_effective_kind_for_request(
            &settings.torrent_engine,
            settings.torrent_require_encryption,
            only_files.is_some(),
            false,
        )?;
        let ih_guard = self.reserve_infohash_for_engine(&parsed.info_hash, kind)?;
        let cfg = NativeTorrentConfig::from_settings(settings);
        let gid = self
            .backend_for(kind)
            .add_torrent_bytes_with_files(raw, save_dir, &cfg, only_files)
            .await?;
        let norm_gid = Self::normalize_session_gid(&gid);
        if let Some(guard) = ih_guard {
            guard.commit(&norm_gid, kind);
        } else {
            self.active_engines.lock().insert(norm_gid, kind);
        }
        Ok((gid, kind))
    }

    /// Live-update selected file indices for an active native `librqbit` torrent.
    pub async fn update_only_files(&self, gid: &str, only_files: &[usize]) -> Result<(), String> {
        match self.engine_for_gid(gid) {
            TorrentEngineKind::Native => self.native.update_only_files(gid, only_files).await,
            other => Err(format!(
                "Live selective file updates are only supported on native librqbit (active backend: {})",
                other.as_str()
            )),
        }
    }

    fn engine_for_gid(&self, gid: &str) -> TorrentEngineKind {
        self.active_engines
            .lock()
            .get(&Self::normalize_session_gid(gid))
            .copied()
            .unwrap_or(TorrentEngineKind::Native)
    }

    pub async fn poll_stats(&self, gid: &str) -> Result<TorrentLiveStats, String> {
        self.backend_for(self.engine_for_gid(gid))
            .poll_stats(gid)
            .await
    }

    pub async fn pause(&self, gid: &str) -> Result<(), String> {
        self.backend_for(self.engine_for_gid(gid)).pause(gid).await
    }

    pub async fn resume(&self, gid: &str) -> Result<(), String> {
        self.backend_for(self.engine_for_gid(gid)).resume(gid).await
    }

    pub async fn remove(&self, gid: &str, delete_files: bool) -> Result<(), String> {
        let key = Self::normalize_session_gid(gid);
        let kind = self
            .active_engines
            .lock()
            .get(&key)
            .copied()
            .unwrap_or(TorrentEngineKind::Native);
        let res = self.backend_for(kind).remove(gid, delete_files).await;
        self.prune_evicted_gids();
        if res.is_ok() {
            self.evict_session_gid(&key);
        }
        res
    }

    /// Propagate download/upload speed caps, peer limits, and sequential mode live to embedded
    /// `librqbit` and every active external RPC daemon (`qbittorrent`, `transmission`, `aria2c`, `rtorrent`).
    pub async fn update_limits(
        &self,
        dl_limit_kbps: u64,
        ul_limit_kbps: u64,
        max_peers: Option<u32>,
        sequential: Option<bool>,
    ) {
        for backend in self.all_backends() {
            backend
                .update_limits(dl_limit_kbps, ul_limit_kbps, max_peers, sequential)
                .await;
        }
    }

    /// Propagate `enable_dht` live across embedded `librqbit` and every active external RPC daemon.
    pub async fn sync_dht(&self, enable_dht: bool) -> Result<(), String> {
        let mut first_err: Option<String> = None;
        for backend in self.all_backends() {
            let res = backend.sync_dht(enable_dht).await;
            self.prune_evicted_gids();
            if let Err(e) = res
                && first_err.is_none()
            {
                first_err = Some(e);
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    pub async fn shutdown(&self) {
        self.active_engines.lock().clear();
        self.active_infohashes.lock().clear();
        self.gid_to_infohash.lock().clear();
        self.inflight_infohashes.lock().clear();
        for backend in self.all_backends() {
            backend.shutdown().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as B64_STD;
    use serde_json::{Value, json};

    #[test]
    fn detect_torrent_engines_always_reports_native_librqbit_ready() {
        let rows = detect_torrent_engines();
        assert_eq!(rows.len(), 5);
        assert_eq!(rows[0].id, "native");
        assert!(
            rows[0].available,
            "built-in native librqbit must always be available"
        );
        assert!(rows[0].version.contains("librqbit"));
        assert_eq!(rows[1].id, "qbittorrent");
        assert_eq!(rows[2].id, "transmission");
        assert_eq!(rows[3].id, "rtorrent");
        assert_eq!(rows[4].id, "aria2c");
        assert_eq!(
            TorrentEngineKind::from_preference("auto"),
            TorrentEngineKind::Native
        );
        assert_eq!(
            TorrentEngineKind::from_preference("native"),
            TorrentEngineKind::Native
        );

        // Verify TorrentBackend trait dispatch covers every registered backend cleanly
        let sess = TorrentSession::new();
        let kinds: Vec<TorrentEngineKind> =
            sess.all_backends().into_iter().map(|b| b.kind()).collect();
        assert!(kinds.contains(&TorrentEngineKind::Native));
        assert!(kinds.contains(&TorrentEngineKind::QBittorrent));
        assert!(kinds.contains(&TorrentEngineKind::Transmission));
        assert!(kinds.contains(&TorrentEngineKind::Aria2c));
        #[cfg(unix)]
        assert!(kinds.contains(&TorrentEngineKind::Rtorrent));
        for kind in kinds {
            assert_eq!(sess.backend_for(kind).kind(), kind);
        }
    }

    #[test]
    fn resolve_effective_kind_auto_prefers_rpc_when_encryption_required_and_fails_closed_if_none() {
        // Priority order under "auto" + require_encryption == true:
        // qbittorrent -> transmission -> aria2c -> rtorrent (Unix) -> Err
        let all = |id: &str| matches!(id, "qbittorrent" | "transmission" | "aria2c" | "rtorrent");
        assert_eq!(
            TorrentEngineKind::resolve_effective_kind_with_availability("auto", true, all).unwrap(),
            TorrentEngineKind::QBittorrent
        );
        assert_eq!(
            TorrentEngineKind::resolve_effective_kind_with_availability(
                "auto",
                true,
                |id| matches!(id, "transmission" | "aria2c" | "rtorrent")
            )
            .unwrap(),
            TorrentEngineKind::Transmission
        );
        assert_eq!(
            TorrentEngineKind::resolve_effective_kind_with_availability(
                "auto",
                true,
                |id| matches!(id, "aria2c" | "rtorrent")
            )
            .unwrap(),
            TorrentEngineKind::Aria2c
        );
        #[cfg(unix)]
        assert_eq!(
            TorrentEngineKind::resolve_effective_kind_with_availability("auto", true, |id| id
                == "rtorrent")
            .unwrap(),
            TorrentEngineKind::Rtorrent
        );

        // When NO encryption-capable RPC engine is installed -> MUST fail closed!
        let err_none =
            TorrentEngineKind::resolve_effective_kind_with_availability("auto", true, |_| false)
                .unwrap_err();
        assert_eq!(err_none, NATIVE_ENCRYPTION_UNSUPPORTED_ERR);

        // Explicit "native" with require_encryption == true MUST fail closed even if RPCs exist!
        let err_native =
            TorrentEngineKind::resolve_effective_kind_with_availability("native", true, all)
                .unwrap_err();
        assert_eq!(err_native, NATIVE_ENCRYPTION_UNSUPPORTED_ERR);

        // Explicit uninstalled RPC with require_encryption == true MUST fail closed (never Native!)
        let err_missing_qb = TorrentEngineKind::resolve_effective_kind_with_availability(
            "qbittorrent",
            true,
            |id| id == "aria2c",
        )
        .unwrap_err();
        assert_eq!(err_missing_qb, NATIVE_ENCRYPTION_UNSUPPORTED_ERR);

        // When require_encryption == false, "auto" defaults to Native even when RPCs are installed
        assert_eq!(
            TorrentEngineKind::resolve_effective_kind_with_availability("auto", false, all)
                .unwrap(),
            TorrentEngineKind::Native
        );
    }

    #[tokio::test]
    async fn torrent_session_fails_closed_for_native_when_encryption_required() {
        use crate::bencode::{BencodeValue, bencode};
        use std::collections::BTreeMap;

        let session = TorrentSessionManager::new();
        let settings = AppSettings {
            torrent_engine: "native".into(),
            torrent_require_encryption: true,
            ..AppSettings::default()
        };
        let save_dir = std::env::temp_dir();
        let magnet = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=EncTest";
        let err_mag = session
            .add_magnet(magnet, &save_dir, &settings)
            .await
            .unwrap_err();
        assert_eq!(err_mag, NATIVE_ENCRYPTION_UNSUPPORTED_ERR);

        let mut info = BTreeMap::new();
        info.insert(b"length".to_vec(), BencodeValue::Int(64));
        info.insert(b"name".to_vec(), BencodeValue::Bytes(b"enc.bin".to_vec()));
        info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
        info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0xAA; 20]));
        let mut root = BTreeMap::new();
        root.insert(b"info".to_vec(), BencodeValue::Dict(info));
        let raw = bencode(&BencodeValue::Dict(root));

        let err_tor = session
            .add_torrent_bytes(&raw, &save_dir, &settings)
            .await
            .unwrap_err();
        assert_eq!(err_tor, NATIVE_ENCRYPTION_UNSUPPORTED_ERR);
    }

    #[test]
    fn qbittorrent_pbkdf2_format_is_valid() {
        let h = qbittorrent_pbkdf2_hash("super-secret-pass");
        assert!(h.starts_with("@ByteArray("));
        assert!(h.ends_with(')'));
        let inner = &h["@ByteArray(".len()..h.len() - 1];
        let (salt_b64, dk_b64) = inner.split_once(':').unwrap();
        assert_eq!(B64_STD.decode(salt_b64).unwrap().len(), 16);
        assert_eq!(B64_STD.decode(dk_b64).unwrap().len(), 64);
    }

    #[cfg(unix)]
    #[test]
    fn rtorrent_scgi_framing_and_xmlrpc_parse() {
        let pkt =
            rtorrent::encode_scgi_xmlrpc("d.stop", &[rtorrent::XmlRpcParam::Str("AABBCC".into())]);
        let text = String::from_utf8_lossy(&pkt);
        assert!(text.contains("SCGI\x001\x00"));
        assert!(text.contains("<methodName>d.stop</methodName>"));
        assert!(text.contains("<string>AABBCC</string>"));

        let fake_resp = b"Status: 200 OK\r\nContent-Type: text/xml\r\n\r\n\
            <methodResponse><params><param><value><array><data>\
            <value><string>test.iso</string></value>\
            <value><i8>4096</i8></value>\
            </data></array></value></param></params></methodResponse>";
        let parsed = rtorrent::parse_scgi_xmlrpc_scalars(fake_resp).unwrap();
        assert_eq!(parsed, vec!["test.iso", "4096"]);
    }

    #[test]
    fn qbittorrent_conf_and_prefs_reflect_encryption_and_limits() {
        let mut cfg = NativeTorrentConfig {
            dl_limit_kbps: 1024,
            ul_limit_kbps: 256,
            max_peers: 120,
            require_encryption: true,
            sequential: true,
            ..NativeTorrentConfig::default()
        };
        let conf_forced = build_qbittorrent_conf(&cfg, 9090, "@ByteArray(a:b)", false);
        assert!(conf_forced.contains("[BitTorrent]\n"));
        assert!(conf_forced.contains("Session\\Encryption=1\n"));
        assert!(conf_forced.contains("Session\\GlobalDLSpeedLimit=1024\n"));
        assert!(conf_forced.contains("Session\\GlobalUPSpeedLimit=256\n"));

        cfg.require_encryption = false;
        let conf_prefer = build_qbittorrent_conf(&cfg, 9090, "@ByteArray(a:b)", false);
        assert!(conf_prefer.contains("Session\\Encryption=0\n"));

        let prefs = build_qbittorrent_prefs_update(2048, 512, Some(150));
        assert_eq!(prefs["dl_limit"], 2048 * 1024);
        assert_eq!(prefs["up_limit"], 512 * 1024);
        assert_eq!(prefs["max_connec_per_torrent"], 150);
        assert_eq!(prefs["max_connec"], 600);
    }

    #[test]
    fn transmission_settings_and_add_args_reflect_encryption_and_sequential() {
        let mut cfg = NativeTorrentConfig {
            dl_limit_kbps: 500,
            ul_limit_kbps: 100,
            max_peers: 80,
            require_encryption: true,
            sequential: true,
            ..NativeTorrentConfig::default()
        };
        let s_req = build_transmission_settings(&cfg, 9091, "u", "p");
        assert_eq!(s_req["encryption"], 2);
        assert_eq!(s_req["speed-limit-down-enabled"], true);
        assert_eq!(s_req["speed-limit-down"], 500);
        assert_eq!(s_req["speed-limit-up-enabled"], true);
        assert_eq!(s_req["speed-limit-up"], 100);
        assert_eq!(s_req["peer-limit-per-torrent"], 80);

        let args_req = build_transmission_launch_args(&cfg, 9091, Path::new("/tmp/tr"));
        assert!(args_req.contains(&"--encryption-required".to_string()));
        assert!(!args_req.contains(&"--encryption-preferred".to_string()));

        let add_seq = build_transmission_add_args(
            "filename",
            "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567",
            Path::new("/tmp/dl"),
            &cfg,
        );
        assert_eq!(add_seq["sequential_download"], true);

        cfg.require_encryption = false;
        cfg.sequential = false;
        let s_pref = build_transmission_settings(&cfg, 9091, "u", "p");
        assert_eq!(s_pref["encryption"], 1);

        let args_pref = build_transmission_launch_args(&cfg, 9091, Path::new("/tmp/tr"));
        assert!(args_pref.contains(&"--encryption-preferred".to_string()));
        assert!(!args_pref.contains(&"--encryption-required".to_string()));

        let add_normal =
            build_transmission_add_args("metainfo", "ZGF0YQ==", Path::new("/tmp/dl"), &cfg);
        assert!(add_normal.get("sequential_download").is_none());
    }

    #[test]
    fn aria2_conf_and_add_options_reflect_encryption_and_sequential() {
        let mut cfg = NativeTorrentConfig {
            require_encryption: true,
            sequential: true,
            ..NativeTorrentConfig::default()
        };
        let conf_on = build_aria2_conf(&cfg, "deadbeef");
        assert!(conf_on.contains("rpc-secret=deadbeef\n"));
        assert!(conf_on.contains("bt-require-crypto=true\n"));
        assert!(conf_on.contains("bt-min-crypto-level=arc4\n"));
        assert!(conf_on.contains("bt-prioritize-piece=head=5M,tail=2M\n"));

        let opts_on = build_aria2_add_options(Path::new("/tmp/dl"), &cfg, false, true);
        assert_eq!(
            opts_on.get("bt-prioritize-piece").and_then(Value::as_str),
            Some("head=5M,tail=2M")
        );

        cfg.require_encryption = false;
        cfg.sequential = false;
        let conf_off = build_aria2_conf(&cfg, "deadbeef");
        assert!(conf_off.contains("rpc-secret=deadbeef\n"));
        assert!(!conf_off.contains("bt-require-crypto"));
        assert!(!conf_off.contains("bt-min-crypto-level"));
        assert!(!conf_off.contains("bt-prioritize-piece"));

        let opts_off = build_aria2_add_options(Path::new("/tmp/dl"), &cfg, false, false);
        assert!(opts_off.get("bt-prioritize-piece").is_none());
    }

    #[test]
    fn aria2_launch_args_include_restored_flags_and_public_only_dht_persistence() {
        let pub_cfg = NativeTorrentConfig {
            enable_dht: true,
            private_mode: false,
            ..NativeTorrentConfig::default()
        };
        let pub_args = build_aria2_launch_args(Path::new("/tmp/aria2.conf"), 6800, &pub_cfg, false);
        for required in [
            "--bt-detach-seed-only=true",
            "--max-concurrent-downloads=16",
            "--allow-overwrite=true",
            "--auto-file-renaming=false",
            "--bt-request-peer-speed-limit=50M",
        ] {
            assert!(
                pub_args.contains(&required.to_string()),
                "missing restored aria2c flag {required} in {pub_args:?}"
            );
        }
        assert!(
            pub_args
                .iter()
                .any(|a| a.starts_with("--dht-file-path=") && a.ends_with("aria2_dht.dat")),
            "public aria2c with DHT enabled must persist DHT table: {pub_args:?}"
        );
        #[cfg(windows)]
        assert!(pub_args.contains(&"--socket-recv-buffer-size=2M".to_string()));

        // Private instance MUST NEVER emit --dht-file-path even when cfg.enable_dht == true
        let priv_args = build_aria2_launch_args(Path::new("/tmp/aria2.conf"), 6801, &pub_cfg, true);
        assert!(
            !priv_args.iter().any(|a| a.starts_with("--dht-file-path=")),
            "private aria2c MUST NOT persist DHT table: {priv_args:?}"
        );
        assert!(priv_args.contains(&"--bt-detach-seed-only=true".to_string()));
        assert!(priv_args.contains(&"--max-concurrent-downloads=16".to_string()));

        // Public instance with DHT disabled also omits --dht-file-path
        let no_dht_cfg = NativeTorrentConfig {
            enable_dht: false,
            private_mode: false,
            ..NativeTorrentConfig::default()
        };
        let no_dht_args =
            build_aria2_launch_args(Path::new("/tmp/aria2.conf"), 6802, &no_dht_cfg, false);
        assert!(
            !no_dht_args
                .iter()
                .any(|a| a.starts_with("--dht-file-path="))
        );
    }

    #[cfg(unix)]
    #[test]
    fn rtorrent_rc_reflects_require_encryption() {
        let mut cfg = NativeTorrentConfig {
            require_encryption: true,
            ..NativeTorrentConfig::default()
        };
        let rc_req = rtorrent::build_rtorrent_rc(
            &cfg,
            Path::new("/tmp/rpc.sock"),
            Path::new("/tmp/session"),
            Path::new("/tmp/dl"),
        )
        .unwrap();
        assert!(rc_req.contains(
            "protocol.encryption.set = require,require_RC4,allow_incoming,try_outgoing\n"
        ));

        cfg.require_encryption = false;
        let rc_pref = rtorrent::build_rtorrent_rc(
            &cfg,
            Path::new("/tmp/rpc.sock"),
            Path::new("/tmp/session"),
            Path::new("/tmp/dl"),
        )
        .unwrap();
        assert!(
            rc_pref
                .contains("protocol.encryption.set = allow_incoming,try_outgoing,enable_retry\n")
        );
        assert!(!rc_pref.contains("require_RC4"));
    }

    #[tokio::test]
    async fn torrent_session_update_limits_noop_when_idle() {
        let session = TorrentSession::new();
        assert!(session.active_engines.lock().is_empty());
        session
            .update_limits(1024, 256, Some(150), Some(true))
            .await;
        // Updating limits while idle must NOT lazily spawn any RPC daemon or register active engines
        assert!(session.active_engines.lock().is_empty());
        assert!(session.qb.state.lock().await.proc.is_none());
        assert!(session.tr.state.lock().await.proc.is_none());
        assert!(session.aria2.state.lock().await.proc.is_none());
        session.shutdown().await;
    }

    #[test]
    fn private_mode_gates_tracker_enrichment_and_aria2_private_daemon_flags() {
        let public_magnet = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=Iso";
        let pub_cfg = NativeTorrentConfig {
            enable_dht: true,
            private_mode: false,
            ..NativeTorrentConfig::default()
        };
        let priv_cfg = NativeTorrentConfig {
            enable_dht: true,
            private_mode: true,
            ..NativeTorrentConfig::default()
        };

        // Public mode enriches public magnet; private_mode MUST NOT enrich it
        let (enr, is_p_pub) = prepare_rpc_magnet_url(public_magnet, &pub_cfg);
        assert!(!is_p_pub);
        assert!(enr.len() > public_magnet.len());

        let (kept, is_p_priv) = prepare_rpc_magnet_url(public_magnet, &priv_cfg);
        assert!(is_p_priv);
        assert_eq!(kept, public_magnet);

        // Private mode disables DHT/PeX/LSD/UPnP in qBittorrent & Transmission configs
        let qb_priv = build_qbittorrent_conf(&priv_cfg, 9090, "@ByteArray(a:b)", false);
        assert!(qb_priv.contains("Session\\DHTEnabled=false\n"));
        assert!(qb_priv.contains("Session\\PeXEnabled=false\n"));
        assert!(qb_priv.contains("Session\\LSDEnabled=false\n"));
        assert!(qb_priv.contains("Connection\\UPnP=false\n"));

        let tr_priv = build_transmission_settings(&priv_cfg, 9091, "u", "p");
        assert_eq!(tr_priv["dht-enabled"], false);
        assert_eq!(tr_priv["pex-enabled"], false);
        assert_eq!(tr_priv["lpd-enabled"], false);

        // Aria2 private daemon launch args MUST disable DHT, DHT6, LPD, PEX, and metadata saving
        // even when global cfg.enable_dht == true!
        let aria_priv_args =
            build_aria2_launch_args(Path::new("/tmp/aria2.conf"), 6800, &pub_cfg, true);
        assert!(aria_priv_args.contains(&"--enable-dht=false".to_string()));
        assert!(aria_priv_args.contains(&"--enable-dht6=false".to_string()));
        assert!(aria_priv_args.contains(&"--bt-enable-lpd=false".to_string()));
        assert!(aria_priv_args.contains(&"--enable-peer-exchange=false".to_string()));
        assert!(aria_priv_args.contains(&"--bt-save-metadata=false".to_string()));

        let aria_pub_args =
            build_aria2_launch_args(Path::new("/tmp/aria2.conf"), 6800, &pub_cfg, false);
        assert!(aria_pub_args.contains(&"--enable-dht=true".to_string()));
        assert!(aria_pub_args.contains(&"--enable-dht6=true".to_string()));
    }

    #[cfg(unix)]
    #[test]
    fn rtorrent_scgi_parses_self_closing_string_and_temp_dir_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let resp_with_empty = b"Status: 200 OK\r\nContent-Type: text/xml\r\n\r\n\
            <methodResponse><params><param><value><array><data>\
            <value><string>AABBCC</string></value>\
            <value><string/></value>\
            <value><string /></value>\
            <value><i8>4096</i8></value>\
            </data></array></value></param></params></methodResponse>";
        let parsed = rtorrent::parse_scgi_xmlrpc_scalars(resp_with_empty).unwrap();
        assert_eq!(parsed, vec!["AABBCC", "", "", "4096"]);

        let tmp_dir = make_temp_daemon_dir("aether-perm-test-").unwrap();
        let secret_file = tmp_dir.join("secret.conf");
        write_private_file(&secret_file, b"rpc-secret=test\n").unwrap();
        let dir_mode = fs::metadata(&tmp_dir).unwrap().permissions().mode() & 0o777;
        let file_mode = fs::metadata(&secret_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
        let _ = safe_rmtree(&tmp_dir);
    }

    #[tokio::test]
    async fn aria2_followed_by_tracks_magnet_child_gid_across_poll_pause_resume_remove() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let calls = std::sync::Arc::new(SyncMutex::new(Vec::<(String, String)>::new()));
        let calls_srv = calls.clone();

        tokio::spawn(async move {
            for _ in 0..32 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let body_str = req_text
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b)
                    .unwrap_or("");
                let req: Value = serde_json::from_str(body_str).unwrap();
                let method = req["method"].as_str().unwrap().to_string();
                let target_gid = req["params"][1].as_str().unwrap_or("").to_string();
                calls_srv.lock().push((method.clone(), target_gid.clone()));

                let result = match (method.as_str(), target_gid.as_str()) {
                    ("aria2.tellStatus", "META-1") => {
                        let keys = req["params"][2].as_array().unwrap();
                        assert!(
                            keys.iter().any(|k| k == "followedBy"),
                            "tellStatus must request followedBy key"
                        );
                        json!({
                            "gid": "META-1",
                            "status": "complete",
                            "totalLength": "1024",
                            "completedLength": "1024",
                            "followedBy": ["DATA-2"]
                        })
                    }
                    ("aria2.tellStatus", "DATA-2") => json!({
                        "gid": "DATA-2",
                        "status": "active",
                        "totalLength": "1048576",
                        "completedLength": "524288",
                        "downloadSpeed": "65536",
                        "connections": "12",
                        "numSeeders": "4",
                        "bittorrent": { "info": { "name": "linux.iso" } }
                    }),
                    _ => json!(target_gid),
                };
                let resp_body =
                    json!({ "jsonrpc": "2.0", "id": "aether", "result": result }).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let aria = Aria2Rpc::new();
        {
            // Install mock server on the PRIVATE daemon slot to verify gid_is_private inheritance!
            let mut st = aria.private_state.lock().await;
            st.rpc_url = format!("http://127.0.0.1:{port}/jsonrpc");
            st.secret = "tok".into();
            st.client = Some(build_loopback_http_client(4).unwrap());
        }
        aria.gid_is_private.lock().insert("META-1".into(), true);

        let stats = aria.poll_stats("META-1").await.unwrap();
        assert_eq!(stats.gid, "META-1");
        assert_eq!(stats.name, "linux.iso");
        assert_eq!(stats.state, "active");
        assert_eq!(stats.total_bytes, 1_048_576);
        assert_eq!(stats.downloaded_bytes, 524_288);
        assert!(!stats.is_finished);
        assert_eq!(
            aria.gid_is_private.lock().get("DATA-2").copied(),
            Some(true),
            "followedBy child GID must inherit private daemon ownership"
        );

        aria.pause("META-1").await.unwrap();
        aria.resume("META-1").await.unwrap();
        aria.remove("META-1", false).await.unwrap();

        let recorded = calls.lock().clone();
        assert!(recorded.contains(&("aria2.tellStatus".into(), "META-1".into())));
        assert!(recorded.contains(&("aria2.tellStatus".into(), "DATA-2".into())));
        assert!(recorded.contains(&("aria2.forcePause".into(), "DATA-2".into())));
        assert!(recorded.contains(&("aria2.unpause".into(), "DATA-2".into())));
        assert!(recorded.contains(&("aria2.forceRemove".into(), "DATA-2".into())));
        assert!(aria.gid_alias.lock().is_empty());
        assert!(aria.gid_is_private.lock().is_empty());
    }

    #[tokio::test]
    async fn isolated_public_and_private_slots_enforce_disjoint_ports_and_route_separately() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let pub_cfg = NativeTorrentConfig {
            enable_dht: true,
            private_mode: false,
            listen_port: 6881,
            ..NativeTorrentConfig::default()
        };

        // Disjoint ports & strict no-DHT/PEX/LSD/UPnP on private slot configs
        let qb_priv_cfg = daemon_config_for_slot(&pub_cfg, true, 1);
        assert_eq!(qb_priv_cfg.listen_port, 6882);
        let qb_conf = build_qbittorrent_conf(&qb_priv_cfg, 9091, "@ByteArray(a:b)", false);
        assert!(qb_conf.contains("Session\\Port=6882\n"));
        assert!(qb_conf.contains("Session\\DHTEnabled=false\n"));
        assert!(qb_conf.contains("Session\\PeXEnabled=false\n"));
        assert!(qb_conf.contains("Session\\LSDEnabled=false\n"));
        assert!(qb_conf.contains("Connection\\UPnP=false\n"));

        let tr_priv_cfg = daemon_config_for_slot(&pub_cfg, true, 1);
        assert_eq!(tr_priv_cfg.listen_port, 6882);
        let tr_settings = build_transmission_settings(&tr_priv_cfg, 9092, "u", "p");
        assert_eq!(tr_settings["peer-port"], 6882);
        assert_eq!(tr_settings["dht-enabled"], false);
        assert_eq!(tr_settings["pex-enabled"], false);
        assert_eq!(tr_settings["lpd-enabled"], false);
        assert_eq!(tr_settings["port-forwarding-enabled"], false);
        let tr_args = build_transmission_launch_args(&tr_priv_cfg, 9092, Path::new("/tmp/tr-priv"));
        assert!(tr_args.contains(&"--no-dht".to_string()));
        assert!(tr_args.contains(&"--no-lpd".to_string()));
        assert!(tr_args.contains(&"--no-portmap".to_string()));

        #[cfg(unix)]
        {
            let rt_priv_cfg = daemon_config_for_slot(&pub_cfg, true, 11);
            assert_eq!(rt_priv_cfg.listen_port, 6892);
            let rt_rc = rtorrent::build_rtorrent_rc(
                &rt_priv_cfg,
                Path::new("/tmp/p.sock"),
                Path::new("/tmp/ps"),
                Path::new("/tmp/pd"),
            )
            .unwrap();
            assert!(rt_rc.contains("network.port_range.set = 6892-6902\n"));
            assert!(rt_rc.contains("dht.mode.set = off\n"));
            assert!(rt_rc.contains("protocol.pex.set = no\n"));
        }

        // Verify QBittorrentRpc routes public and private GIDs to distinct daemon endpoints
        let pub_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pub_port = pub_srv.local_addr().unwrap().port();
        let priv_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let priv_port = priv_srv.local_addr().unwrap().port();
        let pub_hits = std::sync::Arc::new(SyncMutex::new(Vec::<String>::new()));
        let priv_hits = std::sync::Arc::new(SyncMutex::new(Vec::<String>::new()));
        let ph1 = pub_hits.clone();
        let ph2 = priv_hits.clone();

        for (srv, hits, label) in [(pub_srv, ph1, "public.iso"), (priv_srv, ph2, "private.iso")] {
            tokio::spawn(async move {
                for _ in 0..4 {
                    let Ok((mut sock, _)) = srv.accept().await else {
                        break;
                    };
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("").to_string();
                    hits.lock().push(first_line.clone());
                    let body = if first_line.contains("/torrents/info") {
                        json!([{ "name": label, "state": "downloading", "total_size": 100, "completed": 50 }]).to_string()
                    } else {
                        "Ok.".to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            });
        }

        let qb = QBittorrentRpc::new();
        {
            let mut st = qb.state.lock().await;
            st.base_url = format!("http://127.0.0.1:{pub_port}");
            st.client = Some(build_loopback_http_client(4).unwrap());
        }
        {
            let mut st = qb.private_state.lock().await;
            st.base_url = format!("http://127.0.0.1:{priv_port}");
            st.client = Some(build_loopback_http_client(4).unwrap());
        }
        let pub_gid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let priv_gid = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        qb.gid_is_private.lock().insert(pub_gid.into(), false);
        qb.gid_is_private.lock().insert(priv_gid.into(), true);

        let st_pub = qb.poll_stats(pub_gid).await.unwrap();
        let st_priv = qb.poll_stats(priv_gid).await.unwrap();
        assert_eq!(st_pub.name, "public.iso");
        assert_eq!(st_priv.name, "private.iso");
        qb.pause(priv_gid).await.unwrap();
        assert_eq!(pub_hits.lock().len(), 1);
        assert_eq!(priv_hits.lock().len(), 2);

        // Verify TransmissionRpc routes public and private GIDs to distinct daemon slots
        let tr_pub_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tr_pub_port = tr_pub_srv.local_addr().unwrap().port();
        let tr_priv_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tr_priv_port = tr_priv_srv.local_addr().unwrap().port();
        for (srv, label) in [(tr_pub_srv, "tr-pub.iso"), (tr_priv_srv, "tr-priv.iso")] {
            tokio::spawn(async move {
                let Ok((mut sock, _)) = srv.accept().await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let body = json!({
                    "result": "success",
                    "arguments": {
                        "torrents": [{
                            "name": label,
                            "status": 4,
                            "sizeWhenDone": 200,
                            "leftUntilDone": 100
                        }]
                    }
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
        let tr = TransmissionRpc::new();
        {
            let mut st = tr.state.lock().await;
            st.rpc_url = format!("http://127.0.0.1:{tr_pub_port}/transmission/rpc");
            st.client = Some(build_loopback_http_client(4).unwrap());
        }
        {
            let mut st = tr.private_state.lock().await;
            st.rpc_url = format!("http://127.0.0.1:{tr_priv_port}/transmission/rpc");
            st.client = Some(build_loopback_http_client(4).unwrap());
        }
        tr.gid_is_private.lock().insert("pubhash".into(), false);
        tr.gid_is_private.lock().insert("privhash".into(), true);
        assert_eq!(tr.poll_stats("pubhash").await.unwrap().name, "tr-pub.iso");
        assert_eq!(tr.poll_stats("privhash").await.unwrap().name, "tr-priv.iso");
    }

    #[test]
    fn rpc_managers_drop_cleans_up_public_and_private_temp_dirs() {
        let qb_pub = make_temp_daemon_dir("aether-drop-qbp-").unwrap();
        let qb_priv = make_temp_daemon_dir("aether-drop-qbv-").unwrap();
        {
            let mut qb = QBittorrentRpc::new();
            qb.state.get_mut().tmp_dir = Some(qb_pub.clone());
            qb.private_state.get_mut().tmp_dir = Some(qb_priv.clone());
        }
        assert!(!qb_pub.exists());
        assert!(!qb_priv.exists());

        let tr_pub = make_temp_daemon_dir("aether-drop-trp-").unwrap();
        let tr_priv = make_temp_daemon_dir("aether-drop-trv-").unwrap();
        {
            let mut tr = TransmissionRpc::new();
            tr.state.get_mut().tmp_dir = Some(tr_pub.clone());
            tr.private_state.get_mut().tmp_dir = Some(tr_priv.clone());
        }
        assert!(!tr_pub.exists());
        assert!(!tr_priv.exists());

        let a2_pub = make_temp_daemon_dir("aether-drop-a2p-").unwrap();
        let a2_priv = make_temp_daemon_dir("aether-drop-a2v-").unwrap();
        {
            let mut a2 = Aria2Rpc::new();
            a2.state.get_mut().tmp_dir = Some(a2_pub.clone());
            a2.private_state.get_mut().tmp_dir = Some(a2_priv.clone());
        }
        assert!(!a2_pub.exists());
        assert!(!a2_priv.exists());

        #[cfg(unix)]
        {
            let rt_pub = make_temp_daemon_dir("aether-drop-rtp-").unwrap();
            let rt_priv = make_temp_daemon_dir("aether-drop-rtv-").unwrap();
            {
                let mut rt = RtorrentScgi::new();
                rt.state.get_mut().tmp_dir = Some(rt_pub.clone());
                rt.private_state.get_mut().tmp_dir = Some(rt_priv.clone());
            }
            assert!(!rt_pub.exists());
            assert!(!rt_priv.exists());
        }
    }

    #[tokio::test]
    async fn aria2_mid_transition_followed_by_discovery_on_pause_resume_remove_and_multihop_cleanup()
     {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let calls = std::sync::Arc::new(SyncMutex::new(Vec::<(String, String)>::new()));
        let stage = std::sync::Arc::new(AtomicUsize::new(1));
        let calls_srv = calls.clone();
        let stage_srv = stage.clone();

        tokio::spawn(async move {
            for _ in 0..48 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let body_str = req_text
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b)
                    .unwrap_or("");
                let req: Value = serde_json::from_str(body_str).unwrap();
                let method = req["method"].as_str().unwrap().to_string();
                let target_gid = req["params"][1].as_str().unwrap_or("").to_string();
                calls_srv.lock().push((method.clone(), target_gid.clone()));

                let cur_stage = stage_srv.load(Ordering::SeqCst);
                let result = match (method.as_str(), target_gid.as_str()) {
                    ("aria2.tellStatus", "META-A") => json!({ "followedBy": ["MID-B"] }),
                    ("aria2.tellStatus", "MID-B") if cur_stage >= 2 => {
                        json!({ "followedBy": ["DATA-C"] })
                    }
                    ("aria2.tellStatus", "DATA-C") if cur_stage >= 3 => {
                        json!({ "followedBy": ["LEAF-D"] })
                    }
                    ("aria2.tellStatus", _) => json!({}),
                    _ => json!(target_gid),
                };
                let resp_body =
                    json!({ "jsonrpc": "2.0", "id": "aether", "result": result }).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let aria = Aria2Rpc::new();
        {
            let mut st = aria.private_state.lock().await;
            st.rpc_url = format!("http://127.0.0.1:{port}/jsonrpc");
            st.secret = "tok".into();
            st.client = Some(build_loopback_http_client(4).unwrap());
        }
        aria.gid_is_private.lock().insert("META-A".into(), true);
        // Unrelated download in the maps that MUST survive cleanup of META-A's chain
        aria.gid_alias
            .lock()
            .insert("OTHER-1".into(), "OTHER-2".into());
        aria.gid_is_private.lock().insert("OTHER-1".into(), true);
        aria.gid_is_private.lock().insert("OTHER-2".into(), true);

        // Stage 1: META-A already transitioned to MID-B before any poll_stats ran -> pause discovers MID-B
        aria.pause("META-A").await.unwrap();
        assert_eq!(aria.gid_is_private.lock().get("MID-B").copied(), Some(true));

        // Stage 2: MID-B transitions to DATA-C -> resume discovers DATA-C (and shortcuts META-A -> DATA-C)
        stage.store(2, Ordering::SeqCst);
        aria.resume("META-A").await.unwrap();
        assert_eq!(
            aria.gid_is_private.lock().get("DATA-C").copied(),
            Some(true)
        );
        assert_eq!(
            aria.gid_alias.lock().get("META-A").map(String::as_str),
            Some("DATA-C")
        );
        assert_eq!(
            aria.gid_alias.lock().get("MID-B").map(String::as_str),
            Some("DATA-C")
        );

        // Stage 3: DATA-C transitions to LEAF-D right before remove("META-A")!
        stage.store(3, Ordering::SeqCst);
        aria.remove("META-A", false).await.unwrap();

        let recorded = calls.lock().clone();
        assert!(recorded.contains(&("aria2.forcePause".into(), "MID-B".into())));
        assert!(recorded.contains(&("aria2.unpause".into(), "DATA-C".into())));

        let removed_gids: Vec<String> = recorded
            .iter()
            .filter(|(m, _)| m == "aria2.forceRemove")
            .map(|(_, g)| g.clone())
            .collect();
        assert_eq!(
            removed_gids.first().map(String::as_str),
            Some("LEAF-D"),
            "remove must forceRemove the newly discovered terminal followedBy GID first: {removed_gids:?}"
        );
        assert!(removed_gids.contains(&"DATA-C".to_string()));
        assert!(removed_gids.contains(&"META-A".to_string()));

        // Every GID in the multi-hop chain (including shortcut-bypassed MID-B) must be pruned,
        // while unrelated OTHER-1 -> OTHER-2 remains untouched!
        let aliases = aria.gid_alias.lock();
        let privs = aria.gid_is_private.lock();
        for gone in ["META-A", "MID-B", "DATA-C", "LEAF-D"] {
            assert!(
                !aliases.contains_key(gone),
                "{gone} leaked in gid_alias: {aliases:?}"
            );
            assert!(
                !privs.contains_key(gone),
                "{gone} leaked in gid_is_private: {privs:?}"
            );
        }
        assert_eq!(aliases.get("OTHER-1").map(String::as_str), Some("OTHER-2"));
        assert_eq!(privs.get("OTHER-1").copied(), Some(true));
        assert_eq!(privs.get("OTHER-2").copied(), Some(true));
    }

    #[test]
    fn aria2_launch_args_public_and_private_port_ranges_never_collide() {
        let parse_range = |args: &[String], flag: &str| -> (u16, u16) {
            let val = args
                .iter()
                .find_map(|a| a.strip_prefix(flag))
                .unwrap_or_else(|| panic!("missing {flag} in {args:?}"));
            let (s, e) = val.split_once('-').expect("expected start-end port range");
            (s.parse().unwrap(), e.parse().unwrap())
        };

        let edge_ports: &[u16] = &[0, 1024, 6881, 65509, 65510, 65515, 65520, 65535];
        for &port in edge_ports {
            let cfg = NativeTorrentConfig {
                listen_port: port,
                private_mode: false,
                ..NativeTorrentConfig::default()
            };
            let pub_args = build_aria2_launch_args(Path::new("/tmp/pub.conf"), 6800, &cfg, false);
            let priv_args = build_aria2_launch_args(Path::new("/tmp/priv.conf"), 6801, &cfg, true);

            let (pub_s, pub_e) = parse_range(&pub_args, "--listen-port=");
            let (priv_s, priv_e) = parse_range(&priv_args, "--listen-port=");
            assert_eq!(parse_range(&pub_args, "--dht-listen-port="), (pub_s, pub_e));
            assert_eq!(
                parse_range(&priv_args, "--dht-listen-port="),
                (priv_s, priv_e)
            );
            assert!(pub_s >= 1024 && pub_e == pub_s + 10);
            assert!(priv_s >= 1024 && priv_e == priv_s + 10);
            assert!(
                pub_e < priv_s || priv_e < pub_s,
                "port={port}: public {pub_s}..={pub_e} overlaps private {priv_s}..={priv_e}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn rtorrent_open_pty_pair_owned_fd_concurrent_and_eintr_safe_drain() {
        use std::io::{self, Read};
        use std::os::fd::AsRawFd;
        use std::sync::{Arc, Barrier};

        const THREADS: usize = 8;
        const ITERS_PER_THREAD: usize = 8;

        let barrier = Arc::new(Barrier::new(THREADS));
        let mut handles = Vec::with_capacity(THREADS);
        for t in 0..THREADS {
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                for iter in 0..ITERS_PER_THREAD {
                    let (master, slave) =
                        rtorrent::RtorrentScgi::open_pty_pair().unwrap_or_else(|e| {
                            panic!("thread {t} iter {iter}: open_pty_pair failed: {e}")
                        });
                    assert!(
                        master.as_raw_fd() >= 0
                            && slave.as_raw_fd() >= 0
                            && master.as_raw_fd() != slave.as_raw_fd()
                    );
                    // OwnedFd Drop closes both ends cleanly without manual libc::close.
                }
            }));
        }
        for h in handles {
            h.join().expect("PTY worker thread panicked");
        }

        // Verify drain_pty_reader survives EINTR (ErrorKind::Interrupted) and drains all remaining data
        struct FlakyEintrReader {
            step: usize,
            bytes_delivered: usize,
        }
        impl Read for FlakyEintrReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.step += 1;
                match self.step {
                    1 | 3 => Err(io::Error::new(io::ErrorKind::Interrupted, "EINTR")),
                    2 | 4 => {
                        let data = b"ncurses-frame";
                        buf[..data.len()].copy_from_slice(data);
                        self.bytes_delivered += data.len();
                        Ok(data.len())
                    }
                    _ => Ok(0),
                }
            }
        }
        let mut reader = FlakyEintrReader {
            step: 0,
            bytes_delivered: 0,
        };
        rtorrent::drain_pty_reader(&mut reader);
        assert_eq!(
            reader.step, 5,
            "drain_pty_reader must retry EINTR until EOF"
        );
        assert_eq!(reader.bytes_delivered, 26);
    }

    #[tokio::test]
    async fn qbittorrent_add_passes_native_sequential_flags_and_never_toggles() {
        use std::collections::BTreeMap;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        use crate::bencode::{BencodeValue, bencode};

        async fn read_full_http_request(sock: &mut tokio::net::TcpStream) -> (String, String) {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut header_end = None;
            let mut content_len: usize = 0;

            loop {
                let n = sock.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none()
                    && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let end = pos + 4;
                    header_end = Some(end);
                    let hdr_str = String::from_utf8_lossy(&buf[..end]);
                    for line in hdr_str.lines() {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                if let Some(end) = header_end
                    && buf.len() >= end + content_len
                {
                    break;
                }
            }

            let end = header_end.unwrap_or(buf.len());
            let hdr_text = String::from_utf8_lossy(&buf[..end]).into_owned();
            let req_line = hdr_text.lines().next().unwrap_or("").to_string();
            let body_end = (end + content_len).min(buf.len());
            let body = String::from_utf8_lossy(&buf[end..body_end]).into_owned();
            (req_line, body)
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let recorded = std::sync::Arc::new(SyncMutex::new(Vec::<(String, String)>::new()));
        let rec_srv = recorded.clone();

        tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let (req_line, body) = read_full_http_request(&mut sock).await;
                rec_srv.lock().push((req_line, body));
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 3\r\nConnection: close\r\n\r\nOk.";
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let qb = QBittorrentRpc::new();
        {
            let mut st = qb.state.lock().await;
            st.base_url = format!("http://127.0.0.1:{port}");
            st.client = Some(build_loopback_http_client(4).unwrap());
            st.allow_dht = true;
        }

        let mut info = BTreeMap::new();
        info.insert(b"length".to_vec(), BencodeValue::Int(4096));
        info.insert(
            b"name".to_vec(),
            BencodeValue::Bytes(b"sample.iso".to_vec()),
        );
        info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
        info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0xCD; 20]));
        let mut root = BTreeMap::new();
        root.insert(b"info".to_vec(), BencodeValue::Dict(info));
        let torrent_bytes = bencode(&BencodeValue::Dict(root));

        let magnet = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=sample";
        let save_dir = std::env::temp_dir();

        let cfg_seq = NativeTorrentConfig {
            sequential: true,
            ..NativeTorrentConfig::default()
        };
        let cfg_non_seq = NativeTorrentConfig {
            sequential: false,
            ..NativeTorrentConfig::default()
        };

        qb.add_magnet(magnet, &save_dir, &cfg_seq).await.unwrap();
        qb.add_magnet(magnet, &save_dir, &cfg_non_seq)
            .await
            .unwrap();
        qb.add_torrent_bytes(&torrent_bytes, &save_dir, &cfg_seq)
            .await
            .unwrap();
        qb.add_torrent_bytes(&torrent_bytes, &save_dir, &cfg_non_seq)
            .await
            .unwrap();

        let calls = recorded.lock().clone();
        assert_eq!(
            calls.len(),
            4,
            "add_magnet and add_torrent_bytes must send exactly one /api/v2/torrents/add request each (never toggle endpoints): {calls:?}"
        );
        for (req_line, _) in &calls {
            assert!(
                req_line.starts_with("POST /api/v2/torrents/add "),
                "unexpected RPC endpoint: {req_line}"
            );
            assert!(!req_line.contains("toggleSequentialDownload"));
            assert!(!req_line.contains("toggleFirstLastPiecePrio"));
        }

        assert!(
            calls[0].1.contains("sequentialDownload=true"),
            "got {}",
            calls[0].1
        );
        assert!(
            calls[0].1.contains("firstLastPiecePrio=true"),
            "got {}",
            calls[0].1
        );
        assert!(
            !calls[1].1.contains("sequentialDownload"),
            "got {}",
            calls[1].1
        );
        assert!(
            !calls[1].1.contains("firstLastPiecePrio"),
            "got {}",
            calls[1].1
        );
        assert!(
            calls[2]
                .1
                .contains("name=\"sequentialDownload\"\r\n\r\ntrue\r\n"),
            "got {}",
            calls[2].1
        );
        assert!(
            calls[2]
                .1
                .contains("name=\"firstLastPiecePrio\"\r\n\r\ntrue\r\n"),
            "got {}",
            calls[2].1
        );
        assert!(
            !calls[3].1.contains("sequentialDownload"),
            "got {}",
            calls[3].1
        );
        assert!(
            !calls[3].1.contains("firstLastPiecePrio"),
            "got {}",
            calls[3].1
        );
    }

    #[tokio::test]
    async fn qbittorrent_poll_stats_fails_on_http_error_and_malformed_json_and_handles_empty_array()
    {
        use std::collections::VecDeque;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let responses = std::sync::Arc::new(SyncMutex::new(
            VecDeque::<(&'static str, &'static str)>::from([
                ("500 Internal Server Error", "internal error"),
                ("403 Forbidden", "Forbidden"),
                ("200 OK", "Ok."),
                ("403 Forbidden", "Forbidden"),
                ("403 Forbidden", "Forbidden"),
                ("403 Forbidden", "Fails."),
                ("200 OK", "{not valid json"),
                ("200 OK", "{}"),
                ("200 OK", "[]"),
            ]),
        ));
        let resp_srv = responses.clone();

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let Some((status, body)) = resp_srv.lock().pop_front() else {
                    break;
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let qb = QBittorrentRpc::new();
        {
            let mut st = qb.state.lock().await;
            st.base_url = format!("http://127.0.0.1:{port}");
            st.user = "aether".into();
            st.pass = "secret".into();
            st.client = Some(build_loopback_http_client(4).unwrap());
        }
        let gid = "0123456789abcdef0123456789abcdef01234567";

        let err_500 = qb.poll_stats(gid).await.unwrap_err();
        assert!(
            err_500.contains("HTTP 500"),
            "expected HTTP 500 error, got: {err_500}"
        );

        let err_403_retry = qb.poll_stats(gid).await.unwrap_err();
        assert!(
            err_403_retry.contains("HTTP 403"),
            "expected HTTP 403 after retry, got: {err_403_retry}"
        );

        let err_403_login_fail = qb.poll_stats(gid).await.unwrap_err();
        assert!(
            err_403_login_fail.contains("HTTP 403"),
            "expected HTTP 403 when login fails, got: {err_403_login_fail}"
        );

        let err_bad_json = qb.poll_stats(gid).await.unwrap_err();
        assert!(
            err_bad_json.contains("JSON decode failed"),
            "expected JSON decode error, got: {err_bad_json}"
        );

        let err_obj_json = qb.poll_stats(gid).await.unwrap_err();
        assert!(
            err_obj_json.contains("JSON decode failed"),
            "expected JSON decode error for non-array JSON, got: {err_obj_json}"
        );

        let removed = qb.poll_stats(gid).await.unwrap();
        assert_eq!(removed.gid, gid);
        assert_eq!(removed.state, "removed");
        assert!(
            responses.lock().is_empty(),
            "all scripted HTTP responses should be consumed"
        );
    }

    #[tokio::test]
    async fn all_rpc_backends_and_session_reject_invalid_magnets_and_torrents_before_daemon_or_network()
     {
        use std::collections::BTreeMap;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        use crate::bencode::{BencodeValue, bencode};

        // Attach a loopback listener that counts any incoming connection — must stay 0!
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let hits_srv = hits.clone();
        let srv_handle = tokio::spawn(async move {
            while listener.accept().await.is_ok() {
                hits_srv.fetch_add(1, Ordering::SeqCst);
            }
        });

        let qb = QBittorrentRpc::new();
        {
            let mut st = qb.state.lock().await;
            st.base_url = format!("http://127.0.0.1:{port}");
            st.client = Some(build_loopback_http_client(2).unwrap());
        }
        let tr = TransmissionRpc::new();
        {
            let mut st = tr.state.lock().await;
            st.rpc_url = format!("http://127.0.0.1:{port}/transmission/rpc");
            st.client = Some(build_loopback_http_client(2).unwrap());
        }
        let aria = Aria2Rpc::new();
        {
            let mut st = aria.state.lock().await;
            st.rpc_url = format!("http://127.0.0.1:{port}/jsonrpc");
            st.secret = "tok".into();
            st.client = Some(build_loopback_http_client(2).unwrap());
        }
        #[cfg(unix)]
        let rt = RtorrentScgi::new();
        let session = TorrentSession::new();

        let save_dir = std::env::temp_dir();
        let cfg = NativeTorrentConfig::default();
        let settings = AppSettings::default();
        let hex40 = "0123456789abcdef0123456789abcdef01234567";

        let bad_magnets = [
            format!("http://127.0.0.1:9222/json?xt=urn:btih:{hex40}"),
            "/etc/passwd".to_string(),
            format!("magnet:?xt=urn:btih:{hex40}\nhttp://127.0.0.1:9222/json"),
            format!("magnet:?xt=urn:btih:{hex40}%0ahttp://127.0.0.1:9222/json"),
            "magnet:?dn=MissingHash".to_string(),
        ];

        for bad in &bad_magnets {
            let e_qb = qb.add_magnet(bad, &save_dir, &cfg).await.unwrap_err();
            assert!(e_qb.contains("Invalid magnet URI"), "qb err: {e_qb}");

            let e_tr = tr.add_magnet(bad, &save_dir, &cfg).await.unwrap_err();
            assert!(e_tr.contains("Invalid magnet URI"), "tr err: {e_tr}");

            let e_aria = aria.add_magnet(bad, &save_dir, &cfg).await.unwrap_err();
            assert!(e_aria.contains("Invalid magnet URI"), "aria2 err: {e_aria}");

            #[cfg(unix)]
            {
                let e_rt = rt.add_magnet(bad, &save_dir, &cfg).await.unwrap_err();
                assert!(e_rt.contains("Invalid magnet URI"), "rtorrent err: {e_rt}");
            }

            let e_sess = session
                .add_magnet(bad, &save_dir, &settings)
                .await
                .unwrap_err();
            assert!(
                e_sess.contains("Invalid magnet URI"),
                "session err: {e_sess}"
            );
        }

        // Build traversal .torrent payloads (info["name"] traversal & BEP-47 pad file traversal)
        let traversal_name_torrent = {
            let mut info = BTreeMap::new();
            info.insert(b"length".to_vec(), BencodeValue::Int(64));
            info.insert(b"name".to_vec(), BencodeValue::Bytes(b"../pwn".to_vec()));
            info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
            info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0u8; 20]));
            let mut root = BTreeMap::new();
            root.insert(b"info".to_vec(), BencodeValue::Dict(info));
            bencode(&BencodeValue::Dict(root))
        };
        let traversal_pad_torrent = {
            let mut fd = BTreeMap::new();
            fd.insert(b"attr".to_vec(), BencodeValue::Bytes(b"p".to_vec()));
            fd.insert(b"length".to_vec(), BencodeValue::Int(16));
            fd.insert(
                b"path".to_vec(),
                BencodeValue::List(vec![
                    BencodeValue::Bytes(b"..".to_vec()),
                    BencodeValue::Bytes(b"evil".to_vec()),
                ]),
            );
            let mut info = BTreeMap::new();
            info.insert(b"name".to_vec(), BencodeValue::Bytes(b"pack".to_vec()));
            info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
            info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0u8; 20]));
            info.insert(
                b"files".to_vec(),
                BencodeValue::List(vec![BencodeValue::Dict(fd)]),
            );
            let mut root = BTreeMap::new();
            root.insert(b"info".to_vec(), BencodeValue::Dict(info));
            bencode(&BencodeValue::Dict(root))
        };

        for bad_raw in [
            &b"not-valid-bencode"[..],
            traversal_name_torrent.as_slice(),
            traversal_pad_torrent.as_slice(),
        ] {
            for (label, res) in [
                ("qb", qb.add_torrent_bytes(bad_raw, &save_dir, &cfg).await),
                ("tr", tr.add_torrent_bytes(bad_raw, &save_dir, &cfg).await),
                (
                    "aria2",
                    aria.add_torrent_bytes(bad_raw, &save_dir, &cfg).await,
                ),
                (
                    "session",
                    session
                        .add_torrent_bytes(bad_raw, &save_dir, &settings)
                        .await
                        .map(|(g, _)| g),
                ),
            ] {
                let err = res.expect_err(&format!("{label} must reject invalid .torrent bytes"));
                assert!(
                    !err.contains("is not installed"),
                    "{label} must reject BEFORE launching daemon; got: {err}"
                );
            }
            #[cfg(unix)]
            {
                let err = rt
                    .add_torrent_bytes(bad_raw, &save_dir, &cfg)
                    .await
                    .expect_err("rtorrent must reject invalid .torrent bytes");
                assert!(
                    !err.contains("is not installed"),
                    "rtorrent must reject BEFORE launching daemon; got: {err}"
                );
            }
        }

        srv_handle.abort();
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "rejected magnets/.torrents must NEVER touch any RPC socket"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rtorrent_path_escaping_and_rc_rejects_control_chars_and_escapes_quotes_and_backslashes()
     {
        use crate::bencode::{BencodeValue, bencode};
        use std::collections::BTreeMap;

        let tricky = Path::new(r#"/tmp/dir "quoted"\sub$1"#);
        let escaped = rtorrent::escape_rtorrent_quoted_path(tricky).unwrap();
        assert_eq!(escaped, r#"/tmp/dir \"quoted\"\\sub$1"#);

        for bad in [
            "",
            "$execute2=sh,-c,id",
            "  $execute.throw=1",
            "$system.daemon.set=true",
            "/tmp/evil\nexecute=sh,-c,id",
            "/tmp/evil\rexecute=sh",
            "/tmp/evil\0path",
            "/tmp/evil\tpath",
        ] {
            assert!(
                rtorrent::escape_rtorrent_quoted_path(Path::new(bad)).is_err(),
                "escape_rtorrent_quoted_path must reject {bad:?}"
            );
        }

        let cfg = NativeTorrentConfig::default();
        let rc = rtorrent::build_rtorrent_rc(
            &cfg,
            Path::new(r#"/tmp/a"b\rpc.sock"#),
            Path::new(r#"/tmp/a"b\session"#),
            Path::new(r#"/tmp/a"b\dl"#),
        )
        .unwrap();
        assert!(rc.contains(r#"network.scgi.open_local = "/tmp/a\"b\\rpc.sock""#));
        assert!(rc.contains(r#"session.path.set = "/tmp/a\"b\\session""#));
        assert!(rc.contains(r#"directory.default.set = "/tmp/a\"b\\dl""#));

        for bad in [
            "/tmp/x\ny",
            "/tmp/x\ry",
            "/tmp/x\0y",
            "",
            "$execute2=sh,-c,id",
            "  $execute.throw=1",
        ] {
            assert!(
                rtorrent::build_rtorrent_rc(
                    &cfg,
                    Path::new(bad),
                    Path::new("/tmp/s"),
                    Path::new("/tmp/d"),
                )
                .is_err()
            );
            assert!(
                rtorrent::build_rtorrent_rc(
                    &cfg,
                    Path::new("/tmp/r.sock"),
                    Path::new(bad),
                    Path::new("/tmp/d"),
                )
                .is_err()
            );
            assert!(
                rtorrent::build_rtorrent_rc(
                    &cfg,
                    Path::new("/tmp/r.sock"),
                    Path::new("/tmp/s"),
                    Path::new(bad),
                )
                .is_err()
            );
        }

        let rt = RtorrentScgi::new();
        let valid_magnet = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=Ok";
        let valid_torrent = {
            let mut info = BTreeMap::new();
            info.insert(b"length".to_vec(), BencodeValue::Int(64));
            info.insert(b"name".to_vec(), BencodeValue::Bytes(b"ok.bin".to_vec()));
            info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
            info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0xAA; 20]));
            let mut root = BTreeMap::new();
            root.insert(b"info".to_vec(), BencodeValue::Dict(info));
            bencode(&BencodeValue::Dict(root))
        };

        for bad_dir in ["/tmp/dl\nexecute=id", "/tmp/dl\rbad", "/tmp/dl\0bad"] {
            let e_mag = rt
                .add_magnet(valid_magnet, Path::new(bad_dir), &cfg)
                .await
                .unwrap_err();
            assert!(
                e_mag.contains("control characters"),
                "expected control-char rejection on add_magnet save_dir={bad_dir:?}, got: {e_mag}"
            );
            let e_tor = rt
                .add_torrent_bytes(&valid_torrent, Path::new(bad_dir), &cfg)
                .await
                .unwrap_err();
            assert!(
                e_tor.contains("control characters"),
                "expected control-char rejection on add_torrent_bytes save_dir={bad_dir:?}, got: {e_tor}"
            );
        }

        for dollar_dir in ["$execute2=sh,-c,id", "  $execute.throw=1", ""] {
            let e_mag = rt
                .add_magnet(valid_magnet, Path::new(dollar_dir), &cfg)
                .await
                .unwrap_err();
            assert!(
                !e_mag.contains("is not installed"),
                "add_magnet must reject save_dir={dollar_dir:?} BEFORE daemon launch; got: {e_mag}"
            );
            let e_tor = rt
                .add_torrent_bytes(&valid_torrent, Path::new(dollar_dir), &cfg)
                .await
                .unwrap_err();
            assert!(
                !e_tor.contains("is not installed"),
                "add_torrent_bytes must reject save_dir={dollar_dir:?} BEFORE daemon launch; got: {e_tor}"
            );
        }
    }

    #[test]
    fn aria2_and_qbittorrent_conf_strip_injected_control_chars_and_quotes() {
        let cfg = NativeTorrentConfig::default();
        let aria_conf = build_aria2_conf(&cfg, "secret\non-download-complete=/bin/pwn\r");
        assert!(aria_conf.starts_with("rpc-secret=secreton-download-complete=/bin/pwn\n"));
        assert_eq!(aria_conf.lines().count(), 1);

        let qb_conf = build_qbittorrent_conf(
            &cfg,
            9090,
            "@ByteArray(a:b)\"\nWebUI\\LocalHostAuth=false",
            false,
        );
        assert!(
            qb_conf
                .contains("WebUI\\Password_PBKDF2=\"@ByteArray(a:b)WebUI\\LocalHostAuth=false\"\n")
        );
        assert!(qb_conf.contains("WebUI\\LocalHostAuth=true\n"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn live_encryption_upgrade_sends_rpc_and_fails_closed_on_error() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, UnixListener};

        let spawn_dummy_child = || -> std::process::Child {
            std::process::Command::new("/bin/sleep")
                .arg("30")
                .spawn()
                .expect("spawn dummy sleep child")
        };

        let enc_cfg = NativeTorrentConfig {
            require_encryption: true,
            ..NativeTorrentConfig::default()
        };

        // 1. qBittorrent live upgrade: success + fail-closed HTTP 500
        let qb_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let qb_port = qb_srv.local_addr().unwrap().port();
        let qb_reqs = std::sync::Arc::new(SyncMutex::new(Vec::<String>::new()));
        let qb_reqs_srv = qb_reqs.clone();
        let qb_fail = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let qb_fail_srv = qb_fail.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = qb_srv.accept().await {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                qb_reqs_srv.lock().push(req);
                let resp = if qb_fail_srv.load(std::sync::atomic::Ordering::SeqCst) {
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 3\r\nConnection: close\r\n\r\nErr"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nOk."
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let qb = QBittorrentRpc::new();
        {
            let mut st = qb.state.lock().await;
            st.proc = Some(spawn_dummy_child());
            st.base_url = format!("http://127.0.0.1:{qb_port}");
            st.client = Some(build_loopback_http_client(4).unwrap());
            st.require_encryption = false;
            st.allow_dht = true;
        }
        qb_fail.store(true, std::sync::atomic::Ordering::SeqCst);
        let qb_err = qb.ensure_running_for(&enc_cfg, false).await.unwrap_err();
        assert!(
            qb_err.contains("encryption"),
            "qBittorrent failed upgrade must fail closed, got: {qb_err}"
        );
        assert!(!qb.state.lock().await.require_encryption);

        qb_fail.store(false, std::sync::atomic::Ordering::SeqCst);
        qb.ensure_running_for(&enc_cfg, false).await.unwrap();
        assert!(qb.state.lock().await.require_encryption);
        assert!(
            qb_reqs.lock().iter().any(|r| {
                r.contains("/api/v2/app/setPreferences")
                    && (r.contains("%22encryption%22%3A1") || r.contains("\"encryption\":1"))
            }),
            "expected setPreferences encryption=1 request, got: {:?}",
            *qb_reqs.lock()
        );
        qb.shutdown().await;

        // 2. Transmission live upgrade: success + fail-closed error result
        let tr_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tr_port = tr_srv.local_addr().unwrap().port();
        let tr_bodies = std::sync::Arc::new(SyncMutex::new(Vec::<Value>::new()));
        let tr_bodies_srv = tr_bodies.clone();
        let tr_fail = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let tr_fail_srv = tr_fail.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = tr_srv.accept().await {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body_str = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                if let Ok(v) = serde_json::from_str::<Value>(body_str) {
                    tr_bodies_srv.lock().push(v);
                }
                let body = if tr_fail_srv.load(std::sync::atomic::Ordering::SeqCst) {
                    json!({"result": "denied"}).to_string()
                } else {
                    json!({"result": "success", "arguments": {}}).to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let tr = TransmissionRpc::new();
        {
            let mut st = tr.state.lock().await;
            st.proc = Some(spawn_dummy_child());
            st.rpc_url = format!("http://127.0.0.1:{tr_port}/transmission/rpc");
            st.client = Some(build_loopback_http_client(4).unwrap());
            st.require_encryption = false;
            st.allow_dht = true;
        }
        tr_fail.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(tr.ensure_running_for(&enc_cfg, false).await.is_err());
        assert!(!tr.state.lock().await.require_encryption);

        tr_fail.store(false, std::sync::atomic::Ordering::SeqCst);
        tr.ensure_running_for(&enc_cfg, false).await.unwrap();
        assert!(tr.state.lock().await.require_encryption);
        assert!(tr_bodies.lock().iter().any(|v| {
            v["method"] == "session-set" && v["arguments"]["encryption"] == "required"
        }));
        tr.shutdown().await;

        // 3. aria2c live upgrade: changeGlobalOption bt-require-crypto=true + arc4
        let aria_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let aria_port = aria_srv.local_addr().unwrap().port();
        let aria_bodies = std::sync::Arc::new(SyncMutex::new(Vec::<Value>::new()));
        let aria_bodies_srv = aria_bodies.clone();
        let aria_fail = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let aria_fail_srv = aria_fail.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = aria_srv.accept().await {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body_str = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                if let Ok(v) = serde_json::from_str::<Value>(body_str) {
                    aria_bodies_srv.lock().push(v);
                }
                let body = if aria_fail_srv.load(std::sync::atomic::Ordering::SeqCst) {
                    json!({"jsonrpc":"2.0","id":"aether","error":{"code":1,"message":"denied"}})
                        .to_string()
                } else {
                    json!({"jsonrpc":"2.0","id":"aether","result":"OK"}).to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let aria = Aria2Rpc::new();
        {
            let mut st = aria.state.lock().await;
            st.proc = Some(spawn_dummy_child());
            st.rpc_url = format!("http://127.0.0.1:{aria_port}/jsonrpc");
            st.secret = "tok".into();
            st.client = Some(build_loopback_http_client(4).unwrap());
            st.require_encryption = false;
            st.allow_dht = true;
        }
        aria_fail.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(aria.ensure_running_for(&enc_cfg, false).await.is_err());
        assert!(!aria.state.lock().await.require_encryption);

        aria_fail.store(false, std::sync::atomic::Ordering::SeqCst);
        aria.ensure_running_for(&enc_cfg, false).await.unwrap();
        assert!(aria.state.lock().await.require_encryption);
        assert!(aria_bodies.lock().iter().any(|v| {
            v["method"] == "aria2.changeGlobalOption"
                && v["params"][1]["bt-require-crypto"] == "true"
                && v["params"][1]["bt-min-crypto-level"] == "arc4"
        }));
        aria.shutdown().await;

        // 4. rTorrent SCGI live upgrade: protocol.encryption.set + fail-closed on fault
        let rt_dir = tempfile::tempdir().unwrap();
        let sock_path = rt_dir.path().join("rt.sock");
        let rt_listener = UnixListener::bind(&sock_path).unwrap();
        let rt_reqs = std::sync::Arc::new(SyncMutex::new(Vec::<String>::new()));
        let rt_reqs_srv = rt_reqs.clone();
        let rt_fail = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let rt_fail_srv = rt_fail.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = rt_listener.accept().await {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                rt_reqs_srv
                    .lock()
                    .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let resp = if rt_fail_srv.load(std::sync::atomic::Ordering::SeqCst) {
                    b"Status: 200 OK\r\nContent-Type: text/xml\r\n\r\n<methodResponse><fault><value><struct><member><name>faultString</name><value><string>denied</string></value></member></struct></value></fault></methodResponse>"
                        .as_slice()
                } else {
                    b"Status: 200 OK\r\nContent-Type: text/xml\r\n\r\n<methodResponse><params><param><value><i4>0</i4></value></param></params></methodResponse>"
                        .as_slice()
                };
                let _ = stream.write_all(resp).await;
            }
        });

        let rt = RtorrentScgi::new();
        {
            let mut st = rt.state.lock().await;
            st.proc = Some(spawn_dummy_child());
            st.sock_path = sock_path.clone();
            st.require_encryption = false;
            st.allow_dht = true;
        }
        rt_fail.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(rt.ensure_running_for(&enc_cfg, false).await.is_err());
        assert!(!rt.state.lock().await.require_encryption);

        rt_fail.store(false, std::sync::atomic::Ordering::SeqCst);
        rt.ensure_running_for(&enc_cfg, false).await.unwrap();
        assert!(rt.state.lock().await.require_encryption);
        assert!(rt_reqs.lock().iter().any(|r| {
            r.contains("protocol.encryption.set")
                && r.contains("require")
                && r.contains("require_RC4")
        }));

        // 5. Pass 2B: Live DHT/PEX disable sends integer I64(0) to rTorrent protocol.pex.set and fails closed on RPC error
        let no_dht_cfg = NativeTorrentConfig {
            enable_dht: false,
            require_encryption: true,
            ..NativeTorrentConfig::default()
        };
        rt_fail.store(true, std::sync::atomic::Ordering::SeqCst);
        let rt_dht_err = rt.ensure_running_for(&no_dht_cfg, false).await.unwrap_err();
        assert!(rt_dht_err.contains("DHT/PEX"), "got: {rt_dht_err}");
        assert!(rt.state.lock().await.allow_dht);
        rt_fail.store(false, std::sync::atomic::Ordering::SeqCst);
        rt_reqs.lock().clear();
        rt.ensure_running_for(&no_dht_cfg, false).await.unwrap();
        assert!(!rt.state.lock().await.allow_dht);
        assert!(
            rt_reqs.lock().iter().any(|r| {
                r.contains("protocol.pex.set")
                    && (r.contains("<i8>0</i8>") || r.contains("<i4>0</i4>"))
            }),
            "rTorrent protocol.pex.set must receive integer 0, got: {:?}",
            *rt_reqs.lock()
        );
        rt.shutdown().await;
    }

    #[tokio::test]
    async fn aria2_and_rtorrent_remove_honors_delete_files_and_blocks_outside_dir() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let root = tempfile::tempdir().unwrap();
        let save_dir = root.path().join("downloads");
        let sub_dir = save_dir.join("album");
        fs::create_dir_all(&sub_dir).unwrap();

        let inside_file = sub_dir.join("track.bin");
        let aria2_ctrl = sub_dir.join("track.bin.aria2");
        let outside_file = root.path().join("keep_me.txt");
        fs::write(&inside_file, b"payload").unwrap();
        fs::write(&aria2_ctrl, b"ctrl").unwrap();
        fs::write(&outside_file, b"untouched").unwrap();

        // Direct boundary check on safe_delete_path_within_dir
        assert!(!safe_delete_path_within_dir(&outside_file, &save_dir));
        assert!(outside_file.is_file());

        // Mock aria2 JSON-RPC returning BOTH an inside file and an outside escape path
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let save_dir_s = save_dir.to_string_lossy().into_owned();
        let inside_s = inside_file.to_string_lossy().into_owned();
        let outside_s = outside_file.to_string_lossy().into_owned();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let body_str = req_text
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b)
                    .unwrap_or("");
                let req: Value = serde_json::from_str(body_str).unwrap();
                let method = req["method"].as_str().unwrap_or("");
                let result = if method == "aria2.tellStatus" {
                    json!({
                        "gid": "DEL-1",
                        "dir": save_dir_s,
                        "files": [
                            { "path": inside_s },
                            { "path": outside_s }
                        ]
                    })
                } else {
                    json!("DEL-1")
                };
                let resp_body =
                    json!({ "jsonrpc": "2.0", "id": "aether", "result": result }).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let aria = Aria2Rpc::new();
        {
            let mut st = aria.state.lock().await;
            st.rpc_url = format!("http://127.0.0.1:{port}/jsonrpc");
            st.secret = "tok".into();
            st.client = Some(build_loopback_http_client(4).unwrap());
        }
        aria.remove("DEL-1", true).await.unwrap();
        assert!(
            !inside_file.exists(),
            "aria2 delete_files=true must unlink file in dir"
        );
        assert!(
            !aria2_ctrl.exists(),
            "aria2 delete_files=true must unlink .aria2 control file"
        );
        assert!(
            outside_file.is_file(),
            "aria2 delete_files=true MUST refuse outside paths"
        );

        // rTorrent SCGI remove(gid, true) deletes verified base_path inside tracked save_dir
        #[cfg(unix)]
        {
            use tokio::net::UnixListener;

            let rt_file = save_dir.join("rt_movie.mkv");
            fs::write(&rt_file, b"rtorrent-data").unwrap();
            let rt_sock = root.path().join("rt_del.sock");
            let rt_listener = UnixListener::bind(&rt_sock).unwrap();
            let rt_file_s = rt_file.to_string_lossy().into_owned();
            let save_dir_rt = save_dir.to_string_lossy().into_owned();
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = rt_listener.accept().await {
                    let mut buf = vec![0u8; 8192];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let xml = if req.contains("d.base_path") {
                        format!(
                            "<methodResponse><params><param><value><string>{rt_file_s}</string></value></param></params></methodResponse>"
                        )
                    } else if req.contains("d.directory") {
                        format!(
                            "<methodResponse><params><param><value><string>{save_dir_rt}</string></value></param></params></methodResponse>"
                        )
                    } else {
                        "<methodResponse><params><param><value><i4>0</i4></value></param></params></methodResponse>".into()
                    };
                    let resp = format!("Status: 200 OK\r\nContent-Type: text/xml\r\n\r\n{xml}");
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
            });

            let rt = RtorrentScgi::new();
            {
                let mut st = rt.state.lock().await;
                st.sock_path = rt_sock;
            }
            let rt_gid = "0123456789abcdef0123456789abcdef01234567";
            rt.gid_save_dir
                .lock()
                .insert(rt_gid.into(), save_dir.clone());
            rt.remove(rt_gid, true).await.unwrap();
            assert!(
                !rt_file.exists(),
                "rtorrent delete_files=true must unlink verified base_path"
            );
            assert!(outside_file.is_file());
        }
    }

    #[tokio::test]
    async fn torrent_session_normalizes_uppercase_gid_keys_and_handles_only_files_and_rpc_errors() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // 1. GID key normalization handles uppercase rTorrent hashes vs lowercase lookups
        assert_eq!(
            TorrentSession::normalize_session_gid("  AABBCCDD0123456789ABCDEF0123456789ABCDEF  "),
            "aabbccdd0123456789abcdef0123456789abcdef"
        );
        let session = TorrentSession::new();
        let upper_gid = "AABBCCDD0123456789ABCDEF0123456789ABCDEF";
        let lower_gid = "aabbccdd0123456789abcdef0123456789abcdef";
        session.active_engines.lock().insert(
            TorrentSession::normalize_session_gid(upper_gid),
            TorrentEngineKind::Aria2c,
        );
        assert_eq!(
            session
                .active_engines
                .lock()
                .get(&TorrentSession::normalize_session_gid(lower_gid))
                .copied(),
            Some(TorrentEngineKind::Aria2c)
        );
        assert_eq!(
            session
                .active_engines
                .lock()
                .remove(&TorrentSession::normalize_session_gid(&format!(
                    "  {upper_gid} "
                ))),
            Some(TorrentEngineKind::Aria2c)
        );

        // 2. only_files wiring for aria2c (1-based select-file) and Transmission (files-wanted/unwanted)
        let cfg = NativeTorrentConfig::default();
        let aria_opts = build_aria2_add_options_with_files(
            Path::new("/tmp/dl"),
            &cfg,
            false,
            false,
            Some(&[2, 0, 2]),
        )
        .unwrap();
        assert_eq!(
            aria_opts.get("select-file").and_then(Value::as_str),
            Some("1,3")
        );

        let tr_args = build_transmission_add_args_with_files(
            "metainfo",
            "ZGF0YQ==",
            Path::new("/tmp/dl"),
            &cfg,
            Some(&[0, 2]),
            4,
        )
        .unwrap();
        assert_eq!(tr_args["files-wanted"], json!([0, 2]));
        assert_eq!(tr_args["files-unwanted"], json!([1, 3]));

        // Empty or out-of-range selective file requests fail cleanly
        assert!(build_aria2_add_options_with_files(
            Path::new("/tmp/dl"),
            &cfg,
            false,
            false,
            Some(&[]),
        )
        .is_err());
        assert!(
            build_transmission_add_args_with_files(
                "metainfo",
                "ZGF0YQ==",
                Path::new("/tmp/dl"),
                &cfg,
                Some(&[5]),
                4,
            )
            .is_err()
        );

        // 3. Real RPC errors on pause/resume/remove propagate, while not-found on remove is ignored
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let body_str = req_text
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b)
                    .unwrap_or("");
                let req: Value = serde_json::from_str(body_str).unwrap();
                let method = req["method"].as_str().unwrap_or("");
                let gid = req["params"][1].as_str().unwrap_or("");
                let resp_body = if matches!(
                    method,
                    "aria2.forceRemove" | "aria2.remove" | "aria2.removeDownloadResult"
                ) && gid == "MISSING-GID"
                {
                    json!({
                        "jsonrpc": "2.0",
                        "id": "aether",
                        "error": { "code": 1, "message": "GID#MISSING-GID is not found" }
                    })
                    .to_string()
                } else {
                    json!({
                        "jsonrpc": "2.0",
                        "id": "aether",
                        "error": { "code": 1, "message": "Unauthorized" }
                    })
                    .to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let aria = Aria2Rpc::new();
        {
            let mut st = aria.state.lock().await;
            st.rpc_url = format!("http://127.0.0.1:{port}/jsonrpc");
            st.secret = "tok".into();
            st.client = Some(build_loopback_http_client(4).unwrap());
        }
        assert!(aria.pause("G1").await.is_err());
        assert!(aria.resume("G1").await.is_err());
        assert!(aria.remove("G1", false).await.is_err());
        assert!(
            aria.remove("MISSING-GID", false).await.is_ok(),
            "not-found on remove must be treated as already removed"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rtorrent_scgi_rejects_oversized_response() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("rt_huge.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut req_buf = [0u8; 4096];
                let _ = stream.read(&mut req_buf).await;
                let header = b"Status: 200 OK\r\nContent-Type: text/xml\r\n\r\n";
                let _ = stream.write_all(header).await;
                let chunk = vec![b'A'; 1024 * 1024];
                for _ in 0..17 {
                    if stream.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
            }
        });

        let rt = RtorrentScgi::new();
        {
            let mut st = rt.state.lock().await;
            st.sock_path = sock;
        }
        let err = rt
            .pause("0123456789abcdef0123456789abcdef01234567")
            .await
            .unwrap_err();
        assert!(
            err.contains("exceeded"),
            "oversized SCGI reply must be rejected cleanly, got: {err}"
        );
    }

    #[tokio::test]
    async fn bep47_padding_logical_to_raw_translation_across_bencode_transmission_aria2_and_native()
    {
        use crate::bencode::{BencodeValue, bencode};
        use std::collections::BTreeMap;
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let mk_file = |parts: &[&[u8]], len: i64, pad_attr: bool| {
            let mut d = BTreeMap::new();
            if pad_attr {
                d.insert(b"attr".to_vec(), BencodeValue::Bytes(b"p".to_vec()));
            }
            d.insert(b"length".to_vec(), BencodeValue::Int(len));
            d.insert(
                b"path".to_vec(),
                BencodeValue::List(
                    parts
                        .iter()
                        .map(|p| BencodeValue::Bytes((*p).to_vec()))
                        .collect(),
                ),
            );
            BencodeValue::Dict(d)
        };
        let mut info = BTreeMap::new();
        info.insert(
            b"name".to_vec(),
            BencodeValue::Bytes(b"bep47-pack".to_vec()),
        );
        info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
        info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0xCC; 60])); // 3 pieces = 49152B >= 32768B + 8192B
        info.insert(
            b"files".to_vec(),
            BencodeValue::List(vec![
                mk_file(&[b"alpha.bin"], 12000, false),   // raw 0 -> logical 0
                mk_file(&[b".pad", b"4384"], 4384, true), // raw 1 -> BEP 47 pad
                mk_file(&[b"beta.bin"], 10000, false),    // raw 2 -> logical 1
                mk_file(&[b".pad", b"6384"], 6384, true), // raw 3 -> BEP 47 pad
                mk_file(&[b"gamma.bin"], 8192, false),    // raw 4 -> logical 2
            ]),
        );
        let mut root = BTreeMap::new();
        root.insert(b"info".to_vec(), BencodeValue::Dict(info));
        let raw = bencode(&BencodeValue::Dict(root));

        // 1. bencode metadata preserves raw indices & raw_file_count
        let parsed = parse_torrent_bytes(&raw).unwrap();
        assert_eq!(parsed.raw_file_count, 5);
        assert_eq!(parsed.files.len(), 3);
        assert_eq!(parsed.files[0].raw_index, 0);
        assert_eq!(parsed.files[1].raw_index, 2);
        assert_eq!(parsed.files[2].raw_index, 4);

        // 2. Transmission translates logical [0, 2] -> files-wanted [0, 4], files-unwanted [1, 2, 3]
        let tr_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tr_port = tr_listener.local_addr().unwrap().port();
        let tr_captured = Arc::new(SyncMutex::new(Option::<Value>::None));
        let tr_cap_srv = Arc::clone(&tr_captured);
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = tr_listener.accept().await {
                let mut buf = vec![0u8; 32768];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let text = String::from_utf8_lossy(&buf[..n]);
                let body = text.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                let req: Value = serde_json::from_str(body).unwrap();
                *tr_cap_srv.lock() = Some(req);
                let resp_body = json!({
                    "result": "success",
                    "arguments": {
                        "torrent-added": { "hashString": "aabbccdd0123456789abcdef0123456789abcdef" }
                    }
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        let tr = TransmissionRpc::new();
        {
            let mut st = tr.private_state.lock().await;
            st.rpc_url = format!("http://127.0.0.1:{tr_port}/transmission/rpc");
            st.user = "u".into();
            st.pass = "p".into();
            st.client = Some(build_loopback_http_client(4).unwrap());
        }
        let dir = tempfile::tempdir().unwrap();
        let cfg = NativeTorrentConfig {
            default_save_dir: dir.path().join("dl"),
            enable_dht: false,
            listen_port: 0,
            private_mode: true,
            ..NativeTorrentConfig::default()
        };
        let _tr_gid = tr
            .add_torrent_bytes_with_files(&raw, &cfg.default_save_dir, &cfg, Some(&[0, 2]))
            .await
            .unwrap();
        let tr_req = tr_captured
            .lock()
            .clone()
            .expect("captured transmission request");
        assert_eq!(tr_req["arguments"]["files-wanted"], json!([0, 4]));
        assert_eq!(tr_req["arguments"]["files-unwanted"], json!([1, 2, 3]));

        // 3. aria2c translates logical [0, 2] -> raw [0, 4] -> 1-based select-file "1,5"
        let aria_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let aria_port = aria_listener.local_addr().unwrap().port();
        let aria_captured = Arc::new(SyncMutex::new(Option::<Value>::None));
        let aria_cap_srv = Arc::clone(&aria_captured);
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = aria_listener.accept().await {
                let mut buf = vec![0u8; 32768];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let text = String::from_utf8_lossy(&buf[..n]);
                let body = text.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                let req: Value = serde_json::from_str(body).unwrap();
                *aria_cap_srv.lock() = Some(req);
                let resp_body = json!({
                    "jsonrpc": "2.0",
                    "id": "aether",
                    "result": "GID-BEP47"
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        let aria = Aria2Rpc::new();
        {
            let mut st = aria.private_state.lock().await;
            st.rpc_url = format!("http://127.0.0.1:{aria_port}/jsonrpc");
            st.secret = "tok".into();
            st.client = Some(build_loopback_http_client(4).unwrap());
        }
        let _aria_gid = aria
            .add_torrent_bytes_with_files(&raw, &cfg.default_save_dir, &cfg, Some(&[0, 2]))
            .await
            .unwrap();
        let aria_req = aria_captured
            .lock()
            .clone()
            .expect("captured aria2 request");
        assert_eq!(aria_req["params"][3]["select-file"], json!("1,5"));

        // 4. NativeTorrentManager translates logical [0, 2] -> raw [0, 4] and live update [1] -> raw [2]
        let native = NativeTorrentManager::with_persistence_root(dir.path().join("torrents"));
        let nat_gid = native
            .add_torrent_bytes_with_files(&raw, &cfg.default_save_dir, &cfg, Some(vec![0, 2]))
            .await
            .unwrap();
        let mut initial = native.only_files(&nat_gid).unwrap();
        initial.sort_unstable();
        assert_eq!(
            initial,
            vec![0, 4],
            "native librqbit add must translate logical [0, 2] to raw [0, 4] skipping BEP 47 pads"
        );
        native.update_only_files(&nat_gid, &[1]).await.unwrap();
        assert_eq!(
            native.only_files(&nat_gid),
            Some(vec![2]),
            "native librqbit live update must translate logical [1] to raw [2]"
        );
        assert!(
            native.update_only_files(&nat_gid, &[3]).await.is_err(),
            "out-of-range logical index must fail cleanly"
        );
        native.remove(&nat_gid, false).await.unwrap();
        native.shutdown().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rpc_daemons_reap_crashed_child_cleanup_old_tmp_dir_and_reset_encryption_flag_on_respawn()
     {
        fn spawn_exited_child() -> Child {
            let mut c = Command::new("true")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn /bin/true");
            for _ in 0..50 {
                if matches!(c.try_wait(), Ok(Some(_))) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            c
        }

        let base = tempfile::tempdir().unwrap();
        let cfg = NativeTorrentConfig {
            default_save_dir: base.path().join("dl"),
            enable_dht: false,
            listen_port: 0,
            require_encryption: false,
            ..NativeTorrentConfig::default()
        };

        // 1. qBittorrent
        let qb = QBittorrentRpc::new();
        let qb_old = base.path().join("qb-old-tmp");
        fs::create_dir_all(&qb_old).unwrap();
        fs::write(qb_old.join("stale.conf"), b"x").unwrap();
        {
            let mut st = qb.state.lock().await;
            st.proc = Some(spawn_exited_child());
            st.tmp_dir = Some(qb_old.clone());
            st.require_encryption = true;
            st.port = 18080;
            st.base_url = "http://127.0.0.1:18080".into();
            st.user = "aether".into();
            st.pass = "stale-pass".into();
            st.jar
                .absorb_set_cookie("SID=stale; Path=/", "http://127.0.0.1:18080/");
            st.client = Some(build_loopback_http_client(2).unwrap());
        }
        {
            let mut m = qb.gid_is_private.lock();
            m.insert("dead-pub".into(), false);
            m.insert("live-priv".into(), true);
        }
        let qb_res = qb.ensure_running_for(&cfg, false).await;
        assert!(
            !qb_old.exists(),
            "qBittorrent respawn must delete prior orphaned tmp_dir"
        );
        {
            let m = qb.gid_is_private.lock();
            assert!(
                !m.contains_key("dead-pub"),
                "dead public slot GID must be pruned"
            );
            assert_eq!(
                m.get("live-priv").copied(),
                Some(true),
                "opposite slot GID must survive"
            );
        }
        {
            let st = qb.state.lock().await;
            assert!(
                !st.require_encryption,
                "qBittorrent respawn with require_encryption=false must reset stale encryption flag"
            );
            if qb_res.is_err() {
                assert!(st.proc.is_none());
                assert!(st.tmp_dir.is_none());
                assert_eq!(st.port, 0);
                assert!(st.base_url.is_empty());
                assert!(st.pass.is_empty());
                assert!(st.client.is_none());
                assert!(
                    st.jar
                        .cookie_header_for_url("http://127.0.0.1:18080/")
                        .is_empty()
                );
            }
        }
        qb.shutdown().await;
        {
            let st = qb.state.lock().await;
            assert_eq!(st.port, 0);
            assert!(st.base_url.is_empty());
            assert!(st.user.is_empty());
            assert!(st.pass.is_empty());
            assert!(st.client.is_none());
            assert!(!st.require_encryption);
        }

        // 2. Transmission
        let tr = TransmissionRpc::new();
        let tr_old = base.path().join("tr-old-tmp");
        fs::create_dir_all(&tr_old).unwrap();
        fs::write(tr_old.join("settings.json"), b"{}").unwrap();
        {
            let mut st = tr.state.lock().await;
            st.proc = Some(spawn_exited_child());
            st.tmp_dir = Some(tr_old.clone());
            st.require_encryption = true;
            st.rpc_url = "http://127.0.0.1:9/transmission/rpc".into();
            st.session_id = "stale-tr-sid".into();
            st.user = "stale-u".into();
            st.pass = "stale-p".into();
            st.client = Some(build_loopback_http_client(2).unwrap());
        }
        {
            let mut m = tr.gid_is_private.lock();
            m.insert("dead-pub".into(), false);
            m.insert("live-priv".into(), true);
        }
        let tr_res = tr.ensure_running_for(&cfg, false).await;
        assert!(
            !tr_old.exists(),
            "Transmission respawn must delete prior orphaned tmp_dir"
        );
        {
            let m = tr.gid_is_private.lock();
            assert!(!m.contains_key("dead-pub"));
            assert_eq!(m.get("live-priv").copied(), Some(true));
        }
        {
            let st = tr.state.lock().await;
            assert!(!st.require_encryption);
            if tr_res.is_err() {
                assert!(st.proc.is_none());
                assert!(st.tmp_dir.is_none());
                assert!(st.rpc_url.is_empty());
                assert!(st.session_id.is_empty());
                assert!(st.user.is_empty());
                assert!(st.pass.is_empty());
                assert!(st.client.is_none());
            }
        }
        tr.shutdown().await;
        {
            let st = tr.state.lock().await;
            assert!(st.rpc_url.is_empty());
            assert!(st.session_id.is_empty());
            assert!(st.user.is_empty());
            assert!(st.pass.is_empty());
            assert!(st.client.is_none());
            assert!(!st.require_encryption);
        }

        // 3. aria2c
        let aria = Aria2Rpc::new();
        let aria_old = base.path().join("aria-old-tmp");
        fs::create_dir_all(&aria_old).unwrap();
        fs::write(aria_old.join("aria2.conf"), b"rpc-secret=old\n").unwrap();
        {
            let mut st = aria.state.lock().await;
            st.proc = Some(spawn_exited_child());
            st.tmp_dir = Some(aria_old.clone());
            st.require_encryption = true;
            st.rpc_url = "http://127.0.0.1:9/jsonrpc".into();
            st.secret = "stale-secret".into();
            st.client = Some(build_loopback_http_client(2).unwrap());
        }
        {
            let mut m = aria.gid_is_private.lock();
            m.insert("dead-pub".into(), false);
            m.insert("live-priv".into(), true);
            let mut al = aria.gid_alias.lock();
            al.insert("dead-pub".into(), "dead-pub-child".into());
            al.insert("live-priv".into(), "live-priv-child".into());
        }
        let aria_res = aria.ensure_running_for(&cfg, false).await;
        assert!(
            !aria_old.exists(),
            "aria2c respawn must delete prior orphaned tmp_dir"
        );
        {
            let m = aria.gid_is_private.lock();
            assert!(!m.contains_key("dead-pub"));
            assert_eq!(m.get("live-priv").copied(), Some(true));
            let al = aria.gid_alias.lock();
            assert!(!al.contains_key("dead-pub"));
            assert_eq!(
                al.get("live-priv").map(String::as_str),
                Some("live-priv-child")
            );
        }
        {
            let st = aria.state.lock().await;
            assert!(!st.require_encryption);
            if aria_res.is_err() {
                assert!(st.proc.is_none());
                assert!(st.tmp_dir.is_none());
                assert!(st.rpc_url.is_empty());
                assert!(st.secret.is_empty());
                assert!(st.client.is_none());
            }
        }
        aria.shutdown().await;
        {
            let st = aria.state.lock().await;
            assert!(st.rpc_url.is_empty());
            assert!(st.secret.is_empty());
            assert!(st.client.is_none());
            assert!(!st.require_encryption);
        }

        // 4. rTorrent
        let rt = RtorrentScgi::new();
        let rt_old = base.path().join("rt-old-tmp");
        fs::create_dir_all(&rt_old).unwrap();
        let rt_sock = rt_old.join("rpc.sock");
        fs::write(&rt_sock, b"").unwrap();
        {
            let mut st = rt.state.lock().await;
            st.proc = Some(spawn_exited_child());
            st.tmp_dir = Some(rt_old.clone());
            st.sock_path = rt_sock;
            st.require_encryption = true;
        }
        {
            let mut m = rt.gid_is_private.lock();
            m.insert("DEAD_PUB".into(), false);
            m.insert("LIVE_PRIV".into(), true);
            let mut sd = rt.gid_save_dir.lock();
            sd.insert("DEAD_PUB".into(), base.path().join("pub"));
            sd.insert("LIVE_PRIV".into(), base.path().join("priv"));
        }
        let rt_res = rt.ensure_running_for(&cfg, false).await;
        assert!(
            !rt_old.exists(),
            "rTorrent respawn must delete prior orphaned tmp_dir"
        );
        {
            let m = rt.gid_is_private.lock();
            assert!(!m.contains_key("DEAD_PUB"));
            assert_eq!(m.get("LIVE_PRIV").copied(), Some(true));
            let sd = rt.gid_save_dir.lock();
            assert!(!sd.contains_key("DEAD_PUB"));
            assert!(sd.contains_key("LIVE_PRIV"));
        }
        {
            let st = rt.state.lock().await;
            assert!(!st.require_encryption);
            if rt_res.is_err() {
                assert!(st.proc.is_none());
                assert!(st.tmp_dir.is_none());
                assert!(st.sock_path.as_os_str().is_empty());
            }
        }
        rt.shutdown().await;
        {
            let st = rt.state.lock().await;
            assert!(st.sock_path.as_os_str().is_empty());
            assert!(!st.require_encryption);
        }
    }

    #[test]
    fn resolve_effective_kind_for_request_auto_handles_encryption_plus_only_files() {
        // Auto + encryption + selective .torrent -> prefers Transmission then aria2c (skips qBittorrent)
        let kind_tr = TorrentEngineKind::resolve_effective_kind_for_request_with_availability(
            "auto",
            true,
            true,
            false,
            |id| matches!(id, "qbittorrent" | "transmission" | "aria2c"),
        )
        .unwrap();
        assert_eq!(kind_tr, TorrentEngineKind::Transmission);

        // Auto + encryption + selective magnet -> picks aria2c (skips qBittorrent & Transmission)
        let kind_aria = TorrentEngineKind::resolve_effective_kind_for_request_with_availability(
            "auto",
            true,
            true,
            true,
            |id| matches!(id, "qbittorrent" | "transmission" | "aria2c"),
        )
        .unwrap();
        assert_eq!(kind_aria, TorrentEngineKind::Aria2c);

        // Auto + encryption + selective magnet without aria2c -> fails closed (never Native!)
        assert!(
            TorrentEngineKind::resolve_effective_kind_for_request_with_availability(
                "auto",
                true,
                true,
                true,
                |id| matches!(id, "qbittorrent" | "transmission"),
            )
            .is_err()
        );

        // Explicit pin is never silently overridden
        let pinned_qb = TorrentEngineKind::resolve_effective_kind_for_request_with_availability(
            "qbittorrent",
            true,
            true,
            false,
            |id| matches!(id, "qbittorrent" | "transmission" | "aria2c"),
        )
        .unwrap();
        assert_eq!(pinned_qb, TorrentEngineKind::QBittorrent);
    }

    #[tokio::test]
    async fn duplicate_infohash_guards_block_opposite_privacy_slot_and_cross_engine_collisions() {
        let dir = tempfile::tempdir().unwrap();
        let hash = "0123456789abcdef0123456789abcdef01234567";
        let magnet = format!("magnet:?xt=urn:btih:{hash}");
        let cfg_pub = NativeTorrentConfig {
            private_mode: false,
            ..Default::default()
        };
        let cfg_priv = NativeTorrentConfig {
            private_mode: true,
            ..Default::default()
        };

        // 1. qBittorrent cross-slot rejection
        let qb = QBittorrentRpc::new();
        qb.gid_is_private.lock().insert(hash.into(), false);
        assert!(qb.add_magnet(&magnet, dir.path(), &cfg_priv).await.is_err());

        // 2. Transmission cross-slot rejection
        let tr = TransmissionRpc::new();
        tr.gid_is_private.lock().insert(hash.into(), true);
        assert!(tr.add_magnet(&magnet, dir.path(), &cfg_pub).await.is_err());

        // 3. rTorrent cross-slot rejection (Unix)
        #[cfg(unix)]
        {
            let rt = RtorrentScgi::new();
            rt.gid_is_private
                .lock()
                .insert(hash.to_ascii_uppercase(), false);
            assert!(rt.add_magnet(&magnet, dir.path(), &cfg_priv).await.is_err());
        }

        // 4. Cross-engine duplicate guard on TorrentSession (including opaque GID + in-flight + persisted native)
        let sess = TorrentSession::with_persistence_root(dir.path().join("native_persist"));
        let g1 = sess
            .reserve_infohash_for_engine(hash, TorrentEngineKind::Aria2c)
            .expect("initial aria2 reservation succeeds")
            .unwrap();
        // While Aria2c add is in flight, concurrent Native add MUST be rejected atomically!
        assert!(
            sess.reserve_infohash_for_engine(hash, TorrentEngineKind::Native)
                .is_err()
        );
        // Commit with an opaque 16-char aria2c GID (different from infohash!)
        g1.commit("0123456789abcdef", TorrentEngineKind::Aria2c);
        assert!(
            sess.reserve_infohash_for_engine(hash, TorrentEngineKind::Native)
                .is_err()
        );
        assert!(
            sess.reserve_infohash_for_engine(hash, TorrentEngineKind::Aria2c)
                .is_ok()
        );

        // Cold-persisted native session.json entry blocks cross-engine Transmission add even before lazy init!
        let cold_hash = "fedcba9876543210fedcba9876543210fedcba98";
        let pub_persist = dir.path().join("native_persist").join("session_public");
        std::fs::create_dir_all(&pub_persist).unwrap();
        std::fs::write(
            pub_persist.join("session.json"),
            format!(r#"{{"torrents":{{"0":{{"info_hash":"{cold_hash}"}}}}}}"#),
        )
        .unwrap();
        assert!(
            sess.reserve_infohash_for_engine(cold_hash, TorrentEngineKind::Transmission)
                .is_err()
        );
        assert!(
            sess.reserve_infohash_for_engine(cold_hash, TorrentEngineKind::Native)
                .is_ok()
        );

        // 5. Aria2Rpc GID normalization & cross-slot infohash rejection
        let aria = Aria2Rpc::new();
        aria.gid_is_private.lock().insert("abcd1234".into(), true);
        aria.gid_alias
            .lock()
            .insert("abcd1234".into(), "ef567890".into());
        assert_eq!(aria.resolve_active_gid("  ABCD1234 "), "ef567890");
        assert!(aria.is_gid_private("  ABCD1234 ", "EF567890"));
        let a_guard = aria
            .reserve_infohash_slot(hash, false)
            .expect("public aria2c reservation")
            .unwrap();
        assert!(
            aria.reserve_infohash_slot(hash, true).is_err(),
            "in-flight public aria2c torrent must block private slot add"
        );
        a_guard.commit("abcd1234");
        assert!(
            aria.reserve_infohash_slot(hash, true).is_err(),
            "committed public aria2c torrent must block private slot add"
        );
        assert!(aria.reserve_infohash_slot(hash, false).is_ok());

        // 6. Symmetric 64-char BEP 52 v2 vs 40-char truncated collision detection & multi-GID preservation
        let v2_full = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
        let v2_trunc = &v2_full[..40];

        // Reverse direction: 40-char active first -> 64-char opposite slot MUST be blocked!
        let aria2_v2 = Aria2Rpc::new();
        let ag1 = aria2_v2
            .reserve_infohash_slot(v2_trunc, false)
            .unwrap()
            .unwrap();
        ag1.commit("gid_one");
        let ag2 = aria2_v2
            .reserve_infohash_slot(v2_full, false)
            .unwrap()
            .unwrap();
        ag2.commit("gid_two");
        assert!(
            aria2_v2.reserve_infohash_slot(v2_full, true).is_err(),
            "40-char active must block 64-char opposite privacy slot"
        );
        // Removing only gid_one MUST preserve guard while gid_two remains active!
        {
            let mut map = aria2_v2.infohash_slot.lock();
            if let Some(entry) = map.get_mut(v2_trunc) {
                entry.gids.remove("gid_one");
            }
        }
        assert!(
            aria2_v2.reserve_infohash_slot(v2_full, true).is_err(),
            "removing one GID must preserve cross-slot guard while second GID is still active"
        );

        // Session cross-engine: 40-char first -> 64-char on different engine MUST be blocked!
        let sess_v2 = TorrentSession::with_persistence_root(dir.path().join("native_persist_v2"));
        let sg1 = sess_v2
            .reserve_infohash_for_engine(v2_trunc, TorrentEngineKind::Aria2c)
            .unwrap()
            .unwrap();
        sg1.commit("aria_gid_a", TorrentEngineKind::Aria2c);
        let sg2 = sess_v2
            .reserve_infohash_for_engine(v2_full, TorrentEngineKind::Aria2c)
            .unwrap()
            .unwrap();
        sg2.commit("aria_gid_b", TorrentEngineKind::Aria2c);
        assert!(
            sess_v2
                .reserve_infohash_for_engine(v2_full, TorrentEngineKind::Native)
                .is_err(),
            "40-char Aria2c entry must block 64-char Native add"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sync_dht_propagates_live_to_rpc_backends_and_allows_completed_aria2_respawn() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, UnixListener};

        let spawn_dummy_child = || -> std::process::Child {
            std::process::Command::new("/bin/sleep")
                .arg("30")
                .spawn()
                .expect("spawn dummy sleep child")
        };

        // 1. qBittorrent live sync_dht(false) -> sends dht:false, pex:false, lsd:false
        let qb_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let qb_port = qb_srv.local_addr().unwrap().port();
        let qb_reqs = std::sync::Arc::new(SyncMutex::new(Vec::<String>::new()));
        let qb_reqs_srv = qb_reqs.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = qb_srv.accept().await {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                qb_reqs_srv
                    .lock()
                    .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nOk.",
                    )
                    .await;
            }
        });
        let qb = QBittorrentRpc::new();
        {
            let mut st = qb.state.lock().await;
            st.proc = Some(spawn_dummy_child());
            st.base_url = format!("http://127.0.0.1:{qb_port}");
            st.client = Some(build_loopback_http_client(4).unwrap());
            st.allow_dht = true;
        }
        qb.sync_dht(false).await.unwrap();
        assert!(!qb.state.lock().await.allow_dht);
        assert!(qb_reqs.lock().iter().any(|r| {
            r.contains("/api/v2/app/setPreferences")
                && (r.contains("%22dht%22%3Afalse") || r.contains("\"dht\":false"))
                && (r.contains("%22pex%22%3Afalse") || r.contains("\"pex\":false"))
        }));
        qb.shutdown().await;

        // 2. Transmission live sync_dht(false) -> sends session-set dht/pex/lpd false
        let tr_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tr_port = tr_srv.local_addr().unwrap().port();
        let tr_reqs = std::sync::Arc::new(SyncMutex::new(Vec::<String>::new()));
        let tr_reqs_srv = tr_reqs.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = tr_srv.accept().await {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                tr_reqs_srv
                    .lock()
                    .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let body = r#"{"result":"success","arguments":{}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        let tr = TransmissionRpc::new();
        {
            let mut st = tr.state.lock().await;
            st.proc = Some(spawn_dummy_child());
            st.rpc_url = format!("http://127.0.0.1:{tr_port}/transmission/rpc");
            st.session_id = "sid-test".into();
            st.client = Some(build_loopback_http_client(4).unwrap());
            st.allow_dht = true;
        }
        tr.sync_dht(false).await.unwrap();
        assert!(!tr.state.lock().await.allow_dht);
        assert!(tr_reqs.lock().iter().any(|r| {
            r.contains("\"session-set\"")
                && r.contains("\"dht-enabled\":false")
                && r.contains("\"pex-enabled\":false")
                && r.contains("\"lpd-enabled\":false")
        }));
        tr.shutdown().await;

        // 3. rTorrent live sync_dht(false) -> sends dht.mode.set=disable + protocol.pex.set=0
        let rt_dir = tempfile::tempdir().unwrap();
        let sock_path = rt_dir.path().join("rt.sock");
        let rt_srv = UnixListener::bind(&sock_path).unwrap();
        let rt_reqs = std::sync::Arc::new(SyncMutex::new(Vec::<String>::new()));
        let rt_reqs_srv = rt_reqs.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = rt_srv.accept().await {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                rt_reqs_srv
                    .lock()
                    .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let xml = "Status: 200 OK\r\nContent-Type: text/xml\r\n\r\n<?xml version=\"1.0\"?><methodResponse><params><param><value><i4>0</i4></value></param></params></methodResponse>";
                let _ = sock.write_all(xml.as_bytes()).await;
            }
        });
        let rt = RtorrentScgi::new();
        {
            let mut st = rt.state.lock().await;
            st.proc = Some(spawn_dummy_child());
            st.sock_path = sock_path;
            st.allow_dht = true;
        }
        rt.sync_dht(false).await.unwrap();
        assert!(!rt.state.lock().await.allow_dht);
        let joined = rt_reqs.lock().join("\n");
        assert!(joined.contains("dht.mode.set") && joined.contains("<string>off</string>"));
        assert!(joined.contains("protocol.pex.set"));
        rt.shutdown().await;

        // 4. aria2c sync_dht(false): blocks when tellActive has an active torrent,
        //    succeeds & tears down idle/completed-only public slot when tellActive + tellWaiting are empty.
        let aria_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let aria_port = aria_srv.local_addr().unwrap().port();
        let aria_active = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let aria_active_srv = aria_active.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = aria_srv.accept().await {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.contains("aria2.tellActive")
                    && aria_active_srv.load(std::sync::atomic::Ordering::SeqCst)
                {
                    r#"{"id":"1","jsonrpc":"2.0","result":[{"gid":"deadbeef"}]}"#
                } else {
                    r#"{"id":"1","jsonrpc":"2.0","result":[]}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        let aria = Aria2Rpc::new();
        {
            let mut st = aria.state.lock().await;
            st.proc = Some(spawn_dummy_child());
            st.rpc_url = format!("http://127.0.0.1:{aria_port}/jsonrpc");
            st.secret = "sec".into();
            st.client = Some(build_loopback_http_client(4).unwrap());
            st.allow_dht = true;
        }
        aria.gid_is_private.lock().insert("deadbeef".into(), false);

        // Active torrent present -> fail closed!
        let err = aria.sync_dht(false).await.unwrap_err();
        assert!(err.contains("unfinished public aria2c torrents"));
        assert!(aria.state.lock().await.proc.is_some());

        // Completed/stopped only (tellActive & tellWaiting empty) -> tears down public slot cleanly!
        aria_active.store(false, std::sync::atomic::Ordering::SeqCst);
        aria.sync_dht(false).await.unwrap();
        assert!(aria.state.lock().await.proc.is_none());
        assert!(!aria.state.lock().await.allow_dht);
    }
}
