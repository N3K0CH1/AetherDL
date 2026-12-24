// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! External BitTorrent engine discovery, authenticated loopback RPC managers
//! (`QBittorrentRpc`, `TransmissionRpc`, `Aria2Rpc`, Unix `RtorrentScgi`),
//! and unified `TorrentSession` facade defaulting to embedded pure-Rust `librqbit`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use aether_core::fs_io::{enforce_private_permissions, safe_rmtree};
use aether_core::models::{AppSettings, EngineStatusRow};
use aether_core::platform::{
    bind_exclusive_loopback, configure_background_command, find_binary, kill_process_tree,
    read_windows_pe_file_version,
};
use aether_net::client::{build_http_client, HttpClientConfig, ManagedCookieJar};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use http::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE, COOKIE, ORIGIN, REFERER};
use parking_lot::Mutex as SyncMutex;
use pbkdf2::pbkdf2_hmac;
use regex::Regex;
use serde_json::{json, Value};
use sha2::Sha512;
use tokio::sync::Mutex as AsyncMutex;

use crate::bencode::{
    enrich_magnet_trackers, inject_trackers_into_torrent, is_raw_torrent_private,
    looks_like_private_magnet, normalize_infohash_hex, parse_magnet_url, parse_torrent_bytes,
    validate_magnet_uri, DEFAULT_PUBLIC_TRACKERS,
};
use crate::torrent_native::{NativeTorrentConfig, NativeTorrentManager, TorrentLiveStats};

// ── Engine Discovery ───────────────────────────────────────────────────────────────────────

fn find_qbittorrent_binary() -> Option<PathBuf> {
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
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    let Ok(output) = cmd.output() else {
        return "Installed".into();
    };
    let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
    combined.push('\n');
    combined.push_str(&String::from_utf8_lossy(&output.stderr));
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
            role: "Built-in pure-Rust BitTorrent engine (DHT, PEX, uTP, zero external dependencies)"
                .into(),
            available: true,
            version: format!("librqbit {}", NativeTorrentManager::version()),
            install_hint: "Built-in (always ready)".into(),
        },
        EngineStatusRow {
            id: "qbittorrent".into(),
            name: "qBittorrent (libtorrent-rasterbar)".into(),
            role: "Headless qBittorrent daemon powered by libtorrent-rasterbar (uTP, UPnP, DHT, PEX)"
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

// ── Shared Loopback Helpers ────────────────────────────────────────────────────────────────

fn pick_free_loopback_port() -> Result<u16, String> {
    let listener =
        bind_exclusive_loopback().map_err(|e| format!("Failed to pick loopback port: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("Failed to read bound port: {e}"))?
        .port();
    drop(listener);
    Ok(port)
}

fn build_loopback_http_client(timeout_secs: u64) -> Result<wreq::Client, String> {
    let cfg = HttpClientConfig {
        proxy_url: None,
        local_address: None,
        connect_timeout: Duration::from_secs(3),
        read_timeout: Some(Duration::from_secs(timeout_secs)),
        timeout: Some(Duration::from_secs(timeout_secs)),
        chrome_tls: false,
        identity_encoding: false,
        pool_max_idle_per_host: 8,
        trust_env_proxy: false,
    };
    build_http_client(&cfg).map_err(|e| e.to_string())
}

fn random_secret_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::fill(&mut buf[..]);
    hex::encode(buf)
}

fn create_private_dir_all(dir: &Path) -> Result<(), String> {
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

fn make_temp_daemon_dir(prefix: &str) -> Result<PathBuf, String> {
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

fn write_private_file(path: &Path, data: &[u8]) -> Result<(), String> {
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

fn stop_child(child: &mut Option<Child>) {
    if let Some(mut c) = child.take() {
        let pid = c.id();
        if c.try_wait().ok().flatten().is_none() {
            kill_process_tree(pid);
            let _ = c.wait();
        }
    }
}

fn child_is_alive(child: &mut Option<Child>) -> bool {
    if let Some(c) = child.as_mut() {
        c.try_wait().ok().flatten().is_none()
    } else {
        false
    }
}

/// Encode a qBittorrent WebUI PBKDF2-HMAC-SHA512 digest (`@ByteArray(<b64_salt>:<b64_dk>)`).
pub fn qbittorrent_pbkdf2_hash(password: &str) -> String {
    let mut salt = [0u8; 16];
    rand::fill(&mut salt[..]);
    let mut dk = [0u8; 64];
    pbkdf2_hmac::<Sha512>(password.as_bytes(), &salt, 100_000, &mut dk);
    format!("@ByteArray({}:{})", B64_STD.encode(salt), B64_STD.encode(dk))
}

fn build_multipart_torrent(
    boundary: &str,
    fields: &[(&str, &str)],
    file_field: &str,
    filename: &str,
    file_bytes: &[u8],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(file_bytes.len() + 512);
    for (k, v) in fields {
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(
            format!("Content-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n").as_bytes(),
        );
    }
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(
        format!(
            "Content-Disposition: form-data; name=\"{file_field}\"; filename=\"{filename}\"\r\n\
             Content-Type: application/x-bittorrent\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(file_bytes);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    body
}

/// Generate a `qBittorrent.conf` / `qBittorrent.ini` file for an isolated loopback daemon.
///
/// Maps `cfg.require_encryption` to `BitTorrent\Session\Encryption=1` (forced) vs `0` (prefer).
pub fn build_qbittorrent_conf(
    cfg: &NativeTorrentConfig,
    port: u16,
    pb_digest: &str,
    gui_minimized: bool,
) -> String {
    let gui_min = if gui_minimized {
        "General\\StartMinimized=true\nGeneral\\MinimizeToTray=true\n"
    } else {
        ""
    };
    let dht = if cfg.enable_dht && !cfg.private_mode {
        "true"
    } else {
        "false"
    };
    let upnp = if cfg.private_mode { "false" } else { "true" };
    let enc = if cfg.require_encryption { 1 } else { 0 };
    let peers_n = cfg.max_peers.clamp(10, 500);
    let lport = cfg.listen_port.max(1024);
    let safe_digest: String = pb_digest
        .chars()
        .filter(|c| !c.is_control() && *c != '"')
        .collect();

    format!(
        "[LegalNotice]\n\
         Accepted=true\n\n\
         [BitTorrent]\n\
         Session\\Port={lport}\n\
         Session\\DHTEnabled={dht}\n\
         Session\\PeXEnabled={dht}\n\
         Session\\LSDEnabled={dht}\n\
         Session\\Encryption={enc}\n\
         Session\\MaxConnectionsPerTorrent={peers_n}\n\
         Session\\MaxConnections={max_conn}\n\
         Session\\GlobalDLSpeedLimit={dl}\n\
         Session\\GlobalUPSpeedLimit={ul}\n\
         Session\\QueueingSystemEnabled=false\n\
         Session\\AnnounceToAllTiers=true\n\
         Session\\AnnounceToAllTrackers=true\n\
         Session\\DisableAutoTMMByDefault=true\n\n\
         [Preferences]\n\
         {gui_min}\
         Connection\\UPnP={upnp}\n\
         WebUI\\Enabled=true\n\
         WebUI\\Address=127.0.0.1\n\
         WebUI\\Port={port}\n\
         WebUI\\Username=aether\n\
         WebUI\\Password_PBKDF2=\"{safe_digest}\"\n\
         WebUI\\LocalHostAuth=true\n\
         WebUI\\AuthSubnetWhitelistEnabled=false\n\
         WebUI\\CSRFProtection=true\n\
         WebUI\\HostHeaderValidation=true\n",
        max_conn = (peers_n * 4).max(500),
        dl = cfg.dl_limit_kbps,
        ul = cfg.ul_limit_kbps,
    )
}

/// Build the JSON payload for qBittorrent `/api/v2/app/setPreferences` live limit updates.
pub fn build_qbittorrent_prefs_update(
    dl_limit_kbps: u64,
    ul_limit_kbps: u64,
    max_peers: Option<u32>,
) -> Value {
    let mut prefs = serde_json::Map::new();
    prefs.insert("dl_limit".into(), json!(dl_limit_kbps.saturating_mul(1024)));
    prefs.insert("up_limit".into(), json!(ul_limit_kbps.saturating_mul(1024)));
    if let Some(mp) = max_peers {
        let peers_n = mp.clamp(10, 500);
        prefs.insert("max_connec_per_torrent".into(), json!(peers_n));
        prefs.insert("max_connec".into(), json!((peers_n * 4).max(500)));
    }
    Value::Object(prefs)
}

// ── 1. qBittorrent Authenticated Loopback RPC ──────────────────────────────────────────────

struct QbState {
    proc: Option<Child>,
    port: u16,
    base_url: String,
    user: String,
    pass: String,
    tmp_dir: Option<PathBuf>,
    jar: ManagedCookieJar,
    client: Option<wreq::Client>,
}

impl QbState {
    fn empty() -> Self {
        Self {
            proc: None,
            port: 0,
            base_url: String::new(),
            user: "aether".into(),
            pass: String::new(),
            tmp_dir: None,
            jar: ManagedCookieJar::new(),
            client: None,
        }
    }
}

/// Manages isolated, authenticated, loopback-only `qbittorrent-nox` / `qbittorrent` daemons
/// with separate public and private (no-DHT/no-PEX/no-LSD/no-UPnP) slots.
pub struct QBittorrentRpc {
    state: AsyncMutex<QbState>,
    private_state: AsyncMutex<QbState>,
    gid_is_private: SyncMutex<HashMap<String, bool>>,
}

impl Default for QBittorrentRpc {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for QBittorrentRpc {
    fn drop(&mut self) {
        for st in [self.state.get_mut(), self.private_state.get_mut()] {
            stop_child(&mut st.proc);
            st.client = None;
            if let Some(dir) = st.tmp_dir.take() {
                let _ = safe_rmtree(&dir);
            }
        }
    }
}

impl QBittorrentRpc {
    pub fn new() -> Self {
        Self {
            state: AsyncMutex::new(QbState::empty()),
            private_state: AsyncMutex::new(QbState::empty()),
            gid_is_private: SyncMutex::new(HashMap::new()),
        }
    }

    fn slot_for(&self, is_private: bool) -> &AsyncMutex<QbState> {
        if is_private {
            &self.private_state
        } else {
            &self.state
        }
    }

    fn normalize_gid(gid: &str) -> String {
        gid.trim().to_ascii_lowercase().chars().take(40).collect()
    }

    fn csrf_headers(base_url: &str, jar: &ManagedCookieJar) -> HeaderMap {
        let mut h = HeaderMap::new();
        let clean = base_url.trim_end_matches('/');
        if let Ok(v) = HeaderValue::from_str(&format!("{clean}/")) {
            h.insert(REFERER, v);
        }
        if let Ok(v) = HeaderValue::from_str(clean) {
            h.insert(ORIGIN, v);
        }
        let ck = jar.cookie_header_for_url(base_url);
        if !ck.is_empty()
            && let Ok(v) = HeaderValue::from_str(&ck)
        {
            h.insert(COOKIE, v);
        }
        h
    }

    async fn login_locked(st: &mut QbState) -> Result<bool, String> {
        let Some(ref client) = st.client else {
            return Ok(false);
        };
        let url = format!("{}/api/v2/auth/login", st.base_url);
        let mut hdrs = Self::csrf_headers(&st.base_url, &st.jar);
        hdrs.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        let body = format!(
            "username={}&password={}",
            percent_encoding::utf8_percent_encode(&st.user, percent_encoding::NON_ALPHANUMERIC),
            percent_encoding::utf8_percent_encode(&st.pass, percent_encoding::NON_ALPHANUMERIC),
        );
        let resp = client
            .post(&url)
            .headers(hdrs)
            .body(body)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        for sc in resp.headers().get_all(http::header::SET_COOKIE) {
            if let Ok(s) = sc.to_str() {
                st.jar.absorb_set_cookie(s, &url);
            }
        }
        let status = resp.status().as_u16();
        let txt = resp.text().await.unwrap_or_default();
        Ok(status == 200 && txt.trim().to_ascii_lowercase().starts_with("ok"))
    }

    pub async fn ensure_running(&self, cfg: &NativeTorrentConfig) -> Result<(), String> {
        self.ensure_running_for(cfg, cfg.private_mode).await
    }

    async fn ensure_running_for(
        &self,
        cfg: &NativeTorrentConfig,
        is_private: bool,
    ) -> Result<(), String> {
        let effective_private = is_private || cfg.private_mode;
        let eff_cfg = daemon_config_for_slot(cfg, effective_private, 1);
        let mut st = self.slot_for(effective_private).lock().await;
        if child_is_alive(&mut st.proc) {
            return Ok(());
        }
        #[cfg(test)]
        if st.client.is_some() && !st.base_url.is_empty() {
            return Ok(());
        }
        let qb_bin =
            find_qbittorrent_binary().ok_or_else(|| "qbittorrent-nox is not installed.".to_string())?;
        let port = pick_free_loopback_port()?;
        let base_url = format!("http://127.0.0.1:{port}");
        let pass = random_secret_hex(18);
        let pb_digest = qbittorrent_pbkdf2_hash(&pass);
        let client = build_loopback_http_client(6)?;
        let prefix = if effective_private {
            "aether-qb-priv-"
        } else {
            "aether-qb-"
        };
        let tmp_dir = make_temp_daemon_dir(prefix)?;
        let cfg_dir = tmp_dir.join("qBittorrent").join("config");
        let qb_stem = qb_bin
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let cfg_text =
            build_qbittorrent_conf(&eff_cfg, port, &pb_digest, qb_stem != "qbittorrent-nox");

        let setup_res = (|| -> Result<Child, String> {
            create_private_dir_all(&cfg_dir)?;
            write_private_file(&cfg_dir.join("qBittorrent.conf"), cfg_text.as_bytes())?;
            write_private_file(&cfg_dir.join("qBittorrent.ini"), cfg_text.as_bytes())?;

            let mut cmd = Command::new(&qb_bin);
            configure_background_command(&mut cmd);
            cmd.arg(format!("--profile={}", tmp_dir.to_string_lossy()));
            if qb_stem == "qbittorrent-nox" {
                cmd.arg(format!("--webui-port={port}"))
                    .arg("--confirm-legal-notice");
            } else {
                cmd.arg("--no-splash");
            }
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
            cmd.spawn()
                .map_err(|e| format!("Failed to spawn qbittorrent: {e}"))
        })();

        let child = match setup_res {
            Ok(c) => c,
            Err(e) => {
                let _ = safe_rmtree(&tmp_dir);
                return Err(e);
            }
        };

        st.proc = Some(child);
        st.port = port;
        st.base_url = base_url;
        st.user = "aether".into();
        st.pass = pass;
        st.tmp_dir = Some(tmp_dir);
        st.jar = ManagedCookieJar::new();
        st.client = Some(client);

        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            if !child_is_alive(&mut st.proc) {
                stop_child(&mut st.proc);
                st.client = None;
                if let Some(dir) = st.tmp_dir.take() {
                    let _ = safe_rmtree(&dir);
                }
                return Err("qbittorrent-nox exited unexpectedly".into());
            }
            if let Ok(true) = Self::login_locked(&mut st).await {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
        stop_child(&mut st.proc);
        st.client = None;
        if let Some(dir) = st.tmp_dir.take() {
            let _ = safe_rmtree(&dir);
        }
        Err("Timed out waiting for qbittorrent-nox WebUI".into())
    }

    async fn post_form_locked(
        st: &mut QbState,
        path: &str,
        pairs: &[(&str, &str)],
    ) -> Result<(u16, String), String> {
        let url = format!("{}{path}", st.base_url);
        let body = pairs
            .iter()
            .map(|(k, v)| {
                format!(
                    "{}={}",
                    percent_encoding::utf8_percent_encode(k, percent_encoding::NON_ALPHANUMERIC),
                    percent_encoding::utf8_percent_encode(v, percent_encoding::NON_ALPHANUMERIC)
                )
            })
            .collect::<Vec<_>>()
            .join("&");

        for attempt in 0..2 {
            let client = st.client.as_ref().ok_or("qBittorrent client not initialized")?.clone();
            let mut hdrs = Self::csrf_headers(&st.base_url, &st.jar);
            hdrs.insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/x-www-form-urlencoded"),
            );
            let r = client
                .post(&url)
                .headers(hdrs)
                .body(body.clone())
                .send()
                .await
                .map_err(|e| e.to_string())?;
            let code = r.status().as_u16();
            if code == 403 && attempt == 0 && Self::login_locked(st).await? {
                continue;
            }
            let txt = r.text().await.unwrap_or_default();
            return Ok((code, txt));
        }
        Err("qBittorrent WebUI authentication failed".into())
    }

    pub async fn add_magnet(
        &self,
        magnet_url: &str,
        save_dir: &Path,
        cfg: &NativeTorrentConfig,
    ) -> Result<String, String> {
        let meta = validate_magnet_uri(magnet_url).map_err(|e| e.to_string())?;
        let clean_url = magnet_url.trim_matches(' ');
        let ih = normalize_infohash_hex(&meta.info_hash)
            .ok_or("Magnet URI missing valid infohash")?
            .to_ascii_lowercase();
        let qb_hash: String = ih.chars().take(40).collect();
        let (target_url, is_priv) = prepare_rpc_magnet_url(clean_url, cfg);
        self.ensure_running_for(cfg, is_priv).await?;
        let save_str = save_dir.to_string_lossy().into_owned();
        let mut pairs: Vec<(&str, &str)> = vec![("urls", &target_url), ("savepath", &save_str)];
        if cfg.sequential {
            pairs.push(("sequentialDownload", "true"));
            pairs.push(("firstLastPiecePrio", "true"));
        }

        let mut st = self.slot_for(is_priv).lock().await;
        let (code, txt) = Self::post_form_locked(&mut st, "/api/v2/torrents/add", &pairs).await?;
        if code >= 400 || txt.trim().to_ascii_lowercase().starts_with("fail") {
            return Err(format!("qBittorrent rejected magnet link: {txt}"));
        }
        self.gid_is_private.lock().insert(qb_hash.clone(), is_priv);
        Ok(qb_hash)
    }

    pub async fn add_torrent_bytes(
        &self,
        raw: &[u8],
        save_dir: &Path,
        cfg: &NativeTorrentConfig,
    ) -> Result<String, String> {
        let parsed = parse_torrent_bytes(raw).map_err(|e| e.to_string())?;
        let (payload, is_priv) = prepare_rpc_torrent_bytes(raw, cfg);
        self.ensure_running_for(cfg, is_priv).await?;
        let qb_hash: String = parsed.info_hash.to_ascii_lowercase().chars().take(40).collect();
        let save_str = save_dir.to_string_lossy().into_owned();
        let boundary = format!("----AetherBoundary{}", random_secret_hex(8));
        let mut fields: Vec<(&str, &str)> = vec![("savepath", &save_str)];
        if cfg.sequential {
            fields.push(("sequentialDownload", "true"));
            fields.push(("firstLastPiecePrio", "true"));
        }
        let body = build_multipart_torrent(
            &boundary,
            &fields,
            "torrents",
            "download.torrent",
            &payload,
        );

        let mut st = self.slot_for(is_priv).lock().await;
        let url = format!("{}/api/v2/torrents/add", st.base_url);
        for attempt in 0..2 {
            let client = st.client.as_ref().ok_or("qBittorrent not running")?.clone();
            let mut hdrs = Self::csrf_headers(&st.base_url, &st.jar);
            let ct = format!("multipart/form-data; boundary={boundary}");
            hdrs.insert(
                CONTENT_TYPE,
                HeaderValue::from_str(&ct).map_err(|e| e.to_string())?,
            );
            let r = client
                .post(&url)
                .headers(hdrs)
                .body(body.clone())
                .send()
                .await
                .map_err(|e| e.to_string())?;
            let code = r.status().as_u16();
            if code == 403 && attempt == 0 && Self::login_locked(&mut st).await? {
                continue;
            }
            let txt = r.text().await.unwrap_or_default();
            if code >= 400 || txt.trim().to_ascii_lowercase().starts_with("fail") {
                return Err(format!("qBittorrent rejected .torrent file: {txt}"));
            }
            self.gid_is_private.lock().insert(qb_hash.clone(), is_priv);
            return Ok(qb_hash);
        }
        Err("qBittorrent WebUI authentication failed".into())
    }

    pub async fn poll_stats(&self, gid: &str) -> Result<TorrentLiveStats, String> {
        let key = Self::normalize_gid(gid);
        let is_priv = self.gid_is_private.lock().get(&key).copied().unwrap_or(false);
        let mut st = self.slot_for(is_priv).lock().await;
        let url = format!("{}/api/v2/torrents/info?hashes={key}", st.base_url);
        for attempt in 0..2 {
            let client = st.client.as_ref().ok_or("qBittorrent not running")?.clone();
            let hdrs = Self::csrf_headers(&st.base_url, &st.jar);
            let r = client
                .get(&url)
                .headers(hdrs)
                .send()
                .await
                .map_err(|e| e.to_string())?;
            let code = r.status().as_u16();
            if code == 403 && attempt == 0 && Self::login_locked(&mut st).await? {
                continue;
            }
            if code >= 400 {
                return Err(format!("qBittorrent info query failed (HTTP {code})"));
            }
            let rows: Vec<Value> = r
                .json()
                .await
                .map_err(|e| format!("qBittorrent info JSON decode failed: {e}"))?;
            let Some(t) = rows.first() else {
                return Ok(TorrentLiveStats {
                    gid: key,
                    state: "removed".into(),
                    ..TorrentLiveStats::default()
                });
            };
            let qstate = t.get("state").and_then(Value::as_str).unwrap_or("");
            let total = t
                .get("total_size")
                .or_else(|| t.get("size"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let mut completed = t.get("completed").and_then(Value::as_u64).unwrap_or(0);
            let state = match qstate {
                "error" | "missingFiles" => "error",
                "pausedUP" | "stoppedUP" => {
                    if total > 0 {
                        completed = total;
                    }
                    "complete"
                }
                "pausedDL" | "stoppedDL" => "paused",
                "uploading" | "stalledUP" | "forcedUP" | "queuedUP" => {
                    if total > 0 {
                        completed = total;
                    }
                    "seeding"
                }
                _ => "active",
            };
            let seeders = t.get("num_seeds").and_then(Value::as_u64).unwrap_or(0) as u32;
            let leechs = t.get("num_leechs").and_then(Value::as_u64).unwrap_or(0) as u32;
            return Ok(TorrentLiveStats {
                gid: key,
                name: t
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                state: state.into(),
                total_bytes: total,
                downloaded_bytes: completed,
                uploaded_bytes: t.get("uploaded").and_then(Value::as_u64).unwrap_or(0),
                speed_bps: t.get("dlspeed").and_then(Value::as_u64).unwrap_or(0),
                upload_bps: t.get("upspeed").and_then(Value::as_u64).unwrap_or(0),
                seeders,
                peers: seeders.saturating_add(leechs),
                is_finished: total > 0 && completed >= total,
                error: if state == "error" {
                    format!("qBittorrent state: {qstate}")
                } else {
                    String::new()
                },
            });
        }
        Err("qBittorrent info query failed".into())
    }

    async fn post_v5_v4(&self, v5: &str, v4: &str, gid: &str) -> Result<(), String> {
        let key = Self::normalize_gid(gid);
        let is_priv = self.gid_is_private.lock().get(&key).copied().unwrap_or(false);
        let mut st = self.slot_for(is_priv).lock().await;
        let (code, _) =
            Self::post_form_locked(&mut st, &format!("/api/v2/torrents/{v5}"), &[("hashes", &key)])
                .await?;
        if code == 404 {
            let _ = Self::post_form_locked(
                &mut st,
                &format!("/api/v2/torrents/{v4}"),
                &[("hashes", &key)],
            )
            .await?;
        }
        Ok(())
    }

    pub async fn pause(&self, gid: &str) -> Result<(), String> {
        self.post_v5_v4("stop", "pause", gid).await
    }

    pub async fn resume(&self, gid: &str) -> Result<(), String> {
        self.post_v5_v4("start", "resume", gid).await
    }

    pub async fn remove(&self, gid: &str, delete_files: bool) -> Result<(), String> {
        let key = Self::normalize_gid(gid);
        let is_priv = self.gid_is_private.lock().remove(&key).unwrap_or(false);
        let mut st = self.slot_for(is_priv).lock().await;
        let del = if delete_files { "true" } else { "false" };
        let _ = Self::post_form_locked(
            &mut st,
            "/api/v2/torrents/delete",
            &[("hashes", &key), ("deleteFiles", del)],
        )
        .await;
        Ok(())
    }

    async fn update_limits_slot(
        slot: &AsyncMutex<QbState>,
        dl_limit_kbps: u64,
        ul_limit_kbps: u64,
        max_peers: Option<u32>,
        sequential: Option<bool>,
    ) {
        let mut st = slot.lock().await;
        if !child_is_alive(&mut st.proc) {
            return;
        }
        let prefs_str =
            build_qbittorrent_prefs_update(dl_limit_kbps, ul_limit_kbps, max_peers).to_string();
        let _ = Self::post_form_locked(
            &mut st,
            "/api/v2/app/setPreferences",
            &[("json", &prefs_str)],
        )
        .await;

        if let Some(want_seq) = sequential {
            let url = format!("{}/api/v2/torrents/info", st.base_url);
            for attempt in 0..2 {
                let Some(client) = st.client.as_ref().cloned() else {
                    break;
                };
                let hdrs = Self::csrf_headers(&st.base_url, &st.jar);
                let Ok(r) = client.get(&url).headers(hdrs).send().await else {
                    break;
                };
                if r.status().as_u16() == 403
                    && attempt == 0
                    && matches!(Self::login_locked(&mut st).await, Ok(true))
                {
                    continue;
                }
                let rows: Vec<Value> = r.json().await.unwrap_or_default();
                let mut seq_hashes = Vec::new();
                let mut fl_hashes = Vec::new();
                for row in &rows {
                    let Some(hash) = row.get("hash").and_then(Value::as_str) else {
                        continue;
                    };
                    if row.get("seq_dl").and_then(Value::as_bool) != Some(want_seq) {
                        seq_hashes.push(hash.to_string());
                    }
                    if row.get("f_l_piece_prio").and_then(Value::as_bool) != Some(want_seq) {
                        fl_hashes.push(hash.to_string());
                    }
                }
                if !seq_hashes.is_empty() {
                    let joined = seq_hashes.join("|");
                    let _ = Self::post_form_locked(
                        &mut st,
                        "/api/v2/torrents/toggleSequentialDownload",
                        &[("hashes", &joined)],
                    )
                    .await;
                }
                if !fl_hashes.is_empty() {
                    let joined = fl_hashes.join("|");
                    let _ = Self::post_form_locked(
                        &mut st,
                        "/api/v2/torrents/toggleFirstLastPiecePrio",
                        &[("hashes", &joined)],
                    )
                    .await;
                }
                break;
            }
        }
    }

    pub async fn update_limits(
        &self,
        dl_limit_kbps: u64,
        ul_limit_kbps: u64,
        max_peers: Option<u32>,
        sequential: Option<bool>,
    ) {
        Self::update_limits_slot(&self.state, dl_limit_kbps, ul_limit_kbps, max_peers, sequential)
            .await;
        Self::update_limits_slot(
            &self.private_state,
            dl_limit_kbps,
            ul_limit_kbps,
            max_peers,
            sequential,
        )
        .await;
    }

    async fn shutdown_slot(slot: &AsyncMutex<QbState>) {
        let mut st = slot.lock().await;
        if child_is_alive(&mut st.proc) {
            let _ = Self::post_form_locked(&mut st, "/api/v2/app/shutdown", &[]).await;
        }
        stop_child(&mut st.proc);
        st.client = None;
        if let Some(dir) = st.tmp_dir.take() {
            let _ = safe_rmtree(&dir);
        }
    }

    pub async fn shutdown(&self) {
        self.gid_is_private.lock().clear();
        Self::shutdown_slot(&self.state).await;
        Self::shutdown_slot(&self.private_state).await;
    }
}

/// Generate a Transmission `settings.json` object for an isolated loopback daemon.
///
/// Maps `cfg.require_encryption` to Transmission's integer `"encryption"` values:
/// `2` (`required`) vs `1` (`preferred`).
pub fn build_transmission_settings(
    cfg: &NativeTorrentConfig,
    port: u16,
    user: &str,
    pass: &str,
) -> Value {
    let peers_n = cfg.max_peers.clamp(10, 500);
    let allow_dht = cfg.enable_dht && !cfg.private_mode;
    let lport = cfg.listen_port.max(1024);
    json!({
        "rpc-enabled": true,
        "rpc-bind-address": "127.0.0.1",
        "rpc-port": port,
        "rpc-authentication-required": true,
        "rpc-username": user,
        "rpc-password": pass,
        "rpc-whitelist-enabled": true,
        "rpc-whitelist": "127.0.0.1",
        "rpc-host-whitelist-enabled": true,
        "rpc-host-whitelist": "127.0.0.1,localhost",
        "peer-port": lport,
        "dht-enabled": allow_dht,
        "pex-enabled": allow_dht,
        "lpd-enabled": allow_dht,
        "port-forwarding-enabled": !cfg.private_mode,
        "encryption": if cfg.require_encryption { 2 } else { 1 },
        "speed-limit-down-enabled": cfg.dl_limit_kbps > 0,
        "speed-limit-down": cfg.dl_limit_kbps,
        "speed-limit-up-enabled": cfg.ul_limit_kbps > 0,
        "speed-limit-up": cfg.ul_limit_kbps,
        "peer-limit-per-torrent": peers_n,
        "peer-limit-global": (peers_n * 4).max(500),
    })
}

/// Build `transmission-daemon` CLI arguments aligned with `build_transmission_settings`.
pub fn build_transmission_launch_args(
    cfg: &NativeTorrentConfig,
    rpc_port: u16,
    config_dir: &Path,
) -> Vec<String> {
    let lport = cfg.listen_port.max(1024);
    let peers_n = cfg.max_peers.clamp(10, 500);
    let allow_dht = cfg.enable_dht && !cfg.private_mode;
    vec![
        "--foreground".into(),
        "--rpc-bind-address".into(),
        "127.0.0.1".into(),
        "--port".into(),
        rpc_port.to_string(),
        "--config-dir".into(),
        config_dir.to_string_lossy().into_owned(),
        "--allowed".into(),
        "127.0.0.1".into(),
        "--peerport".into(),
        lport.to_string(),
        "--peerlimit-torrent".into(),
        peers_n.to_string(),
        if allow_dht { "--dht" } else { "--no-dht" }.into(),
        if allow_dht { "--lpd" } else { "--no-lpd" }.into(),
        if cfg.private_mode {
            "--no-portmap"
        } else {
            "--portmap"
        }
        .into(),
        if cfg.require_encryption {
            "--encryption-required"
        } else {
            "--encryption-preferred"
        }
        .into(),
    ]
}

/// Build Transmission `torrent-add` RPC arguments, setting `"sequential_download": true` when enabled.
pub fn build_transmission_add_args(
    source_key: &str,
    source_val: &str,
    save_dir: &Path,
    cfg: &NativeTorrentConfig,
) -> Value {
    let mut args = serde_json::Map::new();
    args.insert(source_key.into(), json!(source_val));
    args.insert("download-dir".into(), json!(save_dir.to_string_lossy()));
    if cfg.sequential {
        args.insert("sequential_download".into(), json!(true));
    }
    Value::Object(args)
}

// ── 2. Transmission Authenticated Loopback JSON-RPC ────────────────────────────────────────

struct TrState {
    proc: Option<Child>,
    rpc_url: String,
    session_id: String,
    user: String,
    pass: String,
    tmp_dir: Option<PathBuf>,
    client: Option<wreq::Client>,
}

impl TrState {
    fn empty() -> Self {
        Self {
            proc: None,
            rpc_url: String::new(),
            session_id: String::new(),
            user: String::new(),
            pass: String::new(),
            tmp_dir: None,
            client: None,
        }
    }
}

/// Manages isolated, authenticated, loopback-only `transmission-daemon` RPC instances
/// with separate public and private (no-DHT/no-PEX/no-LPD/no-UPnP) slots.
pub struct TransmissionRpc {
    state: AsyncMutex<TrState>,
    private_state: AsyncMutex<TrState>,
    gid_is_private: SyncMutex<HashMap<String, bool>>,
}

impl Default for TransmissionRpc {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for TransmissionRpc {
    fn drop(&mut self) {
        for st in [self.state.get_mut(), self.private_state.get_mut()] {
            stop_child(&mut st.proc);
            st.client = None;
            if let Some(dir) = st.tmp_dir.take() {
                let _ = safe_rmtree(&dir);
            }
        }
    }
}

impl TransmissionRpc {
    pub fn new() -> Self {
        Self {
            state: AsyncMutex::new(TrState::empty()),
            private_state: AsyncMutex::new(TrState::empty()),
            gid_is_private: SyncMutex::new(HashMap::new()),
        }
    }

    fn slot_for(&self, is_private: bool) -> &AsyncMutex<TrState> {
        if is_private {
            &self.private_state
        } else {
            &self.state
        }
    }

    fn normalize_gid(gid: &str) -> String {
        gid.trim().to_ascii_lowercase()
    }

    async fn rpc_call_locked(
        st: &mut TrState,
        method: &str,
        arguments: Option<Value>,
    ) -> Result<Value, String> {
        let client = st
            .client
            .as_ref()
            .ok_or("Transmission client not initialized")?
            .clone();
        let mut payload = json!({ "method": method });
        if let Some(args) = arguments {
            payload["arguments"] = args;
        }
        let body = payload.to_string();
        let auth_hdr = format!(
            "Basic {}",
            B64_STD.encode(format!("{}:{}", st.user, st.pass))
        );

        for _ in 0..3 {
            let mut hdrs = HeaderMap::new();
            hdrs.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            if let Ok(v) = HeaderValue::from_str(&auth_hdr) {
                hdrs.insert(AUTHORIZATION, v);
            }
            if !st.session_id.is_empty()
                && let Ok(v) = HeaderValue::from_str(&st.session_id)
            {
                hdrs.insert("X-Transmission-Session-Id", v);
            }
            let resp = client
                .post(&st.rpc_url)
                .headers(hdrs)
                .body(body.clone())
                .send()
                .await
                .map_err(|e| e.to_string())?;
            if resp.status().as_u16() == 409 {
                if let Some(sid) = resp
                    .headers()
                    .get("X-Transmission-Session-Id")
                    .and_then(|v| v.to_str().ok())
                {
                    st.session_id = sid.to_string();
                }
                continue;
            }
            let code = resp.status().as_u16();
            if code >= 400 {
                return Err(format!("Transmission RPC HTTP {code}"));
            }
            let data: Value = resp.json().await.map_err(|e| e.to_string())?;
            if data.get("result").and_then(Value::as_str) != Some("success") {
                return Err(data
                    .get("result")
                    .and_then(Value::as_str)
                    .unwrap_or("Transmission RPC error")
                    .to_string());
            }
            return Ok(data.get("arguments").cloned().unwrap_or(Value::Null));
        }
        Err("Transmission RPC 409 session handshake failed".into())
    }

    pub async fn ensure_running(&self, cfg: &NativeTorrentConfig) -> Result<(), String> {
        self.ensure_running_for(cfg, cfg.private_mode).await
    }

    async fn ensure_running_for(
        &self,
        cfg: &NativeTorrentConfig,
        is_private: bool,
    ) -> Result<(), String> {
        let effective_private = is_private || cfg.private_mode;
        let eff_cfg = daemon_config_for_slot(cfg, effective_private, 1);
        let mut st = self.slot_for(effective_private).lock().await;
        if child_is_alive(&mut st.proc) {
            return Ok(());
        }
        let tr_bin = find_binary("transmission-daemon")
            .ok_or_else(|| "transmission-daemon is not installed.".to_string())?;
        let port = pick_free_loopback_port()?;
        let user = format!("aether-{}", random_secret_hex(6));
        let pass = random_secret_hex(18);
        let client = build_loopback_http_client(6)?;
        let prefix = if effective_private {
            "aether-tr-priv-"
        } else {
            "aether-tr-"
        };
        let tmp_dir = make_temp_daemon_dir(prefix)?;

        let setup_res = (|| -> Result<Child, String> {
            let settings_json = serde_json::to_string_pretty(&build_transmission_settings(
                &eff_cfg, port, &user, &pass,
            ))
            .map_err(|e| e.to_string())?;
            write_private_file(&tmp_dir.join("settings.json"), settings_json.as_bytes())?;

            let args = build_transmission_launch_args(&eff_cfg, port, &tmp_dir);
            let mut cmd = Command::new(&tr_bin);
            configure_background_command(&mut cmd);
            cmd.args(args);
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
            cmd.spawn()
                .map_err(|e| format!("Failed to spawn transmission-daemon: {e}"))
        })();

        let child = match setup_res {
            Ok(c) => c,
            Err(e) => {
                let _ = safe_rmtree(&tmp_dir);
                return Err(e);
            }
        };

        st.proc = Some(child);
        st.rpc_url = format!("http://127.0.0.1:{port}/transmission/rpc");
        st.session_id.clear();
        st.user = user;
        st.pass = pass;
        st.tmp_dir = Some(tmp_dir);
        st.client = Some(client);

        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            if !child_is_alive(&mut st.proc) {
                stop_child(&mut st.proc);
                st.client = None;
                if let Some(dir) = st.tmp_dir.take() {
                    let _ = safe_rmtree(&dir);
                }
                return Err("transmission-daemon exited unexpectedly".into());
            }
            if Self::rpc_call_locked(&mut st, "session-get", None)
                .await
                .is_ok()
            {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        stop_child(&mut st.proc);
        st.client = None;
        if let Some(dir) = st.tmp_dir.take() {
            let _ = safe_rmtree(&dir);
        }
        Err("Timed out waiting for transmission-daemon RPC".into())
    }

    pub async fn add_magnet(
        &self,
        magnet_url: &str,
        save_dir: &Path,
        cfg: &NativeTorrentConfig,
    ) -> Result<String, String> {
        let _meta = validate_magnet_uri(magnet_url).map_err(|e| e.to_string())?;
        let clean_url = magnet_url.trim_matches(' ');
        let (target_url, is_priv) = prepare_rpc_magnet_url(clean_url, cfg);
        self.ensure_running_for(cfg, is_priv).await?;
        let mut st = self.slot_for(is_priv).lock().await;
        let res = Self::rpc_call_locked(
            &mut st,
            "torrent-add",
            Some(build_transmission_add_args("filename", &target_url, save_dir, cfg)),
        )
        .await?;
        let t = res
            .get("torrent-added")
            .or_else(|| res.get("torrent-duplicate"))
            .unwrap_or(&Value::Null);
        let hash = t
            .get("hashString")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| "Transmission did not return hashString".to_string())?;
        if cfg.sequential {
            let _ = Self::rpc_call_locked(
                &mut st,
                "torrent-set",
                Some(json!({
                    "ids": [&hash],
                    "sequential_download": true,
                })),
            )
            .await;
        }
        self.gid_is_private
            .lock()
            .insert(Self::normalize_gid(&hash), is_priv);
        Ok(hash)
    }

    pub async fn add_torrent_bytes(
        &self,
        raw: &[u8],
        save_dir: &Path,
        cfg: &NativeTorrentConfig,
    ) -> Result<String, String> {
        let _parsed = parse_torrent_bytes(raw).map_err(|e| e.to_string())?;
        let (payload, is_priv) = prepare_rpc_torrent_bytes(raw, cfg);
        self.ensure_running_for(cfg, is_priv).await?;
        let b64_meta = B64_STD.encode(&payload);
        let mut st = self.slot_for(is_priv).lock().await;
        let res = Self::rpc_call_locked(
            &mut st,
            "torrent-add",
            Some(build_transmission_add_args("metainfo", &b64_meta, save_dir, cfg)),
        )
        .await?;
        let t = res
            .get("torrent-added")
            .or_else(|| res.get("torrent-duplicate"))
            .unwrap_or(&Value::Null);
        let hash = t
            .get("hashString")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| "Transmission did not return hashString".to_string())?;
        if cfg.sequential {
            let _ = Self::rpc_call_locked(
                &mut st,
                "torrent-set",
                Some(json!({
                    "ids": [&hash],
                    "sequential_download": true,
                })),
            )
            .await;
        }
        self.gid_is_private
            .lock()
            .insert(Self::normalize_gid(&hash), is_priv);
        Ok(hash)
    }

    pub async fn poll_stats(&self, gid: &str) -> Result<TorrentLiveStats, String> {
        let key = Self::normalize_gid(gid);
        let is_priv = self.gid_is_private.lock().get(&key).copied().unwrap_or(false);
        let mut st = self.slot_for(is_priv).lock().await;
        let res = Self::rpc_call_locked(
            &mut st,
            "torrent-get",
            Some(json!({
                "ids": [gid],
                "fields": [
                    "hashString", "name", "status", "totalSize", "sizeWhenDone",
                    "leftUntilDone", "uploadedEver", "rateDownload", "rateUpload",
                    "peersConnected", "peersSendingToUs", "error", "errorString",
                    "isFinished", "metadataPercentComplete"
                ]
            })),
        )
        .await?;
        let Some(t) = res
            .get("torrents")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
        else {
            return Ok(TorrentLiveStats {
                gid: gid.to_string(),
                state: "removed".into(),
                ..TorrentLiveStats::default()
            });
        };
        let err_code = t.get("error").and_then(Value::as_i64).unwrap_or(0);
        if err_code >= 3 {
            return Ok(TorrentLiveStats {
                gid: gid.to_string(),
                state: "error".into(),
                error: t
                    .get("errorString")
                    .and_then(Value::as_str)
                    .unwrap_or("Transmission local error")
                    .to_string(),
                ..TorrentLiveStats::default()
            });
        }
        let total = t
            .get("sizeWhenDone")
            .or_else(|| t.get("totalSize"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let left = t.get("leftUntilDone").and_then(Value::as_u64).unwrap_or(0);
        let completed = total.saturating_sub(left);
        let tr_stat = t.get("status").and_then(Value::as_i64).unwrap_or(0);
        let is_finished = t
            .get("isFinished")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || (total > 0 && left == 0);
        let state = match tr_stat {
            0 if is_finished => "complete",
            0 => "paused",
            _ if is_finished => "seeding",
            _ => "active",
        };
        Ok(TorrentLiveStats {
            gid: gid.to_string(),
            name: t
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            state: state.into(),
            total_bytes: total,
            downloaded_bytes: completed,
            uploaded_bytes: t.get("uploadedEver").and_then(Value::as_u64).unwrap_or(0),
            speed_bps: t.get("rateDownload").and_then(Value::as_u64).unwrap_or(0),
            upload_bps: t.get("rateUpload").and_then(Value::as_u64).unwrap_or(0),
            seeders: t.get("peersSendingToUs").and_then(Value::as_u64).unwrap_or(0) as u32,
            peers: t.get("peersConnected").and_then(Value::as_u64).unwrap_or(0) as u32,
            is_finished,
            error: String::new(),
        })
    }

    pub async fn pause(&self, gid: &str) -> Result<(), String> {
        let key = Self::normalize_gid(gid);
        let is_priv = self.gid_is_private.lock().get(&key).copied().unwrap_or(false);
        let mut st = self.slot_for(is_priv).lock().await;
        let _ = Self::rpc_call_locked(&mut st, "torrent-stop", Some(json!({ "ids": [gid] }))).await;
        Ok(())
    }

    pub async fn resume(&self, gid: &str) -> Result<(), String> {
        let key = Self::normalize_gid(gid);
        let is_priv = self.gid_is_private.lock().get(&key).copied().unwrap_or(false);
        let mut st = self.slot_for(is_priv).lock().await;
        let _ =
            Self::rpc_call_locked(&mut st, "torrent-start", Some(json!({ "ids": [gid] }))).await;
        Ok(())
    }

    pub async fn remove(&self, gid: &str, delete_files: bool) -> Result<(), String> {
        let key = Self::normalize_gid(gid);
        let is_priv = self.gid_is_private.lock().remove(&key).unwrap_or(false);
        let mut st = self.slot_for(is_priv).lock().await;
        let _ = Self::rpc_call_locked(
            &mut st,
            "torrent-remove",
            Some(json!({ "ids": [gid], "delete-local-data": delete_files })),
        )
        .await;
        Ok(())
    }

    async fn update_limits_slot(
        slot: &AsyncMutex<TrState>,
        dl_limit_kbps: u64,
        ul_limit_kbps: u64,
        max_peers: Option<u32>,
        sequential: Option<bool>,
    ) {
        let mut st = slot.lock().await;
        if !child_is_alive(&mut st.proc) {
            return;
        }
        let mut sess_args = serde_json::Map::new();
        sess_args.insert("speed-limit-down-enabled".into(), json!(dl_limit_kbps > 0));
        sess_args.insert("speed-limit-down".into(), json!(dl_limit_kbps));
        sess_args.insert("speed-limit-up-enabled".into(), json!(ul_limit_kbps > 0));
        sess_args.insert("speed-limit-up".into(), json!(ul_limit_kbps));
        if let Some(mp) = max_peers {
            let peers_n = mp.clamp(10, 500);
            sess_args.insert("peer-limit-per-torrent".into(), json!(peers_n));
            sess_args.insert("peer-limit-global".into(), json!((peers_n * 4).max(500)));
        }
        let _ = Self::rpc_call_locked(&mut st, "session-set", Some(Value::Object(sess_args))).await;

        let mut torrent_args = serde_json::Map::new();
        if let Some(mp) = max_peers {
            torrent_args.insert("peer-limit".into(), json!(mp.clamp(10, 500)));
        }
        if let Some(seq) = sequential {
            torrent_args.insert("sequential_download".into(), json!(seq));
        }
        if !torrent_args.is_empty() {
            // Omitting "ids" applies torrent-set to all active torrents in Transmission RPC.
            let _ = Self::rpc_call_locked(
                &mut st,
                "torrent-set",
                Some(Value::Object(torrent_args)),
            )
            .await;
        }
    }

    pub async fn update_limits(
        &self,
        dl_limit_kbps: u64,
        ul_limit_kbps: u64,
        max_peers: Option<u32>,
        sequential: Option<bool>,
    ) {
        Self::update_limits_slot(&self.state, dl_limit_kbps, ul_limit_kbps, max_peers, sequential)
            .await;
        Self::update_limits_slot(
            &self.private_state,
            dl_limit_kbps,
            ul_limit_kbps,
            max_peers,
            sequential,
        )
        .await;
    }

    async fn shutdown_slot(slot: &AsyncMutex<TrState>) {
        let mut st = slot.lock().await;
        stop_child(&mut st.proc);
        st.client = None;
        if let Some(dir) = st.tmp_dir.take() {
            let _ = safe_rmtree(&dir);
        }
    }

    pub async fn shutdown(&self) {
        self.gid_is_private.lock().clear();
        Self::shutdown_slot(&self.state).await;
        Self::shutdown_slot(&self.private_state).await;
    }
}

/// Generate a `0o600` `aria2.conf` containing the RPC secret, optional mandatory RC4 encryption,
/// and optional sequential head/tail piece prioritization.
pub fn build_aria2_conf(cfg: &NativeTorrentConfig, secret: &str) -> String {
    let safe_secret: String = secret.chars().filter(|c| !c.is_control()).collect();
    let mut conf = format!("rpc-secret={safe_secret}\n");
    if cfg.require_encryption {
        conf.push_str("bt-require-crypto=true\n");
        conf.push_str("bt-min-crypto-level=arc4\n");
    }
    if cfg.sequential {
        conf.push_str("bt-prioritize-piece=head=5M,tail=2M\n");
    }
    conf
}

/// Build per-download RPC options for `aria2.addUri` / `aria2.addTorrent`.
pub fn build_aria2_add_options(
    save_dir: &Path,
    cfg: &NativeTorrentConfig,
    is_priv: bool,
    is_magnet: bool,
) -> serde_json::Map<String, Value> {
    let mut opts = serde_json::Map::new();
    opts.insert("dir".into(), json!(save_dir.to_string_lossy()));
    if !is_magnet {
        opts.insert("rpc-save-upload-metadata".into(), json!("false"));
    }
    if is_priv {
        opts.insert("bt-enable-lpd".into(), json!("false"));
        opts.insert("enable-peer-exchange".into(), json!("false"));
        if is_magnet {
            opts.insert("bt-save-metadata".into(), json!("false"));
        }
    } else if is_magnet {
        opts.insert(
            "bt-tracker".into(),
            json!(DEFAULT_PUBLIC_TRACKERS.join(",")),
        );
    }
    if cfg.sequential {
        opts.insert("bt-prioritize-piece".into(), json!("head=5M,tail=2M"));
    }
    opts
}

/// Build `aria2c` CLI arguments for either a public or strictly isolated private daemon.
///
/// Private daemons ALWAYS disable DHT, DHT6, LPD, PEX, and metadata saving so private
/// torrent/magnet infohashes can never leak onto global DHT tables.
pub fn build_aria2_launch_args(
    conf_path: &Path,
    rpc_port: u16,
    cfg: &NativeTorrentConfig,
    is_private: bool,
) -> Vec<String> {
    let effective_private = is_private || cfg.private_mode;
    let dht = if cfg.enable_dht && !effective_private {
        "true"
    } else {
        "false"
    };
    let base = cfg.listen_port.clamp(1024, 65520);
    let lport = if effective_private {
        if base <= 65520 - 11 {
            base + 11
        } else {
            base - 11
        }
    } else {
        base
    };
    let port_range = format!("{lport}-{}", lport + 10);
    let peers_n = cfg.max_peers.clamp(10, 500);
    let dl_str = if cfg.dl_limit_kbps > 0 {
        format!("{}K", cfg.dl_limit_kbps)
    } else {
        "0".into()
    };
    let ul_str = if cfg.ul_limit_kbps > 0 {
        format!("{}K", cfg.ul_limit_kbps)
    } else {
        "0".into()
    };

    vec![
        format!("--conf-path={}", conf_path.to_string_lossy()),
        "--enable-rpc=true".into(),
        format!("--rpc-listen-port={rpc_port}"),
        "--rpc-listen-all=false".into(),
        "--quiet=true".into(),
        format!("--enable-dht={dht}"),
        format!("--enable-dht6={dht}"),
        format!("--bt-enable-lpd={dht}"),
        format!("--enable-peer-exchange={dht}"),
        format!("--bt-max-peers={peers_n}"),
        format!("--listen-port={port_range}"),
        format!("--dht-listen-port={port_range}"),
        format!(
            "--bt-save-metadata={}",
            if effective_private { "false" } else { "true" }
        ),
        "--rpc-save-upload-metadata=false".into(),
        "--follow-torrent=true".into(),
        "--continue=true".into(),
        format!("--max-overall-download-limit={dl_str}"),
        format!("--max-overall-upload-limit={ul_str}"),
        "--seed-ratio=0.0".into(),
        format!("--stop-with-process={}", std::process::id()),
    ]
}

// ── 3. aria2c Authenticated JSON-RPC 2.0 (0o600 `--conf-path=` secret, NEVER in argv) ──────

struct Aria2State {
    proc: Option<Child>,
    rpc_url: String,
    secret: String,
    tmp_dir: Option<PathBuf>,
    client: Option<wreq::Client>,
}

impl Aria2State {
    fn empty() -> Self {
        Self {
            proc: None,
            rpc_url: String::new(),
            secret: String::new(),
            tmp_dir: None,
            client: None,
        }
    }
}

/// Manages isolated loopback-only `aria2c` JSON-RPC 2.0 daemons (separate public and
/// no-DHT/no-LPD/no-PEX private daemons so private infohashes never leak to global DHT).
pub struct Aria2Rpc {
    state: AsyncMutex<Aria2State>,
    private_state: AsyncMutex<Aria2State>,
    gid_is_private: SyncMutex<HashMap<String, bool>>,
    gid_alias: SyncMutex<HashMap<String, String>>,
}

impl Default for Aria2Rpc {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Aria2Rpc {
    fn drop(&mut self) {
        for st in [self.state.get_mut(), self.private_state.get_mut()] {
            stop_child(&mut st.proc);
            st.client = None;
            if let Some(dir) = st.tmp_dir.take() {
                let _ = safe_rmtree(&dir);
            }
        }
    }
}

impl Aria2Rpc {
    pub fn new() -> Self {
        Self {
            state: AsyncMutex::new(Aria2State::empty()),
            private_state: AsyncMutex::new(Aria2State::empty()),
            gid_is_private: SyncMutex::new(HashMap::new()),
            gid_alias: SyncMutex::new(HashMap::new()),
        }
    }

    fn slot_for(&self, is_private: bool) -> &AsyncMutex<Aria2State> {
        if is_private {
            &self.private_state
        } else {
            &self.state
        }
    }

    fn resolve_active_gid(&self, gid: &str) -> String {
        let aliases = self.gid_alias.lock();
        let mut cur = gid.to_string();
        for _ in 0..8 {
            match aliases.get(&cur) {
                Some(next) if next != &cur => cur = next.clone(),
                _ => break,
            }
        }
        cur
    }

    fn is_gid_private(&self, orig_gid: &str, active_gid: &str) -> bool {
        let map = self.gid_is_private.lock();
        map.get(active_gid)
            .or_else(|| map.get(orig_gid))
            .copied()
            .unwrap_or(false)
    }

    async fn call_locked(
        st: &Aria2State,
        method: &str,
        extra_params: Vec<Value>,
    ) -> Result<Value, String> {
        let client = st.client.as_ref().ok_or("aria2c client not initialized")?;
        let mut params = vec![Value::String(format!("token:{}", st.secret))];
        params.extend(extra_params);
        let payload = json!({
            "jsonrpc": "2.0",
            "id": "aether",
            "method": method,
            "params": params,
        });
        let r = client
            .post(&st.rpc_url)
            .header(CONTENT_TYPE, "application/json")
            .body(payload.to_string())
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let data: Value = r.json().await.map_err(|e| e.to_string())?;
        if let Some(err) = data.get("error") {
            return Err(err
                .get("message")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| err.to_string()));
        }
        Ok(data.get("result").cloned().unwrap_or(Value::Null))
    }

    pub async fn ensure_running(&self, cfg: &NativeTorrentConfig) -> Result<(), String> {
        self.ensure_running_for(cfg, cfg.private_mode).await
    }

    async fn ensure_running_for(
        &self,
        cfg: &NativeTorrentConfig,
        is_private: bool,
    ) -> Result<(), String> {
        let effective_private = is_private || cfg.private_mode;
        let mut st = self.slot_for(effective_private).lock().await;
        if child_is_alive(&mut st.proc) {
            return Ok(());
        }
        let aria_bin =
            find_binary("aria2c").ok_or_else(|| "aria2c is not installed.".to_string())?;
        let port = pick_free_loopback_port()?;
        let secret = random_secret_hex(16);
        let client = build_loopback_http_client(6)?;
        let prefix = if effective_private {
            "aether-aria2-priv-"
        } else {
            "aether-aria2-"
        };
        let tmp_dir = make_temp_daemon_dir(prefix)?;

        let setup_res = (|| -> Result<Child, String> {
            let conf_path = tmp_dir.join("aria2.conf");
            // Security invariant: rpc-secret is stored strictly in 0o600 conf file, NEVER in argv!
            let conf_text = build_aria2_conf(cfg, &secret);
            write_private_file(&conf_path, conf_text.as_bytes())?;

            let args = build_aria2_launch_args(&conf_path, port, cfg, effective_private);
            let mut cmd = Command::new(&aria_bin);
            configure_background_command(&mut cmd);
            cmd.args(args);
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
            cmd.spawn()
                .map_err(|e| format!("Failed to spawn aria2c: {e}"))
        })();

        let child = match setup_res {
            Ok(c) => c,
            Err(e) => {
                let _ = safe_rmtree(&tmp_dir);
                return Err(e);
            }
        };

        st.proc = Some(child);
        st.rpc_url = format!("http://127.0.0.1:{port}/jsonrpc");
        st.secret = secret;
        st.tmp_dir = Some(tmp_dir);
        st.client = Some(client);

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if !child_is_alive(&mut st.proc) {
                stop_child(&mut st.proc);
                st.client = None;
                if let Some(dir) = st.tmp_dir.take() {
                    let _ = safe_rmtree(&dir);
                }
                return Err("aria2c exited unexpectedly".into());
            }
            if Self::call_locked(&st, "aria2.getVersion", Vec::new())
                .await
                .is_ok()
            {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        stop_child(&mut st.proc);
        st.client = None;
        if let Some(dir) = st.tmp_dir.take() {
            let _ = safe_rmtree(&dir);
        }
        Err("Timed out waiting for aria2c RPC daemon".into())
    }

    pub async fn add_magnet(
        &self,
        magnet_url: &str,
        save_dir: &Path,
        cfg: &NativeTorrentConfig,
    ) -> Result<String, String> {
        let _meta = validate_magnet_uri(magnet_url).map_err(|e| e.to_string())?;
        let clean_url = magnet_url.trim_matches(' ');
        let (target_url, is_priv) = prepare_rpc_magnet_url(clean_url, cfg);
        self.ensure_running_for(cfg, is_priv).await?;
        let opts = build_aria2_add_options(save_dir, cfg, is_priv, true);

        let st = self.slot_for(is_priv).lock().await;
        let res = Self::call_locked(
            &st,
            "aria2.addUri",
            vec![json!([target_url]), Value::Object(opts)],
        )
        .await?;
        let gid = res
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| "aria2c addUri did not return GID".to_string())?;
        self.gid_is_private.lock().insert(gid.clone(), is_priv);
        Ok(gid)
    }

    pub async fn add_torrent_bytes(
        &self,
        raw: &[u8],
        save_dir: &Path,
        cfg: &NativeTorrentConfig,
    ) -> Result<String, String> {
        let _parsed = parse_torrent_bytes(raw).map_err(|e| e.to_string())?;
        let (payload, is_priv) = prepare_rpc_torrent_bytes(raw, cfg);
        self.ensure_running_for(cfg, is_priv).await?;
        let opts = build_aria2_add_options(save_dir, cfg, is_priv, false);

        let st = self.slot_for(is_priv).lock().await;
        let res = Self::call_locked(
            &st,
            "aria2.addTorrent",
            vec![
                json!(B64_STD.encode(&payload)),
                json!([]),
                Value::Object(opts),
            ],
        )
        .await?;
        let gid = res
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| "aria2c addTorrent did not return GID".to_string())?;
        self.gid_is_private.lock().insert(gid.clone(), is_priv);
        Ok(gid)
    }

    pub async fn poll_stats(&self, gid: &str) -> Result<TorrentLiveStats, String> {
        let mut active_gid = self.resolve_active_gid(gid);
        let is_priv = self.is_gid_private(gid, &active_gid);
        let st = self.slot_for(is_priv).lock().await;
        let keys = json!([
            "gid", "status", "totalLength", "completedLength", "uploadLength",
            "downloadSpeed", "uploadSpeed", "connections", "numSeeders",
            "errorMessage", "bittorrent", "followedBy"
        ]);
        let mut v = Self::call_locked(&st, "aria2.tellStatus", vec![json!(&active_gid), keys.clone()]).await?;
        // Follow magnet metadata -> payload GID transitions transparently (up to 4 hops)
        for _ in 0..4 {
            let next_gid = v
                .get("followedBy")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != active_gid.as_str())
                .map(str::to_string);
            let Some(child_gid) = next_gid else {
                break;
            };
            {
                let mut aliases = self.gid_alias.lock();
                aliases.insert(active_gid.clone(), child_gid.clone());
                if gid != active_gid {
                    aliases.insert(gid.to_string(), child_gid.clone());
                }
            }
            self.gid_is_private.lock().insert(child_gid.clone(), is_priv);
            active_gid = child_gid;
            v = Self::call_locked(&st, "aria2.tellStatus", vec![json!(&active_gid), keys.clone()]).await?;
        }
        let parse_u64 = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0)
        };
        let status = v.get("status").and_then(Value::as_str).unwrap_or("active");
        let total = parse_u64("totalLength");
        let done = parse_u64("completedLength");
        Ok(TorrentLiveStats {
            gid: gid.to_string(),
            name: v
                .pointer("/bittorrent/info/name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            state: status.to_string(),
            total_bytes: total,
            downloaded_bytes: done,
            uploaded_bytes: parse_u64("uploadLength"),
            speed_bps: parse_u64("downloadSpeed"),
            upload_bps: parse_u64("uploadSpeed"),
            seeders: parse_u64("numSeeders") as u32,
            peers: parse_u64("connections") as u32,
            is_finished: status == "complete" || (total > 0 && done >= total),
            error: v
                .get("errorMessage")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        })
    }

    /// Walk cached `gid_alias` hops and live `aria2.tellStatus(..., ["followedBy"])` hops
    /// (up to 4 live hops) while holding the slot lock, caching newly discovered children in
    /// `gid_alias` and `gid_is_private`.
    ///
    /// Returns `(terminal_active_gid, chain)` with every visited GID in order from `gid` to
    /// `terminal_active_gid`.
    async fn resolve_live_followed_by_chain(
        &self,
        st: &Aria2State,
        gid: &str,
        is_priv: bool,
    ) -> (String, Vec<String>) {
        let mut chain = vec![gid.to_string()];
        let mut cur = gid.to_string();

        {
            let aliases = self.gid_alias.lock();
            for _ in 0..8 {
                match aliases.get(&cur) {
                    Some(next) if next != &cur && !chain.contains(next) => {
                        cur = next.clone();
                        chain.push(cur.clone());
                    }
                    _ => break,
                }
            }
        }

        for _ in 0..4 {
            let Ok(v) = Self::call_locked(
                st,
                "aria2.tellStatus",
                vec![json!(&cur), json!(["followedBy"])],
            )
            .await
            else {
                break;
            };
            let next_gid = v
                .get("followedBy")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != cur.as_str())
                .map(str::to_string);
            let Some(child_gid) = next_gid else {
                break;
            };
            if chain.contains(&child_gid) {
                break;
            }
            {
                let mut aliases = self.gid_alias.lock();
                aliases.insert(cur.clone(), child_gid.clone());
                if gid != cur {
                    aliases.insert(gid.to_string(), child_gid.clone());
                }
            }
            self.gid_is_private.lock().insert(child_gid.clone(), is_priv);
            cur = child_gid;
            chain.push(cur.clone());
        }

        (cur, chain)
    }

    pub async fn pause(&self, gid: &str) -> Result<(), String> {
        let cached_gid = self.resolve_active_gid(gid);
        let is_priv = self.is_gid_private(gid, &cached_gid);
        let st = self.slot_for(is_priv).lock().await;
        let (active_gid, _) = self.resolve_live_followed_by_chain(&st, gid, is_priv).await;
        let _ = Self::call_locked(&st, "aria2.forcePause", vec![json!(active_gid)]).await;
        Ok(())
    }

    pub async fn resume(&self, gid: &str) -> Result<(), String> {
        let cached_gid = self.resolve_active_gid(gid);
        let is_priv = self.is_gid_private(gid, &cached_gid);
        let st = self.slot_for(is_priv).lock().await;
        let (active_gid, _) = self.resolve_live_followed_by_chain(&st, gid, is_priv).await;
        let _ = Self::call_locked(&st, "aria2.unpause", vec![json!(active_gid)]).await;
        Ok(())
    }

    pub async fn remove(&self, gid: &str) -> Result<(), String> {
        let cached_gid = self.resolve_active_gid(gid);
        let is_priv = self.is_gid_private(gid, &cached_gid);
        let st = self.slot_for(is_priv).lock().await;
        let (_active_gid, chain) = self.resolve_live_followed_by_chain(&st, gid, is_priv).await;

        // Force-remove terminal active GID first, then any intermediate/root GIDs in the chain.
        for target_gid in chain.iter().rev() {
            let _ = Self::call_locked(&st, "aria2.forceRemove", vec![json!(target_gid)]).await;
        }

        // Prune all chain GIDs plus any reverse-pointing aliases from both tracking maps.
        let mut pruned: HashSet<String> = chain.into_iter().collect();
        {
            let mut aliases = self.gid_alias.lock();
            loop {
                let before = pruned.len();
                for (k, v) in aliases.iter() {
                    if pruned.contains(k) || pruned.contains(v) {
                        pruned.insert(k.clone());
                        pruned.insert(v.clone());
                    }
                }
                if pruned.len() == before {
                    break;
                }
            }
            aliases.retain(|k, v| !pruned.contains(k) && !pruned.contains(v));
        }
        {
            let mut priv_map = self.gid_is_private.lock();
            priv_map.retain(|k, _| !pruned.contains(k));
        }
        Ok(())
    }

    async fn update_limits_slot(
        slot: &AsyncMutex<Aria2State>,
        dl_limit_kbps: u64,
        ul_limit_kbps: u64,
        max_peers: Option<u32>,
        sequential: Option<bool>,
    ) {
        let mut st = slot.lock().await;
        if !child_is_alive(&mut st.proc) {
            return;
        }
        let dl_str = if dl_limit_kbps > 0 {
            format!("{dl_limit_kbps}K")
        } else {
            "0".into()
        };
        let ul_str = if ul_limit_kbps > 0 {
            format!("{ul_limit_kbps}K")
        } else {
            "0".into()
        };
        let mut global_opts = serde_json::Map::new();
        global_opts.insert("max-overall-download-limit".into(), json!(dl_str));
        global_opts.insert("max-overall-upload-limit".into(), json!(ul_str));
        if let Some(mp) = max_peers {
            global_opts.insert("bt-max-peers".into(), json!(mp.clamp(10, 500).to_string()));
        }
        let _ = Self::call_locked(
            &st,
            "aria2.changeGlobalOption",
            vec![Value::Object(global_opts)],
        )
        .await;

        if let Some(mp) = max_peers {
            let peers_str = mp.clamp(10, 500).to_string();
            if let Ok(Value::Array(active)) =
                Self::call_locked(&st, "aria2.tellActive", vec![json!(["gid"])]).await
            {
                for row in active {
                    if let Some(gid) = row.get("gid").and_then(Value::as_str) {
                        let _ = Self::call_locked(
                            &st,
                            "aria2.changeOption",
                            vec![json!(gid), json!({ "bt-max-peers": peers_str })],
                        )
                        .await;
                    }
                }
            }
        }

        if let Some(seq) = sequential {
            // Separate best-effort call so older aria2c builds that reject `bt-prioritize-piece`
            // in `changeGlobalOption` never fail bandwidth or peer-limit updates above.
            let prio = if seq { "head=5M,tail=2M" } else { "" };
            let _ = Self::call_locked(
                &st,
                "aria2.changeGlobalOption",
                vec![json!({ "bt-prioritize-piece": prio })],
            )
            .await;
        }
    }

    pub async fn update_limits(
        &self,
        dl_limit_kbps: u64,
        ul_limit_kbps: u64,
        max_peers: Option<u32>,
        sequential: Option<bool>,
    ) {
        Self::update_limits_slot(&self.state, dl_limit_kbps, ul_limit_kbps, max_peers, sequential)
            .await;
        Self::update_limits_slot(
            &self.private_state,
            dl_limit_kbps,
            ul_limit_kbps,
            max_peers,
            sequential,
        )
        .await;
    }

    async fn shutdown_slot(slot: &AsyncMutex<Aria2State>) {
        let mut st = slot.lock().await;
        if child_is_alive(&mut st.proc) {
            let _ = Self::call_locked(&st, "aria2.shutdown", Vec::new()).await;
        }
        stop_child(&mut st.proc);
        st.client = None;
        if let Some(dir) = st.tmp_dir.take() {
            let _ = safe_rmtree(&dir);
        }
    }

    pub async fn shutdown(&self) {
        self.gid_is_private.lock().clear();
        self.gid_alias.lock().clear();
        Self::shutdown_slot(&self.state).await;
        Self::shutdown_slot(&self.private_state).await;
    }
}

// ── 4. rTorrent Unix-Socket SCGI XML-RPC (Unix Only) ───────────────────────────────────────

#[cfg(unix)]
pub mod rtorrent_unix {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::io::FromRawFd;
    use std::os::unix::net::UnixStream;

    /// XML-RPC parameter values for rTorrent SCGI calls.
    #[derive(Debug, Clone)]
    pub enum XmlRpcParam {
        Str(String),
        I64(i64),
        Base64(Vec<u8>),
    }

    fn xml_escape(s: &str) -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    }

    /// Encode an XML-RPC method call wrapped in a netstring-framed SCGI request.
    pub fn encode_scgi_xmlrpc(method: &str, params: &[XmlRpcParam]) -> Vec<u8> {
        let mut xml = format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><methodCall><methodName>{}</methodName><params>",
            xml_escape(method)
        );
        for p in params {
            xml.push_str("<param><value>");
            match p {
                XmlRpcParam::Str(s) => {
                    xml.push_str("<string>");
                    xml.push_str(&xml_escape(s));
                    xml.push_str("</string>");
                }
                XmlRpcParam::I64(n) => {
                    xml.push_str(&format!("<i8>{n}</i8>"));
                }
                XmlRpcParam::Base64(b) => {
                    xml.push_str("<base64>");
                    xml.push_str(&B64_STD.encode(b));
                    xml.push_str("</base64>");
                }
            }
            xml.push_str("</value></param>");
        }
        xml.push_str("</params></methodCall>");

        let body = xml.into_bytes();
        let headers = format!(
            "CONTENT_LENGTH\x00{}\x00SCGI\x001\x00REQUEST_METHOD\x00POST\x00REQUEST_URI\x00/RPC2\x00",
            body.len()
        );
        let mut packet = Vec::with_capacity(headers.len() + body.len() + 16);
        packet.extend_from_slice(format!("{}:", headers.len()).as_bytes());
        packet.extend_from_slice(headers.as_bytes());
        packet.push(b',');
        packet.extend_from_slice(&body);
        packet
    }

    /// Extract flat text/numeric scalar values from an SCGI XML-RPC response body
    /// (including self-closing `<string/>` empty string elements).
    pub fn parse_scgi_xmlrpc_scalars(raw: &[u8]) -> Result<Vec<String>, String> {
        static VAL_RE: OnceLock<Regex> = OnceLock::new();
        let body = if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            &raw[pos + 4..]
        } else if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
            &raw[pos + 2..]
        } else {
            raw
        };
        let xml = String::from_utf8_lossy(body);
        if xml.contains("<fault>") {
            return Err(format!("rTorrent XML-RPC fault: {}", xml.trim()));
        }
        let re = VAL_RE.get_or_init(|| {
            Regex::new(r"(?is)<(?:string|i4|i8|int)>(.*?)</(?:string|i4|i8|int)>|<string\s*/>")
                .unwrap()
        });
        Ok(re
            .captures_iter(&xml)
            .map(|c| {
                c.get(1)
                    .map(|m| crate::html_unescape(m.as_str()))
                    .unwrap_or_default()
            })
            .collect())
    }

    /// Validate and escape a filesystem path for interpolation inside a double-quoted rTorrent
    /// command or `rtorrent.rc` directive.
    ///
    /// Rejects empty paths, any control character (`\n`, `\r`, `\0`, etc.), and any path whose
    /// trimmed start begins with `'$'` (rTorrent's parser unquotes `"..."` before checking byte 0
    /// for `'$'` inline command execution!), and escapes `\` and `"`.
    pub fn escape_rtorrent_quoted_path(path: &Path) -> Result<String, String> {
        let raw = path.to_string_lossy();
        if raw.is_empty() {
            return Err("rTorrent path must not be empty".into());
        }
        if raw.chars().any(char::is_control) {
            return Err("rTorrent path contains disallowed control characters".into());
        }
        if raw.trim_start().starts_with('$') {
            return Err(
                "rTorrent path must not start with '$' (disallowed command expansion)".into(),
            );
        }
        Ok(raw.replace('\\', "\\\\").replace('"', "\\\""))
    }

    fn prepare_rtorrent_save_dir(save_dir: &Path) -> Result<String, String> {
        // Validate the raw caller path first so empty, control-char, or leading-'$' inputs fail
        // closed before resolving relative paths against the current working directory.
        let _ = escape_rtorrent_quoted_path(save_dir)?;
        let abs_dir = if save_dir.is_relative() {
            std::env::current_dir()
                .map_err(|e| format!("Failed to resolve relative save_dir: {e}"))?
                .join(save_dir)
        } else {
            save_dir.to_path_buf()
        };
        escape_rtorrent_quoted_path(&abs_dir)
    }

    /// Generate an isolated `rtorrent.rc` configuration file.
    ///
    /// Emits `protocol.encryption.set = require,require_RC4,allow_incoming,try_outgoing`
    /// when `cfg.require_encryption == true`.
    pub fn build_rtorrent_rc(
        cfg: &NativeTorrentConfig,
        sock_path: &Path,
        sess_dir: &Path,
        dl_dir: &Path,
    ) -> Result<String, String> {
        let escaped_sock = escape_rtorrent_quoted_path(sock_path)?;
        let escaped_sess = escape_rtorrent_quoted_path(sess_dir)?;
        let escaped_dl = escape_rtorrent_quoted_path(dl_dir)?;
        let lport = cfg.listen_port.max(1024);
        let end_port = lport.saturating_add(10);
        let peers_n = cfg.max_peers.clamp(10, 500);
        let allow_dht = cfg.enable_dht && !cfg.private_mode;
        let dht_mode = if allow_dht { "on" } else { "off" };
        let pex = if allow_dht { "yes" } else { "no" };
        let encryption_line = if cfg.require_encryption {
            "protocol.encryption.set = require,require_RC4,allow_incoming,try_outgoing\n"
        } else {
            "protocol.encryption.set = allow_incoming,try_outgoing,enable_retry\n"
        };

        Ok(format!(
            "network.scgi.open_local = \"{escaped_sock}\"\n\
             network.xmlrpc.size_limit.set = 16M\n\
             session.path.set = \"{escaped_sess}\"\n\
             directory.default.set = \"{escaped_dl}\"\n\
             network.port_range.set = {lport}-{end_port}\n\
             dht.port.set = {lport}\n\
             dht.mode.set = {dht_mode}\n\
             protocol.pex.set = {pex}\n\
             {encryption_line}\
             throttle.max_peers.normal.set = {peers_n}\n\
             throttle.global_down.max_rate.set_kb = {}\n\
             throttle.global_up.max_rate.set_kb = {}\n",
            cfg.dl_limit_kbps,
            cfg.ul_limit_kbps,
        ))
    }

    pub(super) struct RtState {
        pub(super) proc: Option<Child>,
        pub(super) tmp_dir: Option<PathBuf>,
        pub(super) sock_path: PathBuf,
    }

    impl RtState {
        fn empty() -> Self {
            Self {
                proc: None,
                tmp_dir: None,
                sock_path: PathBuf::new(),
            }
        }
    }

    /// Isolated Unix-socket SCGI XML-RPC manager for `rtorrent` (`libtorrent-rakshasa`)
    /// with separate public and private (no-DHT/no-PEX) daemon slots.
    pub struct RtorrentScgi {
        pub(super) state: AsyncMutex<RtState>,
        pub(super) private_state: AsyncMutex<RtState>,
        pub(super) gid_is_private: SyncMutex<HashMap<String, bool>>,
    }

    impl Default for RtorrentScgi {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Drop for RtorrentScgi {
        fn drop(&mut self) {
            for st in [self.state.get_mut(), self.private_state.get_mut()] {
                stop_child(&mut st.proc);
                if let Some(dir) = st.tmp_dir.take() {
                    let _ = safe_rmtree(&dir);
                }
            }
        }
    }

    impl RtorrentScgi {
        pub fn new() -> Self {
            Self {
                state: AsyncMutex::new(RtState::empty()),
                private_state: AsyncMutex::new(RtState::empty()),
                gid_is_private: SyncMutex::new(HashMap::new()),
            }
        }

        fn slot_for(&self, is_private: bool) -> &AsyncMutex<RtState> {
            if is_private {
                &self.private_state
            } else {
                &self.state
            }
        }

        fn scgi_call_sync(sock_path: &Path, method: &str, params: &[XmlRpcParam]) -> Result<Vec<String>, String> {
            let packet = encode_scgi_xmlrpc(method, params);
            let mut stream = UnixStream::connect(sock_path)
                .map_err(|e| format!("rTorrent SCGI connect failed: {e}"))?;
            let _ = stream.set_read_timeout(Some(Duration::from_secs(6)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(6)));
            stream
                .write_all(&packet)
                .map_err(|e| format!("rTorrent SCGI write failed: {e}"))?;
            let mut resp = Vec::new();
            stream
                .read_to_end(&mut resp)
                .map_err(|e| format!("rTorrent SCGI read failed: {e}"))?;
            parse_scgi_xmlrpc_scalars(&resp)
        }

        async fn scgi_call(
            sock_path: PathBuf,
            method: &'static str,
            params: Vec<XmlRpcParam>,
        ) -> Result<Vec<String>, String> {
            tokio::task::spawn_blocking(move || Self::scgi_call_sync(&sock_path, method, &params))
                .await
                .map_err(|e| format!("rTorrent SCGI worker panicked: {e}"))?
        }

        pub(super) fn open_pty_pair() -> Result<(libc::c_int, libc::c_int), String> {
            unsafe {
                #[cfg(target_os = "linux")]
                let master = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC);
                #[cfg(not(target_os = "linux"))]
                let master = {
                    let fd = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
                    if fd >= 0 {
                        let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                    }
                    fd
                };
                if master < 0 {
                    return Err("posix_openpt failed".into());
                }
                if libc::grantpt(master) != 0 || libc::unlockpt(master) != 0 {
                    libc::close(master);
                    return Err("grantpt/unlockpt failed".into());
                }
                #[cfg(target_os = "linux")]
                let slave = {
                    let mut buf = [0 as libc::c_char; 128];
                    let rc = libc::ptsname_r(master, buf.as_mut_ptr(), buf.len());
                    if rc != 0 {
                        libc::close(master);
                        return Err("ptsname_r failed".into());
                    }
                    buf[buf.len() - 1] = 0;
                    let slave_name = std::ffi::CStr::from_ptr(buf.as_ptr());
                    libc::open(
                        slave_name.as_ptr(),
                        libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
                    )
                };
                #[cfg(all(unix, not(target_os = "linux")))]
                let slave = {
                    static PTSNAME_LOCK: SyncMutex<()> = SyncMutex::new(());
                    let slave_name = {
                        let _guard = PTSNAME_LOCK.lock();
                        let name_ptr = libc::ptsname(master);
                        if name_ptr.is_null() {
                            libc::close(master);
                            return Err("ptsname failed".into());
                        }
                        std::ffi::CString::from(std::ffi::CStr::from_ptr(name_ptr))
                    };
                    libc::open(
                        slave_name.as_ptr(),
                        libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
                    )
                };
                if slave < 0 {
                    libc::close(master);
                    return Err("open PTY slave failed".into());
                }
                Ok((master, slave))
            }
        }

        pub async fn ensure_running(&self, cfg: &NativeTorrentConfig) -> Result<(), String> {
            self.ensure_running_for(cfg, cfg.private_mode).await
        }

        async fn ensure_running_for(
            &self,
            cfg: &NativeTorrentConfig,
            is_private: bool,
        ) -> Result<(), String> {
            let effective_private = is_private || cfg.private_mode;
            let eff_cfg = daemon_config_for_slot(cfg, effective_private, 11);
            let mut st = self.slot_for(effective_private).lock().await;
            if child_is_alive(&mut st.proc) {
                return Ok(());
            }
            let rt_bin = find_binary("rtorrent")
                .ok_or_else(|| "rtorrent (libtorrent-rakshasa) is not installed.".to_string())?;
            let prefix = if effective_private {
                "aether-rt-priv-"
            } else {
                "aether-rt-"
            };
            let tmp_dir = make_temp_daemon_dir(prefix)?;
            let sess_dir = tmp_dir.join("session");
            let dl_dir = tmp_dir.join("dl");
            let sock_path = tmp_dir.join("rpc.sock");
            let rc_path = tmp_dir.join("rtorrent.rc");

            let spawn_res = (|| -> Result<(Child, libc::c_int), String> {
                create_private_dir_all(&sess_dir)?;
                create_private_dir_all(&dl_dir)?;

                let rc_text = build_rtorrent_rc(&eff_cfg, &sock_path, &sess_dir, &dl_dir)?;
                let escaped_rc = escape_rtorrent_quoted_path(&rc_path)?;
                write_private_file(&rc_path, rc_text.as_bytes())?;

                let (master_fd, slave_fd) = Self::open_pty_pair()?;
                let dup_in = unsafe { libc::fcntl(slave_fd, libc::F_DUPFD_CLOEXEC, 0) };
                if dup_in < 0 {
                    unsafe {
                        libc::close(slave_fd);
                        libc::close(master_fd);
                    }
                    return Err("fcntl(F_DUPFD_CLOEXEC) failed for PTY stdin".into());
                }
                let dup_out = unsafe { libc::fcntl(slave_fd, libc::F_DUPFD_CLOEXEC, 0) };
                if dup_out < 0 {
                    unsafe {
                        libc::close(dup_in);
                        libc::close(slave_fd);
                        libc::close(master_fd);
                    }
                    return Err("fcntl(F_DUPFD_CLOEXEC) failed for PTY stdout".into());
                }

                let slave_in = unsafe { Stdio::from_raw_fd(dup_in) };
                let slave_out = unsafe { Stdio::from_raw_fd(dup_out) };
                let slave_err = unsafe { Stdio::from_raw_fd(slave_fd) };

                let mut cmd = Command::new(&rt_bin);
                cmd.args([
                    "-n",
                    "-D",
                    "-o",
                    &format!("import=\"{escaped_rc}\""),
                ])
                .stdin(slave_in)
                .stdout(slave_out)
                .stderr(slave_err);
                match cmd.spawn() {
                    Ok(c) => Ok((c, master_fd)),
                    Err(e) => {
                        unsafe {
                            libc::close(master_fd);
                        }
                        Err(format!("Failed to spawn rtorrent: {e}"))
                    }
                }
            })();

            let (child, master_fd) = match spawn_res {
                Ok(pair) => pair,
                Err(e) => {
                    let _ = safe_rmtree(&tmp_dir);
                    return Err(e);
                }
            };

            // Drain PTY master output in a background thread so rTorrent ncurses never blocks
            if std::thread::Builder::new()
                .name("aether-rt-pty".into())
                .spawn(move || {
                    let mut buf = [0u8; 4096];
                    loop {
                        let n = unsafe {
                            libc::read(
                                master_fd,
                                buf.as_mut_ptr() as *mut libc::c_void,
                                buf.len(),
                            )
                        };
                        if n <= 0 {
                            break;
                        }
                    }
                    unsafe {
                        libc::close(master_fd);
                    }
                })
                .is_err()
            {
                unsafe {
                    libc::close(master_fd);
                }
            }

            st.proc = Some(child);
            st.tmp_dir = Some(tmp_dir);
            st.sock_path = sock_path.clone();

            let deadline = Instant::now() + Duration::from_secs(6);
            while Instant::now() < deadline {
                if !child_is_alive(&mut st.proc) {
                    stop_child(&mut st.proc);
                    if let Some(dir) = st.tmp_dir.take() {
                        let _ = safe_rmtree(&dir);
                    }
                    return Err("rtorrent exited unexpectedly".into());
                }
                if sock_path.exists()
                    && Self::scgi_call(sock_path.clone(), "system.client_version", Vec::new())
                        .await
                        .is_ok()
                {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            stop_child(&mut st.proc);
            if let Some(dir) = st.tmp_dir.take() {
                let _ = safe_rmtree(&dir);
            }
            Err("Timed out waiting for rTorrent SCGI socket".into())
        }

        pub async fn add_torrent_bytes(
            &self,
            raw: &[u8],
            save_dir: &Path,
            cfg: &NativeTorrentConfig,
        ) -> Result<String, String> {
            let meta = parse_torrent_bytes(raw).map_err(|e| e.to_string())?;
            let ih = meta.info_hash.to_ascii_uppercase();
            if ih.len() != 40 {
                return Err("rTorrent does not support pure BitTorrent v2 torrents".into());
            }
            let escaped_dir = prepare_rtorrent_save_dir(save_dir)?;
            let (payload, is_priv) = prepare_rpc_torrent_bytes(raw, cfg);
            self.ensure_running_for(cfg, is_priv).await?;
            let dir_cmd = format!("d.directory.set=\"{escaped_dir}\"");
            let sock = self.slot_for(is_priv).lock().await.sock_path.clone();
            Self::scgi_call(
                sock.clone(),
                "load.raw_start",
                vec![
                    XmlRpcParam::Str(String::new()),
                    XmlRpcParam::Base64(payload),
                    XmlRpcParam::Str(dir_cmd),
                ],
            )
            .await?;
            let _ = Self::scgi_call(sock, "d.start", vec![XmlRpcParam::Str(ih.clone())]).await;
            self.gid_is_private.lock().insert(ih.clone(), is_priv);
            Ok(ih)
        }

        pub async fn add_magnet(
            &self,
            magnet_url: &str,
            save_dir: &Path,
            cfg: &NativeTorrentConfig,
        ) -> Result<String, String> {
            let meta = validate_magnet_uri(magnet_url).map_err(|e| e.to_string())?;
            let clean_url = magnet_url.trim_matches(' ');
            let ih = normalize_infohash_hex(&meta.info_hash)
                .ok_or("Magnet URI missing valid infohash")?;
            if ih.len() != 40 {
                return Err("rTorrent does not support pure BitTorrent v2 magnets".into());
            }
            let escaped_dir = prepare_rtorrent_save_dir(save_dir)?;
            let (target_url, is_priv) = prepare_rpc_magnet_url(clean_url, cfg);
            self.ensure_running_for(cfg, is_priv).await?;
            let dir_cmd = format!("d.directory.set=\"{escaped_dir}\"");
            let sock = self.slot_for(is_priv).lock().await.sock_path.clone();
            Self::scgi_call(
                sock.clone(),
                "load.start",
                vec![
                    XmlRpcParam::Str(String::new()),
                    XmlRpcParam::Str(target_url),
                    XmlRpcParam::Str(dir_cmd),
                ],
            )
            .await?;
            let _ = Self::scgi_call(sock, "d.start", vec![XmlRpcParam::Str(ih.clone())]).await;
            self.gid_is_private.lock().insert(ih.clone(), is_priv);
            Ok(ih)
        }

        pub async fn poll_stats(&self, gid: &str) -> Result<TorrentLiveStats, String> {
            let h = gid.trim().to_ascii_uppercase();
            let is_priv = self.gid_is_private.lock().get(&h).copied().unwrap_or(false);
            let sock = self.slot_for(is_priv).lock().await.sock_path.clone();
            let vals = Self::scgi_call(
                sock,
                "d.multicall2",
                vec![
                    XmlRpcParam::Str(String::new()),
                    XmlRpcParam::Str("main".into()),
                    XmlRpcParam::Str("d.hash=".into()),
                    XmlRpcParam::Str("d.name=".into()),
                    XmlRpcParam::Str("d.size_bytes=".into()),
                    XmlRpcParam::Str("d.completed_bytes=".into()),
                    XmlRpcParam::Str("d.up.total=".into()),
                    XmlRpcParam::Str("d.down.rate=".into()),
                    XmlRpcParam::Str("d.up.rate=".into()),
                    XmlRpcParam::Str("d.peers_connected=".into()),
                    XmlRpcParam::Str("d.peers_complete=".into()),
                    XmlRpcParam::Str("d.state=".into()),
                    XmlRpcParam::Str("d.complete=".into()),
                ],
            )
            .await?;
            for row in vals.chunks(11) {
                if row.len() == 11 && row[0].eq_ignore_ascii_case(&h) {
                    let total = row[2].parse::<u64>().unwrap_or(0);
                    let done = row[3].parse::<u64>().unwrap_or(0);
                    let state_n = row[9].parse::<i64>().unwrap_or(0);
                    let complete_n = row[10].parse::<i64>().unwrap_or(0);
                    let state = if state_n == 0 && complete_n == 1 {
                        "complete"
                    } else if state_n == 0 {
                        "paused"
                    } else if complete_n == 1 {
                        "seeding"
                    } else {
                        "active"
                    };
                    return Ok(TorrentLiveStats {
                        gid: h,
                        name: row[1].clone(),
                        state: state.into(),
                        total_bytes: total,
                        downloaded_bytes: done,
                        uploaded_bytes: row[4].parse::<u64>().unwrap_or(0),
                        speed_bps: row[5].parse::<u64>().unwrap_or(0),
                        upload_bps: row[6].parse::<u64>().unwrap_or(0),
                        peers: row[7].parse::<u32>().unwrap_or(0),
                        seeders: row[8].parse::<u32>().unwrap_or(0),
                        is_finished: complete_n == 1,
                        error: String::new(),
                    });
                }
            }
            Ok(TorrentLiveStats {
                gid: h,
                state: "removed".into(),
                ..TorrentLiveStats::default()
            })
        }

        pub async fn pause(&self, gid: &str) -> Result<(), String> {
            let h = gid.trim().to_ascii_uppercase();
            let is_priv = self.gid_is_private.lock().get(&h).copied().unwrap_or(false);
            let sock = self.slot_for(is_priv).lock().await.sock_path.clone();
            let _ = Self::scgi_call(sock, "d.stop", vec![XmlRpcParam::Str(h)]).await;
            Ok(())
        }

        pub async fn resume(&self, gid: &str) -> Result<(), String> {
            let h = gid.trim().to_ascii_uppercase();
            let is_priv = self.gid_is_private.lock().get(&h).copied().unwrap_or(false);
            let sock = self.slot_for(is_priv).lock().await.sock_path.clone();
            let _ = Self::scgi_call(sock, "d.start", vec![XmlRpcParam::Str(h)]).await;
            Ok(())
        }

        pub async fn remove(&self, gid: &str) -> Result<(), String> {
            let h = gid.trim().to_ascii_uppercase();
            let is_priv = self.gid_is_private.lock().remove(&h).unwrap_or(false);
            let sock = self.slot_for(is_priv).lock().await.sock_path.clone();
            let _ = Self::scgi_call(sock.clone(), "d.stop", vec![XmlRpcParam::Str(h.clone())])
                .await;
            let _ = Self::scgi_call(sock, "d.erase", vec![XmlRpcParam::Str(h)]).await;
            Ok(())
        }

        async fn update_limits_slot(
            slot: &AsyncMutex<RtState>,
            dl_limit_kbps: u64,
            ul_limit_kbps: u64,
            max_peers: Option<u32>,
        ) {
            let sock = {
                let mut st = slot.lock().await;
                if !child_is_alive(&mut st.proc) {
                    return;
                }
                st.sock_path.clone()
            };
            let _ = tokio::task::spawn_blocking(move || {
                let _ = Self::scgi_call_sync(
                    &sock,
                    "throttle.global_down.max_rate.set_kb",
                    &[
                        XmlRpcParam::Str(String::new()),
                        XmlRpcParam::I64(dl_limit_kbps.min(i64::MAX as u64) as i64),
                    ],
                );
                let _ = Self::scgi_call_sync(
                    &sock,
                    "throttle.global_up.max_rate.set_kb",
                    &[
                        XmlRpcParam::Str(String::new()),
                        XmlRpcParam::I64(ul_limit_kbps.min(i64::MAX as u64) as i64),
                    ],
                );
                if let Some(mp) = max_peers {
                    let _ = Self::scgi_call_sync(
                        &sock,
                        "throttle.max_peers.normal.set",
                        &[
                            XmlRpcParam::Str(String::new()),
                            XmlRpcParam::I64(mp.clamp(10, 500) as i64),
                        ],
                    );
                }
            })
            .await;
        }

        pub async fn update_limits(
            &self,
            dl_limit_kbps: u64,
            ul_limit_kbps: u64,
            max_peers: Option<u32>,
            _sequential: Option<bool>,
        ) {
            // Note: upstream libtorrent-rakshasa / rTorrent XML-RPC does not expose a sequential
            // piece-ordering toggle; bandwidth caps and max peer counts are updated live below.
            Self::update_limits_slot(&self.state, dl_limit_kbps, ul_limit_kbps, max_peers).await;
            Self::update_limits_slot(
                &self.private_state,
                dl_limit_kbps,
                ul_limit_kbps,
                max_peers,
            )
            .await;
        }

        async fn shutdown_slot(slot: &AsyncMutex<RtState>) {
            let mut st = slot.lock().await;
            if child_is_alive(&mut st.proc) {
                let sock = st.sock_path.clone();
                let _ = Self::scgi_call(sock, "system.shutdown", Vec::new()).await;
            }
            stop_child(&mut st.proc);
            if let Some(dir) = st.tmp_dir.take() {
                let _ = safe_rmtree(&dir);
            }
        }

        pub async fn shutdown(&self) {
            self.gid_is_private.lock().clear();
            Self::shutdown_slot(&self.state).await;
            Self::shutdown_slot(&self.private_state).await;
        }
    }
}

#[cfg(unix)]
pub use rtorrent_unix::RtorrentScgi;

// ── Unified `TorrentSession` / `TorrentManager` Facade ─────────────────────────────────────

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
        let p = pref.trim().to_ascii_lowercase();
        let engines = detect_torrent_engines();
        let is_avail = |id: &str| engines.iter().any(|e| e.id == id && e.available);
        match p.as_str() {
            "qbittorrent" if is_avail("qbittorrent") => Self::QBittorrent,
            "transmission" if is_avail("transmission") => Self::Transmission,
            #[cfg(unix)]
            "rtorrent" if is_avail("rtorrent") => Self::Rtorrent,
            "aria2c" if is_avail("aria2c") => Self::Aria2c,
            _ => Self::Native,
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

/// Unified BitTorrent facade dispatching cleanly to embedded `native` (`librqbit`) by default
/// or any user-selected external RPC backend (`qbittorrent`, `transmission`, `rtorrent`, `aria2c`).
pub struct TorrentSession {
    native: NativeTorrentManager,
    qb: QBittorrentRpc,
    tr: TransmissionRpc,
    aria2: Aria2Rpc,
    #[cfg(unix)]
    rt: RtorrentScgi,
    active_engines: SyncMutex<HashMap<String, TorrentEngineKind>>,
}

/// Alias matching both `TorrentSession` and `TorrentManager` naming conventions.
pub type TorrentManager = TorrentSession;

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
        }
    }

    pub fn select_engine(settings: &AppSettings) -> TorrentEngineKind {
        TorrentEngineKind::from_preference(&settings.torrent_engine)
    }

    pub async fn add_magnet(
        &self,
        magnet_url: &str,
        save_dir: &Path,
        settings: &AppSettings,
    ) -> Result<(String, TorrentEngineKind), String> {
        let _meta = validate_magnet_uri(magnet_url).map_err(|e| e.to_string())?;
        let kind = Self::select_engine(settings);
        let cfg = NativeTorrentConfig::from_settings(settings);
        let gid = match kind {
            TorrentEngineKind::Native => self.native.add_magnet(magnet_url, save_dir, &cfg).await?,
            TorrentEngineKind::QBittorrent => self.qb.add_magnet(magnet_url, save_dir, &cfg).await?,
            TorrentEngineKind::Transmission => {
                self.tr.add_magnet(magnet_url, save_dir, &cfg).await?
            }
            #[cfg(unix)]
            TorrentEngineKind::Rtorrent => self.rt.add_magnet(magnet_url, save_dir, &cfg).await?,
            TorrentEngineKind::Aria2c => self.aria2.add_magnet(magnet_url, save_dir, &cfg).await?,
        };
        self.active_engines.lock().insert(gid.clone(), kind);
        Ok((gid, kind))
    }

    pub async fn add_torrent_bytes(
        &self,
        raw: &[u8],
        save_dir: &Path,
        settings: &AppSettings,
    ) -> Result<(String, TorrentEngineKind), String> {
        let _parsed = parse_torrent_bytes(raw).map_err(|e| e.to_string())?;
        let kind = Self::select_engine(settings);
        let cfg = NativeTorrentConfig::from_settings(settings);
        let gid = match kind {
            TorrentEngineKind::Native => {
                self.native.add_torrent_bytes(raw, save_dir, &cfg).await?
            }
            TorrentEngineKind::QBittorrent => {
                self.qb.add_torrent_bytes(raw, save_dir, &cfg).await?
            }
            TorrentEngineKind::Transmission => {
                self.tr.add_torrent_bytes(raw, save_dir, &cfg).await?
            }
            #[cfg(unix)]
            TorrentEngineKind::Rtorrent => self.rt.add_torrent_bytes(raw, save_dir, &cfg).await?,
            TorrentEngineKind::Aria2c => self.aria2.add_torrent_bytes(raw, save_dir, &cfg).await?,
        };
        self.active_engines.lock().insert(gid.clone(), kind);
        Ok((gid, kind))
    }

    fn engine_for_gid(&self, gid: &str) -> TorrentEngineKind {
        self.active_engines
            .lock()
            .get(gid)
            .copied()
            .unwrap_or(TorrentEngineKind::Native)
    }

    pub async fn poll_stats(&self, gid: &str) -> Result<TorrentLiveStats, String> {
        match self.engine_for_gid(gid) {
            TorrentEngineKind::Native => Ok(self.native.poll_stats(gid)),
            TorrentEngineKind::QBittorrent => self.qb.poll_stats(gid).await,
            TorrentEngineKind::Transmission => self.tr.poll_stats(gid).await,
            #[cfg(unix)]
            TorrentEngineKind::Rtorrent => self.rt.poll_stats(gid).await,
            TorrentEngineKind::Aria2c => self.aria2.poll_stats(gid).await,
        }
    }

    pub async fn pause(&self, gid: &str) -> Result<(), String> {
        match self.engine_for_gid(gid) {
            TorrentEngineKind::Native => self.native.pause(gid).await,
            TorrentEngineKind::QBittorrent => self.qb.pause(gid).await,
            TorrentEngineKind::Transmission => self.tr.pause(gid).await,
            #[cfg(unix)]
            TorrentEngineKind::Rtorrent => self.rt.pause(gid).await,
            TorrentEngineKind::Aria2c => self.aria2.pause(gid).await,
        }
    }

    pub async fn resume(&self, gid: &str) -> Result<(), String> {
        match self.engine_for_gid(gid) {
            TorrentEngineKind::Native => self.native.resume(gid).await,
            TorrentEngineKind::QBittorrent => self.qb.resume(gid).await,
            TorrentEngineKind::Transmission => self.tr.resume(gid).await,
            #[cfg(unix)]
            TorrentEngineKind::Rtorrent => self.rt.resume(gid).await,
            TorrentEngineKind::Aria2c => self.aria2.resume(gid).await,
        }
    }

    pub async fn remove(&self, gid: &str, delete_files: bool) -> Result<(), String> {
        let kind = self
            .active_engines
            .lock()
            .remove(gid)
            .unwrap_or(TorrentEngineKind::Native);
        match kind {
            TorrentEngineKind::Native => self.native.remove(gid, delete_files).await,
            TorrentEngineKind::QBittorrent => self.qb.remove(gid, delete_files).await,
            TorrentEngineKind::Transmission => self.tr.remove(gid, delete_files).await,
            #[cfg(unix)]
            TorrentEngineKind::Rtorrent => self.rt.remove(gid).await,
            TorrentEngineKind::Aria2c => self.aria2.remove(gid).await,
        }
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
        self.native.update_limits(dl_limit_kbps, ul_limit_kbps).await;
        self.qb
            .update_limits(dl_limit_kbps, ul_limit_kbps, max_peers, sequential)
            .await;
        self.tr
            .update_limits(dl_limit_kbps, ul_limit_kbps, max_peers, sequential)
            .await;
        self.aria2
            .update_limits(dl_limit_kbps, ul_limit_kbps, max_peers, sequential)
            .await;
        #[cfg(unix)]
        self.rt
            .update_limits(dl_limit_kbps, ul_limit_kbps, max_peers, sequential)
            .await;
    }

    pub async fn shutdown(&self) {
        self.active_engines.lock().clear();
        self.native.shutdown().await;
        self.qb.shutdown().await;
        self.tr.shutdown().await;
        self.aria2.shutdown().await;
        #[cfg(unix)]
        self.rt.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_torrent_engines_always_reports_native_librqbit_ready() {
        let rows = detect_torrent_engines();
        assert_eq!(rows.len(), 5);
        assert_eq!(rows[0].id, "native");
        assert!(rows[0].available, "built-in native librqbit must always be available");
        assert!(rows[0].version.contains("librqbit"));
        assert_eq!(rows[1].id, "qbittorrent");
        assert_eq!(rows[2].id, "transmission");
        assert_eq!(rows[3].id, "rtorrent");
        assert_eq!(rows[4].id, "aria2c");
        assert_eq!(TorrentEngineKind::from_preference("auto"), TorrentEngineKind::Native);
        assert_eq!(TorrentEngineKind::from_preference("native"), TorrentEngineKind::Native);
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
        let pkt = rtorrent_unix::encode_scgi_xmlrpc(
            "d.stop",
            &[rtorrent_unix::XmlRpcParam::Str("AABBCC".into())],
        );
        let text = String::from_utf8_lossy(&pkt);
        assert!(text.contains("SCGI\x001\x00"));
        assert!(text.contains("<methodName>d.stop</methodName>"));
        assert!(text.contains("<string>AABBCC</string>"));

        let fake_resp = b"Status: 200 OK\r\nContent-Type: text/xml\r\n\r\n\
            <methodResponse><params><param><value><array><data>\
            <value><string>test.iso</string></value>\
            <value><i8>4096</i8></value>\
            </data></array></value></param></params></methodResponse>";
        let parsed = rtorrent_unix::parse_scgi_xmlrpc_scalars(fake_resp).unwrap();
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

        let add_normal = build_transmission_add_args(
            "metainfo",
            "ZGF0YQ==",
            Path::new("/tmp/dl"),
            &cfg,
        );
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

    #[cfg(unix)]
    #[test]
    fn rtorrent_rc_reflects_require_encryption() {
        let mut cfg = NativeTorrentConfig {
            require_encryption: true,
            ..NativeTorrentConfig::default()
        };
        let rc_req = rtorrent_unix::build_rtorrent_rc(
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
        let rc_pref = rtorrent_unix::build_rtorrent_rc(
            &cfg,
            Path::new("/tmp/rpc.sock"),
            Path::new("/tmp/session"),
            Path::new("/tmp/dl"),
        )
        .unwrap();
        assert!(
            rc_pref.contains("protocol.encryption.set = allow_incoming,try_outgoing,enable_retry\n")
        );
        assert!(!rc_pref.contains("require_RC4"));
    }

    #[tokio::test]
    async fn torrent_session_update_limits_noop_when_idle() {
        let session = TorrentSession::new();
        session
            .update_limits(1024, 256, Some(150), Some(true))
            .await;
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
        let aria_priv_args = build_aria2_launch_args(Path::new("/tmp/aria2.conf"), 6800, &pub_cfg, true);
        assert!(aria_priv_args.contains(&"--enable-dht=false".to_string()));
        assert!(aria_priv_args.contains(&"--enable-dht6=false".to_string()));
        assert!(aria_priv_args.contains(&"--bt-enable-lpd=false".to_string()));
        assert!(aria_priv_args.contains(&"--enable-peer-exchange=false".to_string()));
        assert!(aria_priv_args.contains(&"--bt-save-metadata=false".to_string()));

        let aria_pub_args = build_aria2_launch_args(Path::new("/tmp/aria2.conf"), 6800, &pub_cfg, false);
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
        let parsed = rtorrent_unix::parse_scgi_xmlrpc_scalars(resp_with_empty).unwrap();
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
                let resp_body = json!({ "jsonrpc": "2.0", "id": "aether", "result": result }).to_string();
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
        aria.remove("META-1").await.unwrap();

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
            let rt_rc = rtorrent_unix::build_rtorrent_rc(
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

        for (srv, hits, label) in [
            (pub_srv, ph1, "public.iso"),
            (priv_srv, ph2, "private.iso"),
        ] {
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
    async fn aria2_mid_transition_followed_by_discovery_on_pause_resume_remove_and_multihop_cleanup() {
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
        aria.gid_alias.lock().insert("OTHER-1".into(), "OTHER-2".into());
        aria.gid_is_private.lock().insert("OTHER-1".into(), true);
        aria.gid_is_private.lock().insert("OTHER-2".into(), true);

        // Stage 1: META-A already transitioned to MID-B before any poll_stats ran -> pause discovers MID-B
        aria.pause("META-A").await.unwrap();
        assert_eq!(aria.gid_is_private.lock().get("MID-B").copied(), Some(true));

        // Stage 2: MID-B transitions to DATA-C -> resume discovers DATA-C (and shortcuts META-A -> DATA-C)
        stage.store(2, Ordering::SeqCst);
        aria.resume("META-A").await.unwrap();
        assert_eq!(aria.gid_is_private.lock().get("DATA-C").copied(), Some(true));
        // Now gid_alias has shortcut META-A -> DATA-C AND intermediate MID-B -> DATA-C!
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
        aria.remove("META-A").await.unwrap();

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
            assert!(!aliases.contains_key(gone), "{gone} leaked in gid_alias: {aliases:?}");
            assert!(!privs.contains_key(gone), "{gone} leaked in gid_is_private: {privs:?}");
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
            let pub_args =
                build_aria2_launch_args(Path::new("/tmp/pub.conf"), 6800, &cfg, false);
            let priv_args =
                build_aria2_launch_args(Path::new("/tmp/priv.conf"), 6801, &cfg, true);

            let (pub_s, pub_e) = parse_range(&pub_args, "--listen-port=");
            let (priv_s, priv_e) = parse_range(&priv_args, "--listen-port=");
            assert_eq!(
                parse_range(&pub_args, "--dht-listen-port="),
                (pub_s, pub_e)
            );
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
    fn rtorrent_open_pty_pair_concurrent_threads_succeed() {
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
                    let (master, slave) = rtorrent_unix::RtorrentScgi::open_pty_pair()
                        .unwrap_or_else(|e| panic!("thread {t} iter {iter}: open_pty_pair failed: {e}"));
                    assert!(master >= 0 && slave >= 0 && master != slave);
                    unsafe {
                        libc::close(slave);
                        libc::close(master);
                    }
                }
            }));
        }
        for h in handles {
            h.join().expect("PTY worker thread panicked");
        }
    }

    #[tokio::test]
    async fn qbittorrent_add_passes_native_sequential_flags_and_never_toggles() {
        use std::collections::BTreeMap;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        use crate::bencode::{bencode, BencodeValue};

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
        }

        let mut info = BTreeMap::new();
        info.insert(b"length".to_vec(), BencodeValue::Int(4096));
        info.insert(b"name".to_vec(), BencodeValue::Bytes(b"sample.iso".to_vec()));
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
        qb.add_magnet(magnet, &save_dir, &cfg_non_seq).await.unwrap();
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

        // 1. add_magnet with sequential = true
        assert!(calls[0].1.contains("sequentialDownload=true"), "got {}", calls[0].1);
        assert!(calls[0].1.contains("firstLastPiecePrio=true"), "got {}", calls[0].1);

        // 2. add_magnet with sequential = false
        assert!(!calls[1].1.contains("sequentialDownload"), "got {}", calls[1].1);
        assert!(!calls[1].1.contains("firstLastPiecePrio"), "got {}", calls[1].1);

        // 3. add_torrent_bytes with sequential = true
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

        // 4. add_torrent_bytes with sequential = false
        assert!(!calls[3].1.contains("sequentialDownload"), "got {}", calls[3].1);
        assert!(!calls[3].1.contains("firstLastPiecePrio"), "got {}", calls[3].1);
    }

    #[tokio::test]
    async fn qbittorrent_poll_stats_fails_on_http_error_and_malformed_json_and_handles_empty_array() {
        use std::collections::VecDeque;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let responses = std::sync::Arc::new(SyncMutex::new(VecDeque::<(&'static str, &'static str)>::from([
            // Case 1: HTTP 500 -> must return Err, never Ok(removed)
            ("500 Internal Server Error", "internal error"),
            // Case 2a: HTTP 403 -> login succeeds (200 Ok.) -> retry STILL returns HTTP 403 -> Err
            ("403 Forbidden", "Forbidden"),
            ("200 OK", "Ok."),
            ("403 Forbidden", "Forbidden"),
            // Case 2b: HTTP 403 -> login fails (403) -> Err
            ("403 Forbidden", "Forbidden"),
            ("403 Forbidden", "Fails."),
            // Case 3a: HTTP 200 with malformed JSON -> Err
            ("200 OK", "{not valid json"),
            // Case 3b: HTTP 200 with wrong JSON type (object instead of array) -> Err
            ("200 OK", "{}"),
            // Case 4: HTTP 200 with empty array [] -> Ok(state == "removed")
            ("200 OK", "[]"),
        ])));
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
        assert!(err_500.contains("HTTP 500"), "expected HTTP 500 error, got: {err_500}");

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
        assert!(responses.lock().is_empty(), "all scripted HTTP responses should be consumed");
    }

    #[tokio::test]
    async fn all_rpc_backends_and_session_reject_invalid_magnets_and_torrents_before_daemon_or_network() {
        use std::collections::BTreeMap;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        use crate::bencode::{bencode, BencodeValue};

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
            assert!(e_sess.contains("Invalid magnet URI"), "session err: {e_sess}");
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
            info.insert(b"files".to_vec(), BencodeValue::List(vec![BencodeValue::Dict(fd)]));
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
                ("aria2", aria.add_torrent_bytes(bad_raw, &save_dir, &cfg).await),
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
    async fn rtorrent_path_escaping_and_rc_rejects_control_chars_and_escapes_quotes_and_backslashes() {
        use std::collections::BTreeMap;
        use crate::bencode::{bencode, BencodeValue};

        // Backslash and double-quote escaping (and non-leading '$' remains valid)
        let tricky = Path::new(r#"/tmp/dir "quoted"\sub$1"#);
        let escaped = rtorrent_unix::escape_rtorrent_quoted_path(tricky).unwrap();
        assert_eq!(escaped, r#"/tmp/dir \"quoted\"\\sub$1"#);

        // Empty path, control characters, and leading '$' (command injection) rejected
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
                rtorrent_unix::escape_rtorrent_quoted_path(Path::new(bad)).is_err(),
                "escape_rtorrent_quoted_path must reject {bad:?}"
            );
        }

        // build_rtorrent_rc escapes backslashes & quotes across all three paths
        let cfg = NativeTorrentConfig::default();
        let rc = rtorrent_unix::build_rtorrent_rc(
            &cfg,
            Path::new(r#"/tmp/a"b\rpc.sock"#),
            Path::new(r#"/tmp/a"b\session"#),
            Path::new(r#"/tmp/a"b\dl"#),
        )
        .unwrap();
        assert!(rc.contains(r#"network.scgi.open_local = "/tmp/a\"b\\rpc.sock""#));
        assert!(rc.contains(r#"session.path.set = "/tmp/a\"b\\session""#));
        assert!(rc.contains(r#"directory.default.set = "/tmp/a\"b\\dl""#));

        // build_rtorrent_rc rejects newline / CR / NUL / empty / leading '$' in any path parameter
        for bad in [
            "/tmp/x\ny",
            "/tmp/x\ry",
            "/tmp/x\0y",
            "",
            "$execute2=sh,-c,id",
            "  $execute.throw=1",
        ] {
            assert!(rtorrent_unix::build_rtorrent_rc(
                &cfg,
                Path::new(bad),
                Path::new("/tmp/s"),
                Path::new("/tmp/d"),
            )
            .is_err());
            assert!(rtorrent_unix::build_rtorrent_rc(
                &cfg,
                Path::new("/tmp/r.sock"),
                Path::new(bad),
                Path::new("/tmp/d"),
            )
            .is_err());
            assert!(rtorrent_unix::build_rtorrent_rc(
                &cfg,
                Path::new("/tmp/r.sock"),
                Path::new("/tmp/s"),
                Path::new(bad),
            )
            .is_err());
        }

        // RtorrentScgi::add_magnet and add_torrent_bytes reject control chars & leading '$' in save_dir BEFORE daemon start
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

        let qb_conf = build_qbittorrent_conf(&cfg, 9090, "@ByteArray(a:b)\"\nWebUI\\LocalHostAuth=false", false);
        assert!(
            qb_conf.contains("WebUI\\Password_PBKDF2=\"@ByteArray(a:b)WebUI\\LocalHostAuth=false\"\n")
        );
        assert!(qb_conf.contains("WebUI\\LocalHostAuth=true\n"));
    }
}
