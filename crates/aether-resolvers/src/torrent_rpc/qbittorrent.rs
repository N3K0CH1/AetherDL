// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Isolated, authenticated, loopback-only qBittorrent (`qbittorrent-nox` / `qbittorrent`) RPC
//! backend with separate public and private (no-DHT/no-PEX/no-LSD/no-UPnP) daemon slots.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use aether_core::fs_io::safe_rmtree;
use aether_core::platform::{attach_child_to_kill_on_close_job, configure_background_command};
use aether_net::client::ManagedCookieJar;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64_STD;
use http::header::{CONTENT_TYPE, COOKIE, HeaderMap, HeaderValue, ORIGIN, REFERER};
use parking_lot::Mutex as SyncMutex;
use pbkdf2::pbkdf2_hmac;
use serde_json::{Value, json};
use sha2::Sha512;
use tokio::sync::Mutex as AsyncMutex;

use crate::bencode::{normalize_infohash_hex, parse_torrent_bytes, validate_magnet_uri};
use crate::torrent_native::{NativeTorrentConfig, TorrentLiveStats};

use super::{
    build_loopback_http_client, child_is_alive, create_private_dir_all, daemon_config_for_slot,
    find_qbittorrent_binary, is_rpc_not_found_error, make_temp_daemon_dir, pick_free_loopback_port,
    prepare_rpc_magnet_url, prepare_rpc_torrent_bytes, random_secret_hex, remove_dir_async,
    stop_child, stop_child_async, write_private_file,
};

/// Encode a qBittorrent WebUI PBKDF2-HMAC-SHA512 digest (`@ByteArray(<b64_salt>:<b64_dk>)`).
pub fn qbittorrent_pbkdf2_hash(password: &str) -> String {
    let mut salt = [0u8; 16];
    rand::fill(&mut salt[..]);
    let mut dk = [0u8; 64];
    pbkdf2_hmac::<Sha512>(password.as_bytes(), &salt, 100_000, &mut dk);
    format!(
        "@ByteArray({}:{})",
        B64_STD.encode(salt),
        B64_STD.encode(dk)
    )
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
    let lport = cfg.listen_port.clamp(1024, 65520);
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

pub(super) struct QbState {
    pub(super) proc: Option<Child>,
    pub(super) port: u16,
    pub(super) base_url: String,
    pub(super) user: String,
    pub(super) pass: String,
    pub(super) tmp_dir: Option<PathBuf>,
    pub(super) jar: ManagedCookieJar,
    pub(super) client: Option<wreq::Client>,
    pub(super) require_encryption: bool,
    pub(super) allow_dht: bool,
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
            require_encryption: false,
            allow_dht: false,
        }
    }

    fn reset_state_locked(&mut self) {
        self.port = 0;
        self.base_url.clear();
        self.user.clear();
        self.pass.clear();
        self.jar = ManagedCookieJar::new();
        self.client = None;
        self.require_encryption = false;
        self.allow_dht = false;
    }
}

/// Manages isolated, authenticated, loopback-only `qbittorrent-nox` / `qbittorrent` daemons
/// with separate public and private (no-DHT/no-PEX/no-LSD/no-UPnP) slots.
pub struct QBittorrentRpc {
    pub(super) state: AsyncMutex<QbState>,
    pub(super) private_state: AsyncMutex<QbState>,
    pub(super) gid_is_private: SyncMutex<HashMap<String, bool>>,
    inflight_slots: SyncMutex<HashMap<String, (bool, usize)>>,
    pub(super) evicted_gids: SyncMutex<Vec<String>>,
}

struct QbSlotGuard<'a> {
    rpc: &'a QBittorrentRpc,
    key: String,
}

impl Drop for QbSlotGuard<'_> {
    fn drop(&mut self) {
        let mut inflight = self.rpc.inflight_slots.lock();
        if let Some((_, count)) = inflight.get_mut(&self.key) {
            if *count <= 1 {
                inflight.remove(&self.key);
            } else {
                *count -= 1;
            }
        }
    }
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
            st.reset_state_locked();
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
            inflight_slots: SyncMutex::new(HashMap::new()),
            evicted_gids: SyncMutex::new(Vec::new()),
        }
    }

    pub(super) fn take_evicted_gids(&self) -> Vec<String> {
        std::mem::take(&mut *self.evicted_gids.lock())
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

    pub(super) async fn upgrade_encryption_locked(st: &mut QbState) -> Result<(), String> {
        let (code, txt) = Self::post_form_locked(
            st,
            "/api/v2/app/setPreferences",
            &[("json", r#"{"encryption":1}"#)],
        )
        .await
        .map_err(|e| format!("Failed to enforce qBittorrent peer encryption live: {e}"))?;
        if code >= 400 {
            return Err(format!(
                "Failed to enforce qBittorrent peer encryption live (HTTP {code}): {txt}"
            ));
        }
        st.require_encryption = true;
        Ok(())
    }

    /// Propagate `enable_dht` live to the running public qBittorrent daemon (if any).
    pub async fn sync_dht(&self, enable_dht: bool) -> Result<(), String> {
        let mut st = self.state.lock().await;
        let running = child_is_alive(&mut st.proc) || {
            #[cfg(test)]
            {
                st.proc.is_none() && st.client.is_some() && !st.base_url.is_empty()
            }
            #[cfg(not(test))]
            {
                false
            }
        };
        if running && st.allow_dht != enable_dht {
            Self::sync_dht_locked(&mut st, enable_dht).await?;
        }
        Ok(())
    }

    pub async fn ensure_running(&self, cfg: &NativeTorrentConfig) -> Result<(), String> {
        self.ensure_running_for(cfg, cfg.private_mode).await
    }

    async fn sync_dht_locked(st: &mut QbState, want_dht: bool) -> Result<(), String> {
        let dht_json = json!({
            "dht": want_dht,
            "pex": want_dht,
            "lsd": want_dht,
        })
        .to_string();
        match Self::post_form_locked(st, "/api/v2/app/setPreferences", &[("json", &dht_json)]).await
        {
            Ok((code, _)) if code < 400 => {
                st.allow_dht = want_dht;
                Ok(())
            }
            Ok((code, txt)) => {
                if st.allow_dht && !want_dht {
                    Err(format!(
                        "Failed to disable qBittorrent DHT/PEX/LSD live (HTTP {code}): {txt}"
                    ))
                } else {
                    Ok(())
                }
            }
            Err(e) => {
                if st.allow_dht && !want_dht {
                    Err(format!(
                        "Failed to disable qBittorrent DHT/PEX/LSD live: {e}"
                    ))
                } else {
                    Ok(())
                }
            }
        }
    }

    pub(super) async fn ensure_running_for(
        &self,
        cfg: &NativeTorrentConfig,
        is_private: bool,
    ) -> Result<(), String> {
        let effective_private = is_private || cfg.private_mode;
        let eff_cfg = daemon_config_for_slot(cfg, effective_private, 1);
        let want_dht = eff_cfg.enable_dht && !effective_private;
        let mut st = self.slot_for(effective_private).lock().await;
        if child_is_alive(&mut st.proc) {
            if eff_cfg.require_encryption && !st.require_encryption {
                Self::upgrade_encryption_locked(&mut st).await?;
            }
            if !effective_private && st.allow_dht != want_dht {
                Self::sync_dht_locked(&mut st, want_dht).await?;
            }
            return Ok(());
        }
        #[cfg(test)]
        if st.proc.is_none() && st.client.is_some() && !st.base_url.is_empty() {
            if eff_cfg.require_encryption && !st.require_encryption {
                Self::upgrade_encryption_locked(&mut st).await?;
            }
            if !effective_private && st.allow_dht != want_dht {
                Self::sync_dht_locked(&mut st, want_dht).await?;
            }
            return Ok(());
        }
        stop_child_async(&mut st.proc).await;
        st.reset_state_locked();
        let dead_gids: Vec<String> = {
            let mut map = self.gid_is_private.lock();
            let dead: Vec<String> = map
                .iter()
                .filter(|&(_, &priv_flag)| priv_flag == effective_private)
                .map(|(k, _)| k.to_ascii_lowercase())
                .collect();
            map.retain(|_, &mut priv_flag| priv_flag != effective_private);
            dead
        };
        if !dead_gids.is_empty() {
            self.evicted_gids.lock().extend(dead_gids);
        }
        if let Some(old_dir) = st.tmp_dir.take() {
            remove_dir_async(old_dir).await;
        }
        let qb_bin = find_qbittorrent_binary()
            .ok_or_else(|| "qbittorrent-nox is not installed.".to_string())?;
        let port = pick_free_loopback_port()?;
        let base_url = format!("http://127.0.0.1:{port}");
        let pass = random_secret_hex(18);
        let client = build_loopback_http_client(6)?;
        let prefix = if effective_private {
            "aether-qb-priv-"
        } else {
            "aether-qb-"
        };

        let pass_clone = pass.clone();
        let eff_require_encryption = eff_cfg.require_encryption;
        let (child, tmp_dir) =
            tokio::task::spawn_blocking(move || -> Result<(Child, PathBuf), String> {
                let pb_digest = qbittorrent_pbkdf2_hash(&pass_clone);
                let tmp_dir = make_temp_daemon_dir(prefix)?;
                let cfg_dir = tmp_dir.join("qBittorrent").join("config");
                let qb_stem = qb_bin
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let cfg_text = build_qbittorrent_conf(
                    &eff_cfg,
                    port,
                    &pb_digest,
                    qb_stem != "qbittorrent-nox",
                );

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
                    let child = cmd
                        .spawn()
                        .map_err(|e| format!("Failed to spawn qbittorrent: {e}"))?;
                    let _ = attach_child_to_kill_on_close_job(child.id());
                    Ok(child)
                })();

                match setup_res {
                    Ok(c) => Ok((c, tmp_dir)),
                    Err(e) => {
                        let _ = safe_rmtree(&tmp_dir);
                        Err(e)
                    }
                }
            })
            .await
            .map_err(|e| format!("qBittorrent setup worker panicked: {e}"))??;

        st.proc = Some(child);
        st.port = port;
        st.base_url = base_url;
        st.user = "aether".into();
        st.pass = pass;
        st.tmp_dir = Some(tmp_dir);
        st.jar = ManagedCookieJar::new();
        st.client = Some(client);
        st.require_encryption = eff_require_encryption;
        st.allow_dht = want_dht;

        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            if !child_is_alive(&mut st.proc) {
                stop_child_async(&mut st.proc).await;
                st.reset_state_locked();
                if let Some(dir) = st.tmp_dir.take() {
                    remove_dir_async(dir).await;
                }
                return Err("qbittorrent-nox exited unexpectedly".into());
            }
            if let Ok(true) = Self::login_locked(&mut st).await {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
        stop_child_async(&mut st.proc).await;
        st.reset_state_locked();
        if let Some(dir) = st.tmp_dir.take() {
            remove_dir_async(dir).await;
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
            let client = st
                .client
                .as_ref()
                .ok_or("qBittorrent client not initialized")?
                .clone();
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

    fn reserve_slot(&self, hash_key: &str, is_priv: bool) -> Result<QbSlotGuard<'_>, String> {
        let mut inflight = self.inflight_slots.lock();
        if let Some(&(prev, _)) = inflight.get(hash_key)
            && prev != is_priv
        {
            return Err(format!(
                "Torrent {hash_key} is already being added to qBittorrent under a different privacy mode; remove the existing download first."
            ));
        }
        if let Some(&prev) = self.gid_is_private.lock().get(hash_key)
            && prev != is_priv
        {
            return Err(format!(
                "Torrent {hash_key} is already active in qBittorrent under a different privacy mode; remove the existing download first."
            ));
        }
        inflight
            .entry(hash_key.to_string())
            .and_modify(|(_, count)| *count += 1)
            .or_insert((is_priv, 1));
        Ok(QbSlotGuard {
            rpc: self,
            key: hash_key.to_string(),
        })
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
        let _slot_guard = self.reserve_slot(&qb_hash, is_priv)?;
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
        let qb_hash: String = parsed
            .info_hash
            .to_ascii_lowercase()
            .chars()
            .take(40)
            .collect();
        let _slot_guard = self.reserve_slot(&qb_hash, is_priv)?;
        self.ensure_running_for(cfg, is_priv).await?;
        let save_str = save_dir.to_string_lossy().into_owned();
        let boundary = format!("----AetherBoundary{}", random_secret_hex(8));
        let mut fields: Vec<(&str, &str)> = vec![("savepath", &save_str)];
        if cfg.sequential {
            fields.push(("sequentialDownload", "true"));
            fields.push(("firstLastPiecePrio", "true"));
        }
        let body =
            build_multipart_torrent(&boundary, &fields, "torrents", "download.torrent", &payload);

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
        let is_priv = self
            .gid_is_private
            .lock()
            .get(&key)
            .copied()
            .unwrap_or(false);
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
        let is_priv = self
            .gid_is_private
            .lock()
            .get(&key)
            .copied()
            .unwrap_or(false);
        let mut st = self.slot_for(is_priv).lock().await;
        let (code, txt) = Self::post_form_locked(
            &mut st,
            &format!("/api/v2/torrents/{v5}"),
            &[("hashes", &key)],
        )
        .await?;
        if code == 404 {
            let (code4, txt4) = Self::post_form_locked(
                &mut st,
                &format!("/api/v2/torrents/{v4}"),
                &[("hashes", &key)],
            )
            .await?;
            if code4 >= 400 {
                return Err(format!("qBittorrent {v4} failed (HTTP {code4}): {txt4}"));
            }
            return Ok(());
        }
        if code >= 400 {
            return Err(format!("qBittorrent {v5} failed (HTTP {code}): {txt}"));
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
        let is_priv = self
            .gid_is_private
            .lock()
            .get(&key)
            .copied()
            .unwrap_or(false);
        let mut st = self.slot_for(is_priv).lock().await;
        let daemon_alive = if st.proc.is_some() {
            child_is_alive(&mut st.proc)
        } else {
            st.client.is_some()
        };
        if !daemon_alive {
            stop_child_async(&mut st.proc).await;
            st.reset_state_locked();
            if let Some(dir) = st.tmp_dir.take() {
                remove_dir_async(dir).await;
            }
            drop(st);
            let dead_siblings: Vec<String> = {
                let mut map = self.gid_is_private.lock();
                let dead: Vec<String> = map
                    .iter()
                    .filter(|&(k, &priv_flag)| priv_flag == is_priv && k != &key)
                    .map(|(k, _)| k.to_ascii_lowercase())
                    .collect();
                map.retain(|_, &mut priv_flag| priv_flag != is_priv);
                map.remove(&key);
                dead
            };
            if !dead_siblings.is_empty() {
                self.evicted_gids.lock().extend(dead_siblings);
            }
            return Ok(());
        }
        let del = if delete_files { "true" } else { "false" };
        let (code, txt) = Self::post_form_locked(
            &mut st,
            "/api/v2/torrents/delete",
            &[("hashes", &key), ("deleteFiles", del)],
        )
        .await?;
        if code >= 400 && code != 404 && !is_rpc_not_found_error(&txt) {
            return Err(format!("qBittorrent delete failed (HTTP {code}): {txt}"));
        }
        self.gid_is_private.lock().remove(&key);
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
        Self::update_limits_slot(
            &self.state,
            dl_limit_kbps,
            ul_limit_kbps,
            max_peers,
            sequential,
        )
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
        stop_child_async(&mut st.proc).await;
        st.reset_state_locked();
        if let Some(dir) = st.tmp_dir.take() {
            remove_dir_async(dir).await;
        }
    }

    pub async fn shutdown(&self) {
        self.gid_is_private.lock().clear();
        self.inflight_slots.lock().clear();
        Self::shutdown_slot(&self.state).await;
        Self::shutdown_slot(&self.private_state).await;
    }
}
