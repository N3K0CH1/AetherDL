// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Isolated, authenticated, loopback-only `transmission-daemon` JSON-RPC backend with
//! separate public and private (no-DHT/no-PEX/no-LPD/no-UPnP) daemon slots.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use aether_core::fs_io::safe_rmtree;
use aether_core::platform::{
    attach_child_to_kill_on_close_job, configure_background_command, find_binary,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64_STD;
use http::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use parking_lot::Mutex as SyncMutex;
use serde_json::{Value, json};
use tokio::sync::Mutex as AsyncMutex;

use crate::bencode::{
    normalize_infohash_hex, parse_torrent_bytes, translate_logical_file_indices,
    validate_magnet_uri,
};
use crate::torrent_native::{NativeTorrentConfig, TorrentLiveStats};

use super::{
    build_loopback_http_client, child_is_alive, daemon_config_for_slot, is_rpc_not_found_error,
    make_temp_daemon_dir, pick_free_loopback_port, prepare_rpc_magnet_url,
    prepare_rpc_torrent_bytes, random_secret_hex, remove_dir_async, stop_child, stop_child_async,
    write_private_file,
};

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
    let lport = cfg.listen_port.clamp(1024, 65520);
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
    let lport = cfg.listen_port.clamp(1024, 65520);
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
    build_transmission_add_args_with_files(source_key, source_val, save_dir, cfg, None, 0)
        .expect("unfiltered transmission add args cannot fail")
}

/// Build Transmission `torrent-add` RPC arguments with optional 0-based `only_files` selection
/// (populates both `"files-wanted"` and `"files-unwanted"` against `total_files`).
pub fn build_transmission_add_args_with_files(
    source_key: &str,
    source_val: &str,
    save_dir: &Path,
    cfg: &NativeTorrentConfig,
    only_files: Option<&[usize]>,
    total_files: usize,
) -> Result<Value, String> {
    let mut args = serde_json::Map::new();
    args.insert(source_key.into(), json!(source_val));
    args.insert("download-dir".into(), json!(save_dir.to_string_lossy()));
    if cfg.sequential {
        args.insert("sequential_download".into(), json!(true));
    }
    if let Some(files) = only_files {
        let mut wanted: Vec<usize> = files.iter().copied().filter(|&i| i < total_files).collect();
        wanted.sort_unstable();
        wanted.dedup();
        if wanted.is_empty() {
            return Err("Transmission selective file list has no valid file indices".into());
        }
        let unwanted: Vec<usize> = (0..total_files)
            .filter(|i| wanted.binary_search(i).is_err())
            .collect();
        args.insert("files-wanted".into(), json!(wanted));
        if !unwanted.is_empty() {
            args.insert("files-unwanted".into(), json!(unwanted));
        }
    }
    Ok(Value::Object(args))
}

pub(super) struct TrState {
    pub(super) proc: Option<Child>,
    pub(super) rpc_url: String,
    pub(super) session_id: String,
    pub(super) user: String,
    pub(super) pass: String,
    pub(super) tmp_dir: Option<PathBuf>,
    pub(super) client: Option<wreq::Client>,
    pub(super) require_encryption: bool,
    pub(super) allow_dht: bool,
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
            require_encryption: false,
            allow_dht: false,
        }
    }

    fn reset_state_locked(&mut self) {
        self.rpc_url.clear();
        self.session_id.clear();
        self.user.clear();
        self.pass.clear();
        self.client = None;
        self.require_encryption = false;
        self.allow_dht = false;
    }
}

/// Manages isolated, authenticated, loopback-only `transmission-daemon` RPC instances
/// with separate public and private (no-DHT/no-PEX/no-LPD/no-UPnP) slots.
pub struct TransmissionRpc {
    pub(super) state: AsyncMutex<TrState>,
    pub(super) private_state: AsyncMutex<TrState>,
    pub(super) gid_is_private: SyncMutex<HashMap<String, bool>>,
    inflight_slots: SyncMutex<HashMap<String, (bool, usize)>>,
    pub(super) evicted_gids: SyncMutex<Vec<String>>,
}

struct TrSlotGuard<'a> {
    rpc: &'a TransmissionRpc,
    key: String,
}

impl Drop for TrSlotGuard<'_> {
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

impl Default for TransmissionRpc {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for TransmissionRpc {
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

impl TransmissionRpc {
    pub fn new() -> Self {
        Self {
            state: AsyncMutex::new(TrState::empty()),
            private_state: AsyncMutex::new(TrState::empty()),
            gid_is_private: SyncMutex::new(HashMap::new()),
            inflight_slots: SyncMutex::new(HashMap::new()),
            evicted_gids: SyncMutex::new(Vec::new()),
        }
    }

    pub(super) fn take_evicted_gids(&self) -> Vec<String> {
        std::mem::take(&mut *self.evicted_gids.lock())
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

    pub(super) async fn upgrade_encryption_locked(st: &mut TrState) -> Result<(), String> {
        Self::rpc_call_locked(st, "session-set", Some(json!({ "encryption": "required" })))
            .await
            .map_err(|e| format!("Failed to enforce Transmission peer encryption live: {e}"))?;
        st.require_encryption = true;
        Ok(())
    }

    /// Propagate `enable_dht` live to the running public Transmission daemon (if any).
    pub async fn sync_dht(&self, enable_dht: bool) -> Result<(), String> {
        let mut st = self.state.lock().await;
        let running = child_is_alive(&mut st.proc) || {
            #[cfg(test)]
            {
                st.proc.is_none() && st.client.is_some() && !st.rpc_url.is_empty()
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

    async fn sync_dht_locked(st: &mut TrState, want_dht: bool) -> Result<(), String> {
        match Self::rpc_call_locked(
            st,
            "session-set",
            Some(json!({
                "dht-enabled": want_dht,
                "pex-enabled": want_dht,
                "lpd-enabled": want_dht,
            })),
        )
        .await
        {
            Ok(_) => {
                st.allow_dht = want_dht;
                Ok(())
            }
            Err(e) => {
                if st.allow_dht && !want_dht {
                    Err(format!(
                        "Failed to disable Transmission DHT/PEX/LPD live: {e}"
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
        if st.proc.is_none() && st.client.is_some() && !st.rpc_url.is_empty() {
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

        let user_c = user.clone();
        let pass_c = pass.clone();
        let eff_require_encryption = eff_cfg.require_encryption;
        let (child, tmp_dir) =
            tokio::task::spawn_blocking(move || -> Result<(Child, PathBuf), String> {
                let tmp_dir = make_temp_daemon_dir(prefix)?;
                let setup_res = (|| -> Result<Child, String> {
                    let settings_json = serde_json::to_string_pretty(&build_transmission_settings(
                        &eff_cfg, port, &user_c, &pass_c,
                    ))
                    .map_err(|e| e.to_string())?;
                    write_private_file(&tmp_dir.join("settings.json"), settings_json.as_bytes())?;

                    let args = build_transmission_launch_args(&eff_cfg, port, &tmp_dir);
                    let mut cmd = Command::new(&tr_bin);
                    configure_background_command(&mut cmd);
                    cmd.args(args);
                    cmd.stdout(Stdio::null()).stderr(Stdio::null());
                    let child = cmd
                        .spawn()
                        .map_err(|e| format!("Failed to spawn transmission-daemon: {e}"))?;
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
            .map_err(|e| format!("Transmission setup worker panicked: {e}"))??;

        st.proc = Some(child);
        st.rpc_url = format!("http://127.0.0.1:{port}/transmission/rpc");
        st.session_id.clear();
        st.user = user;
        st.pass = pass;
        st.tmp_dir = Some(tmp_dir);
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
        stop_child_async(&mut st.proc).await;
        st.reset_state_locked();
        if let Some(dir) = st.tmp_dir.take() {
            remove_dir_async(dir).await;
        }
        Err("Timed out waiting for transmission-daemon RPC".into())
    }

    fn reserve_slot(&self, hash_key: &str, is_priv: bool) -> Result<TrSlotGuard<'_>, String> {
        let canon = crate::bencode::canonical_infohash_key(hash_key);
        let mut inflight = self.inflight_slots.lock();
        if let Some(&(prev, _)) = inflight.get(&canon)
            && prev != is_priv
        {
            return Err(format!(
                "Torrent {hash_key} is already being added to Transmission under a different privacy mode; remove the existing download first."
            ));
        }
        {
            let priv_map = self.gid_is_private.lock();
            if let Some(&prev) = priv_map.get(&canon).or_else(|| {
                priv_map
                    .iter()
                    .find(|(k, _)| crate::bencode::canonical_infohash_key(k) == canon)
                    .map(|(_, v)| v)
            }) && prev != is_priv
            {
                return Err(format!(
                    "Torrent {hash_key} is already active in Transmission under a different privacy mode; remove the existing download first."
                ));
            }
        }
        inflight
            .entry(canon.clone())
            .and_modify(|(_, count)| *count += 1)
            .or_insert((is_priv, 1));
        Ok(TrSlotGuard {
            rpc: self,
            key: canon,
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
        let (target_url, is_priv) = prepare_rpc_magnet_url(clean_url, cfg);
        let _slot_guard = if let Some(ih) = normalize_infohash_hex(&meta.info_hash) {
            Some(self.reserve_slot(&Self::normalize_gid(&ih), is_priv)?)
        } else {
            None
        };
        self.ensure_running_for(cfg, is_priv).await?;
        let mut st = self.slot_for(is_priv).lock().await;
        let res = Self::rpc_call_locked(
            &mut st,
            "torrent-add",
            Some(build_transmission_add_args(
                "filename",
                &target_url,
                save_dir,
                cfg,
            )),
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
        self.add_torrent_bytes_with_files(raw, save_dir, cfg, None)
            .await
    }

    pub async fn add_torrent_bytes_with_files(
        &self,
        raw: &[u8],
        save_dir: &Path,
        cfg: &NativeTorrentConfig,
        only_files: Option<&[usize]>,
    ) -> Result<String, String> {
        let parsed = parse_torrent_bytes(raw).map_err(|e| e.to_string())?;
        let (payload, is_priv) = prepare_rpc_torrent_bytes(raw, cfg);
        let _slot_guard = self.reserve_slot(&Self::normalize_gid(&parsed.info_hash), is_priv)?;
        let b64_meta = B64_STD.encode(&payload);
        let raw_only = only_files
            .map(|logical| translate_logical_file_indices(&parsed, logical))
            .transpose()?;
        let add_args = build_transmission_add_args_with_files(
            "metainfo",
            &b64_meta,
            save_dir,
            cfg,
            raw_only.as_deref(),
            parsed.raw_file_count,
        )?;
        self.ensure_running_for(cfg, is_priv).await?;
        let mut st = self.slot_for(is_priv).lock().await;
        let res = Self::rpc_call_locked(&mut st, "torrent-add", Some(add_args)).await?;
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
        let is_priv = self
            .gid_is_private
            .lock()
            .get(&key)
            .copied()
            .unwrap_or(false);
        let mut st = self.slot_for(is_priv).lock().await;
        let res = Self::rpc_call_locked(
            &mut st,
            "torrent-get",
            Some(json!({
                "ids": [&key],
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
                gid: key,
                state: "removed".into(),
                ..TorrentLiveStats::default()
            });
        };
        let err_code = t.get("error").and_then(Value::as_i64).unwrap_or(0);
        if err_code >= 3 {
            return Ok(TorrentLiveStats {
                gid: key,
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
            gid: key,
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
            seeders: t
                .get("peersSendingToUs")
                .and_then(Value::as_u64)
                .unwrap_or(0) as u32,
            peers: t.get("peersConnected").and_then(Value::as_u64).unwrap_or(0) as u32,
            is_finished,
            error: String::new(),
        })
    }

    pub async fn pause(&self, gid: &str) -> Result<(), String> {
        let key = Self::normalize_gid(gid);
        let is_priv = self
            .gid_is_private
            .lock()
            .get(&key)
            .copied()
            .unwrap_or(false);
        let mut st = self.slot_for(is_priv).lock().await;
        Self::rpc_call_locked(&mut st, "torrent-stop", Some(json!({ "ids": [&key] }))).await?;
        Ok(())
    }

    pub async fn resume(&self, gid: &str) -> Result<(), String> {
        let key = Self::normalize_gid(gid);
        let is_priv = self
            .gid_is_private
            .lock()
            .get(&key)
            .copied()
            .unwrap_or(false);
        let mut st = self.slot_for(is_priv).lock().await;
        Self::rpc_call_locked(&mut st, "torrent-start", Some(json!({ "ids": [&key] }))).await?;
        Ok(())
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
        match Self::rpc_call_locked(
            &mut st,
            "torrent-remove",
            Some(json!({ "ids": [&key], "delete-local-data": delete_files })),
        )
        .await
        {
            Ok(_) => {}
            Err(e) if is_rpc_not_found_error(&e) => {}
            Err(e) => return Err(e),
        }
        self.gid_is_private.lock().remove(&key);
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
            let _ =
                Self::rpc_call_locked(&mut st, "torrent-set", Some(Value::Object(torrent_args)))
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

    async fn shutdown_slot(slot: &AsyncMutex<TrState>) {
        let mut st = slot.lock().await;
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
