// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Isolated, authenticated, loopback-only `aria2c` JSON-RPC 2.0 backend with
//! `0o600` `--conf-path=` secret handling (NEVER in argv) and separate public / private
//! (no-DHT/no-LPD/no-PEX) daemon slots.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use aether_core::fs_io::safe_rmtree;
use aether_core::platform::{
    app_data_dir, attach_child_to_kill_on_close_job, configure_background_command, find_binary,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64_STD;
use http::header::CONTENT_TYPE;
use parking_lot::Mutex as SyncMutex;
use serde_json::{Value, json};
use tokio::sync::Mutex as AsyncMutex;

use crate::bencode::{
    DEFAULT_PUBLIC_TRACKERS, parse_torrent_bytes, translate_logical_file_indices,
    validate_magnet_uri,
};
use crate::torrent_native::{NativeTorrentConfig, TorrentLiveStats};

use super::{
    build_loopback_http_client, child_is_alive, create_private_dir_all, is_rpc_not_found_error,
    make_temp_daemon_dir, pick_free_loopback_port, prepare_rpc_magnet_url,
    prepare_rpc_torrent_bytes, prune_empty_parent_dirs_within, random_secret_hex, remove_dir_async,
    safe_delete_path_within_dir, stop_child, stop_child_async, write_private_file,
};

/// Persistent DHT routing-table file path for public (non-private) `aria2c` daemons.
pub fn aria2_public_dht_file_path() -> PathBuf {
    app_data_dir().join("torrents").join("aria2_dht.dat")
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
    build_aria2_add_options_with_files(save_dir, cfg, is_priv, is_magnet, None)
        .expect("unfiltered aria2 add options cannot fail")
}

/// Build per-download RPC options for `aria2.addUri` / `aria2.addTorrent`, translating
/// 0-based `only_files` indices into aria2c's 1-based `select-file` option.
pub fn build_aria2_add_options_with_files(
    save_dir: &Path,
    cfg: &NativeTorrentConfig,
    is_priv: bool,
    is_magnet: bool,
    only_files: Option<&[usize]>,
) -> Result<serde_json::Map<String, Value>, String> {
    let mut opts = serde_json::Map::new();
    opts.insert("dir".into(), json!(save_dir.to_string_lossy()));
    if !is_magnet {
        opts.insert("rpc-save-upload-metadata".into(), json!("false"));
    }
    if is_priv || !cfg.enable_dht {
        opts.insert("bt-enable-lpd".into(), json!("false"));
        opts.insert("enable-peer-exchange".into(), json!("false"));
    }
    if is_priv {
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
    if let Some(files) = only_files {
        let mut sorted: Vec<usize> = files.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        if sorted.is_empty() {
            return Err("aria2c selective file list cannot be empty".into());
        }
        let one_based: Vec<String> = sorted
            .into_iter()
            .map(|i| i.saturating_add(1).to_string())
            .collect();
        opts.insert("select-file".into(), json!(one_based.join(",")));
    }
    Ok(opts)
}

/// Build `aria2c` CLI arguments for either a public or strictly isolated private daemon.
///
/// Private daemons ALWAYS disable DHT, DHT6, LPD, PEX, DHT persistence, and metadata saving
/// so private torrent/magnet infohashes can never leak onto global DHT tables.
pub fn build_aria2_launch_args(
    conf_path: &Path,
    rpc_port: u16,
    cfg: &NativeTorrentConfig,
    is_private: bool,
) -> Vec<String> {
    let effective_private = is_private || cfg.private_mode;
    let allow_dht = cfg.enable_dht && !effective_private;
    let dht = if allow_dht { "true" } else { "false" };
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

    let mut args = vec![
        format!("--conf-path={}", conf_path.to_string_lossy()),
        "--enable-rpc=true".into(),
        format!("--rpc-listen-port={rpc_port}"),
        "--rpc-listen-all=false".into(),
        "--quiet=true".into(),
        "--max-concurrent-downloads=16".into(),
        "--allow-overwrite=true".into(),
        "--auto-file-renaming=false".into(),
        "--bt-detach-seed-only=true".into(),
        "--bt-request-peer-speed-limit=50M".into(),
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
    ];

    // Persist DHT routing table ONLY for public non-private daemons when DHT is enabled.
    if allow_dht {
        let dht_path = aria2_public_dht_file_path();
        args.push(format!("--dht-file-path={}", dht_path.to_string_lossy()));
    }

    #[cfg(windows)]
    {
        args.push("--socket-recv-buffer-size=2M".into());
    }

    args
}

pub(super) struct Aria2State {
    pub(super) proc: Option<Child>,
    pub(super) rpc_url: String,
    pub(super) secret: String,
    pub(super) tmp_dir: Option<PathBuf>,
    pub(super) client: Option<wreq::Client>,
    pub(super) require_encryption: bool,
    pub(super) allow_dht: bool,
}

impl Aria2State {
    fn empty() -> Self {
        Self {
            proc: None,
            rpc_url: String::new(),
            secret: String::new(),
            tmp_dir: None,
            client: None,
            require_encryption: false,
            allow_dht: false,
        }
    }

    fn reset_state_locked(&mut self) {
        self.rpc_url.clear();
        self.secret.clear();
        self.client = None;
        self.require_encryption = false;
        self.allow_dht = false;
    }
}

/// Manages isolated loopback-only `aria2c` JSON-RPC 2.0 daemons (separate public and
/// no-DHT/no-LPD/no-PEX private daemons so private infohashes never leak to global DHT).
pub struct Aria2Rpc {
    pub(super) state: AsyncMutex<Aria2State>,
    pub(super) private_state: AsyncMutex<Aria2State>,
    pub(super) gid_is_private: SyncMutex<HashMap<String, bool>>,
    pub(super) gid_alias: SyncMutex<HashMap<String, String>>,
    /// Maps lowercase infohash -> slot reservation & committed GID entry.
    pub(super) infohash_slot: SyncMutex<HashMap<String, Aria2InfohashEntry>>,
    pub(super) evicted_gids: SyncMutex<Vec<String>>,
}

#[derive(Debug, Clone)]
pub(super) struct Aria2InfohashEntry {
    pub(super) gids: HashSet<String>,
    pub(super) is_private: bool,
    pub(super) inflight: usize,
}

pub(super) struct Aria2SlotGuard<'a> {
    rpc: &'a Aria2Rpc,
    key: String,
}

impl Aria2SlotGuard<'_> {
    pub(super) fn commit(self, normalized_gid: &str) {
        let mut map = self.rpc.infohash_slot.lock();
        if let Some(entry) = map.get_mut(&self.key) {
            entry.gids.insert(normalized_gid.to_string());
        }
        // Drop decrements inflight while retaining the entry because gids is non-empty.
    }
}

impl Drop for Aria2SlotGuard<'_> {
    fn drop(&mut self) {
        let mut map = self.rpc.infohash_slot.lock();
        if let Some(entry) = map.get_mut(&self.key) {
            entry.inflight = entry.inflight.saturating_sub(1);
            if entry.inflight == 0 && entry.gids.is_empty() {
                map.remove(&self.key);
            }
        }
    }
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
            st.reset_state_locked();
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
            infohash_slot: SyncMutex::new(HashMap::new()),
            evicted_gids: SyncMutex::new(Vec::new()),
        }
    }

    pub(super) fn take_evicted_gids(&self) -> Vec<String> {
        std::mem::take(&mut *self.evicted_gids.lock())
    }

    pub(super) fn reserve_infohash_slot(
        &self,
        infohash_hex: &str,
        is_priv: bool,
    ) -> Result<Option<Aria2SlotGuard<'_>>, String> {
        let canon = crate::bencode::canonical_infohash_key(infohash_hex);
        if canon.is_empty() {
            return Ok(None);
        }
        let mut map = self.infohash_slot.lock();
        if let Some(entry) = map.get(&canon)
            && entry.is_private != is_priv
        {
            return Err(format!(
                "Torrent {} is already active in aria2c under a different privacy mode; remove the existing download first.",
                infohash_hex.trim()
            ));
        }
        map.entry(canon.clone())
            .and_modify(|e| e.inflight += 1)
            .or_insert(Aria2InfohashEntry {
                gids: HashSet::new(),
                is_private: is_priv,
                inflight: 1,
            });
        Ok(Some(Aria2SlotGuard {
            rpc: self,
            key: canon,
        }))
    }

    fn slot_for(&self, is_private: bool) -> &AsyncMutex<Aria2State> {
        if is_private {
            &self.private_state
        } else {
            &self.state
        }
    }

    fn normalize_gid(gid: &str) -> String {
        let trimmed = gid.trim();
        if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            trimmed.to_ascii_lowercase()
        } else {
            trimmed.to_string()
        }
    }

    pub(super) fn resolve_active_gid(&self, gid: &str) -> String {
        let aliases = self.gid_alias.lock();
        let mut cur = Self::normalize_gid(gid);
        for _ in 0..8 {
            match aliases.get(&cur) {
                Some(next) if next != &cur => cur = next.clone(),
                _ => break,
            }
        }
        cur
    }

    pub(super) fn is_gid_private(&self, orig_gid: &str, active_gid: &str) -> bool {
        let orig_key = Self::normalize_gid(orig_gid);
        let active_key = Self::normalize_gid(active_gid);
        let map = self.gid_is_private.lock();
        map.get(&active_key)
            .or_else(|| map.get(&orig_key))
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

    pub(super) async fn upgrade_encryption_locked(st: &mut Aria2State) -> Result<(), String> {
        Self::call_locked(
            st,
            "aria2.changeGlobalOption",
            vec![json!({
                "bt-require-crypto": "true",
                "bt-min-crypto-level": "arc4",
            })],
        )
        .await
        .map_err(|e| format!("Failed to enforce aria2c peer encryption live: {e}"))?;
        st.require_encryption = true;
        Ok(())
    }

    pub async fn ensure_running(&self, cfg: &NativeTorrentConfig) -> Result<(), String> {
        self.ensure_running_for(cfg, cfg.private_mode).await
    }

    /// Return true if the aria2c slot currently holds unfinished (active or waiting/paused)
    /// torrents. Completed/stopped entries no longer block DHT respawning.
    async fn slot_has_unfinished_torrents_locked(
        &self,
        st: &Aria2State,
        effective_private: bool,
    ) -> bool {
        if self
            .infohash_slot
            .lock()
            .values()
            .any(|e| e.is_private == effective_private && e.inflight > 0)
        {
            return true;
        }
        let tracked_any = self
            .gid_is_private
            .lock()
            .values()
            .any(|&v| v == effective_private);
        if !tracked_any {
            return false;
        }
        let active_res = Self::call_locked(st, "aria2.tellActive", vec![json!(["gid"])]).await;
        let waiting_res = Self::call_locked(
            st,
            "aria2.tellWaiting",
            vec![json!(0), json!(100), json!(["gid"])],
        )
        .await;
        match (active_res, waiting_res) {
            (Ok(a), Ok(w)) => {
                let a_non_empty = a.as_array().is_some_and(|arr| !arr.is_empty());
                let w_non_empty = w.as_array().is_some_and(|arr| !arr.is_empty());
                a_non_empty || w_non_empty
            }
            // Fail closed if RPC query failed while tracked GIDs exist on this slot.
            _ => true,
        }
    }

    /// Synchronize public aria2c DHT/PEX state live when Settings change or before resuming.
    /// Stops an idle/completed public aria2c daemon so it respawns with the updated flag;
    /// fails closed if unfinished public torrents still exist on the daemon.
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
        if !running || st.allow_dht == enable_dht {
            return Ok(());
        }
        let has_unfinished = self.slot_has_unfinished_torrents_locked(&st, false).await;
        if !has_unfinished {
            stop_child_async(&mut st.proc).await;
            st.reset_state_locked();
            if let Some(old_dir) = st.tmp_dir.take() {
                remove_dir_async(old_dir).await;
            }
            let dead: HashSet<String> = {
                let mut priv_map = self.gid_is_private.lock();
                let dead: HashSet<String> = priv_map
                    .iter()
                    .filter(|(_, p)| !**p)
                    .map(|(k, _)| k.clone())
                    .collect();
                priv_map.retain(|k, _| !dead.contains(k));
                dead
            };
            self.gid_alias
                .lock()
                .retain(|k, v| !dead.contains(k) && !dead.contains(v));
            self.evicted_gids
                .lock()
                .extend(dead.iter().map(|g| g.to_ascii_lowercase()));
            {
                let mut ih_map = self.infohash_slot.lock();
                ih_map.retain(|_, entry| {
                    if !entry.is_private && !entry.gids.is_empty() {
                        entry.gids.clear();
                    }
                    entry.inflight > 0 || !entry.gids.is_empty()
                });
            }
            Ok(())
        } else if st.allow_dht && !enable_dht {
            Err(
                "Cannot disable DHT/PEX while unfinished public aria2c torrents exist; remove or complete them first."
                    .into(),
            )
        } else {
            Err(
                "DHT/PEX will take effect on aria2c once unfinished public torrents complete or are removed."
                    .into(),
            )
        }
    }

    pub(super) async fn ensure_running_for(
        &self,
        cfg: &NativeTorrentConfig,
        is_private: bool,
    ) -> Result<(), String> {
        let effective_private = is_private || cfg.private_mode;
        let want_dht = cfg.enable_dht && !effective_private;
        let mut st = self.slot_for(effective_private).lock().await;
        let is_running = child_is_alive(&mut st.proc) || {
            #[cfg(test)]
            {
                st.proc.is_none() && st.client.is_some() && !st.rpc_url.is_empty()
            }
            #[cfg(not(test))]
            {
                false
            }
        };
        let slot_has_active = if is_running && !effective_private && st.allow_dht != want_dht {
            self.slot_has_unfinished_torrents_locked(&st, effective_private)
                .await
        } else {
            self.gid_is_private
                .lock()
                .values()
                .any(|&v| v == effective_private)
        };
        let need_dht_respawn = !effective_private && st.allow_dht != want_dht && !slot_has_active;
        let dht_downgrade_blocked =
            !effective_private && st.allow_dht && !want_dht && slot_has_active;
        if is_running && !need_dht_respawn {
            if dht_downgrade_blocked {
                return Err(
                    "Cannot disable DHT/PEX while unfinished public aria2c torrents exist; remove or complete them first."
                        .into(),
                );
            }
            if cfg.require_encryption && !st.require_encryption {
                Self::upgrade_encryption_locked(&mut st).await?;
            }
            return Ok(());
        }
        stop_child_async(&mut st.proc).await;
        st.reset_state_locked();
        let mut dead_gids: HashSet<String> = {
            let mut priv_map = self.gid_is_private.lock();
            let dead: HashSet<String> = priv_map
                .iter()
                .filter(|&(_, &v)| v == effective_private)
                .map(|(k, _)| k.clone())
                .collect();
            priv_map.retain(|_, &mut v| v != effective_private);
            dead
        };
        if !dead_gids.is_empty() {
            let mut aliases = self.gid_alias.lock();
            loop {
                let before = dead_gids.len();
                for (k, v) in aliases.iter() {
                    if dead_gids.contains(k) || dead_gids.contains(v) {
                        dead_gids.insert(k.clone());
                        dead_gids.insert(v.clone());
                    }
                }
                if dead_gids.len() == before {
                    break;
                }
            }
            aliases.retain(|k, v| !dead_gids.contains(k) && !dead_gids.contains(v));
            self.evicted_gids
                .lock()
                .extend(dead_gids.iter().map(|g| g.to_ascii_lowercase()));
        }
        {
            let mut ih_map = self.infohash_slot.lock();
            ih_map.retain(|_, entry| {
                if entry.is_private == effective_private && !entry.gids.is_empty() {
                    entry.gids.clear();
                }
                entry.inflight > 0 || !entry.gids.is_empty()
            });
        }
        if let Some(old_dir) = st.tmp_dir.take() {
            remove_dir_async(old_dir).await;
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

        let cfg_owned = cfg.clone();
        let secret_c = secret.clone();
        let (child, tmp_dir) =
            tokio::task::spawn_blocking(move || -> Result<(Child, PathBuf), String> {
                let tmp_dir = make_temp_daemon_dir(prefix)?;
                let setup_res = (|| -> Result<Child, String> {
                    if !effective_private
                        && cfg_owned.enable_dht
                        && let Some(parent) = aria2_public_dht_file_path().parent()
                    {
                        create_private_dir_all(parent)?;
                    }
                    let conf_path = tmp_dir.join("aria2.conf");
                    // Security invariant: rpc-secret is stored strictly in 0o600 conf file, NEVER in argv!
                    let conf_text = build_aria2_conf(&cfg_owned, &secret_c);
                    write_private_file(&conf_path, conf_text.as_bytes())?;

                    let args =
                        build_aria2_launch_args(&conf_path, port, &cfg_owned, effective_private);
                    let mut cmd = Command::new(&aria_bin);
                    configure_background_command(&mut cmd);
                    cmd.args(args);
                    cmd.stdout(Stdio::null()).stderr(Stdio::null());
                    let child = cmd
                        .spawn()
                        .map_err(|e| format!("Failed to spawn aria2c: {e}"))?;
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
            .map_err(|e| format!("aria2c setup worker panicked: {e}"))??;

        st.proc = Some(child);
        st.rpc_url = format!("http://127.0.0.1:{port}/jsonrpc");
        st.secret = secret;
        st.tmp_dir = Some(tmp_dir);
        st.client = Some(client);
        st.require_encryption = cfg.require_encryption;
        st.allow_dht = want_dht;

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if !child_is_alive(&mut st.proc) {
                stop_child_async(&mut st.proc).await;
                st.reset_state_locked();
                if let Some(dir) = st.tmp_dir.take() {
                    remove_dir_async(dir).await;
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
        stop_child_async(&mut st.proc).await;
        st.reset_state_locked();
        if let Some(dir) = st.tmp_dir.take() {
            remove_dir_async(dir).await;
        }
        Err("Timed out waiting for aria2c RPC daemon".into())
    }

    pub async fn add_magnet(
        &self,
        magnet_url: &str,
        save_dir: &Path,
        cfg: &NativeTorrentConfig,
    ) -> Result<String, String> {
        self.add_magnet_with_files(magnet_url, save_dir, cfg, None)
            .await
    }

    pub async fn add_magnet_with_files(
        &self,
        magnet_url: &str,
        save_dir: &Path,
        cfg: &NativeTorrentConfig,
        only_files: Option<&[usize]>,
    ) -> Result<String, String> {
        let meta = validate_magnet_uri(magnet_url).map_err(|e| e.to_string())?;
        let clean_url = magnet_url.trim_matches(' ');
        let (target_url, is_priv) = prepare_rpc_magnet_url(clean_url, cfg);
        let opts = build_aria2_add_options_with_files(save_dir, cfg, is_priv, true, only_files)?;
        let slot_guard = if let Some(ih) = crate::bencode::normalize_infohash_hex(&meta.info_hash) {
            self.reserve_infohash_slot(&ih, is_priv)?
        } else {
            None
        };
        self.ensure_running_for(cfg, is_priv).await?;

        let st = self.slot_for(is_priv).lock().await;
        let res = Self::call_locked(
            &st,
            "aria2.addUri",
            vec![json!([target_url]), Value::Object(opts)],
        )
        .await?;
        let gid = res
            .as_str()
            .map(Self::normalize_gid)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "aria2c addUri did not return GID".to_string())?;
        self.gid_is_private.lock().insert(gid.clone(), is_priv);
        if let Some(guard) = slot_guard {
            guard.commit(&gid);
        }
        Ok(gid)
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
        let raw_only = only_files
            .map(|logical| translate_logical_file_indices(&parsed, logical))
            .transpose()?;
        let opts =
            build_aria2_add_options_with_files(save_dir, cfg, is_priv, false, raw_only.as_deref())?;
        let slot_guard = self.reserve_infohash_slot(&parsed.info_hash, is_priv)?;
        self.ensure_running_for(cfg, is_priv).await?;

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
            .map(Self::normalize_gid)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "aria2c addTorrent did not return GID".to_string())?;
        self.gid_is_private.lock().insert(gid.clone(), is_priv);
        if let Some(guard) = slot_guard {
            guard.commit(&gid);
        }
        Ok(gid)
    }

    pub async fn poll_stats(&self, gid: &str) -> Result<TorrentLiveStats, String> {
        let orig_key = Self::normalize_gid(gid);
        let mut active_gid = self.resolve_active_gid(&orig_key);
        let is_priv = self.is_gid_private(&orig_key, &active_gid);
        let st = self.slot_for(is_priv).lock().await;
        let keys = json!([
            "gid",
            "status",
            "totalLength",
            "completedLength",
            "uploadLength",
            "downloadSpeed",
            "uploadSpeed",
            "connections",
            "numSeeders",
            "errorMessage",
            "bittorrent",
            "followedBy"
        ]);
        let mut v = Self::call_locked(
            &st,
            "aria2.tellStatus",
            vec![json!(&active_gid), keys.clone()],
        )
        .await?;
        // Follow magnet metadata -> payload GID transitions transparently (up to 4 hops)
        for _ in 0..4 {
            let next_gid = v
                .get("followedBy")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_str)
                .map(Self::normalize_gid)
                .filter(|s| !s.is_empty() && s.as_str() != active_gid.as_str());
            let Some(child_gid) = next_gid else {
                break;
            };
            {
                let mut aliases = self.gid_alias.lock();
                aliases.insert(active_gid.clone(), child_gid.clone());
                if orig_key != active_gid {
                    aliases.insert(orig_key.clone(), child_gid.clone());
                }
            }
            self.gid_is_private
                .lock()
                .insert(child_gid.clone(), is_priv);
            active_gid = child_gid;
            v = Self::call_locked(
                &st,
                "aria2.tellStatus",
                vec![json!(&active_gid), keys.clone()],
            )
            .await?;
        }
        let parse_u64 = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0)
        };
        let raw_status = v.get("status").and_then(Value::as_str).unwrap_or("active");
        let total = parse_u64("totalLength");
        let done = parse_u64("completedLength");
        // Detect aria2 magnet metadata-only stub (has `bittorrent` object but no `info` dict yet):
        // never mark the torrent finished before `followedBy` transitions to the real payload GID!
        let is_metadata_stub =
            v.get("bittorrent").is_some() && v.pointer("/bittorrent/info").is_none();
        let norm_state = match raw_status {
            "waiting" => "active",
            "complete" if is_metadata_stub => "active",
            other => other,
        };
        let is_finished =
            !is_metadata_stub && (raw_status == "complete" || (total > 0 && done >= total));
        Ok(TorrentLiveStats {
            gid: orig_key,
            name: v
                .pointer("/bittorrent/info/name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            state: norm_state.to_string(),
            total_bytes: if is_metadata_stub { 0 } else { total },
            downloaded_bytes: if is_metadata_stub { 0 } else { done },
            uploaded_bytes: parse_u64("uploadLength"),
            speed_bps: parse_u64("downloadSpeed"),
            upload_bps: parse_u64("uploadSpeed"),
            seeders: parse_u64("numSeeders") as u32,
            peers: parse_u64("connections") as u32,
            is_finished,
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
        let orig_key = Self::normalize_gid(gid);
        let mut chain = vec![orig_key.clone()];
        let mut cur = orig_key.clone();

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
                .map(Self::normalize_gid)
                .filter(|s| !s.is_empty() && s.as_str() != cur.as_str());
            let Some(child_gid) = next_gid else {
                break;
            };
            if chain.contains(&child_gid) {
                break;
            }
            {
                let mut aliases = self.gid_alias.lock();
                aliases.insert(cur.clone(), child_gid.clone());
                if orig_key != cur {
                    aliases.insert(orig_key.clone(), child_gid.clone());
                }
            }
            self.gid_is_private
                .lock()
                .insert(child_gid.clone(), is_priv);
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
        Self::call_locked(&st, "aria2.forcePause", vec![json!(active_gid)]).await?;
        Ok(())
    }

    pub async fn resume(&self, gid: &str) -> Result<(), String> {
        let cached_gid = self.resolve_active_gid(gid);
        let is_priv = self.is_gid_private(gid, &cached_gid);
        let st = self.slot_for(is_priv).lock().await;
        let (active_gid, _) = self.resolve_live_followed_by_chain(&st, gid, is_priv).await;
        Self::call_locked(&st, "aria2.unpause", vec![json!(active_gid)]).await?;
        Ok(())
    }

    pub async fn remove(&self, gid: &str, delete_files: bool) -> Result<(), String> {
        let cached_gid = self.resolve_active_gid(gid);
        let is_priv = self.is_gid_private(gid, &cached_gid);
        let (delete_dir, delete_targets, chain) = {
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
                let orig_norm = Self::normalize_gid(gid);
                let mut dead_chain = vec![orig_norm.clone()];
                if cached_gid != orig_norm {
                    dead_chain.push(cached_gid.clone());
                }
                // Evict all sibling GIDs belonging to this dead slot so stale pollers are notified.
                let mut slot_dead: HashSet<String> = {
                    let priv_map = self.gid_is_private.lock();
                    priv_map
                        .iter()
                        .filter(|&(_, &v)| v == is_priv)
                        .map(|(k, _)| k.clone())
                        .collect()
                };
                if !slot_dead.is_empty() {
                    let aliases = self.gid_alias.lock();
                    loop {
                        let before = slot_dead.len();
                        for (k, v) in aliases.iter() {
                            if slot_dead.contains(k) || slot_dead.contains(v) {
                                slot_dead.insert(k.clone());
                                slot_dead.insert(v.clone());
                            }
                        }
                        if slot_dead.len() == before {
                            break;
                        }
                    }
                }
                let removed_set: HashSet<String> = dead_chain.iter().cloned().collect();
                let siblings: Vec<String> = slot_dead
                    .iter()
                    .filter(|g| !removed_set.contains(*g))
                    .cloned()
                    .collect();
                if !siblings.is_empty() {
                    self.evicted_gids.lock().extend(siblings);
                }
                for g in slot_dead {
                    if !dead_chain.contains(&g) {
                        dead_chain.push(g);
                    }
                }
                (None, Vec::new(), dead_chain)
            } else {
                let (_active_gid, chain) =
                    self.resolve_live_followed_by_chain(&st, gid, is_priv).await;

                // Query `dir` + `files` BEFORE removing so we know the exact files to unlink.
                let mut base_dir: Option<PathBuf> = None;
                let mut file_paths: Vec<PathBuf> = Vec::new();
                if delete_files {
                    for target_gid in chain.iter().rev() {
                        if let Ok(info) = Self::call_locked(
                            &st,
                            "aria2.tellStatus",
                            vec![json!(target_gid), json!(["dir", "files"])],
                        )
                        .await
                        {
                            if base_dir.is_none()
                                && let Some(d) = info.get("dir").and_then(Value::as_str)
                                && !d.trim().is_empty()
                            {
                                base_dir = Some(PathBuf::from(d));
                            }
                            if let Some(files) = info.get("files").and_then(Value::as_array) {
                                for f in files {
                                    if let Some(p) = f.get("path").and_then(Value::as_str)
                                        && !p.trim().is_empty()
                                    {
                                        let pb = PathBuf::from(p);
                                        if !file_paths.contains(&pb) {
                                            file_paths.push(pb);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // Force-remove terminal active GID first, then any intermediate/root GIDs in the chain.
                // Ignore only "not found / already removed" errors; propagate real RPC/transport failures.
                let mut first_real_err: Option<String> = None;
                for target_gid in chain.iter().rev() {
                    if let Err(e) =
                        Self::call_locked(&st, "aria2.forceRemove", vec![json!(target_gid)]).await
                        && !is_rpc_not_found_error(&e)
                        && first_real_err.is_none()
                    {
                        first_real_err = Some(e);
                    }
                    if let Err(e) = Self::call_locked(
                        &st,
                        "aria2.removeDownloadResult",
                        vec![json!(target_gid)],
                    )
                    .await
                        && !is_rpc_not_found_error(&e)
                        && first_real_err.is_none()
                    {
                        first_real_err = Some(e);
                    }
                }
                if let Some(err) = first_real_err {
                    return Err(err);
                }
                (base_dir, file_paths, chain)
            }
        };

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
        {
            let mut ih_map = self.infohash_slot.lock();
            ih_map.retain(|_, entry| {
                entry.gids.retain(|g| !pruned.contains(g));
                entry.inflight > 0 || !entry.gids.is_empty()
            });
        }

        if delete_files
            && let Some(dir) = delete_dir
            && !delete_targets.is_empty()
        {
            let _ = tokio::task::spawn_blocking(move || {
                for fpath in &delete_targets {
                    let _ = safe_delete_path_within_dir(fpath, &dir);
                    let mut aria2_ctl = fpath.as_os_str().to_os_string();
                    aria2_ctl.push(".aria2");
                    let _ = safe_delete_path_within_dir(Path::new(&aria2_ctl), &dir);
                    prune_empty_parent_dirs_within(fpath.parent(), &dir);
                }
            })
            .await;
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

    async fn shutdown_slot(slot: &AsyncMutex<Aria2State>) {
        let mut st = slot.lock().await;
        if child_is_alive(&mut st.proc) {
            let _ = Self::call_locked(&st, "aria2.shutdown", Vec::new()).await;
        }
        stop_child_async(&mut st.proc).await;
        st.reset_state_locked();
        if let Some(dir) = st.tmp_dir.take() {
            remove_dir_async(dir).await;
        }
    }

    pub async fn shutdown(&self) {
        self.gid_is_private.lock().clear();
        self.gid_alias.lock().clear();
        self.infohash_slot.lock().clear();
        Self::shutdown_slot(&self.state).await;
        Self::shutdown_slot(&self.private_state).await;
    }
}
