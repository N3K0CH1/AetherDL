// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Embedded pure-Rust BitTorrent backend powered by `librqbit` 9.1.0.
//!
//! Works out of the box on both Linux and Windows with zero C++ dependencies,
//! lazy shared `Session` initialization with isolated public/private fast-resume
//! persistence, DHT/port/peer/rate-limit controls, selective file downloads,
//! live stats polling, pause/resume/remove, and clean shutdown.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use aether_core::fs_io::{enforce_private_permissions, safe_replace};
use aether_core::models::AppSettings;
use aether_core::platform::{app_data_dir, default_download_dir};
use librqbit::api::TorrentIdOrHash;
use librqbit::limits::LimitsConfig;
use librqbit::{
    AddTorrent, AddTorrentOptions, AddTorrentResponse, ConnectionOptions, DhtSessionConfig,
    ListenerMode, ListenerOptions, ManagedTorrent, PeerConnectionOptions, Session, SessionOptions,
    SessionPersistenceConfig, TorrentStatsState,
};
use parking_lot::{Mutex as SyncMutex, RwLock};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex as AsyncMutex;

use crate::bencode::{
    enrich_magnet_trackers, inject_trackers_into_torrent, is_raw_torrent_private,
    looks_like_private_magnet, normalize_infohash_hex, parse_torrent_bytes,
    translate_logical_file_indices, validate_magnet_uri,
};

/// Actionable fail-closed error returned whenever forced BitTorrent MSE/PE peer encryption
/// is required and the embedded `librqbit` backend is selected.
pub const NATIVE_ENCRYPTION_UNSUPPORTED_ERR: &str = "Embedded librqbit engine does not support forced BitTorrent peer encryption (MSE/PE). \
     Install and select qBittorrent, Transmission, aria2c, or rTorrent, or disable 'Require \
     BitTorrent Encryption' in Settings.";

/// Configuration for the embedded `librqbit` BitTorrent session and external RPC daemons.
#[derive(Debug, Clone)]
pub struct NativeTorrentConfig {
    pub default_save_dir: PathBuf,
    pub enable_dht: bool,
    pub listen_port: u16,
    pub private_mode: bool,
    pub max_peers: u32,
    pub dl_limit_kbps: u64,
    pub ul_limit_kbps: u64,
    pub ipv4_only: bool,
    /// Require BitTorrent MSE/PE transport encryption.
    ///
    /// Embedded `librqbit` 9.1.0 does not implement MSE/PE peer encryption; when enabled,
    /// `NativeTorrentManager` fails closed before starting any session or making network contact.
    pub require_encryption: bool,
    /// Download pieces sequentially from start to end (and prioritize head/tail pieces).
    pub sequential: bool,
}

impl Default for NativeTorrentConfig {
    fn default() -> Self {
        Self {
            default_save_dir: default_download_dir(),
            enable_dht: true,
            listen_port: 6881,
            private_mode: false,
            max_peers: 200,
            dl_limit_kbps: 0,
            ul_limit_kbps: 0,
            ipv4_only: false,
            require_encryption: false,
            sequential: false,
        }
    }
}

impl NativeTorrentConfig {
    pub fn from_settings(settings: &AppSettings) -> Self {
        Self {
            default_save_dir: PathBuf::from(&settings.download_dir),
            enable_dht: settings.torrent_enable_dht,
            listen_port: settings.torrent_listen_port,
            private_mode: false,
            max_peers: settings.torrent_max_peers,
            dl_limit_kbps: settings.speed_limit_kbps,
            ul_limit_kbps: settings.torrent_upload_limit_kbps,
            ipv4_only: false,
            require_encryption: settings.torrent_require_encryption,
            sequential: settings.torrent_sequential,
        }
    }

    /// Resolve the session bind socket address (`0.0.0.0:port` when `ipv4_only`,
    /// or `[::]:port` dual-stack otherwise).
    pub fn listen_addr(&self) -> SocketAddr {
        if self.ipv4_only {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, self.listen_port))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, self.listen_port))
        }
    }

    /// Return tuned per-peer connection options when sequential downloading is enabled.
    ///
    /// `librqbit` 9.1.0 queues pieces in natural sequential order by default; reducing
    /// `max_request_window` from 128 to 32 keeps in-flight requests tightly focused on
    /// the leading edge for streaming and sequential playback.
    pub fn peer_connection_options(&self) -> Option<PeerConnectionOptions> {
        if self.sequential {
            Some(PeerConnectionOptions {
                max_request_window: Some(32),
                ..PeerConnectionOptions::default()
            })
        } else {
            None
        }
    }

    /// Build `librqbit` `AddTorrentOptions` honoring save directory, peer cap, and sequential tuning.
    pub fn build_add_options(&self, save_dir: &Path) -> AddTorrentOptions {
        self.build_add_options_with_files(save_dir, None)
    }

    /// Build `librqbit` `AddTorrentOptions` honoring save directory, optional selective file
    /// indices (`only_files`), peer cap, and sequential tuning.
    pub fn build_add_options_with_files(
        &self,
        save_dir: &Path,
        only_files: Option<Vec<usize>>,
    ) -> AddTorrentOptions {
        AddTorrentOptions {
            overwrite: true,
            output_folder: Some(save_dir.to_string_lossy().into_owned()),
            only_files,
            peer_limit: Some(self.max_peers.clamp(10, 500) as usize),
            peer_opts: self.peer_connection_options(),
            ..AddTorrentOptions::default()
        }
    }
}

/// Unified live BitTorrent transfer statistics shared across native and external RPC engines.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TorrentLiveStats {
    pub gid: String,
    pub name: String,
    /// `"initializing" | "active" | "paused" | "complete" | "seeding" | "error" | "removed"`
    pub state: String,
    pub total_bytes: u64,
    pub downloaded_bytes: u64,
    pub uploaded_bytes: u64,
    pub speed_bps: u64,
    pub upload_bps: u64,
    pub seeders: u32,
    pub peers: u32,
    pub is_finished: bool,
    pub error: String,
}

fn kbps_to_non_zero_bps(kbps: u64) -> Option<NonZeroU32> {
    if kbps == 0 {
        return None;
    }
    let bps = kbps.saturating_mul(1024).min(u32::MAX as u64) as u32;
    NonZeroU32::new(bps)
}

/// Default root directory storing isolated native `librqbit` session persistence state.
pub fn default_persistence_root() -> PathBuf {
    app_data_dir().join("torrents")
}

/// Resolve the strictly isolated fast-resume persistence directory (`session_public` vs `session_private`).
pub fn session_persistence_dir_in(root: &Path, is_private: bool) -> PathBuf {
    if is_private {
        root.join("session_private")
    } else {
        root.join("session_public")
    }
}

fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("Failed creating torrent session directory: {e}"))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
            .map_err(|e| format!("Failed creating torrent session directory: {e}"))?;
    }
    enforce_private_permissions(dir, true);
    Ok(())
}

/// Inspect `librqbit`'s persisted `session.json` (if present) without starting a session
/// to check whether `key` (lowercase infohash hex or numeric torrent ID) is stored on disk.
fn infohash_matches_key(ih: &str, key: &str) -> bool {
    if ih.eq_ignore_ascii_case(key) {
        return true;
    }
    let clean_key = key.trim();
    if clean_key.len() >= 40 && clean_key.bytes().all(|b| b.is_ascii_hexdigit()) {
        let canon = crate::bencode::canonical_infohash_key(clean_key);
        !canon.is_empty() && crate::bencode::canonical_infohash_key(ih) == canon
    } else {
        false
    }
}

fn session_json_contains_gid(persist_dir: &Path, key: &str) -> bool {
    let db_path = persist_dir.join("session.json");
    let Ok(raw) = fs::read(&db_path) else {
        return false;
    };
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) else {
        return false;
    };
    let Some(torrents) = val.get("torrents").and_then(|v| v.as_object()) else {
        return false;
    };
    torrents.iter().any(|(id_str, entry)| {
        id_str.eq_ignore_ascii_case(key)
            || entry
                .get("info_hash")
                .and_then(|v| v.as_str())
                .is_some_and(|ih| infohash_matches_key(ih, key))
    })
}

/// Fallback removal directly from `session.json` (plus `.torrent`/`.bitv` sidecars) for
/// persisted entries that could not be hydrated by an offline session (e.g. unresolved magnet).
fn prune_unhydrated_session_json_entry(persist_dir: &Path, key: &str) -> Result<bool, String> {
    let db_path = persist_dir.join("session.json");
    let Ok(raw) = fs::read(&db_path) else {
        return Ok(false);
    };
    let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(&raw) else {
        return Ok(false);
    };
    let Some(torrents) = val.get_mut("torrents").and_then(|v| v.as_object_mut()) else {
        return Ok(false);
    };
    let mut removed_hashes = Vec::new();
    let mut removed_keys = Vec::new();
    for (id_str, entry) in torrents.iter() {
        let matched = id_str.eq_ignore_ascii_case(key)
            || entry
                .get("info_hash")
                .and_then(|v| v.as_str())
                .is_some_and(|ih| infohash_matches_key(ih, key));
        if matched {
            removed_keys.push(id_str.clone());
            if let Some(ih) = entry.get("info_hash").and_then(|v| v.as_str()) {
                removed_hashes.push(ih.to_ascii_lowercase());
            }
        }
    }
    if removed_keys.is_empty() {
        return Ok(false);
    }
    for k in removed_keys {
        torrents.remove(&k);
    }
    let encoded = serde_json::to_vec(&val)
        .map_err(|e| format!("Failed serializing pruned session.json: {e}"))?;
    let tmp_path = persist_dir.join(format!(
        "session.json.{}.{}.tmp",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    if let Err(e) = fs::write(&tmp_path, &encoded) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed writing pruned session.json: {e}"));
    }
    enforce_private_permissions(&tmp_path, false);
    if let Err(e) = safe_replace(&tmp_path, &db_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed replacing pruned session.json: {e}"));
    }
    enforce_private_permissions(&db_path, false);
    for ih in removed_hashes {
        let _ = fs::remove_file(persist_dir.join(format!("{ih}.torrent")));
        let _ = fs::remove_file(persist_dir.join(format!("{ih}.bitv")));
    }
    Ok(true)
}

struct ManagedHandle {
    id: usize,
    handle: Arc<ManagedTorrent>,
    session: Arc<Session>,
    is_private: bool,
    op_epoch: Arc<AtomicU64>,
    op_lock: Arc<AsyncMutex<()>>,
}

struct NativeInfohashGuard<'a> {
    mgr: &'a NativeTorrentManager,
    key: String,
}

impl Drop for NativeInfohashGuard<'_> {
    fn drop(&mut self) {
        let mut inflight = self.mgr.inflight_infohashes.lock();
        if let Some((_, count)) = inflight.get_mut(&self.key) {
            if *count <= 1 {
                inflight.remove(&self.key);
            } else {
                *count -= 1;
            }
        }
    }
}

/// Lazily initialized pure-Rust BitTorrent manager backed by isolated public and private
/// `librqbit::Session` instances so private torrents/magnets never leak onto public DHT or LSD.
pub struct NativeTorrentManager {
    public_session: AsyncMutex<Option<Arc<Session>>>,
    public_session_dht_enabled: SyncMutex<Option<bool>>,
    private_session: AsyncMutex<Option<Arc<Session>>>,
    handles: RwLock<HashMap<String, ManagedHandle>>,
    inflight_infohashes: SyncMutex<HashMap<String, (bool, usize)>>,
    evicted_gids: SyncMutex<Vec<String>>,
    persistence_root: PathBuf,
}

impl Default for NativeTorrentManager {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeTorrentManager {
    pub fn new() -> Self {
        Self::with_persistence_root(default_persistence_root())
    }

    /// Construct a `NativeTorrentManager` storing fast-resume state under `persistence_root`
    /// (`session_public` / `session_private`). Useful for isolated tests and custom data dirs.
    pub fn with_persistence_root(persistence_root: PathBuf) -> Self {
        Self {
            public_session: AsyncMutex::new(None),
            public_session_dht_enabled: SyncMutex::new(None),
            private_session: AsyncMutex::new(None),
            handles: RwLock::new(HashMap::new()),
            inflight_infohashes: SyncMutex::new(HashMap::new()),
            evicted_gids: SyncMutex::new(Vec::new()),
            persistence_root,
        }
    }

    /// Return true if `infohash_hex` is currently tracked in memory, in-flight, or persisted
    /// on disk in either the public or private native `librqbit` session (even before lazy init).
    pub fn has_active_or_persisted_infohash(&self, infohash_hex: &str) -> bool {
        let key = infohash_hex.trim().to_ascii_lowercase();
        let canon = crate::bencode::canonical_infohash_key(&key);
        if canon.is_empty() {
            return false;
        }
        {
            let handles = self.handles.read();
            if handles.contains_key(&key)
                || handles.contains_key(&canon)
                || handles
                    .keys()
                    .any(|k| crate::bencode::canonical_infohash_key(k) == canon)
            {
                return true;
            }
        }
        {
            let inflight = self.inflight_infohashes.lock();
            if inflight.contains_key(&canon) {
                return true;
            }
        }
        for is_priv in [false, true] {
            let persist_dir = session_persistence_dir_in(&self.persistence_root, is_priv);
            if session_json_contains_gid(&persist_dir, &key)
                || (canon != key && session_json_contains_gid(&persist_dir, &canon))
            {
                return true;
            }
        }
        false
    }

    /// Return the embedded `librqbit` crate version.
    pub fn version() -> &'static str {
        librqbit::version()
    }

    /// Build `librqbit::SessionOptions` with fast-resume persistence enabled under the default
    /// `app_data_dir()/torrents/{session_public,session_private}` directories, strictly disabling
    /// DHT, LSD, and UPnP for private sessions.
    pub fn build_session_options(cfg: &NativeTorrentConfig, is_private: bool) -> SessionOptions {
        Self::build_session_options_with_persistence_root(
            cfg,
            is_private,
            &default_persistence_root(),
        )
    }

    /// Build `librqbit::SessionOptions` with fast-resume persistence isolated under
    /// `persistence_root/{session_public,session_private}`.
    pub fn build_session_options_with_persistence_root(
        cfg: &NativeTorrentConfig,
        is_private: bool,
        persistence_root: &Path,
    ) -> SessionOptions {
        let effective_private = is_private || cfg.private_mode;
        let persist_dir = session_persistence_dir_in(persistence_root, effective_private);
        let dht_cfg = if cfg.enable_dht && !effective_private {
            Some(DhtSessionConfig {
                bootstrap_addrs: None,
                port: Some(cfg.listen_port),
                persistence: None,
            })
        } else {
            None
        };

        // Private sessions bind an OS-assigned ephemeral port so they can run concurrently
        // alongside a public session bound to `cfg.listen_port` without EADDRINUSE collisions.
        let listen_addr = if effective_private {
            if cfg.ipv4_only {
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
            } else {
                SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
            }
        } else {
            cfg.listen_addr()
        };

        SessionOptions {
            dht: dht_cfg,
            disable_trackers: false,
            fastresume: true,
            persistence: Some(SessionPersistenceConfig::Json {
                folder: Some(persist_dir),
            }),
            listen: Some(ListenerOptions {
                mode: ListenerMode::TcpAndUtp,
                listen_addr,
                enable_upnp_port_forwarding: !effective_private,
                utp_opts: None,
                announce_port: None,
                ipv4_only: cfg.ipv4_only,
                max_pending_incoming_handshake_checks: 256,
            }),
            connect: cfg
                .peer_connection_options()
                .map(|peer_opts| ConnectionOptions {
                    peer_opts: Some(peer_opts),
                    ..ConnectionOptions::default()
                }),
            ratelimits: LimitsConfig {
                download_bps: kbps_to_non_zero_bps(cfg.dl_limit_kbps),
                upload_bps: kbps_to_non_zero_bps(cfg.ul_limit_kbps),
            },
            peer_limit: Some(cfg.max_peers.clamp(10, 500) as usize),
            disable_local_service_discovery: effective_private || !cfg.enable_dht,
            ipv4_only: cfg.ipv4_only,
            client_name_and_version: Some(format!("AetherDL/{}", aether_core::APP_VERSION)),
            ..SessionOptions::default()
        }
    }

    /// Lazily initialize (or reuse) the appropriate `librqbit::Session` (`public` vs `private`).
    ///
    /// Fails closed whenever `cfg.require_encryption == true`.
    pub async fn ensure_session(&self, cfg: &NativeTorrentConfig) -> Result<Arc<Session>, String> {
        self.ensure_session_for_privacy(cfg, cfg.private_mode).await
    }

    /// Lazily initialize (or reuse) the public or isolated private `librqbit::Session`.
    ///
    /// Fails closed BEFORE creating directories or opening sockets whenever
    /// `cfg.require_encryption == true`, because `librqbit` 9.1.0 does not implement
    /// forced BitTorrent MSE/PE peer encryption.
    pub async fn ensure_session_for_privacy(
        &self,
        cfg: &NativeTorrentConfig,
        is_private: bool,
    ) -> Result<Arc<Session>, String> {
        self.ensure_session_for_privacy_inner(cfg, is_private, None)
            .await
    }

    /// Shared guarded eviction & restart helper used by both `sync_dht()` and lazy
    /// `ensure_session_for_privacy()`.
    ///
    /// Checks both active torrents and concurrent public `inflight_infohashes` (excluding
    /// `caller_reserved_canon`'s single self-reservation when called during an add) before
    /// stopping the public session, and records every evicted public GID in `self.evicted_gids`.
    async fn maybe_restart_public_session_for_dht(
        &self,
        guard: &mut Option<Arc<Session>>,
        enable_dht: bool,
        caller_reserved_canon: Option<&str>,
        error_on_enable_deferred: bool,
    ) -> Result<(), String> {
        let Some(ref sess) = *guard else {
            return Ok(());
        };
        let prev_dht = *self.public_session_dht_enabled.lock();
        let Some(prev) = prev_dht else {
            return Ok(());
        };
        if prev == enable_dht {
            return Ok(());
        }

        let active_count = sess.with_torrents(|torrents| {
            torrents
                .filter(|(_, h)| {
                    matches!(
                        h.stats().state,
                        TorrentStatsState::Live | TorrentStatsState::Initializing { paused: false }
                    )
                })
                .count()
        });
        let has_other_inflight_public = {
            let inflight = self.inflight_infohashes.lock();
            inflight.iter().any(|(k, (is_priv, count))| {
                if *is_priv || *count == 0 {
                    return false;
                }
                match caller_reserved_canon {
                    Some(own) if k == own => *count > 1,
                    _ => true,
                }
            })
        };

        if active_count == 0 && !has_other_inflight_public {
            if let Some(old_sess) = guard.take() {
                let evicted: Vec<String> = {
                    let mut handles = self.handles.write();
                    let keys: Vec<String> = handles
                        .iter()
                        .filter(|(_, h)| !h.is_private)
                        .map(|(k, _)| k.clone())
                        .collect();
                    handles.retain(|_, h| h.is_private);
                    keys
                };
                if !evicted.is_empty() {
                    self.evicted_gids.lock().extend(evicted);
                }
                *self.public_session_dht_enabled.lock() = None;
                old_sess.stop().await;
            }
        } else if prev && !enable_dht {
            return Err(
                "Cannot disable DHT/LSD while active public native torrents are running; pause or stop them first."
                    .into(),
            );
        } else if error_on_enable_deferred && !prev && enable_dht {
            return Err(
                "DHT/LSD will take effect once active public native torrents are paused or finished."
                    .into(),
            );
        }
        Ok(())
    }

    async fn ensure_session_for_privacy_inner(
        &self,
        cfg: &NativeTorrentConfig,
        is_private: bool,
        caller_reserved_canon: Option<&str>,
    ) -> Result<Arc<Session>, String> {
        if cfg.require_encryption {
            return Err(NATIVE_ENCRYPTION_UNSUPPORTED_ERR.to_string());
        }

        let effective_private = is_private || cfg.private_mode;
        let slot = if effective_private {
            &self.private_session
        } else {
            &self.public_session
        };
        let mut guard = slot.lock().await;
        if !effective_private {
            self.maybe_restart_public_session_for_dht(
                &mut guard,
                cfg.enable_dht,
                caller_reserved_canon,
                false,
            )
            .await?;
        }
        if let Some(ref sess) = *guard {
            sess.ratelimits
                .set_download_bps(kbps_to_non_zero_bps(cfg.dl_limit_kbps));
            sess.ratelimits
                .set_upload_bps(kbps_to_non_zero_bps(cfg.ul_limit_kbps));
            return Ok(Arc::clone(sess));
        }

        let _ = fs::create_dir_all(&cfg.default_save_dir);
        let persist_dir = session_persistence_dir_in(&self.persistence_root, effective_private);
        ensure_private_dir(&persist_dir)?;

        let opts = Self::build_session_options_with_persistence_root(
            cfg,
            effective_private,
            &self.persistence_root,
        );
        let sess = Session::new_with_opts(cfg.default_save_dir.clone(), opts)
            .await
            .map_err(|e| format!("Failed to start native librqbit session: {e}"))?;

        // Re-index any torrents restored from fast-resume persistence so poll/pause/resume/remove work immediately.
        let restored: Vec<(usize, Arc<ManagedTorrent>)> = sess.with_torrents(|torrents| {
            torrents
                .map(|(id, handle)| (id, Arc::clone(handle)))
                .collect()
        });
        if !restored.is_empty() {
            let mut map = self.handles.write();
            for (id, handle) in restored {
                let gid = handle.info_hash().as_string().to_ascii_lowercase();
                let key = if gid.is_empty() { id.to_string() } else { gid };
                map.entry(key).or_insert_with(|| ManagedHandle {
                    id,
                    handle,
                    session: Arc::clone(&sess),
                    is_private: effective_private,
                    op_epoch: Arc::new(AtomicU64::new(0)),
                    op_lock: Arc::new(AsyncMutex::new(())),
                });
            }
        }

        if !effective_private {
            *self.public_session_dht_enabled.lock() = Some(cfg.enable_dht);
        }
        *guard = Some(Arc::clone(&sess));
        Ok(sess)
    }

    /// Atomically reserve `info_hash` for `target_is_private` and reject adding a torrent
    /// whose infohash is already in-flight, active, or persisted in the opposite session
    /// (public vs private) BEFORE lazily starting the target session.
    async fn ensure_no_cross_session_collision_and_reserve(
        &self,
        info_hash: &str,
        target_is_private: bool,
    ) -> Result<Option<NativeInfohashGuard<'_>>, String> {
        let raw_key = info_hash.trim().to_ascii_lowercase();
        let canon = crate::bencode::canonical_infohash_key(&raw_key);
        if canon.is_empty() {
            return Ok(None);
        }
        let target_label = if target_is_private {
            "private"
        } else {
            "public"
        };
        let opp_label = if target_is_private {
            "public"
        } else {
            "private"
        };

        let guard = {
            let mut inflight = self.inflight_infohashes.lock();
            if let Some(&(prev_priv, _)) = inflight.get(&canon)
                && prev_priv != target_is_private
            {
                return Err(format!(
                    "Torrent {raw_key} is already being added to the {opp_label} session and cannot be added to the {target_label} session; remove it first."
                ));
            }
            {
                let handles = self.handles.read();
                if let Some(entry) = handles
                    .get(&raw_key)
                    .or_else(|| handles.get(&canon))
                    .or_else(|| {
                        handles
                            .iter()
                            .find(|(k, _)| crate::bencode::canonical_infohash_key(k) == canon)
                            .map(|(_, v)| v)
                    })
                    && entry.is_private != target_is_private
                {
                    return Err(format!(
                        "Torrent {raw_key} is already active in the {opp_label} session and cannot be added to the {target_label} session; remove it first."
                    ));
                }
            }
            inflight
                .entry(canon.clone())
                .and_modify(|(_, count)| *count += 1)
                .or_insert((target_is_private, 1));
            NativeInfohashGuard {
                mgr: self,
                key: canon.clone(),
            }
        };

        let opp_slot = if target_is_private {
            &self.public_session
        } else {
            &self.private_session
        };
        let opp_guard = opp_slot.lock().await;
        if let Some(ref opp_sess) = *opp_guard {
            let exists_in_opp = opp_sess.with_torrents(|torrents| {
                for (_, h) in torrents {
                    let ih = h.info_hash().as_string();
                    if crate::bencode::canonical_infohash_key(&ih) == canon {
                        return true;
                    }
                }
                false
            });
            if exists_in_opp {
                return Err(format!(
                    "Torrent {raw_key} is already active in the {opp_label} session and cannot be added to the {target_label} session; remove it first."
                ));
            }
        } else {
            let opp_persist_dir =
                session_persistence_dir_in(&self.persistence_root, !target_is_private);
            if session_json_contains_gid(&opp_persist_dir, &raw_key)
                || (canon != raw_key && session_json_contains_gid(&opp_persist_dir, &canon))
            {
                return Err(format!(
                    "Torrent {raw_key} is already persisted in the {opp_label} session and cannot be added to the {target_label} session; remove it first."
                ));
            }
        }
        Ok(Some(guard))
    }

    fn all_non_padding_indices_from_handle(handle: &ManagedTorrent) -> Option<Vec<usize>> {
        handle
            .with_metadata(|meta| {
                let non_pad: Vec<usize> = meta
                    .file_infos
                    .iter()
                    .enumerate()
                    .filter(|(_, fi)| {
                        !fi.attrs.padding
                            && fi
                                .relative_filename
                                .components()
                                .next()
                                .is_none_or(|c| c.as_os_str() != ".pad")
                    })
                    .map(|(raw_idx, _)| raw_idx)
                    .collect();
                if non_pad.is_empty() {
                    (0..meta.file_infos.len()).collect()
                } else {
                    non_pad
                }
            })
            .ok()
    }

    fn translate_logical_indices_from_handle(
        handle: &ManagedTorrent,
        only_files: &[usize],
    ) -> Option<Result<Vec<usize>, String>> {
        handle
            .with_metadata(|meta| {
                let logical_to_raw: Vec<usize> = meta
                    .file_infos
                    .iter()
                    .enumerate()
                    .filter(|(_, fi)| {
                        !fi.attrs.padding
                            && fi
                                .relative_filename
                                .components()
                                .next()
                                .is_none_or(|c| c.as_os_str() != ".pad")
                    })
                    .map(|(raw_idx, _)| raw_idx)
                    .collect();
                if only_files.is_empty() {
                    return Err("Selective file list cannot be empty".into());
                }
                let mut raw_sel = Vec::with_capacity(only_files.len());
                for &idx in only_files {
                    let raw_idx = *logical_to_raw.get(idx).ok_or_else(|| {
                        format!(
                            "Selected file index {idx} is out of range (torrent has {} selectable files)",
                            logical_to_raw.len()
                        )
                    })?;
                    raw_sel.push(raw_idx);
                }
                Ok(raw_sel)
            })
            .ok()
    }

    /// Drain any GIDs invalidated when the public `librqbit` session was stopped (e.g. for DHT sync).
    pub fn take_evicted_gids(&self) -> Vec<String> {
        std::mem::take(&mut *self.evicted_gids.lock())
    }

    async fn register_response(
        &self,
        resp: AddTorrentResponse,
        session: Arc<Session>,
        is_private: bool,
        only_files: Option<Vec<usize>>,
        translate_logical: bool,
    ) -> Result<String, String> {
        let (id, handle, already_managed) = match resp {
            AddTorrentResponse::Added(id, h) => (id, h, false),
            AddTorrentResponse::AlreadyManaged(id, h) => (id, h, true),
            AddTorrentResponse::ListOnly(_) => {
                return Err("Torrent added in list-only mode unexpectedly".into());
            }
        };

        let gid = handle.info_hash().as_string().to_ascii_lowercase();
        let key = if gid.is_empty() { id.to_string() } else { gid };

        // Serialize `AlreadyManaged` mutations with any concurrent `pause`/`resume`/`remove`
        // on the existing handle so an in-flight pause loop cannot re-pause the re-added torrent.
        let existing_sync = self
            .handles
            .read()
            .get(&key)
            .map(|e| (Arc::clone(&e.op_epoch), Arc::clone(&e.op_lock)));
        let reused_op_lock = existing_sync
            .as_ref()
            .map(|(_, lock)| Arc::clone(lock))
            .unwrap_or_else(|| Arc::new(AsyncMutex::new(())));
        let _op_guard = if let Some((ref prev_epoch, ref prev_lock)) = existing_sync {
            let g = prev_lock.lock().await;
            prev_epoch.fetch_add(1, Ordering::AcqRel);
            Some(g)
        } else {
            None
        };

        if already_managed {
            // If paused while still initializing, unpause first so `wait_until_initialized()`
            // can complete before `update_only_files()` (librqbit rejects updating an initializing torrent).
            if matches!(
                handle.stats().state,
                TorrentStatsState::Initializing { paused: true }
            ) {
                session
                    .unpause(&handle)
                    .await
                    .map_err(|e| format!("librqbit unpause on re-add failed: {e}"))?;
            }
            if let Some(files) = only_files {
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    handle.wait_until_initialized(),
                )
                .await;
                let selected: HashSet<usize> = if translate_logical {
                    match Self::translate_logical_indices_from_handle(&handle, &files) {
                        Some(Ok(raw_sel)) => raw_sel.into_iter().collect(),
                        Some(Err(e)) => return Err(e),
                        None => files.into_iter().collect(),
                    }
                } else {
                    files.into_iter().collect()
                };
                session
                    .update_only_files(&handle, &selected)
                    .await
                    .map_err(|e| format!("librqbit update_only_files on re-add failed: {e}"))?;
            } else if handle.only_files().is_some() {
                // Re-adding an already-managed torrent with `only_files = None` means "download
                // all non-padding files" — clear any prior selective-file restriction without
                // re-selecting BEP 47 padding entries.
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    handle.wait_until_initialized(),
                )
                .await;
                if let Some(all_non_pad) = Self::all_non_padding_indices_from_handle(&handle)
                    && !all_non_pad.is_empty()
                {
                    let all_raw: HashSet<usize> = all_non_pad.into_iter().collect();
                    session
                        .update_only_files(&handle, &all_raw)
                        .await
                        .map_err(|e| {
                            format!(
                                "librqbit update_only_files (clear filter) on re-add failed: {e}"
                            )
                        })?;
                }
            }
            if matches!(
                handle.stats().state,
                TorrentStatsState::Paused | TorrentStatsState::Initializing { paused: true }
            ) {
                session
                    .unpause(&handle)
                    .await
                    .map_err(|e| format!("librqbit unpause on re-add failed: {e}"))?;
            }
        }

        // Verify the owning session was not stopped/replaced concurrently (e.g. shutdown or DHT sync)
        // before inserting the handle into `self.handles`.
        let session_still_current = {
            let slot = if is_private {
                &self.private_session
            } else {
                &self.public_session
            };
            let guard = slot.lock().await;
            guard.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &session))
        };
        if !session_still_current {
            return Err(
                "BitTorrent session restarted while adding torrent; retry to re-add".into(),
            );
        }

        let mut handles = self.handles.write();
        if let Some(prev) = handles.get(&key) {
            prev.op_epoch.fetch_add(1, Ordering::AcqRel);
        }
        handles.insert(
            key.clone(),
            ManagedHandle {
                id,
                handle,
                session,
                is_private,
                op_epoch: Arc::new(AtomicU64::new(0)),
                op_lock: reused_op_lock,
            },
        );
        Ok(key)
    }

    /// Add raw `.torrent` bytes to `save_dir` (routing private torrents to the isolated no-DHT/no-LSD
    /// session while enriching public torrents).
    pub async fn add_torrent_bytes(
        &self,
        raw: &[u8],
        save_dir: &Path,
        cfg: &NativeTorrentConfig,
    ) -> Result<String, String> {
        self.add_torrent_bytes_with_files(raw, save_dir, cfg, None)
            .await
    }

    /// Add raw `.torrent` bytes to `save_dir` with optional logical selective file indices
    /// (`only_files` into `TorrentMetadataInfo::files`), translating each logical index to its
    /// raw `.torrent` index (`TorrentFileEntry::raw_index`) to account for BEP 47 padding entries.
    pub async fn add_torrent_bytes_with_files(
        &self,
        raw: &[u8],
        save_dir: &Path,
        cfg: &NativeTorrentConfig,
        only_files: Option<Vec<usize>>,
    ) -> Result<String, String> {
        let parsed = parse_torrent_bytes(raw).map_err(|e| e.to_string())?;
        if cfg.require_encryption {
            return Err(NATIVE_ENCRYPTION_UNSUPPORTED_ERR.to_string());
        }
        let raw_only_files = only_files
            .as_deref()
            .map(|logical| translate_logical_file_indices(&parsed, logical))
            .transpose()?;
        let is_priv = cfg.private_mode || is_raw_torrent_private(raw, &[]);
        let _inflight_guard = self
            .ensure_no_cross_session_collision_and_reserve(&parsed.info_hash, is_priv)
            .await?;
        let sess = self
            .ensure_session_for_privacy_inner(
                cfg,
                is_priv,
                _inflight_guard.as_ref().map(|g| g.key.as_str()),
            )
            .await?;
        let _ = fs::create_dir_all(save_dir);
        let payload = if is_priv {
            raw.to_vec()
        } else {
            inject_trackers_into_torrent(raw, &[])
        };
        let opts = cfg.build_add_options_with_files(save_dir, raw_only_files.clone());
        let resp = sess
            .add_torrent(AddTorrent::from_bytes(payload), Some(opts))
            .await
            .map_err(|e| format!("librqbit add_torrent_bytes failed: {e}"))?;
        self.register_response(resp, sess, is_priv, raw_only_files, false)
            .await
    }

    /// Add a `magnet:?` URI to `save_dir` (routing private magnets to the isolated no-DHT/no-LSD
    /// session while enriching public magnets).
    pub async fn add_magnet(
        &self,
        magnet_url: &str,
        save_dir: &Path,
        cfg: &NativeTorrentConfig,
    ) -> Result<String, String> {
        self.add_magnet_with_files(magnet_url, save_dir, cfg, None)
            .await
    }

    /// Add a `magnet:?` URI to `save_dir` with optional selective file indices (`only_files`).
    pub async fn add_magnet_with_files(
        &self,
        magnet_url: &str,
        save_dir: &Path,
        cfg: &NativeTorrentConfig,
        only_files: Option<Vec<usize>>,
    ) -> Result<String, String> {
        let meta = validate_magnet_uri(magnet_url).map_err(|e| e.to_string())?;
        if cfg.require_encryption {
            return Err(NATIVE_ENCRYPTION_UNSUPPORTED_ERR.to_string());
        }
        if only_files.as_ref().is_some_and(Vec::is_empty) {
            return Err("Selective file list cannot be empty".into());
        }
        let clean_url = magnet_url.trim_matches(' ');
        let is_priv = cfg.private_mode || looks_like_private_magnet(&meta.trackers);
        let _inflight_guard = if let Some(norm_hash) = normalize_infohash_hex(&meta.info_hash) {
            self.ensure_no_cross_session_collision_and_reserve(&norm_hash, is_priv)
                .await?
        } else {
            None
        };
        let sess = self
            .ensure_session_for_privacy_inner(
                cfg,
                is_priv,
                _inflight_guard.as_ref().map(|g| g.key.as_str()),
            )
            .await?;
        let _ = fs::create_dir_all(save_dir);
        let target_url = if is_priv {
            clean_url.to_string()
        } else {
            enrich_magnet_trackers(clean_url)
        };
        let opts = cfg.build_add_options_with_files(save_dir, only_files.clone());
        let resp = sess
            .add_torrent(AddTorrent::from_url(target_url), Some(opts))
            .await
            .map_err(|e| format!("librqbit add_magnet failed: {e}"))?;
        self.register_response(resp, sess, is_priv, only_files, true)
            .await
    }

    /// Live-update the selected logical file indices (`only_files` into non-padding files) for
    /// an already-managed torrent, translating logical indices to raw `.torrent` file indices
    /// when BEP 47 padding entries are present in metadata.
    pub async fn update_only_files(&self, gid: &str, only_files: &[usize]) -> Result<(), String> {
        let key = gid.trim().to_ascii_lowercase();
        let entry = self
            .handles
            .read()
            .get(&key)
            .map(|e| (Arc::clone(&e.handle), Arc::clone(&e.session)));
        let Some((h, sess)) = entry else {
            return Err(format!("Torrent handle not found: {key}"));
        };
        if matches!(h.stats().state, TorrentStatsState::Initializing { .. }) {
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                h.wait_until_initialized(),
            )
            .await;
        }
        let translated_opt = Self::translate_logical_indices_from_handle(&h, only_files);
        let selected: HashSet<usize> = match translated_opt {
            Some(Ok(raw_sel)) => raw_sel.into_iter().collect(),
            Some(Err(e)) => return Err(e),
            None => only_files.iter().copied().collect(),
        };
        sess.update_only_files(&h, &selected)
            .await
            .map_err(|e| format!("librqbit update_only_files failed: {e}"))?;
        Ok(())
    }

    /// Return the currently selected file indices for a managed torrent, if restricted.
    pub fn only_files(&self, gid: &str) -> Option<Vec<usize>> {
        let key = gid.trim().to_ascii_lowercase();
        let handle = self
            .handles
            .read()
            .get(&key)
            .map(|entry| Arc::clone(&entry.handle))?;
        handle.only_files()
    }

    /// Poll live statistics for a managed torrent handle.
    pub fn poll_stats(&self, gid: &str) -> TorrentLiveStats {
        let key = gid.trim().to_ascii_lowercase();
        let handle = {
            let guard = self.handles.read();
            guard.get(&key).map(|entry| Arc::clone(&entry.handle))
        };
        let Some(h) = handle else {
            return TorrentLiveStats {
                gid: key,
                state: "removed".into(),
                ..TorrentLiveStats::default()
            };
        };

        let st = h.stats();
        let (speed_bps, upload_bps, seeders, peers) = if let Some(ref live) = st.live {
            (
                live.download_speed.as_bytes(),
                live.upload_speed.as_bytes(),
                live.snapshot.peer_stats.live_seeders,
                live.snapshot.peer_stats.live,
            )
        } else {
            (0, 0, 0, 0)
        };

        let state = match st.state {
            TorrentStatsState::Initializing { paused: true } => "paused",
            TorrentStatsState::Initializing { paused: false } => "initializing",
            TorrentStatsState::Paused => {
                if st.finished {
                    "complete"
                } else {
                    "paused"
                }
            }
            TorrentStatsState::Live => {
                if st.finished {
                    "seeding"
                } else {
                    "active"
                }
            }
            TorrentStatsState::Error => "error",
        };

        TorrentLiveStats {
            gid: key,
            name: h.name().unwrap_or_default(),
            state: state.into(),
            total_bytes: st.total_bytes,
            downloaded_bytes: st.progress_bytes,
            uploaded_bytes: st.uploaded_bytes,
            speed_bps,
            upload_bps,
            seeders,
            peers,
            is_finished: st.finished,
            error: st.error.unwrap_or_default(),
        }
    }

    /// Pause a running torrent on its owning session.
    pub async fn pause(&self, gid: &str) -> Result<(), String> {
        let key = gid.trim().to_ascii_lowercase();
        let entry = self.handles.read().get(&key).map(|e| {
            (
                Arc::clone(&e.handle),
                Arc::clone(&e.session),
                Arc::clone(&e.op_epoch),
                Arc::clone(&e.op_lock),
            )
        });
        let Some((h, sess, op_epoch, op_lock)) = entry else {
            return Ok(());
        };
        let my_epoch = op_epoch.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        let was_initializing = {
            let _op = op_lock.lock().await;
            if op_epoch.load(Ordering::Acquire) != my_epoch {
                return Ok(());
            }
            let was_init = matches!(h.stats().state, TorrentStatsState::Initializing { .. });
            if let Err(e) = sess.pause(&h).await
                && !e
                    .to_string()
                    .to_ascii_lowercase()
                    .contains("already paused")
            {
                return Err(format!("librqbit pause failed: {e}"));
            }
            // Guard against upstream librqbit's `Initializing -> Live` race occurring during
            // `sess.pause(&h)`'s `try_update_persistence_metadata().await`.
            if op_epoch.load(Ordering::Acquire) == my_epoch
                && matches!(h.stats().state, TorrentStatsState::Live)
            {
                let _ = sess.pause(&h).await;
                return Ok(());
            }
            was_init
        };
        // If still initializing (e.g. `store_initial_check().await` in flight), wait without
        // holding `op_lock` across sleeps so a concurrent `resume()`/`remove()` is never blocked.
        if was_initializing || matches!(h.stats().state, TorrentStatsState::Initializing { .. }) {
            for _ in 0..50 {
                tokio::task::yield_now().await;
                if op_epoch.load(Ordering::Acquire) != my_epoch {
                    break;
                }
                match h.stats().state {
                    TorrentStatsState::Live => {
                        let _op = op_lock.lock().await;
                        if op_epoch.load(Ordering::Acquire) == my_epoch
                            && matches!(h.stats().state, TorrentStatsState::Live)
                        {
                            let _ = sess.pause(&h).await;
                        }
                        break;
                    }
                    TorrentStatsState::Paused | TorrentStatsState::Error => break,
                    TorrentStatsState::Initializing { .. } => {
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                }
            }
            let _op = op_lock.lock().await;
            if op_epoch.load(Ordering::Acquire) == my_epoch
                && matches!(h.stats().state, TorrentStatsState::Live)
            {
                let _ = sess.pause(&h).await;
            }
        }
        Ok(())
    }

    /// Resume a paused torrent on its owning session.
    pub async fn resume(&self, gid: &str) -> Result<(), String> {
        let key = gid.trim().to_ascii_lowercase();
        let entry = self.handles.read().get(&key).map(|e| {
            (
                Arc::clone(&e.handle),
                Arc::clone(&e.session),
                Arc::clone(&e.op_epoch),
                Arc::clone(&e.op_lock),
            )
        });
        let Some((h, sess, op_epoch, op_lock)) = entry else {
            return Err(format!("Native torrent handle not found for GID {key}"));
        };
        let _op = op_lock.lock().await;
        op_epoch.fetch_add(1, Ordering::AcqRel);
        sess.unpause(&h)
            .await
            .map_err(|e| format!("librqbit resume failed: {e}"))?;
        Ok(())
    }

    /// Remove a torrent from its owning session, optionally deleting its downloaded files.
    ///
    /// Also checks uninitialized fast-resume persistence directories (`session_public` /
    /// `session_private`) on cold restart so a torrent deleted before lazy session startup
    /// is never resurrected later.
    pub async fn remove(&self, gid: &str, delete_files: bool) -> Result<(), String> {
        let key = gid.trim().to_ascii_lowercase();
        if key.is_empty() {
            return Ok(());
        }
        let existing = {
            let handles = self.handles.read();
            handles
                .get(&key)
                .map(|e| {
                    (
                        key.clone(),
                        e.id,
                        Arc::clone(&e.handle),
                        Arc::clone(&e.session),
                        Arc::clone(&e.op_epoch),
                        Arc::clone(&e.op_lock),
                    )
                })
                .or_else(|| {
                    handles
                        .iter()
                        .find(|(k, _)| infohash_matches_key(k, &key))
                        .map(|(k, e)| {
                            (
                                k.clone(),
                                e.id,
                                Arc::clone(&e.handle),
                                Arc::clone(&e.session),
                                Arc::clone(&e.op_epoch),
                                Arc::clone(&e.op_lock),
                            )
                        })
                })
        };
        if let Some((matched_key, id, handle, session, op_epoch, op_lock)) = existing {
            let _op = op_lock.lock().await;
            // Re-verify under `op_lock` that this exact handle registration (same `Arc<ManagedTorrent>`
            // and `Arc<AtomicU64>` generation) is still installed — prevents both duplicate removals
            // AND deleting a replacement torrent re-added concurrently with the same ID/session.
            let still_present = self.handles.read().get(&matched_key).is_some_and(|e| {
                e.id == id
                    && Arc::ptr_eq(&e.handle, &handle)
                    && Arc::ptr_eq(&e.session, &session)
                    && Arc::ptr_eq(&e.op_epoch, &op_epoch)
            });
            if !still_present {
                return Ok(());
            }
            op_epoch.fetch_add(1, Ordering::AcqRel);
            session
                .delete(TorrentIdOrHash::Id(id), delete_files)
                .await
                .map_err(|e| format!("librqbit delete failed: {e}"))?;
            // Only remove our exact generation entry from `self.handles`.
            let mut handles = self.handles.write();
            if handles.get(&matched_key).is_some_and(|e| {
                e.id == id
                    && Arc::ptr_eq(&e.handle, &handle)
                    && Arc::ptr_eq(&e.session, &session)
                    && Arc::ptr_eq(&e.op_epoch, &op_epoch)
            }) {
                handles.remove(&matched_key);
            }
            return Ok(());
        }

        // Not yet in `self.handles` (e.g. cold restart before lazy init): scan active sessions
        // and on-disk persistence stores so deleted torrents can never be resurrected later.
        for is_private in [false, true] {
            let slot = if is_private {
                &self.private_session
            } else {
                &self.public_session
            };
            let guard = slot.lock().await;
            if let Some(ref sess) = *guard {
                let matched_id = sess.with_torrents(|torrents| {
                    for (id, h) in torrents {
                        if infohash_matches_key(&h.info_hash().as_string(), &key)
                            || id.to_string() == key
                        {
                            return Some(id);
                        }
                    }
                    None
                });
                if let Some(id) = matched_id {
                    sess.delete(TorrentIdOrHash::Id(id), delete_files)
                        .await
                        .map_err(|e| format!("librqbit delete failed: {e}"))?;
                    return Ok(());
                }
                continue;
            }

            let persist_dir = session_persistence_dir_in(&self.persistence_root, is_private);
            if !session_json_contains_gid(&persist_dir, &key) {
                continue;
            }

            // Open a strictly offline temporary session (no DHT, no trackers, no listeners, no LSD)
            // so persisted torrent metadata + files are deleted cleanly without any network traffic.
            let offline_opts = SessionOptions {
                dht: None,
                disable_trackers: true,
                fastresume: true,
                persistence: Some(SessionPersistenceConfig::Json {
                    folder: Some(persist_dir.clone()),
                }),
                listen: None,
                disable_local_service_discovery: true,
                ..SessionOptions::default()
            };
            let temp_sess = Session::new_with_opts(persist_dir.clone(), offline_opts)
                .await
                .map_err(|e| {
                    format!("Failed opening offline persistence session for delete: {e}")
                })?;
            let matched = temp_sess.with_torrents(|torrents| {
                for (id, h) in torrents {
                    if infohash_matches_key(&h.info_hash().as_string(), &key)
                        || id.to_string() == key
                    {
                        return Some((id, Arc::clone(h)));
                    }
                }
                None
            });
            if let Some((id, handle)) = matched {
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    handle.wait_until_initialized(),
                )
                .await;
                let del_res = temp_sess
                    .delete(TorrentIdOrHash::Id(id), delete_files)
                    .await
                    .map_err(|e| format!("librqbit persisted delete failed: {e}"));
                temp_sess.stop().await;
                del_res?;
                return Ok(());
            }
            temp_sess.stop().await;
            if prune_unhydrated_session_json_entry(&persist_dir, &key)? {
                return Ok(());
            }
        }
        Ok(())
    }

    /// Update global download/upload bandwidth caps (0 = unlimited) across active sessions.
    pub async fn update_limits(&self, dl_limit_kbps: u64, ul_limit_kbps: u64) {
        self.update_limits_with_options(dl_limit_kbps, ul_limit_kbps, None, None)
            .await;
    }

    /// Update live knobs across active embedded `librqbit` 9.1.0 sessions.
    ///
    /// Live-applied immediately on both public and private sessions:
    /// - Global download and upload rate limits (`Session::ratelimits`).
    ///
    /// Note on `librqbit` 9.1.0 immutable per-torrent options:
    /// - `peer_limit` (`max_peers`) and `peer_max_request_window` (`sequential` tuning) are
    ///   captured immutably in `Session` and `ManagedTorrentOptions` when torrents are added;
    ///   subsequent `add_magnet*` / `add_torrent_bytes*` calls automatically apply updated
    ///   values from `NativeTorrentConfig`.
    pub async fn update_limits_with_options(
        &self,
        dl_limit_kbps: u64,
        ul_limit_kbps: u64,
        _max_peers: Option<u32>,
        _sequential: Option<bool>,
    ) {
        let dl = kbps_to_non_zero_bps(dl_limit_kbps);
        let ul = kbps_to_non_zero_bps(ul_limit_kbps);
        if let Some(ref sess) = *self.public_session.lock().await {
            sess.ratelimits.set_download_bps(dl);
            sess.ratelimits.set_upload_bps(ul);
        }
        if let Some(ref sess) = *self.private_session.lock().await {
            sess.ratelimits.set_download_bps(dl);
            sess.ratelimits.set_upload_bps(ul);
        }
    }

    /// Synchronize public-session DHT/LSD state live when Settings change or before resuming.
    /// Stops an idle/paused public `librqbit` session so it re-initializes with the updated
    /// DHT/LSD flag (preserving paused/completed torrents via fast-resume persistence);
    /// fails closed if active public downloads are still transferring and DHT is being disabled.
    pub async fn sync_dht(&self, enable_dht: bool) -> Result<(), String> {
        let mut guard = self.public_session.lock().await;
        self.maybe_restart_public_session_for_dht(&mut guard, enable_dht, None, true)
            .await
    }

    /// Gracefully stop both public and private embedded `librqbit` sessions.
    pub async fn shutdown(&self) {
        self.handles.write().clear();
        self.inflight_infohashes.lock().clear();
        let pub_sess = self.public_session.lock().await.take();
        *self.public_session_dht_enabled.lock() = None;
        if let Some(s) = pub_sess {
            s.stop().await;
        }
        let priv_sess = self.private_session.lock().await.take();
        if let Some(s) = priv_sess {
            s.stop().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use crate::bencode::{BencodeValue, bencode};

    fn sample_single_file_torrent() -> Vec<u8> {
        let mut info = BTreeMap::new();
        info.insert(b"length".to_vec(), BencodeValue::Int(64));
        info.insert(
            b"name".to_vec(),
            BencodeValue::Bytes(b"sample.bin".to_vec()),
        );
        info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
        info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0xAA; 20]));
        let mut root = BTreeMap::new();
        root.insert(b"info".to_vec(), BencodeValue::Dict(info));
        bencode(&BencodeValue::Dict(root))
    }

    fn sample_multi_file_torrent() -> Vec<u8> {
        let make_file = |name: &[u8], len: i64| {
            let mut d = BTreeMap::new();
            d.insert(b"length".to_vec(), BencodeValue::Int(len));
            d.insert(
                b"path".to_vec(),
                BencodeValue::List(vec![BencodeValue::Bytes(name.to_vec())]),
            );
            BencodeValue::Dict(d)
        };
        let mut info = BTreeMap::new();
        info.insert(b"name".to_vec(), BencodeValue::Bytes(b"pack".to_vec()));
        info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
        info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0xBB; 20]));
        info.insert(
            b"files".to_vec(),
            BencodeValue::List(vec![
                make_file(b"a.txt", 100),
                make_file(b"b.txt", 200),
                make_file(b"c.txt", 300),
            ]),
        );
        let mut root = BTreeMap::new();
        root.insert(b"info".to_vec(), BencodeValue::Dict(info));
        bencode(&BencodeValue::Dict(root))
    }

    #[test]
    fn native_config_maps_settings_listen_addr_sequential_and_only_files() {
        let settings = AppSettings {
            download_dir: "/tmp/aether-dl-test".into(),
            torrent_enable_dht: false,
            torrent_listen_port: 51413,
            torrent_max_peers: 150,
            speed_limit_kbps: 2048,
            torrent_upload_limit_kbps: 512,
            torrent_require_encryption: true,
            torrent_sequential: true,
            ..AppSettings::default()
        };

        let mut cfg = NativeTorrentConfig::from_settings(&settings);
        assert_eq!(cfg.default_save_dir, PathBuf::from("/tmp/aether-dl-test"));
        assert!(!cfg.enable_dht);
        assert_eq!(cfg.listen_port, 51413);
        assert_eq!(cfg.max_peers, 150);
        assert_eq!(cfg.dl_limit_kbps, 2048);
        assert_eq!(cfg.ul_limit_kbps, 512);
        assert!(cfg.require_encryption);
        assert!(cfg.sequential);

        // Dual-stack [::]:port by default, 0.0.0.0:port when ipv4_only == true
        assert_eq!(
            cfg.listen_addr(),
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 51413))
        );
        cfg.ipv4_only = true;
        assert_eq!(
            cfg.listen_addr(),
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 51413))
        );

        // Sequential mode applies tighter request window in AddTorrentOptions
        let add_seq = cfg.build_add_options(Path::new("/tmp/out"));
        assert_eq!(add_seq.peer_limit, Some(150));
        assert!(add_seq.only_files.is_none());
        assert_eq!(
            add_seq.peer_opts.and_then(|p| p.max_request_window),
            Some(32)
        );

        // Selective file indices propagate cleanly into AddTorrentOptions::only_files
        let add_sel = cfg.build_add_options_with_files(Path::new("/tmp/out"), Some(vec![0, 2]));
        assert_eq!(add_sel.only_files, Some(vec![0, 2]));

        cfg.sequential = false;
        let add_non_seq = cfg.build_add_options(Path::new("/tmp/out"));
        assert!(add_non_seq.peer_opts.is_none());
    }

    #[tokio::test]
    async fn native_manager_lazy_state_and_clean_shutdown() {
        assert!(!NativeTorrentManager::version().is_empty());
        let dir = tempfile::tempdir().unwrap();
        let mgr = NativeTorrentManager::with_persistence_root(dir.path().to_path_buf());
        let stats = mgr.poll_stats("0123456789abcdef0123456789abcdef01234567");
        assert_eq!(stats.state, "removed");
        mgr.update_limits(1024, 512).await;
        mgr.shutdown().await;
    }

    #[test]
    fn private_session_options_strictly_disable_dht_lsd_upnp_and_isolate_persistence() {
        let root = Path::new("/tmp/aether-persist-root");
        let cfg = NativeTorrentConfig {
            enable_dht: true,
            private_mode: false,
            listen_port: 6881,
            ..NativeTorrentConfig::default()
        };

        let pub_opts =
            NativeTorrentManager::build_session_options_with_persistence_root(&cfg, false, root);
        assert!(pub_opts.fastresume, "public session MUST enable fastresume");
        assert!(pub_opts.dht.is_some());
        assert!(!pub_opts.disable_local_service_discovery);
        assert!(
            pub_opts
                .listen
                .as_ref()
                .unwrap()
                .enable_upnp_port_forwarding
        );
        assert_eq!(pub_opts.listen.as_ref().unwrap().listen_addr.port(), 6881);
        match &pub_opts.persistence {
            Some(SessionPersistenceConfig::Json { folder: Some(f) }) => {
                assert_eq!(f, &root.join("session_public"));
            }
            _ => panic!("expected Json persistence folder session_public"),
        }

        let priv_opts =
            NativeTorrentManager::build_session_options_with_persistence_root(&cfg, true, root);
        assert!(
            priv_opts.fastresume,
            "private session MUST enable fastresume"
        );
        assert!(priv_opts.dht.is_none(), "private session MUST disable DHT");
        assert!(
            priv_opts.disable_local_service_discovery,
            "private session MUST disable LSD"
        );
        assert!(
            !priv_opts
                .listen
                .as_ref()
                .unwrap()
                .enable_upnp_port_forwarding,
            "private session MUST disable UPnP"
        );
        assert_eq!(
            priv_opts.listen.as_ref().unwrap().listen_addr.port(),
            0,
            "private session uses ephemeral port to avoid colliding with public session"
        );
        match &priv_opts.persistence {
            Some(SessionPersistenceConfig::Json { folder: Some(f) }) => {
                assert_eq!(f, &root.join("session_private"));
            }
            _ => panic!("expected Json persistence folder session_private"),
        }
    }

    #[tokio::test]
    async fn native_manager_isolates_private_session_persistence_and_updates_limits_live() {
        let dir = tempfile::tempdir().unwrap();
        let persist_root = dir.path().join("torrents");
        let cfg = NativeTorrentConfig {
            default_save_dir: dir.path().join("dl"),
            enable_dht: false, // avoid real DHT bootstrap traffic in unit test
            listen_port: 0,
            private_mode: false,
            dl_limit_kbps: 500,
            ul_limit_kbps: 100,
            ..NativeTorrentConfig::default()
        };
        let mgr = NativeTorrentManager::with_persistence_root(persist_root.clone());
        let pub_sess = mgr.ensure_session_for_privacy(&cfg, false).await.unwrap();
        let priv_sess = mgr.ensure_session_for_privacy(&cfg, true).await.unwrap();
        assert!(
            !Arc::ptr_eq(&pub_sess, &priv_sess),
            "public and private sessions MUST be distinct instances"
        );
        assert!(priv_sess.get_dht().is_none());
        assert!(persist_root.join("session_public").is_dir());
        assert!(persist_root.join("session_private").is_dir());

        // Live rate-limit updates apply immediately to both public and private sessions
        mgr.update_limits_with_options(2048, 512, Some(120), Some(true))
            .await;
        assert_eq!(
            pub_sess.ratelimits.get_download_bps().map(NonZeroU32::get),
            Some(2048 * 1024)
        );
        assert_eq!(
            pub_sess.ratelimits.get_upload_bps().map(NonZeroU32::get),
            Some(512 * 1024)
        );
        assert_eq!(
            priv_sess.ratelimits.get_download_bps().map(NonZeroU32::get),
            Some(2048 * 1024)
        );
        assert_eq!(
            priv_sess.ratelimits.get_upload_bps().map(NonZeroU32::get),
            Some(512 * 1024)
        );

        // Setting 0 removes limits live
        mgr.update_limits(0, 0).await;
        assert!(pub_sess.ratelimits.get_download_bps().is_none());
        assert!(priv_sess.ratelimits.get_upload_bps().is_none());

        mgr.shutdown().await;
    }

    #[tokio::test]
    async fn native_manager_fails_closed_when_require_encryption_is_true() {
        let dir = tempfile::tempdir().unwrap();
        let persist_root = dir.path().join("torrents");
        let cfg = NativeTorrentConfig {
            default_save_dir: dir.path().join("dl"),
            enable_dht: false,
            listen_port: 0,
            require_encryption: true,
            ..NativeTorrentConfig::default()
        };
        let mgr = NativeTorrentManager::with_persistence_root(persist_root.clone());
        let valid_magnet = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=Iso";
        let valid_torrent = sample_single_file_torrent();

        let err_sess = mgr.ensure_session(&cfg).await.err().unwrap();
        assert_eq!(err_sess, NATIVE_ENCRYPTION_UNSUPPORTED_ERR);

        let err_priv_sess = mgr
            .ensure_session_for_privacy(&cfg, true)
            .await
            .err()
            .unwrap();
        assert_eq!(err_priv_sess, NATIVE_ENCRYPTION_UNSUPPORTED_ERR);

        let err_mag = mgr
            .add_magnet(valid_magnet, &cfg.default_save_dir, &cfg)
            .await
            .unwrap_err();
        assert_eq!(err_mag, NATIVE_ENCRYPTION_UNSUPPORTED_ERR);

        let err_tor = mgr
            .add_torrent_bytes(&valid_torrent, &cfg.default_save_dir, &cfg)
            .await
            .unwrap_err();
        assert_eq!(err_tor, NATIVE_ENCRYPTION_UNSUPPORTED_ERR);

        // Zero session initialization or persistence directory creation occurred
        assert!(mgr.public_session.lock().await.is_none());
        assert!(mgr.private_session.lock().await.is_none());
        assert!(!persist_root.exists());
    }

    #[tokio::test]
    async fn native_manager_supports_selective_only_files_add_and_live_update() {
        let dir = tempfile::tempdir().unwrap();
        let persist_root = dir.path().join("torrents");
        let save_dir = dir.path().join("dl");
        let cfg = NativeTorrentConfig {
            default_save_dir: save_dir.clone(),
            enable_dht: false,
            listen_port: 0,
            private_mode: true, // keep strictly isolated (no trackers/DHT/LSD)
            ..NativeTorrentConfig::default()
        };
        let mgr = NativeTorrentManager::with_persistence_root(persist_root);
        let raw = sample_multi_file_torrent();

        let gid = mgr
            .add_torrent_bytes_with_files(&raw, &save_dir, &cfg, Some(vec![0, 2]))
            .await
            .unwrap();
        let mut initial = mgr.only_files(&gid).unwrap();
        initial.sort_unstable();
        assert_eq!(initial, vec![0, 2]);

        // Live-update selected files to [1]
        mgr.update_only_files(&gid, &[1]).await.unwrap();
        assert_eq!(mgr.only_files(&gid), Some(vec![1]));

        mgr.remove(&gid, false).await.unwrap();
        mgr.shutdown().await;
    }

    #[tokio::test]
    async fn native_manager_rejects_invalid_magnets_and_torrents_before_starting_session() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = NativeTorrentConfig {
            default_save_dir: dir.path().to_path_buf(),
            enable_dht: false,
            listen_port: 0,
            ..NativeTorrentConfig::default()
        };
        let mgr = NativeTorrentManager::with_persistence_root(dir.path().join("torrents"));
        let hex40 = "0123456789abcdef0123456789abcdef01234567";

        for bad_magnet in [
            format!("http://127.0.0.1:9222/json?xt=urn:btih:{hex40}"),
            "/etc/passwd".to_string(),
            format!("magnet:?xt=urn:btih:{hex40}\nhttp://127.0.0.1:9222/json"),
            format!("magnet:?xt=urn:btih:{hex40}%0ahttp://127.0.0.1:9222/json"),
            "magnet:?dn=NoHash".to_string(),
        ] {
            let err = mgr
                .add_magnet(&bad_magnet, dir.path(), &cfg)
                .await
                .expect_err(&format!("NativeTorrentManager must reject {bad_magnet:?}"));
            assert!(
                err.contains("Invalid magnet URI"),
                "unexpected error for {bad_magnet:?}: {err}"
            );
        }

        // Malformed bencode & traversal info["name"] must fail BEFORE starting any session
        let mut bad_info = BTreeMap::new();
        bad_info.insert(b"length".to_vec(), BencodeValue::Int(64));
        bad_info.insert(b"name".to_vec(), BencodeValue::Bytes(b"../escape".to_vec()));
        bad_info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
        bad_info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0u8; 20]));
        let mut bad_root = BTreeMap::new();
        bad_root.insert(b"info".to_vec(), BencodeValue::Dict(bad_info));
        let traversal_torrent = bencode(&BencodeValue::Dict(bad_root));

        for bad_bytes in [&b"not bencode"[..], traversal_torrent.as_slice()] {
            assert!(
                mgr.add_torrent_bytes(bad_bytes, dir.path(), &cfg)
                    .await
                    .is_err(),
                "NativeTorrentManager must reject malformed/traversal .torrent bytes"
            );
        }

        assert!(
            mgr.public_session.lock().await.is_none(),
            "public librqbit session must never be initialized on rejected inputs"
        );
        assert!(
            mgr.private_session.lock().await.is_none(),
            "private librqbit session must never be initialized on rejected inputs"
        );
    }

    #[tokio::test]
    async fn already_managed_readd_updates_only_files_and_unpauses() {
        let dir = tempfile::tempdir().unwrap();
        let save_dir = dir.path().join("dl");
        let cfg = NativeTorrentConfig {
            default_save_dir: save_dir.clone(),
            enable_dht: false,
            listen_port: 0,
            private_mode: true,
            ..NativeTorrentConfig::default()
        };
        let mgr = NativeTorrentManager::with_persistence_root(dir.path().join("torrents"));
        let raw = sample_multi_file_torrent();

        let gid = mgr
            .add_torrent_bytes_with_files(&raw, &save_dir, &cfg, Some(vec![0]))
            .await
            .unwrap();
        assert_eq!(mgr.only_files(&gid), Some(vec![0]));

        mgr.pause(&gid).await.unwrap();
        assert_eq!(mgr.poll_stats(&gid).state, "paused");

        // Re-adding AlreadyManaged torrent with updated only_files MUST apply the new selection AND unpause!
        let gid2 = mgr
            .add_torrent_bytes_with_files(&raw, &save_dir, &cfg, Some(vec![1, 2]))
            .await
            .unwrap();
        assert_eq!(gid2, gid);
        let mut sel = mgr.only_files(&gid).unwrap();
        sel.sort_unstable();
        assert_eq!(sel, vec![1, 2]);
        assert_ne!(
            mgr.poll_stats(&gid).state,
            "paused",
            "re-adding paused AlreadyManaged torrent must unpause it"
        );

        mgr.remove(&gid, false).await.unwrap();
        mgr.shutdown().await;
    }

    #[tokio::test]
    async fn cold_restart_remove_deletes_persisted_torrent_and_prevents_resurrection() {
        let dir = tempfile::tempdir().unwrap();
        let persist_root = dir.path().join("torrents");
        let save_dir = dir.path().join("dl");
        fs::create_dir_all(&save_dir).unwrap();
        let cfg = NativeTorrentConfig {
            default_save_dir: save_dir.clone(),
            enable_dht: false,
            listen_port: 0,
            private_mode: true,
            ..NativeTorrentConfig::default()
        };
        let raw = sample_single_file_torrent();

        // Session 1: add torrent, write payload file, then shut down cleanly (persisting session.json)
        let gid = {
            let mgr1 = NativeTorrentManager::with_persistence_root(persist_root.clone());
            let g = mgr1.add_torrent_bytes(&raw, &save_dir, &cfg).await.unwrap();
            let payload_file = save_dir.join("sample.bin");
            fs::write(&payload_file, vec![0x42u8; 64]).unwrap();
            mgr1.shutdown().await;
            g
        };

        let priv_persist = session_persistence_dir_in(&persist_root, true);
        assert!(
            session_json_contains_gid(&priv_persist, &gid),
            "persisted session_private/session.json must contain {gid} after shutdown"
        );

        // Session 2 (cold restart BEFORE lazy init): remove(gid, true) must clean disk + persistence!
        let mgr2 = NativeTorrentManager::with_persistence_root(persist_root.clone());
        assert!(mgr2.private_session.lock().await.is_none());
        mgr2.remove(&gid, true).await.unwrap();

        assert!(
            !session_json_contains_gid(&priv_persist, &gid),
            "cold-restart remove MUST erase {gid} from session_private/session.json"
        );
        assert!(
            !save_dir.join("sample.bin").exists(),
            "cold-restart remove(delete_files=true) MUST delete downloaded payload file"
        );

        // Lazy startup later MUST NOT resurrect the deleted torrent!
        let _sess = mgr2.ensure_session_for_privacy(&cfg, true).await.unwrap();
        assert_eq!(mgr2.poll_stats(&gid).state, "removed");
        mgr2.shutdown().await;
    }

    #[tokio::test]
    async fn cross_session_public_and_private_infohash_collision_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let save_dir = dir.path().join("dl");
        let pub_cfg = NativeTorrentConfig {
            default_save_dir: save_dir.clone(),
            enable_dht: false,
            listen_port: 0,
            private_mode: false,
            ..NativeTorrentConfig::default()
        };
        let priv_cfg = NativeTorrentConfig {
            private_mode: true,
            ..pub_cfg.clone()
        };
        let mgr = NativeTorrentManager::with_persistence_root(dir.path().join("torrents"));
        let raw = sample_single_file_torrent();

        let gid = mgr
            .add_torrent_bytes(&raw, &save_dir, &pub_cfg)
            .await
            .unwrap();
        let err = mgr
            .add_torrent_bytes(&raw, &save_dir, &priv_cfg)
            .await
            .expect_err("adding same infohash to opposite session must fail cleanly");
        assert!(
            err.contains("already active in the public session"),
            "unexpected collision error: {err}"
        );
        assert_ne!(mgr.poll_stats(&gid).state, "removed");

        mgr.remove(&gid, false).await.unwrap();
        mgr.shutdown().await;
    }

    #[tokio::test]
    async fn magnet_empty_only_files_fails_before_session_start_and_readd_clears_file_filter() {
        let dir = tempfile::tempdir().unwrap();
        let persist_root = dir.path().join("torrents");
        let save_dir = dir.path().join("dl");
        fs::create_dir_all(&save_dir).unwrap();
        let cfg = NativeTorrentConfig {
            default_save_dir: save_dir.clone(),
            enable_dht: false,
            listen_port: 0,
            private_mode: true,
            ..NativeTorrentConfig::default()
        };
        let mgr = NativeTorrentManager::with_persistence_root(persist_root.clone());

        // 1. Empty selective file list on magnet MUST fail BEFORE lazily starting any session
        let magnet = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=test";
        let err = mgr
            .add_magnet_with_files(magnet, &save_dir, &cfg, Some(Vec::new()))
            .await
            .expect_err("empty only_files on magnet must fail closed");
        assert!(err.contains("cannot be empty"));
        assert!(
            mgr.private_session.lock().await.is_none(),
            "failed empty only_files must not lazily start librqbit session"
        );

        // 2. Re-adding an already-managed multi-file torrent with `only_files = None` clears prior filter
        let mut f0 = BTreeMap::new();
        f0.insert(b"length".to_vec(), BencodeValue::Int(32));
        f0.insert(
            b"path".to_vec(),
            BencodeValue::List(vec![BencodeValue::Bytes(b"a.bin".to_vec())]),
        );
        let mut f1 = BTreeMap::new();
        f1.insert(b"length".to_vec(), BencodeValue::Int(32));
        f1.insert(
            b"path".to_vec(),
            BencodeValue::List(vec![BencodeValue::Bytes(b"b.bin".to_vec())]),
        );
        let mut info = BTreeMap::new();
        info.insert(
            b"files".to_vec(),
            BencodeValue::List(vec![BencodeValue::Dict(f0), BencodeValue::Dict(f1)]),
        );
        info.insert(b"name".to_vec(), BencodeValue::Bytes(b"bundle".to_vec()));
        info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
        info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0xBB; 20]));
        info.insert(b"private".to_vec(), BencodeValue::Int(1));
        let mut root = BTreeMap::new();
        root.insert(b"info".to_vec(), BencodeValue::Dict(info));
        let raw_multi = bencode(&BencodeValue::Dict(root));

        let gid = mgr
            .add_torrent_bytes_with_files(&raw_multi, &save_dir, &cfg, Some(vec![0]))
            .await
            .unwrap();
        assert_eq!(mgr.only_files(&gid), Some(vec![0]));
        assert!(mgr.has_active_or_persisted_infohash(&gid));

        // Re-add with `only_files = None` (download ALL files)
        let gid2 = mgr
            .add_torrent_bytes_with_files(&raw_multi, &save_dir, &cfg, None)
            .await
            .unwrap();
        assert_eq!(gid2, gid);
        let after = mgr.only_files(&gid).unwrap_or_default();
        assert!(
            after.is_empty() || (after.contains(&0) && after.contains(&1)),
            "re-adding with only_files=None must enable all files, got {after:?}"
        );

        mgr.remove(&gid, false).await.unwrap();
        mgr.shutdown().await;
    }

    fn make_single_file_test_torrent(name: &str, len: i64, is_private: bool) -> Vec<u8> {
        let mut info = BTreeMap::new();
        info.insert(b"length".to_vec(), BencodeValue::Int(len));
        info.insert(
            b"name".to_vec(),
            BencodeValue::Bytes(name.as_bytes().to_vec()),
        );
        info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
        info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0xCC; 20]));
        if is_private {
            info.insert(b"private".to_vec(), BencodeValue::Int(1));
        }
        let mut root = BTreeMap::new();
        root.insert(b"info".to_vec(), BencodeValue::Dict(info));
        bencode(&BencodeValue::Dict(root))
    }

    #[tokio::test]
    async fn remove_generation_check_does_not_delete_concurrently_readded_torrent() {
        let dir = tempfile::tempdir().unwrap();
        let persist_dir = dir.path().join("persist");
        let save_dir = dir.path().join("dl");
        fs::create_dir_all(&save_dir).unwrap();
        let cfg = NativeTorrentConfig {
            default_save_dir: save_dir.clone(),
            listen_port: 0,
            enable_dht: false,
            private_mode: true,
            ..NativeTorrentConfig::default()
        };
        let raw = make_single_file_test_torrent("gen-guard.bin", 32, true);
        let mgr = Arc::new(NativeTorrentManager::with_persistence_root(persist_dir));

        let gid = mgr.add_torrent_bytes(&raw, &save_dir, &cfg).await.unwrap();
        let file_path = save_dir.join("gen-guard.bin");
        fs::write(&file_path, b"keep-me-after-readd").unwrap();

        // Hold `op_lock` so a concurrent `remove(&gid, true)` captures the OLD generation
        // `(id, handle, session, op_epoch, op_lock)` and parks waiting for `op_lock`.
        let old_lock = {
            let handles = mgr.handles.read();
            Arc::clone(&handles.get(&gid).unwrap().op_lock)
        };
        let held = old_lock.lock().await;

        let mgr_rm = Arc::clone(&mgr);
        let gid_rm = gid.clone();
        let rm_task = tokio::spawn(async move { mgr_rm.remove(&gid_rm, true).await });
        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;

        // While the stale `remove` is waiting on `old_lock`, simulate a replacement re-add
        // installing a new `op_epoch` Arc for the same `(id, session, key)` (just like
        // `register_response` does on `AlreadyManaged` or delete-then-readd reusing `id`).
        {
            let mut handles = mgr.handles.write();
            let entry = handles.get_mut(&gid).unwrap();
            entry.op_epoch = Arc::new(AtomicU64::new(0));
        }
        drop(held);

        rm_task.await.unwrap().unwrap();
        assert!(
            mgr.handles.read().contains_key(&gid),
            "stale remove() must NOT delete a concurrently re-added replacement handle"
        );
        assert!(
            file_path.exists(),
            "stale remove(..., delete_files=true) must NOT delete the replacement torrent's files"
        );

        mgr.remove(&gid, false).await.unwrap();
        mgr.shutdown().await;
    }

    #[tokio::test]
    async fn lazy_dht_restart_records_evicted_gids_and_respects_other_inflight_public_adds() {
        let dir = tempfile::tempdir().unwrap();
        let persist_dir = dir.path().join("persist");
        let save_dir = dir.path().join("dl");
        fs::create_dir_all(&save_dir).unwrap();
        let mut cfg = NativeTorrentConfig {
            default_save_dir: save_dir.clone(),
            listen_port: 0,
            enable_dht: true,
            private_mode: false,
            ..NativeTorrentConfig::default()
        };
        let raw = make_single_file_test_torrent("dht-evict.bin", 32, false);
        let mgr = NativeTorrentManager::with_persistence_root(persist_dir);

        let gid = mgr.add_torrent_bytes(&raw, &save_dir, &cfg).await.unwrap();
        mgr.pause(&gid).await.unwrap();

        // 1. When ANOTHER public infohash is in-flight, lazy DHT disable MUST fail closed
        //    instead of stopping the public session under the concurrent add.
        mgr.inflight_infohashes.lock().insert(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            (false, 1),
        );
        cfg.enable_dht = false;
        let err = match mgr
            .ensure_session_for_privacy_inner(
                &cfg,
                false,
                Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            )
            .await
        {
            Err(e) => e,
            Ok(_) => {
                panic!("lazy DHT disable must fail closed when another public add is in-flight")
            }
        };
        assert!(err.contains("Cannot disable DHT/LSD"));
        assert!(mgr.take_evicted_gids().is_empty());

        // 2. Once only the caller's own reservation (or none) is present and active_count == 0,
        //    lazy DHT restart stops the old public session AND records the evicted GID!
        mgr.inflight_infohashes.lock().clear();
        mgr.inflight_infohashes.lock().insert(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            (false, 1),
        );
        let _new_sess = mgr
            .ensure_session_for_privacy_inner(
                &cfg,
                false,
                Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            )
            .await
            .expect("caller's own single reservation must not block lazy DHT restart");
        mgr.inflight_infohashes.lock().clear();

        let evicted = mgr.take_evicted_gids();
        assert!(
            evicted.contains(&gid),
            "lazy DHT restart must record evicted public GID {gid}, got {evicted:?}"
        );
        mgr.shutdown().await;
    }
}
