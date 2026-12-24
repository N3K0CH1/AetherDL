// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Embedded pure-Rust BitTorrent backend powered by `librqbit` 9.1.0.
//!
//! Works out of the box on both Linux and Windows with zero C++ dependencies,
//! lazy shared `Session` initialization, DHT/port/peer/rate-limit controls,
//! live stats polling, pause/resume/remove, and clean shutdown.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aether_core::models::AppSettings;
use aether_core::platform::default_download_dir;
use librqbit::api::TorrentIdOrHash;
use librqbit::limits::LimitsConfig;
use librqbit::{
    AddTorrent, AddTorrentOptions, AddTorrentResponse, ConnectionOptions, DhtSessionConfig,
    ListenerMode, ListenerOptions, ManagedTorrent, PeerConnectionOptions, Session, SessionOptions,
    TorrentStatsState,
};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex as AsyncMutex;
use tracing::warn;

use crate::bencode::{
    enrich_magnet_trackers, inject_trackers_into_torrent, is_raw_torrent_private,
    looks_like_private_magnet, parse_torrent_bytes, validate_magnet_uri,
};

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
    /// Require BitTorrent MSE/PE transport encryption on external RPC daemons.
    ///
    /// Note: embedded `librqbit` 9.1.0 does not implement MSE/PE protocol encryption;
    /// `ensure_session` logs a warning when enabled on the native backend.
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
        AddTorrentOptions {
            overwrite: true,
            output_folder: Some(save_dir.to_string_lossy().into_owned()),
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

struct ManagedHandle {
    id: usize,
    handle: Arc<ManagedTorrent>,
    session: Arc<Session>,
}

/// Lazily initialized pure-Rust BitTorrent manager backed by isolated public and private
/// `librqbit::Session` instances so private torrents/magnets never leak onto public DHT or LSD.
pub struct NativeTorrentManager {
    public_session: AsyncMutex<Option<Arc<Session>>>,
    private_session: AsyncMutex<Option<Arc<Session>>>,
    handles: RwLock<HashMap<String, ManagedHandle>>,
}

impl Default for NativeTorrentManager {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeTorrentManager {
    pub fn new() -> Self {
        Self {
            public_session: AsyncMutex::new(None),
            private_session: AsyncMutex::new(None),
            handles: RwLock::new(HashMap::new()),
        }
    }

    /// Return the embedded `librqbit` crate version.
    pub fn version() -> &'static str {
        librqbit::version()
    }

    /// Build `librqbit::SessionOptions` with DHT, LSD, and UPnP strictly disabled for private sessions.
    pub fn build_session_options(cfg: &NativeTorrentConfig, is_private: bool) -> SessionOptions {
        let effective_private = is_private || cfg.private_mode;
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
            fastresume: false,
            persistence: None,
            listen: Some(ListenerOptions {
                mode: ListenerMode::TcpAndUtp,
                listen_addr,
                enable_upnp_port_forwarding: !effective_private,
                utp_opts: None,
                announce_port: None,
                ipv4_only: cfg.ipv4_only,
                max_pending_incoming_handshake_checks: 256,
            }),
            connect: cfg.peer_connection_options().map(|peer_opts| ConnectionOptions {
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
    pub async fn ensure_session(&self, cfg: &NativeTorrentConfig) -> Result<Arc<Session>, String> {
        self.ensure_session_for_privacy(cfg, cfg.private_mode).await
    }

    /// Lazily initialize (or reuse) the public or isolated private `librqbit::Session`.
    pub async fn ensure_session_for_privacy(
        &self,
        cfg: &NativeTorrentConfig,
        is_private: bool,
    ) -> Result<Arc<Session>, String> {
        let effective_private = is_private || cfg.private_mode;
        let slot = if effective_private {
            &self.private_session
        } else {
            &self.public_session
        };
        let mut guard = slot.lock().await;
        if let Some(ref sess) = *guard {
            sess.ratelimits
                .set_download_bps(kbps_to_non_zero_bps(cfg.dl_limit_kbps));
            sess.ratelimits
                .set_upload_bps(kbps_to_non_zero_bps(cfg.ul_limit_kbps));
            return Ok(Arc::clone(sess));
        }

        let _ = std::fs::create_dir_all(&cfg.default_save_dir);

        if cfg.require_encryption {
            // librqbit 9.1.0 does not implement BitTorrent MSE/PE (RC4) peer encryption.
            warn!(
                "torrent_require_encryption is enabled, but embedded librqbit {} does not support \
                 BitTorrent MSE/PE transport encryption; use qBittorrent, Transmission, aria2c, \
                 or rTorrent for mandatory encrypted peer handshakes",
                Self::version()
            );
        }

        let opts = Self::build_session_options(cfg, effective_private);
        let sess = Session::new_with_opts(cfg.default_save_dir.clone(), opts)
            .await
            .map_err(|e| format!("Failed to start native librqbit session: {e}"))?;

        *guard = Some(Arc::clone(&sess));
        Ok(sess)
    }

    fn register_response(
        &self,
        resp: AddTorrentResponse,
        session: Arc<Session>,
    ) -> Result<String, String> {
        let (id, handle) = match resp {
            AddTorrentResponse::Added(id, h) | AddTorrentResponse::AlreadyManaged(id, h) => (id, h),
            AddTorrentResponse::ListOnly(_) => {
                return Err("Torrent added in list-only mode unexpectedly".into());
            }
        };
        let gid = handle.info_hash().as_string().to_ascii_lowercase();
        let key = if gid.is_empty() {
            id.to_string()
        } else {
            gid
        };
        self.handles.write().insert(
            key.clone(),
            ManagedHandle {
                id,
                handle,
                session,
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
        let _parsed = parse_torrent_bytes(raw).map_err(|e| e.to_string())?;
        let is_priv = cfg.private_mode || is_raw_torrent_private(raw, &[]);
        let sess = self.ensure_session_for_privacy(cfg, is_priv).await?;
        let _ = std::fs::create_dir_all(save_dir);
        let payload = if is_priv {
            raw.to_vec()
        } else {
            inject_trackers_into_torrent(raw, &[])
        };
        let opts = cfg.build_add_options(save_dir);
        let resp = sess
            .add_torrent(AddTorrent::from_bytes(payload), Some(opts))
            .await
            .map_err(|e| format!("librqbit add_torrent_bytes failed: {e}"))?;
        self.register_response(resp, sess)
    }

    /// Add a `magnet:?` URI to `save_dir` (routing private magnets to the isolated no-DHT/no-LSD
    /// session while enriching public magnets).
    pub async fn add_magnet(
        &self,
        magnet_url: &str,
        save_dir: &Path,
        cfg: &NativeTorrentConfig,
    ) -> Result<String, String> {
        let meta = validate_magnet_uri(magnet_url).map_err(|e| e.to_string())?;
        let clean_url = magnet_url.trim_matches(' ');
        let is_priv = cfg.private_mode || looks_like_private_magnet(&meta.trackers);
        let sess = self.ensure_session_for_privacy(cfg, is_priv).await?;
        let _ = std::fs::create_dir_all(save_dir);
        let target_url = if is_priv {
            clean_url.to_string()
        } else {
            enrich_magnet_trackers(clean_url)
        };
        let opts = cfg.build_add_options(save_dir);
        let resp = sess
            .add_torrent(AddTorrent::from_url(target_url), Some(opts))
            .await
            .map_err(|e| format!("librqbit add_magnet failed: {e}"))?;
        self.register_response(resp, sess)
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
        let entry = self
            .handles
            .read()
            .get(&key)
            .map(|e| (Arc::clone(&e.handle), Arc::clone(&e.session)));
        let Some((h, sess)) = entry else {
            return Ok(());
        };
        sess.pause(&h)
            .await
            .map_err(|e| format!("librqbit pause failed: {e}"))?;
        Ok(())
    }

    /// Resume a paused torrent on its owning session.
    pub async fn resume(&self, gid: &str) -> Result<(), String> {
        let key = gid.trim().to_ascii_lowercase();
        let entry = self
            .handles
            .read()
            .get(&key)
            .map(|e| (Arc::clone(&e.handle), Arc::clone(&e.session)));
        let Some((h, sess)) = entry else {
            return Ok(());
        };
        sess.unpause(&h)
            .await
            .map_err(|e| format!("librqbit resume failed: {e}"))?;
        Ok(())
    }

    /// Remove a torrent from its owning session, optionally deleting its downloaded files.
    pub async fn remove(&self, gid: &str, delete_files: bool) -> Result<(), String> {
        let key = gid.trim().to_ascii_lowercase();
        let entry = self.handles.write().remove(&key);
        let Some(entry) = entry else {
            return Ok(());
        };
        entry
            .session
            .delete(TorrentIdOrHash::Id(entry.id), delete_files)
            .await
            .map_err(|e| format!("librqbit delete failed: {e}"))?;
        Ok(())
    }

    /// Update global download/upload bandwidth caps (0 = unlimited) across active sessions.
    pub async fn update_limits(&self, dl_limit_kbps: u64, ul_limit_kbps: u64) {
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

    /// Gracefully stop both public and private embedded `librqbit` sessions.
    pub async fn shutdown(&self) {
        self.handles.write().clear();
        let pub_sess = self.public_session.lock().await.take();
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

    #[test]
    fn native_config_maps_settings_listen_addr_and_sequential_options() {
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
        assert_eq!(
            add_seq.peer_opts.and_then(|p| p.max_request_window),
            Some(32)
        );

        cfg.sequential = false;
        let add_non_seq = cfg.build_add_options(Path::new("/tmp/out"));
        assert!(add_non_seq.peer_opts.is_none());
    }

    #[tokio::test]
    async fn native_manager_lazy_state_and_clean_shutdown() {
        assert!(!NativeTorrentManager::version().is_empty());
        let mgr = NativeTorrentManager::new();
        let stats = mgr.poll_stats("0123456789abcdef0123456789abcdef01234567");
        assert_eq!(stats.state, "removed");
        mgr.update_limits(1024, 512).await;
        mgr.shutdown().await;
    }

    #[test]
    fn private_session_options_strictly_disable_dht_lsd_and_upnp() {
        let cfg = NativeTorrentConfig {
            enable_dht: true,
            private_mode: false,
            listen_port: 6881,
            ..NativeTorrentConfig::default()
        };

        let pub_opts = NativeTorrentManager::build_session_options(&cfg, false);
        assert!(pub_opts.dht.is_some());
        assert!(!pub_opts.disable_local_service_discovery);
        assert!(pub_opts.listen.as_ref().unwrap().enable_upnp_port_forwarding);
        assert_eq!(pub_opts.listen.as_ref().unwrap().listen_addr.port(), 6881);

        let priv_opts = NativeTorrentManager::build_session_options(&cfg, true);
        assert!(priv_opts.dht.is_none(), "private session MUST disable DHT");
        assert!(
            priv_opts.disable_local_service_discovery,
            "private session MUST disable LSD"
        );
        assert!(
            !priv_opts.listen.as_ref().unwrap().enable_upnp_port_forwarding,
            "private session MUST disable UPnP"
        );
        assert_eq!(
            priv_opts.listen.as_ref().unwrap().listen_addr.port(),
            0,
            "private session uses ephemeral port to avoid colliding with public session"
        );
    }

    #[tokio::test]
    async fn native_manager_isolates_private_session_from_public_session() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = NativeTorrentConfig {
            default_save_dir: dir.path().to_path_buf(),
            enable_dht: false, // avoid real DHT bootstrap traffic in unit test
            listen_port: 0,
            private_mode: false,
            ..NativeTorrentConfig::default()
        };
        let mgr = NativeTorrentManager::new();
        let pub_sess = mgr.ensure_session_for_privacy(&cfg, false).await.unwrap();
        let priv_sess = mgr.ensure_session_for_privacy(&cfg, true).await.unwrap();
        assert!(
            !Arc::ptr_eq(&pub_sess, &priv_sess),
            "public and private sessions MUST be distinct instances"
        );
        assert!(priv_sess.get_dht().is_none());
        mgr.shutdown().await;
    }

    #[tokio::test]
    async fn native_manager_rejects_invalid_magnets_and_torrents_before_starting_session() {
        use std::collections::BTreeMap;
        use crate::bencode::{bencode, BencodeValue};

        let dir = tempfile::tempdir().unwrap();
        let cfg = NativeTorrentConfig {
            default_save_dir: dir.path().to_path_buf(),
            enable_dht: false,
            listen_port: 0,
            ..NativeTorrentConfig::default()
        };
        let mgr = NativeTorrentManager::new();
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
}
