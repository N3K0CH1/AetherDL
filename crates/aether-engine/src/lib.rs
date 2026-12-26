// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Central backend orchestration engine for AetherDL 2.0.
//!
//! Coordinates download scheduling, multi-route proxy/dual-stack/reconnect failover,
//! LinkGrabber analysis & batch staging, guided Chromium CDP capture, multi-part
//! archive extraction barriers, quota tracking, and SQLite persistence.

#![deny(clippy::significant_drop_in_scrutinee)]

pub mod manager;

mod archives_ctrl;
mod capture_bridge;
mod coordinator;
mod grabber;
mod worker;

use serde::{Deserialize, Serialize};

pub use aether_capture::{
    validate_capture_target_url, CaptureActivity, CaptureBrowserDetection, CaptureBrowserOption,
    CookieBrowserInfo,
};
pub use aether_core::models::{
    AppSettings, ChunkState, DownloadItem, DownloadStatus, EngineStatusRow, GrabbedItem,
    ProxyEntry, ProxySummary, ProxyUiStatus, RouteSpec, UpdateItemRow,
};
pub use aether_core::quotas::{HostQuotaCard, QuotaSnapshot, RouteCooldownEntry};
pub use aether_net::reconnect::ReconnectResult;
pub use aether_net::updater::{UpdateCheckReport, UpdateProgressCallback};
pub use aether_resolvers::analyzer::expand_url_pattern;
pub use aether_resolvers::debrid::DebridAccountStatus;
pub use aether_resolvers::{detect_torrent_engines, extract_urls, is_file_host};
pub use manager::AetherEngine;
pub use worker::{MAX_ROTATING_PROXY_CIRCUITS, MAX_ROUTE_FAILOVER_HOPS};

/// Compile-time embedded fallback copy of the repository `LICENSE` document.
pub const EMBEDDED_LICENSE: &str = include_str!("../../../LICENSE");
/// Compile-time embedded fallback copy of the repository `NOTICE` document.
pub const EMBEDDED_NOTICE: &str = include_str!("../../../NOTICE");

/// High-level reactive event stream emitted by [`AetherEngine`] to UI frontends.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum EngineEvent {
    DownloadsUpdated(EngineSnapshot),
    GrabberUpdated(GrabberSnapshot),
    CaptureUpdated(CaptureActivity),
    ProxiesUpdated {
        proxies: Vec<ProxyUiStatus>,
        summary: ProxySummary,
    },
    Toast {
        kind: String,
        title: String,
        message: String,
        persistent: bool,
        action_hint: String,
    },
    ArchivePasswordDetected {
        download_id: String,
        filename: String,
        is_completed: bool,
    },
    Notification {
        title: String,
        body: String,
    },
}

/// Sanitized, UI-ready snapshot of the download queue, live telemetry, quotas, and disk space.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EngineSnapshot {
    /// Sanitized download items ordered by `(priority DESC, created_at DESC)`.
    pub downloads: Vec<DownloadItem>,
    pub total_speed_bps: f64,
    pub peak_speed_bps: f64,
    pub active_count: usize,
    pub queued_count: usize,
    /// 60 rolling speed samples recorded at 0.5s intervals.
    pub speed_history: Vec<f64>,
    pub quotas: QuotaSnapshot,
    pub disk_free_bytes: u64,
    pub disk_total_bytes: u64,
    #[serde(default)]
    pub lifetime_biggest_bytes: u64,
    #[serde(default)]
    pub lifetime_total_bytes: u64,
    #[serde(default)]
    pub lifetime_completed_count: u64,
}

/// Snapshot of currently staged LinkGrabber entries and active background analyzers.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GrabberSnapshot {
    pub items: Vec<GrabbedItem>,
    pub analyzing_count: usize,
}

/// Outcome returned when importing raw bytes from a `.torrent` or link-list file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImportBytesOutcome {
    pub accepted_urls: usize,
    pub rejected_reason: Option<String>,
}

/// Result of testing a single configured proxy entry's real HTTP reachability & exit IP.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyTestResult {
    pub id: String,
    pub ok: bool,
    pub ip: String,
    pub latency_ms: Option<u32>,
    pub error: String,
}

/// Result of testing desktop browser or Netscape `cookies.txt` loading.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CookieTestResult {
    pub ok: bool,
    pub browser: String,
    pub count: usize,
    pub message: String,
}

/// Result of applying a password to an encrypted archive download.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchivePasswordOutcome {
    pub ok: bool,
    pub settings_updated: bool,
    pub extracting: bool,
    pub error: Option<String>,
}

/// Result of launching a guided browser capture session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureOpenOutcome {
    pub opened: bool,
    pub route_id: String,
    pub error: Option<String>,
}
