// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Networking, HTTP/Chrome-TLS download engine, dynamic work-stealing chunk pool,
//! bandwidth pacing, native MEGA AES-128-CTR decryption, archive inspection/extraction,
//! protocol adapters (yt-dlp, FTP/FTPS, data-URI), IP reconnect coordination, and update checks.

pub mod adapters;
pub mod archives;
pub mod chunk_pool;
pub mod client;
pub mod http_engine;
pub mod limiter;
pub mod mega;
pub mod reconnect;
pub mod updater;

use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use thiserror::Error;

pub use adapters::{
    download_data_uri, download_ftp, download_ytdlp, probe_ftp, resolve_ytdlp_cookies_browser_arg,
    FtpDownloadOptions, FtpDownloadOutcome, FtpProbeResult, YtdlpOptions,
};
pub use archives::{
    archive_stem, detect_archive_encryption, detect_archive_file_encryption, extract_archive,
    is_extractable_archive_name, sanitize_archive_member_path, split_archive_info, ArchiveError,
    ExtractOptions, MultiVolumeReader, SplitArchiveInfo, SplitArchiveKind,
};
pub use chunk_pool::{ChunkPoolCoordinator, ChunkWritePipeline};
pub use client::{
    build_http_client, clear_chrome_tls_hosts, clear_dns_cache, clear_http_client_pool,
    compute_sec_fetch_site, detect_captcha_or_challenge, get_or_build_http_client,
    infer_tls_profile, is_chrome_tls_host, mark_chrome_tls_host, mark_chrome_tls_host_ttl,
    origin_referer, parse_content_disposition, parse_content_range, parse_strong_etag, probe_http,
    probe_http_with_client_guarded, promote_working_ip, send_with_redirects,
    send_with_redirects_guarded, HttpClientConfig, ManagedCookieJar, ProbeResult, RedirectHopGuard,
    RedirectResponse,
};
pub use http_engine::{
    download_http, global_host_caps, wait_for_stop_signal, wait_or_cancel,
    EncryptionDetectedCallback, HttpDownloadOptions, HttpDownloadOutcome, MetadataCallback,
    MetadataUpdate, PreInterceptVerdict, ProgressCallback, ProgressUpdate,
    RedirectHopGuardCallback, RefreshUrlCallback, RuntimeHostCapTable, StopOrTimeout,
};
pub use limiter::{SpeedMeter, TokenBucketLimiter};
pub use mega::{
    aes_ecb_decrypt, decrypt_attr, fetch_mega_file_download, make_ctr_keystream, mega_b64decode,
    mega_b64encode, parse_mega_url, resolve_mega_url, split_file_key, stream_mega_file,
    MegaCtrDecryptor, MegaDownloadOptions, MegaDownloadOutcome, MegaFileMeta, MegaLinkKind,
    MegaParsedUrl,
};
pub use reconnect::{AlwaysProxyCheckFn, ReconnectCoordinator, ReconnectHooks, ReconnectResult};
pub use updater::{
    check_app_release_update, check_for_updates, check_for_updates_with_overrides,
    check_ytdlp_release_update, detect_local_tools, download_and_verify_app_update,
    is_newer_version, parse_version_tuple, update_ytdlp, UpdateCheckReport,
    UpdateProgressCallback, GITHUB_LATEST_RELEASE_API, YTDLP_LATEST_RELEASE_API,
};

/// Shared cooperative cancellation / pause flag.
pub type CancelToken = Arc<AtomicBool>;

/// Minimum file size (1 MiB) before multi-chunk or Stream-First dynamic splitting engages.
pub const CHUNK_THRESHOLD_BYTES: u64 = 1024 * 1024;
/// Maximum concurrent HTTP chunk workers per download.
pub const MAX_CHUNKS: usize = 32;
/// Alias for `MAX_CHUNKS`.
pub const MAX_CHUNKS_PER_DOWNLOAD: usize = MAX_CHUNKS;
/// Minimum remaining chunk size (1 MiB) for cold-start straggler bisection.
pub const DYNAMIC_SPLIT_MIN_BYTES: u64 = 1024 * 1024;
/// Upper bound on dynamically bisected chunks tracked per transfer.
pub const MAX_TOTAL_CHUNKS: usize = 128;
/// Quota accounting batch flush threshold (128 MiB; also flushed every 5s and on pause/complete).
pub const QUOTA_FLUSH_BYTES: u64 = 128 * 1024 * 1024;
/// Responsive write/read slice when a speed cap is active (64 KiB).
pub const HTTP_SLICE_THROTTLED: usize = 64 * 1024;
/// Baseline coalesced write flush threshold when unthrottled (256 KiB).
pub const HTTP_SLICE_BASE: usize = 256 * 1024;
/// Mid-scale coalesced write flush threshold once >= 2 MiB transferred (512 KiB).
pub const HTTP_SLICE_MID: usize = 512 * 1024;
/// High-throughput coalesced write flush threshold once >= 16 MiB transferred (1 MiB).
pub const HTTP_SLICE_MAX: usize = 1024 * 1024;
/// Peak coalesced write flush threshold once >= 64 MiB transferred (2 MiB).
pub const HTTP_SLICE_PEAK: usize = 2 * 1024 * 1024;
/// Per-chunk retry budget for transient transport errors.
pub const MAX_CHUNK_RETRIES: u32 = 3;
/// Runtime host concurrency cap TTL (15 minutes).
pub const HOST_CAP_TTL_SECONDS: f64 = 900.0;
/// Minimum interval between automatic external IP reconnect attempts (60 seconds).
pub const RECONNECT_MIN_INTERVAL_SECONDS: f64 = 60.0;
/// Maximum manual HTTP redirect hops before failing.
pub const MAX_REDIRECT_HOPS: usize = 10;

/// Strict free-tier filehosters that reject concurrent sockets on free links.
pub const SINGLE_CONNECTION_HOSTS: &[&str] = &["rapidgator", "rg.to", "nitroflare"];

/// Default Chrome 136 User-Agent matching `wreq_util::Profile::Chrome136`.
#[cfg(windows)]
pub const DEFAULT_USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36";
#[cfg(not(windows))]
pub const DEFAULT_USER_AGENT: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36";

/// Unified error type across all `aether-net` engines, adapters, and clients.
#[derive(Debug, Error)]
pub enum NetError {
    /// Non-retryable HTTP client error (400, 401, 403, 404, 410, 451, blocked redirect).
    #[error("HTTP {status}: {message}")]
    PermanentHttp { status: u16, message: String },

    /// Filehost reported a rate limit or bandwidth quota cooldown (HTTP 429/509 or host gate).
    #[error("Quota cooldown ({wait_seconds:.0}s): {reason}")]
    QuotaCooldown {
        wait_seconds: f64,
        exact: bool,
        reason: String,
    },

    /// Host unexpectedly served an HTML page instead of the target file payload.
    #[error("HTML response (HTTP {status}): {snippet}")]
    HtmlResponse {
        status: u16,
        challenge_detected: Option<String>,
        snippet: String,
    },

    /// Proxy transport, authentication (HTTP 407), or SOCKS/CONNECT tunnel error.
    #[error("Proxy transport error: {0}")]
    ProxyTransport(String),

    /// Always-Proxy policy blocked an unproxied request or redirect hop.
    #[error("Proxy required: {0}")]
    ProxyRequired(String),

    /// Insufficient free disk space detected upfront or mid-transfer (`ENOSPC`).
    #[error("Insufficient disk space: {0}")]
    InsufficientDiskSpace(String),

    /// Transfer paused cooperatively by user or shutdown.
    #[error("Transfer paused")]
    Paused,

    /// Transfer cancelled cooperatively by user.
    #[error("Transfer cancelled")]
    Cancelled,

    /// MEGA returned HTTP 509 Bandwidth Limit Exceeded or API `-17`.
    #[error("MEGA bandwidth quota exceeded (resets in {wait_seconds:.0}s)")]
    MegaQuotaExceeded { wait_seconds: f64, exact: bool },

    /// Non-retryable MEGA API error (invalid link, deleted file, bad key, suspended account).
    #[error("MEGA permanent error: {0}")]
    MegaPermanent(String),

    /// Malicious or runaway compressed HTTP payload exceeded decompression expansion limits.
    #[error("HTTP decompression bomb: {0}")]
    DecompressionBomb(String),

    /// Active socket or chunk stalled past its inactivity timeout.
    #[error("{0}")]
    Stalled(String),

    /// Catch-all transient network, I/O, protocol, or adapter error.
    #[error("{0}")]
    Other(String),
}

pub type NetResult<T> = Result<T, NetError>;

impl NetError {
    pub fn permanent_http(status: u16, message: impl Into<String>) -> Self {
        Self::PermanentHttp {
            status,
            message: message.into(),
        }
    }

    pub fn is_permanent(&self) -> bool {
        matches!(
            self,
            Self::PermanentHttp { .. }
                | Self::ProxyRequired(_)
                | Self::MegaPermanent(_)
                | Self::DecompressionBomb(_)
                | Self::InsufficientDiskSpace(_)
                | Self::Cancelled
                | Self::Paused
        )
    }

    pub fn is_stalled(&self) -> bool {
        matches!(self, Self::Stalled(_))
    }

    pub fn is_quota(&self) -> bool {
        matches!(
            self,
            Self::QuotaCooldown { .. } | Self::MegaQuotaExceeded { .. }
        )
    }

    pub fn is_proxy_transport(&self) -> bool {
        matches!(self, Self::ProxyTransport(_))
    }

    pub fn is_stopped(&self) -> bool {
        matches!(self, Self::Cancelled | Self::Paused)
    }
}

/// Match a hostname against a host token on exact domain/subdomain or DNS label boundaries.
pub fn host_matches_token(dom: &str, token: &str) -> bool {
    let d = dom.trim().trim_matches('.').to_ascii_lowercase();
    let t = token.trim().trim_matches('.').to_ascii_lowercase();
    if d.is_empty() || t.is_empty() {
        return false;
    }
    if t.contains('.') {
        return d == t || d.ends_with(&format!(".{t}"));
    }
    d.split('.').any(|lbl| {
        lbl == t || lbl.starts_with(&format!("{t}-")) || lbl.ends_with(&format!("-{t}"))
    })
}

/// Return a copy of headers with `Cookie`, `Authorization`, and `Proxy-Authorization` stripped.
pub fn scrub_sensitive_headers(headers: &HashMap<String, String>) -> HashMap<String, String> {
    headers
        .iter()
        .filter(|(k, _)| {
            let kl = k.to_ascii_lowercase();
            kl != "cookie" && kl != "authorization" && kl != "proxy-authorization"
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}
