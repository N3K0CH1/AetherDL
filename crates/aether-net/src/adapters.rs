// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Non-HTTP protocol download adapters:
//! - `download_ytdlp`: async `tokio::process::Command` wrapper for `yt-dlp` with
//!   quality/container/codec/DVR/cookie/proxy/source-address/fragment controls,
//!   Windows `%` -> `%%` escaping, structured progress parsing, cooperative process-tree
//!   cancellation, and DVR/cookie-less retry fallbacks.
//! - `probe_ftp` & `download_ftp`: async pure-Rust FTP & Explicit/Implicit FTPS
//!   (`tokio::net::TcpStream` + `tokio-rustls` verified WebPKI roots, `AUTH TLS`,
//!   `PBSZ 0`, `PROT P`, `TYPE I`, `SIZE`, `EPSV`/`PASV`, `REST`, `RETR`, CRLF injection
//!   guard, `keep_size=true` preallocation, 25s stall timeout, live encryption detection).
//! - `download_data_uri`: base64 and percent-decoded `data:` URI writer with disk-space check.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use aether_core::fs_io::{
    enforce_private_permissions, ensure_disk_space, fast_preallocate_async, is_enospc, part_path,
    pread_at, reserve_unique_target_filename, safe_replace_async, safe_unlink, safe_unlink_async,
    win_long_fs_path,
};
use aether_core::models::RouteSpec;
use aether_core::platform::{
    ChildProcessTreeGuard, configure_async_background_command, find_binary,
    spawn_async_command_retry_busy,
};
use aether_core::proxy::{LocalSocksHttpRelay, normalize_proxy_url};
use aether_core::security::{
    is_internal_host, is_internal_ip, is_loopback_url, redact_proxy_secrets, sanitize_filename,
};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use percent_encoding::percent_decode_str;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio_rustls::TlsConnector;
use url::Url;

use crate::archives::detect_archive_encryption;
use crate::http_engine::{
    EncryptionDetectedCallback, MetadataCallback, MetadataUpdate, ProgressCallback, ProgressUpdate,
    StopOrTimeout, wait_for_stop_signal, wait_or_cancel,
};
use crate::limiter::{SpeedMeter, TokenBucketLimiter};
use crate::{CancelToken, HTTP_SLICE_MAX, NetError, NetResult};

pub(crate) const AMBIENT_PROXY_ENV_VARS: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
];

const MAX_YTDLP_LINE_BYTES: usize = 64 * 1024;

// ── 1. Data-URI Writer ─────────────────────────────────────────────────────────────────────

/// Decode a `data:` URI (base64 or percent-encoded) and write it safely to `save_dir/filename`.
pub fn download_data_uri(
    url: &str,
    save_dir: &Path,
    filename: &str,
    cancel_token: &CancelToken,
) -> NetResult<PathBuf> {
    if cancel_token.load(Ordering::Relaxed) {
        return Err(NetError::Cancelled);
    }
    let Some(rest) = url.as_bytes().get(..5).and_then(|p| {
        if p.eq_ignore_ascii_case(b"data:") {
            Some(&url[5..])
        } else {
            None
        }
    }) else {
        return Err(NetError::Other("Invalid data: URI".into()));
    };
    let Some((header, payload)) = rest.split_once(',') else {
        return Err(NetError::Other("Malformed data: URI missing comma".into()));
    };

    // RFC 2397: `;base64` must be the final `;`-delimited token in the mediatype header.
    let is_b64 = header
        .rsplit_once(';')
        .is_some_and(|(_, last)| last.trim().eq_ignore_ascii_case("base64"));
    let raw: Vec<u8> = if is_b64 {
        let decoded_pct = percent_decode_str(payload).decode_utf8_lossy();
        let cleaned: String = decoded_pct.chars().filter(|c| !c.is_whitespace()).collect();
        let unpadded = cleaned.trim_end_matches('=');
        STANDARD_NO_PAD
            .decode(unpadded.as_bytes())
            .or_else(|_| URL_SAFE_NO_PAD.decode(unpadded.as_bytes()))
            .map_err(|e| NetError::Other(format!("Invalid base64 in data: URI: {e}")))?
    } else {
        percent_decode_str(payload).collect()
    };

    ensure_disk_space(save_dir, raw.len() as u64, None).map_err(NetError::InsufficientDiskSpace)?;
    if cancel_token.load(Ordering::Relaxed) {
        return Err(NetError::Cancelled);
    }

    fs::create_dir_all(win_long_fs_path(save_dir))
        .map_err(|e| NetError::Other(format!("Failed to create save directory: {e}")))?;
    let (unique, _slot_guard) = reserve_unique_target_filename(save_dir, filename);
    let target = save_dir.join(&unique);
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(win_long_fs_path(&target))
        .map_err(|e| NetError::Other(format!("Failed to create output file: {e}")))?;
    if let Err(e) = f.write_all(&raw) {
        let _ = safe_unlink(&target);
        if is_enospc(&e) {
            return Err(NetError::InsufficientDiskSpace(
                "Disk became full writing data: URI".into(),
            ));
        }
        return Err(NetError::Other(format!("Failed writing data: URI: {e}")));
    }
    Ok(target)
}

// ── 2. Async Pure-Rust FTP & Explicit/Implicit FTPS ────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct FtpProbeResult {
    pub size_bytes: u64,
    pub filename: String,
    pub supports_range: bool,
    pub is_ftps: bool,
}

pub struct FtpDownloadOptions {
    pub url: String,
    pub save_dir: PathBuf,
    pub filename: String,
    pub persisted_downloaded_bytes: u64,
    pub limiter: Arc<TokenBucketLimiter>,
    pub pause_token: CancelToken,
    pub cancel_token: CancelToken,
    pub pause_notify: Option<Arc<Notify>>,
    pub cancel_notify: Option<Arc<Notify>>,
    pub on_progress: Option<ProgressCallback>,
    pub on_metadata: Option<MetadataCallback>,
    pub on_encryption_detected: Option<EncryptionDetectedCallback>,
}

#[derive(Debug, Clone)]
pub struct FtpDownloadOutcome {
    pub final_path: PathBuf,
    pub filename: String,
    pub total_bytes: u64,
    pub downloaded_bytes: u64,
    pub password_protected: bool,
}

enum FtpStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for FtpStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for FtpStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

struct FtpControl {
    reader: BufReader<FtpStream>,
    host: String,
    peer_ip: IpAddr,
    is_ftps: bool,
    tls_connector: Option<TlsConnector>,
    ftp_secrets: Vec<String>,
}

impl FtpControl {
    fn sanitize_reply(&self, raw: &str) -> String {
        let redacted = redact_proxy_secrets(raw, &self.ftp_secrets);
        redacted.chars().take(240).collect()
    }
}

fn validate_ftp_peer_ip(host: &str, peer_ip: IpAddr) -> NetResult<()> {
    if !is_internal_host(host) && is_internal_ip(peer_ip) {
        return Err(NetError::permanent_http(
            403,
            format!("SSRF blocked: remote FTP host {host} resolved to internal IP {peer_ip}"),
        ));
    }
    Ok(())
}

#[allow(deprecated)]
fn build_webpki_tls_connector() -> NetResult<TlsConnector> {
    static FTPS_CLIENT_CONFIG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    let cfg = FTPS_CLIENT_CONFIG
        .get_or_init(|| {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("Failed to configure FTPS TLS: {e}"))
                .map(|b| Arc::new(b.with_root_certificates(roots).with_no_client_auth()))
        })
        .as_ref()
        .map(Arc::clone)
        .map_err(|e| NetError::Other(e.clone()))?;
    Ok(TlsConnector::from(cfg))
}

fn validate_no_crlf(val: &str, label: &str) -> NetResult<()> {
    if val.contains('\r') || val.contains('\n') || val.contains('\0') {
        return Err(NetError::permanent_http(
            400,
            format!("Invalid FTP {label} containing control characters"),
        ));
    }
    Ok(())
}

const FTP_MAX_CONTROL_LINE_BYTES: usize = 8 * 1024;
const FTP_MAX_MULTILINE_RESPONSES: usize = 256;

async fn read_bounded_ftp_line(
    reader: &mut BufReader<FtpStream>,
    max_bytes: usize,
    timeout: Duration,
) -> NetResult<Option<String>> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = Vec::with_capacity(256);
    loop {
        let chunk = tokio::time::timeout_at(deadline, reader.fill_buf())
            .await
            .map_err(|_| NetError::Other("FTP control read timed out".into()))?
            .map_err(|e| NetError::Other(format!("FTP control read error: {e}")))?;
        if chunk.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
        }
        if let Some(nl_pos) = chunk.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            if buf.len() + take > max_bytes {
                return Err(NetError::Other(
                    "FTP control line exceeded 8 KiB safety limit".into(),
                ));
            }
            buf.extend_from_slice(&chunk[..take]);
            reader.consume(take);
            return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
        }
        let take = chunk.len();
        if buf.len() + take > max_bytes {
            return Err(NetError::Other(
                "FTP control line exceeded 8 KiB safety limit".into(),
            ));
        }
        buf.extend_from_slice(chunk);
        reader.consume(take);
    }
}

impl FtpControl {
    async fn connect(parsed: &Url) -> NetResult<Self> {
        let raw_host = parsed
            .host_str()
            .ok_or_else(|| NetError::permanent_http(400, "FTP URL missing hostname"))?;
        // Strip bracket delimiters for IPv6 literals (`[::1]` -> `::1`) for TcpStream::connect and rustls ServerName.
        let host = raw_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(raw_host)
            .to_string();
        let is_ftps = parsed.scheme().eq_ignore_ascii_case("ftps");
        // Default to Explicit FTPS (AUTH TLS on port 21); implicit TLS is used when port 990 is specified.
        let port = parsed.port().unwrap_or(21);
        let implicit_tls = is_ftps && port == 990;

        let candidate_addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
            validate_ftp_peer_ip(&host, ip)?;
            vec![SocketAddr::new(ip, port)]
        } else {
            let addrs: Vec<SocketAddr> = tokio::time::timeout(
                Duration::from_secs(15),
                tokio::net::lookup_host((host.as_str(), port)),
            )
            .await
            .map_err(|_| NetError::Other("FTP DNS lookup timed out".into()))?
            .map_err(|e| NetError::Other(format!("FTP DNS lookup failed: {e}")))?
            .collect();
            if addrs.is_empty() {
                return Err(NetError::Other(format!(
                    "FTP DNS lookup returned no addresses for {host}"
                )));
            }
            for addr in &addrs {
                validate_ftp_peer_ip(&host, addr.ip())?;
            }
            addrs
        };

        let mut last_connect_err: Option<std::io::Error> = None;
        let mut connected_tcp: Option<TcpStream> = None;
        for addr in candidate_addrs {
            match tokio::time::timeout(Duration::from_secs(20), TcpStream::connect(addr)).await {
                Ok(Ok(s)) => {
                    connected_tcp = Some(s);
                    break;
                }
                Ok(Err(e)) => last_connect_err = Some(e),
                Err(_) => {
                    return Err(NetError::Other("FTP connection timed out".into()));
                }
            }
        }
        let tcp = connected_tcp.ok_or_else(|| {
            NetError::Other(format!(
                "FTP connect failed: {}",
                last_connect_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "no reachable address".into())
            ))
        })?;
        let peer_ip = tcp
            .peer_addr()
            .map_err(|e| NetError::Other(format!("FTP peer_addr failed: {e}")))?
            .ip();
        validate_ftp_peer_ip(&host, peer_ip)?;
        let _ = tcp.set_nodelay(true);

        let tls_connector = if is_ftps {
            Some(build_webpki_tls_connector()?)
        } else {
            None
        };

        let stream = if implicit_tls {
            let conn = tls_connector.as_ref().unwrap();
            let sni = ServerName::try_from(host.clone())
                .map_err(|_| NetError::Other(format!("Invalid FTPS server name: {host}")))?;
            let tls = tokio::time::timeout(Duration::from_secs(15), conn.connect(sni, tcp))
                .await
                .map_err(|_| NetError::Other("FTPS TLS handshake timed out".into()))?
                .map_err(|e| NetError::Other(format!("FTPS TLS handshake failed: {e}")))?;
            FtpStream::Tls(Box::new(tls))
        } else {
            FtpStream::Plain(tcp)
        };

        let explicit_pass = parsed
            .password()
            .map(|p| percent_decode_str(p).decode_utf8_lossy().into_owned());
        let mut ftp_secrets: Vec<String> = Vec::new();
        if let Some(ref p) = explicit_pass
            && !p.is_empty()
        {
            ftp_secrets.push(p.clone());
        }

        let mut ctl = Self {
            reader: BufReader::new(stream),
            host: host.clone(),
            peer_ip,
            is_ftps,
            tls_connector,
            ftp_secrets,
        };

        // Read 220 welcome banner
        let (code, msg) = ctl.read_response().await?;
        if code / 100 != 2 {
            let safe = ctl.sanitize_reply(&msg);
            return Err(NetError::Other(format!(
                "FTP rejected connection ({code}): {safe}"
            )));
        }

        // Explicit FTPS: AUTH TLS before sending credentials
        if is_ftps && !implicit_tls {
            let (acode, amsg) = ctl.send_cmd("AUTH TLS").await?;
            if acode != 234 {
                let safe = ctl.sanitize_reply(&amsg);
                return Err(NetError::Other(format!(
                    "FTPS AUTH TLS rejected ({acode}): {safe}"
                )));
            }
            let inner = ctl.reader.into_inner();
            let tcp_raw = match inner {
                FtpStream::Plain(s) => s,
                FtpStream::Tls(_) => unreachable!(),
            };
            let conn = ctl.tls_connector.as_ref().unwrap();
            let sni = ServerName::try_from(host.clone())
                .map_err(|_| NetError::Other(format!("Invalid FTPS server name: {host}")))?;
            let tls = tokio::time::timeout(Duration::from_secs(15), conn.connect(sni, tcp_raw))
                .await
                .map_err(|_| NetError::Other("FTPS AUTH TLS upgrade timed out".into()))?
                .map_err(|e| NetError::Other(format!("FTPS AUTH TLS upgrade failed: {e}")))?;
            ctl.reader = BufReader::new(FtpStream::Tls(Box::new(tls)));
        }

        let user = if parsed.username().is_empty() {
            "anonymous".to_string()
        } else {
            percent_decode_str(parsed.username())
                .decode_utf8_lossy()
                .into_owned()
        };
        let pass = explicit_pass.unwrap_or_else(|| "anonymous@".to_string());
        validate_no_crlf(&user, "username")?;
        validate_no_crlf(&pass, "password")?;

        let (ucode, umsg) = ctl.send_cmd(&format!("USER {user}")).await?;
        if ucode == 331 {
            let (pcode, pmsg) = ctl.send_cmd(&format!("PASS {pass}")).await?;
            if pcode / 100 != 2 {
                let safe_msg = ctl.sanitize_reply(&pmsg);
                return Err(NetError::permanent_http(
                    401,
                    format!("FTP login failed ({pcode}): {safe_msg}"),
                ));
            }
        } else if ucode / 100 != 2 {
            let safe_msg = ctl.sanitize_reply(&umsg);
            return Err(NetError::permanent_http(
                401,
                format!("FTP USER rejected ({ucode}): {safe_msg}"),
            ));
        }

        if is_ftps {
            let (pb_c, pb_m) = ctl.send_cmd("PBSZ 0").await?;
            if pb_c / 100 != 2 {
                let safe = ctl.sanitize_reply(&pb_m);
                return Err(NetError::Other(format!(
                    "FTPS PBSZ 0 failed ({pb_c}): {safe}"
                )));
            }
            let (pr_c, pr_m) = ctl.send_cmd("PROT P").await?;
            if pr_c / 100 != 2 {
                let safe = ctl.sanitize_reply(&pr_m);
                return Err(NetError::Other(format!(
                    "FTPS PROT P failed ({pr_c}): {safe}"
                )));
            }
        }

        let (tc, tm) = ctl.send_cmd("TYPE I").await?;
        if tc / 100 != 2 {
            let safe = ctl.sanitize_reply(&tm);
            return Err(NetError::Other(format!("FTP TYPE I failed ({tc}): {safe}")));
        }
        Ok(ctl)
    }

    async fn read_response(&mut self) -> NetResult<(u16, String)> {
        let Some(first) = read_bounded_ftp_line(
            &mut self.reader,
            FTP_MAX_CONTROL_LINE_BYTES,
            Duration::from_secs(20),
        )
        .await?
        else {
            return Err(NetError::Other(
                "FTP control connection closed unexpectedly".into(),
            ));
        };
        let code: u16 = first
            .get(0..3)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| {
                let safe = self.sanitize_reply(first.trim());
                NetError::Other(format!("Malformed FTP response: {safe}"))
            })?;
        let mut full = first.trim_end_matches(['\r', '\n']).to_string();
        if first.as_bytes().get(3) == Some(&b'-') {
            let end_prefix = format!("{code:03} ");
            let mut lines_read = 0usize;
            loop {
                lines_read += 1;
                if lines_read > FTP_MAX_MULTILINE_RESPONSES {
                    return Err(NetError::Other(
                        "FTP multiline control response exceeded line limit".into(),
                    ));
                }
                let Some(line) = read_bounded_ftp_line(
                    &mut self.reader,
                    FTP_MAX_CONTROL_LINE_BYTES,
                    Duration::from_secs(20),
                )
                .await?
                else {
                    return Err(NetError::Other(
                        "FTP control connection closed mid-multiline response".into(),
                    ));
                };
                full.push('\n');
                full.push_str(line.trim_end_matches(['\r', '\n']));
                if line.starts_with(&end_prefix) {
                    break;
                }
            }
        }
        Ok((code, full))
    }

    async fn send_cmd(&mut self, cmd: &str) -> NetResult<(u16, String)> {
        let line = format!("{cmd}\r\n");
        tokio::time::timeout(
            Duration::from_secs(15),
            self.reader.get_mut().write_all(line.as_bytes()),
        )
        .await
        .map_err(|_| NetError::Other("FTP control write timed out".into()))?
        .map_err(|e| NetError::Other(format!("FTP control write error: {e}")))?;
        tokio::time::timeout(Duration::from_secs(15), self.reader.get_mut().flush())
            .await
            .map_err(|_| NetError::Other("FTP control flush timed out".into()))?
            .map_err(|e| NetError::Other(format!("FTP control flush error: {e}")))?;
        self.read_response().await
    }

    async fn query_size(&mut self, remote_path: &str) -> Option<u64> {
        if let Ok((213, msg)) = self.send_cmd(&format!("SIZE {remote_path}")).await {
            msg.split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u64>().ok())
        } else {
            None
        }
    }

    async fn open_passive_tcp(&mut self) -> NetResult<TcpStream> {
        let port = match self.send_cmd("EPSV").await {
            Ok((229, msg)) => parse_epsv_port(&msg).map_err(|e| {
                let safe = self.sanitize_reply(&e.to_string());
                NetError::Other(safe)
            })?,
            _ => {
                let (code, msg) = self.send_cmd("PASV").await?;
                if code != 227 {
                    let safe = self.sanitize_reply(&msg);
                    return Err(NetError::Other(format!(
                        "FTP EPSV/PASV failed ({code}): {safe}"
                    )));
                }
                parse_pasv_port(&msg).map_err(|e| {
                    let safe = self.sanitize_reply(&e.to_string());
                    NetError::Other(safe)
                })?
            }
        };

        // Always connect to the pinned control peer IP (never re-resolving DNS and never trusting
        // server PASV IPs -> prevents both DNS-rebinding TOCTOU and FTP bounce SSRF!), while
        // preserving `self.host` for FTPS TLS SNI verification.
        let data_addr = SocketAddr::new(self.peer_ip, port);
        let tcp = tokio::time::timeout(Duration::from_secs(20), TcpStream::connect(data_addr))
            .await
            .map_err(|_| NetError::Other("FTP data connection timed out".into()))?
            .map_err(|e| NetError::Other(format!("FTP data connect failed: {e}")))?;
        let _ = tcp.set_nodelay(true);
        Ok(tcp)
    }

    async fn upgrade_data_stream(&self, tcp: TcpStream) -> NetResult<FtpStream> {
        if self.is_ftps {
            let conn = self
                .tls_connector
                .as_ref()
                .ok_or_else(|| NetError::Other("FTPS data TLS connector not initialized".into()))?;
            let sni = ServerName::try_from(self.host.clone())
                .map_err(|_| NetError::Other(format!("Invalid FTPS data SNI: {}", self.host)))?;
            let tls = tokio::time::timeout(Duration::from_secs(15), conn.connect(sni, tcp))
                .await
                .map_err(|_| NetError::Other("FTPS data TLS handshake timed out".into()))?
                .map_err(|e| NetError::Other(format!("FTPS data TLS handshake failed: {e}")))?;
            Ok(FtpStream::Tls(Box::new(tls)))
        } else {
            Ok(FtpStream::Plain(tcp))
        }
    }

    /// Open a passive data transfer stream obeying RFC 4217 Section 10 ordering:
    /// open raw passive TCP (`EPSV`/`PASV`), send `REST` (if resuming) and `RETR`,
    /// verify `125`/`150`, and ONLY THEN perform the FTPS data-channel TLS handshake.
    async fn open_transfer_stream(
        &mut self,
        remote_path: &str,
        existing: &mut u64,
    ) -> NetResult<(FtpStream, bool)> {
        let mut data_tcp = self.open_passive_tcp().await?;
        let mut use_rest = *existing > 0;
        if use_rest {
            let (rc, _) = self.send_cmd(&format!("REST {}", *existing)).await?;
            if rc / 100 != 3 {
                *existing = 0;
                use_rest = false;
            }
        }
        let (retr_code, retr_msg) = self.send_cmd(&format!("RETR {remote_path}")).await?;
        if retr_code != 150 && retr_code != 125 {
            if use_rest {
                // Retry without REST if server rejected ranged RETR: clear server-side REST marker!
                drop(data_tcp);
                *existing = 0;
                use_rest = false;
                let _ = self.send_cmd("REST 0").await;
                data_tcp = self.open_passive_tcp().await?;
                let (rc2, rm2) = self.send_cmd(&format!("RETR {remote_path}")).await?;
                if rc2 != 150 && rc2 != 125 {
                    let safe = self.sanitize_reply(&rm2);
                    return Err(classify_ftp_retr_error(rc2, &safe));
                }
            } else {
                let safe = self.sanitize_reply(&retr_msg);
                return Err(classify_ftp_retr_error(retr_code, &safe));
            }
        }
        let data_stream = self.upgrade_data_stream(data_tcp).await?;
        Ok((data_stream, use_rest))
    }
}

fn classify_ftp_retr_error(code: u16, msg: &str) -> NetError {
    let detail = format!("FTP RETR failed ({code}): {msg}");
    match code {
        550 => NetError::permanent_http(404, detail),
        500..=599 => NetError::permanent_http(500, detail),
        _ => NetError::Other(detail),
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn flush_ftp_wbuf_checking_enospc<W: Write>(fp: &mut W, wbuf: &[u8]) -> NetResult<()> {
    if !wbuf.is_empty()
        && let Err(io_e) = fp.write_all(wbuf)
        && is_enospc(&io_e)
    {
        return Err(NetError::InsufficientDiskSpace(
            "Disk became full writing FTP download".into(),
        ));
    }
    Ok(())
}

async fn check_ftp_tail_encryption_async(
    part_file_path: &Path,
    written: u64,
    filename: &str,
    password_protected: &mut bool,
    on_encryption_detected: &Option<EncryptionDetectedCallback>,
) {
    if *password_protected || written < 64 {
        return;
    }
    let long_p = win_long_fs_path(part_file_path);
    let read_res = tokio::task::spawn_blocking(move || {
        let rf = File::open(&long_p).ok()?;
        let hlen = written.min(8192) as usize;
        let tlen = written.min(65536) as usize;
        let mut hs = vec![0u8; hlen];
        let mut ts = vec![0u8; tlen];
        match (
            pread_at(&rf, 0, &mut hs),
            pread_at(&rf, written.saturating_sub(tlen as u64), &mut ts),
        ) {
            (Ok(hn), Ok(tn)) => {
                hs.truncate(hn);
                ts.truncate(tn);
                Some((hs, ts))
            }
            _ => None,
        }
    })
    .await
    .ok()
    .flatten();

    if let Some((hs, ts)) = read_res
        && detect_archive_encryption(&hs, &ts, written) == Some(true)
    {
        *password_protected = true;
        if let Some(cb) = on_encryption_detected {
            cb(filename);
        }
    }
}

fn parse_epsv_port(msg: &str) -> NetResult<u16> {
    let start = msg
        .find('(')
        .ok_or_else(|| NetError::Other(format!("Malformed EPSV response: {msg}")))?;
    let end = msg[start..]
        .find(')')
        .map(|i| start + i)
        .ok_or_else(|| NetError::Other(format!("Malformed EPSV response: {msg}")))?;
    let inner = &msg[start + 1..end];
    let delim = inner
        .chars()
        .next()
        .ok_or_else(|| NetError::Other(format!("Empty EPSV tuple: {msg}")))?;
    let parts: Vec<&str> = inner.split(delim).collect();
    if parts.len() < 4 {
        return Err(NetError::Other(format!("Invalid EPSV tuple: {msg}")));
    }
    let port = parts[3]
        .parse::<u16>()
        .map_err(|_| NetError::Other(format!("Invalid EPSV port: {msg}")))?;
    if port == 0 {
        return Err(NetError::Other(format!("Invalid EPSV port 0: {msg}")));
    }
    Ok(port)
}

fn parse_pasv_port(msg: &str) -> NetResult<u16> {
    let start = msg
        .find('(')
        .ok_or_else(|| NetError::Other(format!("Malformed PASV response: {msg}")))?;
    let end = msg[start..]
        .find(')')
        .map(|i| start + i)
        .ok_or_else(|| NetError::Other(format!("Malformed PASV response: {msg}")))?;
    let parts: Vec<&str> = msg[start + 1..end].split(',').collect();
    if parts.len() != 6 {
        return Err(NetError::Other(format!(
            "Invalid PASV address tuple: {msg}"
        )));
    }
    let mut octets = [0u8; 6];
    for (slot, raw) in octets.iter_mut().zip(parts.iter()) {
        *slot = raw
            .trim()
            .parse::<u8>()
            .map_err(|_| NetError::Other(format!("Invalid PASV octet in response: {msg}")))?;
    }
    let port = ((octets[4] as u16) << 8) | (octets[5] as u16);
    if port == 0 {
        return Err(NetError::Other(format!("Invalid PASV port 0: {msg}")));
    }
    Ok(port)
}

/// Probe an `ftp://` or `ftps://` URL for file size and filename.
pub async fn probe_ftp(raw_url: &str) -> NetResult<FtpProbeResult> {
    let parsed = Url::parse(raw_url.trim())
        .map_err(|e| NetError::permanent_http(400, format!("Invalid FTP URL: {e}")))?;
    if !matches!(
        parsed.scheme().to_ascii_lowercase().as_str(),
        "ftp" | "ftps"
    ) {
        return Err(NetError::permanent_http(
            400,
            format!("Expected ftp:// or ftps:// URL, got {}", parsed.scheme()),
        ));
    }
    let remote_path = percent_decode_str(parsed.path())
        .decode_utf8_lossy()
        .into_owned();
    validate_no_crlf(&remote_path, "remote path")?;

    let mut ctl = FtpControl::connect(&parsed).await?;
    let size_bytes = ctl.query_size(&remote_path).await.unwrap_or(0);
    let _ = ctl.send_cmd("QUIT").await;

    let leaf = remote_path
        .rsplit('/')
        .find(|s| !s.is_empty())
        .unwrap_or("download");
    Ok(FtpProbeResult {
        size_bytes,
        filename: sanitize_filename(leaf),
        supports_range: true,
        is_ftps: parsed.scheme().eq_ignore_ascii_case("ftps"),
    })
}

/// Download a file over pure-Rust async FTP or Explicit/Implicit FTPS with Range (`REST`) resume,
/// `keep_size = true` preallocation, 25s stall timeout, rate limiting, and live encryption detection.
pub async fn download_ftp(opts: FtpDownloadOptions) -> NetResult<FtpDownloadOutcome> {
    let parsed = Url::parse(opts.url.trim())
        .map_err(|e| NetError::permanent_http(400, format!("Invalid FTP URL: {e}")))?;
    if !matches!(
        parsed.scheme().to_ascii_lowercase().as_str(),
        "ftp" | "ftps"
    ) {
        return Err(NetError::permanent_http(
            400,
            format!("Unsupported FTP scheme: {}", parsed.scheme()),
        ));
    }
    let remote_path = percent_decode_str(parsed.path())
        .decode_utf8_lossy()
        .into_owned();
    validate_no_crlf(&remote_path, "remote path")?;

    fs::create_dir_all(win_long_fs_path(&opts.save_dir))
        .map_err(|e| NetError::Other(format!("Failed to create save dir: {e}")))?;
    let clean_filename = sanitize_filename(&opts.filename);
    let cand_target = opts.save_dir.join(&clean_filename);
    let cand_part = part_path(&cand_target);
    let can_resume = win_long_fs_path(&cand_part).exists() && opts.persisted_downloaded_bytes > 0;
    let (mut filename, mut target_path, part_file_path, _target_slot_guard) = if can_resume {
        (clean_filename, cand_target, cand_part, None)
    } else {
        let (uniq, guard) = reserve_unique_target_filename(&opts.save_dir, &clean_filename);
        if uniq != clean_filename
            && let Some(ref cb) = opts.on_metadata
        {
            cb(MetadataUpdate {
                filename: Some(uniq.clone()),
                ..MetadataUpdate::default()
            });
        }
        let tp = opts.save_dir.join(&uniq);
        (uniq, tp.clone(), part_path(&tp), Some(guard))
    };

    let raw_part_sz = fs::metadata(win_long_fs_path(&part_file_path))
        .map(|m| m.len())
        .unwrap_or(0);
    let mut existing = if can_resume {
        raw_part_sz.min(opts.persisted_downloaded_bytes)
    } else {
        0
    };
    if raw_part_sz > existing && win_long_fs_path(&part_file_path).exists() {
        let trunc_ok = OpenOptions::new()
            .write(true)
            .open(win_long_fs_path(&part_file_path))
            .and_then(|f| f.set_len(existing))
            .is_ok();
        if !trunc_ok {
            existing = 0;
        }
    }

    let should_stop =
        || opts.pause_token.load(Ordering::Relaxed) || opts.cancel_token.load(Ordering::Relaxed);
    if opts.cancel_token.load(Ordering::Relaxed) {
        return Err(NetError::Cancelled);
    }
    if opts.pause_token.load(Ordering::Relaxed) {
        return Err(NetError::Paused);
    }

    let connect_res = match wait_or_cancel(
        FtpControl::connect(&parsed),
        None,
        &opts.pause_token,
        &opts.cancel_token,
        opts.pause_notify.as_ref(),
        opts.cancel_notify.as_ref(),
        None,
    )
    .await
    {
        StopOrTimeout::Ready(r) => r,
        StopOrTimeout::Stopped | StopOrTimeout::TimedOut => {
            return Err(if opts.cancel_token.load(Ordering::Relaxed) {
                NetError::Cancelled
            } else {
                NetError::Paused
            });
        }
    };
    let mut ctl = match connect_res {
        Ok(c) => c,
        Err(e) => {
            if opts.cancel_token.load(Ordering::Relaxed) {
                return Err(NetError::Cancelled);
            }
            if opts.pause_token.load(Ordering::Relaxed)
                && !e.is_permanent()
                && !e.is_proxy_transport()
            {
                return Err(NetError::Paused);
            }
            return Err(e);
        }
    };
    if opts.cancel_token.load(Ordering::Relaxed) {
        return Err(NetError::Cancelled);
    }
    if opts.pause_token.load(Ordering::Relaxed) {
        return Err(NetError::Paused);
    }

    let total_sz = match wait_or_cancel(
        ctl.query_size(&remote_path),
        None,
        &opts.pause_token,
        &opts.cancel_token,
        opts.pause_notify.as_ref(),
        opts.cancel_notify.as_ref(),
        None,
    )
    .await
    {
        StopOrTimeout::Ready(sz) => sz.unwrap_or(0),
        StopOrTimeout::Stopped | StopOrTimeout::TimedOut => {
            return Err(if opts.cancel_token.load(Ordering::Relaxed) {
                NetError::Cancelled
            } else {
                NetError::Paused
            });
        }
    };
    if opts.cancel_token.load(Ordering::Relaxed) {
        return Err(NetError::Cancelled);
    }
    if opts.pause_token.load(Ordering::Relaxed) {
        return Err(NetError::Paused);
    }

    if total_sz > 0 {
        ensure_disk_space(
            &opts.save_dir,
            total_sz,
            if existing > 0 {
                Some(&part_file_path)
            } else {
                None
            },
        )
        .map_err(NetError::InsufficientDiskSpace)?;
        if existing == total_sz {
            let _ = ctl.send_cmd("QUIT").await;
            if opts.cancel_token.load(Ordering::Relaxed) {
                return Err(NetError::Cancelled);
            }
            if opts.pause_token.load(Ordering::Relaxed) {
                return Err(NetError::Paused);
            }
            let mut password_protected = false;
            check_ftp_tail_encryption_async(
                &part_file_path,
                total_sz,
                &filename,
                &mut password_protected,
                &opts.on_encryption_detected,
            )
            .await;
            let mut _fin_guard = None;
            if win_long_fs_path(&target_path).exists() && part_file_path != target_path {
                let (uniq, guard) = reserve_unique_target_filename(&opts.save_dir, &filename);
                filename = uniq;
                target_path = opts.save_dir.join(&filename);
                _fin_guard = Some(guard);
            }
            safe_replace_async(&part_file_path, &target_path)
                .await
                .map_err(|e| NetError::Other(format!("Failed to promote FTP part: {e}")))?;
            return Ok(FtpDownloadOutcome {
                final_path: target_path,
                filename,
                total_bytes: total_sz,
                downloaded_bytes: total_sz,
                password_protected,
            });
        }
        if existing > total_sz {
            existing = 0;
        }
    }

    let open_stream_res = match wait_or_cancel(
        ctl.open_transfer_stream(&remote_path, &mut existing),
        None,
        &opts.pause_token,
        &opts.cancel_token,
        opts.pause_notify.as_ref(),
        opts.cancel_notify.as_ref(),
        None,
    )
    .await
    {
        StopOrTimeout::Ready(r) => r,
        StopOrTimeout::Stopped | StopOrTimeout::TimedOut => {
            return Err(if opts.cancel_token.load(Ordering::Relaxed) {
                NetError::Cancelled
            } else {
                NetError::Paused
            });
        }
    };
    let (mut data_stream, use_rest) = match open_stream_res {
        Ok(res) => res,
        Err(e) => {
            if opts.cancel_token.load(Ordering::Relaxed) {
                return Err(NetError::Cancelled);
            }
            if opts.pause_token.load(Ordering::Relaxed)
                && !e.is_permanent()
                && !e.is_proxy_transport()
            {
                return Err(NetError::Paused);
            }
            return Err(e);
        }
    };
    if opts.cancel_token.load(Ordering::Relaxed) {
        drop(data_stream);
        return Err(NetError::Cancelled);
    }
    if opts.pause_token.load(Ordering::Relaxed) {
        drop(data_stream);
        return Err(NetError::Paused);
    }

    let mut open_opts = OpenOptions::new();
    open_opts.create(true).write(true);
    if use_rest {
        open_opts.append(true);
    } else {
        open_opts.truncate(true);
    }
    let fp = open_opts
        .open(win_long_fs_path(&part_file_path))
        .map_err(|e| NetError::Other(format!("Failed to open FTP part: {e}")))?;
    if !use_rest && total_sz > 0 {
        let _ = fast_preallocate_async(&fp, total_sz, true).await;
    }
    let mut writer =
        crate::http_engine::SequentialWritePipeline::new(fp, Vec::with_capacity(HTTP_SLICE_MAX));

    let mut written = existing;
    let mut meter = SpeedMeter::new();
    let mut wbuf = Vec::with_capacity(HTTP_SLICE_MAX);
    let mut recv_buf = vec![0u8; 256 * 1024];
    let mut head_buf = Vec::new();
    let mut enc_done = use_rest;
    let mut password_protected = false;
    let mut last_flush = Instant::now();
    let mut last_ui = Instant::now();
    let stall_limit = Duration::from_secs(25);

    let stop_fut = wait_for_stop_signal(
        &opts.pause_token,
        &opts.cancel_token,
        opts.pause_notify.as_ref(),
        opts.cancel_notify.as_ref(),
        None,
    );
    tokio::pin!(stop_fut);
    let mut last_data_at = tokio::time::Instant::now();
    let mut armed_deadline = last_data_at + stall_limit;
    let stall_sleep = tokio::time::sleep_until(armed_deadline);
    tokio::pin!(stall_sleep);

    while !should_stop() {
        let read_cap = if opts.limiter.is_throttled() {
            (opts.limiter.rate_bps() / 4).clamp(16 * 1024, 64 * 1024) as usize
        } else {
            recv_buf.len()
        };

        let read_res = loop {
            tokio::select! {
                biased;
                _ = &mut stop_fut => break None,
                r = data_stream.read(&mut recv_buf[..read_cap]) => {
                    if let Ok(n) = r
                        && n > 0
                    {
                        let now_t = tokio::time::Instant::now();
                        last_data_at = now_t;
                        let next_dl = now_t + stall_limit;
                        if next_dl.saturating_duration_since(armed_deadline)
                            >= Duration::from_millis(250)
                        {
                            armed_deadline = next_dl;
                            stall_sleep.as_mut().reset(armed_deadline);
                        }
                    }
                    break Some(Ok(r));
                }
                _ = &mut stall_sleep => {
                    let now_t = tokio::time::Instant::now();
                    let actual_dl = last_data_at + stall_limit;
                    if now_t >= actual_dl {
                        break Some(Err(()));
                    }
                    armed_deadline = actual_dl;
                    stall_sleep.as_mut().reset(armed_deadline);
                }
            }
        };

        let n = match read_res {
            None => break,
            Some(Ok(Ok(0))) => break,
            Some(Ok(Ok(n))) => n,
            Some(Ok(Err(e))) => {
                if should_stop() {
                    break;
                }
                if let Ok(flushed) = writer.flush_all(&mut wbuf).await {
                    written += flushed;
                }
                if let Some(ref cb) = opts.on_progress {
                    cb(ProgressUpdate {
                        downloaded_bytes: written,
                        total_bytes: total_sz,
                        speed_bps: 0.0,
                        eta_seconds: 0,
                        chunks: Vec::new(),
                    });
                }
                return Err(NetError::Other(format!("FTP data read error: {e}")));
            }
            Some(Err(())) => {
                if should_stop() {
                    break;
                }
                if let Ok(flushed) = writer.flush_all(&mut wbuf).await {
                    written += flushed;
                }
                if let Some(ref cb) = opts.on_progress {
                    cb(ProgressUpdate {
                        downloaded_bytes: written,
                        total_bytes: total_sz,
                        speed_bps: 0.0,
                        eta_seconds: 0,
                        chunks: Vec::new(),
                    });
                }
                return Err(NetError::Stalled(
                    "FTP transfer timed out while waiting for data (25s stall)".into(),
                ));
            }
        };

        if opts.limiter.is_throttled() {
            opts.limiter.consume_async(n as u64, should_stop).await;
            last_data_at = tokio::time::Instant::now();
            let next_dl = last_data_at + stall_limit;
            if next_dl.saturating_duration_since(armed_deadline) >= Duration::from_millis(250) {
                armed_deadline = next_dl;
                stall_sleep.as_mut().reset(armed_deadline);
            }
            if should_stop() {
                break;
            }
        }
        wbuf.extend_from_slice(&recv_buf[..n]);
        if !enc_done {
            let need = 8192usize.saturating_sub(head_buf.len());
            head_buf.extend_from_slice(&recv_buf[..n.min(need)]);
            if head_buf.len() >= 64 {
                let det = detect_archive_encryption(&head_buf, &[], total_sz);
                if det == Some(true) {
                    password_protected = true;
                    if let Some(ref cb) = opts.on_encryption_detected {
                        cb(&filename);
                    }
                }
                if det.is_some() || head_buf.len() >= 8192 {
                    enc_done = true;
                }
            }
        }

        let live_done = written
            .saturating_add(writer.pending_bytes())
            .saturating_add(wbuf.len() as u64);
        let thresh = opts.limiter.effective_flush_bytes(live_done);
        let flush_interval = if opts.limiter.is_throttled() {
            Duration::from_millis(100)
        } else {
            Duration::from_millis(250)
        };
        if wbuf.len() >= thresh || last_flush.elapsed() >= flush_interval {
            let flushed = writer.submit_and_drain(&mut wbuf).await?;
            written += flushed;
            last_flush = Instant::now();
        }

        meter.record(n as u64);
        let cur_done = written
            .saturating_add(writer.pending_bytes())
            .saturating_add(wbuf.len() as u64);
        if last_ui.elapsed() >= Duration::from_millis(100) || (total_sz > 0 && cur_done >= total_sz)
        {
            last_ui = Instant::now();
            let bps = meter.sample();
            let eta = if total_sz > cur_done && bps > 1.0 {
                ((total_sz - cur_done) as f64 / bps) as u64
            } else {
                0
            };
            if let Some(ref cb) = opts.on_progress {
                cb(ProgressUpdate {
                    downloaded_bytes: cur_done,
                    total_bytes: total_sz,
                    speed_bps: bps,
                    eta_seconds: eta,
                    chunks: Vec::new(),
                });
            }
        }
    }

    let flushed_tail = writer.flush_all(&mut wbuf).await?;
    written += flushed_tail;
    drop(writer);
    if !should_stop() {
        let _ = tokio::time::timeout(Duration::from_secs(5), data_stream.shutdown()).await;
    }
    drop(data_stream);

    if let Some(ref cb) = opts.on_progress {
        cb(ProgressUpdate {
            downloaded_bytes: written,
            total_bytes: total_sz,
            speed_bps: 0.0,
            eta_seconds: 0,
            chunks: Vec::new(),
        });
    }

    if opts.cancel_token.load(Ordering::Relaxed) {
        if written == 0 {
            let _ = safe_unlink_async(&part_file_path).await;
        }
        return Err(NetError::Cancelled);
    }
    if opts.pause_token.load(Ordering::Relaxed) {
        if written == 0 {
            let _ = safe_unlink_async(&part_file_path).await;
        }
        return Err(NetError::Paused);
    }

    // Read 226 transfer complete reply — always reject non-2xx completion codes (even when total_sz == 0)
    let reply_226 = match wait_or_cancel(
        ctl.read_response(),
        None,
        &opts.pause_token,
        &opts.cancel_token,
        opts.pause_notify.as_ref(),
        opts.cancel_notify.as_ref(),
        None,
    )
    .await
    {
        StopOrTimeout::Ready(r) => r,
        StopOrTimeout::Stopped | StopOrTimeout::TimedOut => {
            return Err(if opts.cancel_token.load(Ordering::Relaxed) {
                NetError::Cancelled
            } else {
                NetError::Paused
            });
        }
    };
    match reply_226 {
        Ok((code, msg)) => {
            if code / 100 != 2 {
                if opts.cancel_token.load(Ordering::Relaxed) {
                    return Err(NetError::Cancelled);
                }
                if opts.pause_token.load(Ordering::Relaxed) {
                    return Err(NetError::Paused);
                }
                let safe = ctl.sanitize_reply(&msg);
                return Err(NetError::Other(format!(
                    "FTP transfer did not complete cleanly ({code}): {safe}"
                )));
            }
        }
        Err(e) => {
            if total_sz == 0 || written < total_sz {
                if opts.cancel_token.load(Ordering::Relaxed) {
                    return Err(NetError::Cancelled);
                }
                if opts.pause_token.load(Ordering::Relaxed) {
                    return Err(NetError::Paused);
                }
                return Err(NetError::Other(format!(
                    "FTP transfer interrupted before completion: {e}"
                )));
            }
        }
    }
    let _ = ctl.send_cmd("QUIT").await;

    if total_sz > 0 && written < total_sz {
        return Err(NetError::Other(format!(
            "Incomplete FTP stream ({written} / {total_sz} bytes)"
        )));
    }

    if opts.cancel_token.load(Ordering::Relaxed) {
        return Err(NetError::Cancelled);
    }
    if opts.pause_token.load(Ordering::Relaxed) {
        return Err(NetError::Paused);
    }

    // Tail-64 KiB archive encryption check (matching HTTP & MEGA!)
    check_ftp_tail_encryption_async(
        &part_file_path,
        written,
        &filename,
        &mut password_protected,
        &opts.on_encryption_detected,
    )
    .await;

    let mut _fin_guard = None;
    if win_long_fs_path(&target_path).exists() && part_file_path != target_path {
        let (uniq, guard) = reserve_unique_target_filename(&opts.save_dir, &filename);
        filename = uniq;
        target_path = opts.save_dir.join(&filename);
        _fin_guard = Some(guard);
    }
    safe_replace_async(&part_file_path, &target_path)
        .await
        .map_err(|e| NetError::Other(format!("Failed to finalize FTP download: {e}")))?;

    Ok(FtpDownloadOutcome {
        final_path: target_path,
        filename,
        total_bytes: if total_sz > 0 { total_sz } else { written },
        downloaded_bytes: written,
        password_protected,
    })
}

// ── 3. Async yt-dlp Subprocess Adapter ─────────────────────────────────────────────────────

/// RAII temporary `0o600` yt-dlp `--config-locations` file guard holding `--proxy '...'` so
/// proxy URLs and credentials NEVER appear on process `argv`.
pub(crate) struct TempYtdlpConfigGuard {
    pub(crate) path: PathBuf,
}

impl TempYtdlpConfigGuard {
    pub(crate) fn create_proxy_config(proxy_url: &str) -> NetResult<Self> {
        if proxy_url.contains('\n') || proxy_url.contains('\r') || proxy_url.contains('\0') {
            return Err(NetError::ProxyTransport(
                "Invalid control character in proxy URL for yt-dlp".into(),
            ));
        }
        let path = std::env::temp_dir().join(format!(
            "aether-ytdlp-cfg-{}-{}.conf",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let escaped = proxy_url.replace('\'', "'\\''");
        let content = format!("--proxy '{escaped}'\n");
        let write_res: std::io::Result<()> = (|| {
            #[cfg(unix)]
            let mut f = {
                use std::os::unix::fs::OpenOptionsExt;
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)?
            };
            #[cfg(not(unix))]
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)?;
            f.write_all(content.as_bytes())?;
            f.flush()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&path);
            return Err(NetError::ProxyTransport(format!(
                "Failed writing yt-dlp proxy config: {e}"
            )));
        }
        enforce_private_permissions(&path, false);
        Ok(Self { path })
    }
}

impl Drop for TempYtdlpConfigGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Maximum user `cookies.txt` size staged for `yt-dlp` (16 MiB).
const MAX_STAGED_COOKIES_BYTES: usize = 16 * 1024 * 1024;

/// RAII `0o600` temp copy of a user-supplied `cookies.txt` so `yt-dlp --cookies` never mutates
/// the user's original cookie jar file.
struct TempCookieCopyGuard {
    path: PathBuf,
}

impl TempCookieCopyGuard {
    fn stage_copy(src: &Path) -> NetResult<Self> {
        use std::io::Read;
        let file = aether_core::fs_io::open_regular_file_nofollow(src)
            .map_err(|e| NetError::Other(format!("Failed reading cookies file: {e}")))?;
        let mut data = Vec::new();
        file.take((MAX_STAGED_COOKIES_BYTES + 1) as u64)
            .read_to_end(&mut data)
            .map_err(|e| NetError::Other(format!("Failed reading cookies file: {e}")))?;
        if data.len() > MAX_STAGED_COOKIES_BYTES {
            return Err(NetError::Other("Cookies file exceeds 16 MiB limit".into()));
        }
        let path = std::env::temp_dir().join(format!(
            "aether-ytdlp-cookies-{}-{}.txt",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let write_res: std::io::Result<()> = (|| {
            #[cfg(unix)]
            let mut f = {
                use std::os::unix::fs::OpenOptionsExt;
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)?
            };
            #[cfg(not(unix))]
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)?;
            f.write_all(&data)?;
            f.flush()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&path);
            return Err(NetError::Other(format!(
                "Failed staging temporary cookies file: {e}"
            )));
        }
        enforce_private_permissions(&path, false);
        Ok(Self { path })
    }
}

impl Drop for TempCookieCopyGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Cancel-safe bounded newline reader capping every single line at `max_bytes` so unbounded
/// garbage output without `\n` can never OOM the host process.
struct BoundedLineReader<R> {
    reader: BufReader<R>,
    buf: Vec<u8>,
    discarding: bool,
    max_bytes: usize,
}

impl<R: AsyncRead + Unpin> BoundedLineReader<R> {
    fn new(inner: R, max_bytes: usize) -> Self {
        Self {
            reader: BufReader::new(inner),
            buf: Vec::with_capacity(256),
            discarding: false,
            max_bytes: max_bytes.max(64),
        }
    }

    async fn next_line(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        loop {
            let chunk = self.reader.fill_buf().await?;
            if chunk.is_empty() {
                if self.buf.is_empty() && !self.discarding {
                    return Ok(None);
                }
                self.discarding = false;
                return Ok(Some(std::mem::take(&mut self.buf)));
            }
            if let Some(nl_pos) = chunk.iter().position(|&b| b == b'\n') {
                if !self.discarding {
                    let rem = self.max_bytes.saturating_sub(self.buf.len());
                    let take = nl_pos.min(rem);
                    self.buf.extend_from_slice(&chunk[..take]);
                }
                self.reader.consume(nl_pos + 1);
                self.discarding = false;
                return Ok(Some(std::mem::take(&mut self.buf)));
            }
            let len = chunk.len();
            if !self.discarding {
                let rem = self.max_bytes.saturating_sub(self.buf.len());
                let take = len.min(rem);
                self.buf.extend_from_slice(&chunk[..take]);
                if self.buf.len() >= self.max_bytes {
                    self.discarding = true;
                }
            }
            self.reader.consume(len);
        }
    }
}

fn find_newest_firefox_profile_dir(roots: &[PathBuf]) -> Option<PathBuf> {
    fn consider_dir(dir: &Path, best: &mut Option<(std::time::SystemTime, PathBuf)>) {
        let db = dir.join("cookies.sqlite");
        if let Ok(meta) = fs::metadata(win_long_fs_path(&db))
            && meta.is_file()
        {
            let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
            if best.as_ref().is_none_or(|(prev, _)| mtime > *prev) {
                *best = Some((mtime, dir.to_path_buf()));
            }
        }
    }

    fn scan_parent(parent: &Path, best: &mut Option<(std::time::SystemTime, PathBuf)>) {
        let Ok(rd) = fs::read_dir(win_long_fs_path(parent)) else {
            return;
        };
        for entry in rd.flatten() {
            let dir = entry.path();
            if dir.is_dir() {
                consider_dir(&dir, best);
            }
        }
    }

    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    for root in roots {
        if !root.is_dir() {
            continue;
        }
        // Handle direct profile dir, child profile dirs, and `<root>/Profiles/<profile>`.
        consider_dir(root, &mut best);
        scan_parent(root, &mut best);
        let profiles_sub = root.join("Profiles");
        if profiles_sub.is_dir() {
            scan_parent(&profiles_sub, &mut best);
        }
    }
    best.map(|(_, p)| p)
}

/// Map AetherDL's `cookies_browser` setting into a `yt-dlp --cookies-from-browser` argument.
///
/// `yt-dlp` does not natively recognize `librewolf` or `waterfox`, so those Firefox forks are
/// mapped to `firefox:<profile_dir>` only when a concrete profile directory containing
/// `cookies.sqlite` is found (returning `None` instead of a nonexistent fallback path).
pub fn resolve_ytdlp_cookies_browser_arg(browser: &str) -> Option<String> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    let xdg_cfg = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from);
    let appdata = std::env::var_os("APPDATA").map(PathBuf::from);
    resolve_ytdlp_cookies_browser_arg_with_roots(
        browser,
        home.as_deref(),
        xdg_cfg.as_deref(),
        appdata.as_deref(),
    )
}

fn resolve_ytdlp_cookies_browser_arg_with_roots(
    browser: &str,
    home: Option<&Path>,
    xdg_config: Option<&Path>,
    appdata: Option<&Path>,
) -> Option<String> {
    let b = browser.trim().to_ascii_lowercase();
    match b.as_str() {
        "" | "none" | "file" => return None,
        "librewolf" | "waterfox" => {}
        _ => return Some(b),
    }

    let mut candidates: Vec<PathBuf> = Vec::new();
    #[cfg(target_os = "macos")]
    {
        if let Some(h) = home {
            let app_support = h.join("Library").join("Application Support");
            if b == "librewolf" {
                candidates.push(app_support.join("librewolf"));
                candidates.push(app_support.join("LibreWolf"));
            } else {
                candidates.push(app_support.join("Waterfox"));
            }
        }
        let _ = (xdg_config, appdata);
    }
    #[cfg(windows)]
    {
        let roaming = appdata
            .map(Path::to_path_buf)
            .or_else(|| home.map(|h| h.join("AppData").join("Roaming")));
        if let Some(r) = roaming {
            if b == "librewolf" {
                candidates.push(r.join("librewolf"));
                candidates.push(r.join("LibreWolf"));
            } else {
                candidates.push(r.join("Waterfox"));
            }
        }
        let _ = xdg_config;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(h) = home {
            let cfg = xdg_config
                .map(Path::to_path_buf)
                .unwrap_or_else(|| h.join(".config"));
            let var = h.join(".var").join("app");
            if b == "librewolf" {
                candidates.push(cfg.join("librewolf").join("librewolf"));
                candidates.push(h.join(".librewolf"));
                candidates.push(
                    var.join("io.gitlab.librewolf-community")
                        .join("config")
                        .join("librewolf")
                        .join("librewolf"),
                );
                candidates.push(var.join("io.gitlab.librewolf-community").join(".librewolf"));
            } else {
                candidates.push(h.join(".waterfox"));
                candidates.push(var.join("net.waterfox.waterfox").join(".waterfox"));
                candidates.push(cfg.join("waterfox"));
            }
        }
        let _ = appdata;
    }

    find_newest_firefox_profile_dir(&candidates)
        .map(|profile_dir| format!("firefox:{}", profile_dir.display()))
}

pub struct YtdlpOptions {
    pub url: String,
    pub save_dir: PathBuf,
    pub filename: String,
    pub format_id: String,
    pub ydl_format_spec: String,
    pub container: String,
    pub codec: String,
    pub is_live: bool,
    pub live_from_start: bool,
    pub cookies_browser: String,
    pub cookies_file: String,
    pub route: RouteSpec,
    pub chunks_per_download: u32,
    pub speed_limit_kbps: u64,
    pub known_total_bytes: u64,
    pub pause_token: CancelToken,
    pub cancel_token: CancelToken,
    pub pause_notify: Option<Arc<Notify>>,
    pub cancel_notify: Option<Arc<Notify>>,
    pub on_progress: Option<ProgressCallback>,
    /// Optional binary path override (defaults to `find_binary("yt-dlp")`).
    pub ytdlp_bin_override: Option<PathBuf>,
}

const KNOWN_MEDIA_EXTS: &[&str] = &[
    ".mp4", ".mkv", ".webm", ".mp3", ".flac", ".m4a", ".opus", ".ogg", ".wav", ".ts", ".mov",
    ".avi", ".flv",
];

/// Escape `%` -> `%%` in directory & stem before embedding into a yt-dlp `-o` template.
pub fn escape_ytdlp_output_template(save_dir: &Path, stem: &str) -> String {
    let dir_s = save_dir.to_string_lossy().replace('%', "%%");
    let stem_s = stem.replace('%', "%%");
    let sep = if dir_s.is_empty() || dir_s.ends_with('/') || dir_s.ends_with('\\') {
        ""
    } else if dir_s.contains('\\') {
        "\\"
    } else if dir_s.contains('/') {
        "/"
    } else if cfg!(windows) {
        "\\"
    } else {
        "/"
    };
    format!("{dir_s}{sep}{stem_s}.%(ext)s")
}

/// Parse a structured `AETHER_PROG|dl|tot|est|speed|eta|file` line emitted by yt-dlp.
pub fn parse_ytdlp_progress_line(line: &str) -> Option<(u64, u64, f64, u64, String)> {
    let body = line.trim().strip_prefix("AETHER_PROG|")?;
    let parts: Vec<&str> = body.splitn(6, '|').collect();
    if parts.len() < 6 {
        return None;
    }
    let parse_u64 = |s: &str| -> u64 {
        let t = s.trim();
        t.parse::<u64>()
            .ok()
            .or_else(|| {
                t.parse::<f64>()
                    .ok()
                    .filter(|f| f.is_finite() && *f >= 0.0)
                    .map(|f| f as u64)
            })
            .unwrap_or(0)
    };
    let parse_f64 = |s: &str| -> f64 {
        s.trim()
            .parse::<f64>()
            .ok()
            .filter(|f| f.is_finite() && *f >= 0.0)
            .unwrap_or(0.0)
    };
    let dl = parse_u64(parts[0]);
    let tot = parse_u64(parts[1]);
    let est = parse_u64(parts[2]);
    let speed = parse_f64(parts[3]);
    let eta = parse_u64(parts[4]);
    let fname = parts.get(5).copied().unwrap_or("main").trim().to_string();
    Some((dl, if tot > 0 { tot } else { est }, speed, eta, fname))
}

fn build_ytdlp_format_arg(opts: &YtdlpOptions, ffmpeg_ok: bool) -> NetResult<String> {
    if !ffmpeg_ok {
        if matches!(opts.format_id.as_str(), "audio_mp3" | "audio_flac") {
            return Err(NetError::Other(
                "ffmpeg is required for audio conversion. Install ffmpeg and retry.".into(),
            ));
        }
        let cap = match opts.format_id.as_str() {
            "2160p" => Some(2160),
            "1440p" => Some(1440),
            "1080p" => Some(1080),
            "720p" => Some(720),
            "480p" => Some(480),
            "360p" => Some(360),
            "240p" => Some(240),
            "144p" => Some(144),
            _ => None,
        };
        return Ok(match cap {
            Some(h) => format!("best[height<={h}]/best"),
            None => "best".into(),
        });
    }
    if !opts.ydl_format_spec.trim().is_empty() {
        return Ok(opts.ydl_format_spec.trim().to_string());
    }
    let vcodec_filter = match opts.codec.trim().to_ascii_lowercase().as_str() {
        "av1" | "av01" => "[vcodec^=av01]",
        "vp9" | "vp09" => "[vcodec~=^vp0?9]",
        "h264" | "avc" | "avc1" => "[vcodec^=avc1]",
        "hevc" | "h265" | "hev1" | "hvc1" => "[vcodec~=^(?:hev1|hvc1|hevc|h265)]",
        _ => "",
    };
    let fmt = match opts.format_id.as_str() {
        "audio_mp3" | "audio_flac" => "bestaudio/best".to_string(),
        "2160p" => {
            format!("bestvideo[height<=2160]{vcodec_filter}+bestaudio/best[height<=2160]/best")
        }
        "1440p" => {
            format!("bestvideo[height<=1440]{vcodec_filter}+bestaudio/best[height<=1440]/best")
        }
        "1080p" => {
            format!("bestvideo[height<=1080]{vcodec_filter}+bestaudio/best[height<=1080]/best")
        }
        "720p" => format!("bestvideo[height<=720]{vcodec_filter}+bestaudio/best[height<=720]/best"),
        "480p" => format!("bestvideo[height<=480]{vcodec_filter}+bestaudio/best[height<=480]/best"),
        "360p" => format!("bestvideo[height<=360]{vcodec_filter}+bestaudio/best[height<=360]/best"),
        "240p" => format!("bestvideo[height<=240]{vcodec_filter}+bestaudio/best[height<=240]/best"),
        "144p" => format!("bestvideo[height<=144]{vcodec_filter}+bestaudio/best[height<=144]/best"),
        _ => {
            if vcodec_filter.is_empty() {
                "bestvideo+bestaudio/best".to_string()
            } else {
                format!("bestvideo{vcodec_filter}+bestaudio/best")
            }
        }
    };
    Ok(fmt)
}

/// Sanitize a filename into a safe `yt-dlp` output stem (`<= 190` UTF-8 bytes before `.%(ext)s`),
/// stripping known media extensions and re-running `sanitize_filename` after truncation so Win32
/// reserved device names (`NUL`, `CON`, `COM1`, ...) are never exposed by the 190-byte cut.
pub fn sanitize_ytdlp_output_stem(filename: &str) -> String {
    let clean_name = sanitize_filename(filename);
    let low_name = clean_name.to_ascii_lowercase();
    let mut base_stem = clean_name.as_str();
    for ext in KNOWN_MEDIA_EXTS {
        if low_name.ends_with(ext) && clean_name.len() > ext.len() {
            base_stem = &clean_name[..clean_name.len() - ext.len()];
            break;
        }
    }
    // Cap stem <= 190 UTF-8 bytes so `.f251.webm.part` suffixes never hit ENAMETOOLONG
    let mut end = base_stem.len().min(190);
    while end > 0 && !base_stem.is_char_boundary(end) {
        end -= 1;
    }
    let stem_slice = base_stem[..end].trim_end_matches(['.', ' ']);
    if stem_slice.is_empty() {
        return "media".to_string();
    }
    let resanitized = sanitize_filename(stem_slice);
    if resanitized.len() <= 190 {
        resanitized
    } else {
        let mut cap = 190;
        while cap > 0 && !resanitized.is_char_boundary(cap) {
            cap -= 1;
        }
        let cut = resanitized[..cap].trim_end_matches(['.', ' ']);
        if cut.is_empty() {
            "media".to_string()
        } else {
            cut.to_string()
        }
    }
}

/// Download media using `yt-dlp` with structured progress parsing, cooperative process-tree
/// cancellation, DVR fallback, and cookie-less retry fallback.
pub async fn download_ytdlp(opts: YtdlpOptions) -> NetResult<PathBuf> {
    if opts.cancel_token.load(Ordering::Relaxed) {
        return Err(NetError::Cancelled);
    }
    if opts.pause_token.load(Ordering::Relaxed) {
        return Err(NetError::Paused);
    }
    let target_url = opts.url.trim();
    let parsed_target_url =
        Url::parse(target_url).map_err(|e| NetError::Other(format!("Invalid yt-dlp URL: {e}")))?;
    if !matches!(
        parsed_target_url.scheme().to_ascii_lowercase().as_str(),
        "http" | "https"
    ) {
        return Err(NetError::Other(format!(
            "Unsupported yt-dlp URL scheme '{}' (only http/https allowed)",
            parsed_target_url.scheme()
        )));
    }

    let ytdlp_bin = opts
        .ytdlp_bin_override
        .clone()
        .or_else(|| find_binary("yt-dlp"))
        .ok_or_else(|| NetError::Other("yt-dlp binary is not installed".into()))?;

    fs::create_dir_all(win_long_fs_path(&opts.save_dir))
        .map_err(|e| NetError::Other(format!("Failed to create save dir: {e}")))?;

    if opts.known_total_bytes > 0 {
        ensure_disk_space(&opts.save_dir, opts.known_total_bytes, None)
            .map_err(NetError::InsufficientDiskSpace)?;
    }

    let clean_name = sanitize_filename(&opts.filename);
    let stem = sanitize_ytdlp_output_stem(&clean_name);

    let ffmpeg_bin = find_binary("ffmpeg");
    let ffmpeg_ok = ffmpeg_bin.is_some();
    let format_arg = build_ytdlp_format_arg(&opts, ffmpeg_ok)?;
    let outtmpl = escape_ytdlp_output_template(&opts.save_dir, &stem);

    let has_cookies = (opts.cookies_browser == "file" && !opts.cookies_file.trim().is_empty())
        || resolve_ytdlp_cookies_browser_arg(&opts.cookies_browser).is_some();

    // Collect proxy secrets for redaction and resolve effective `--proxy` argument upfront
    // (failing closed on invalid proxy URLs and relaying authenticated SOCKS5 via LocalSocksHttpRelay
    // so upstream SOCKS5 passwords never leak into process argv or yt-dlp stderr).
    let mut extra_secrets: Vec<String> = Vec::new();
    if !opts.route.password.is_empty() {
        extra_secrets.push(opts.route.password.clone());
    }
    if let Some(ref raw_proxy) = opts.route.proxy_url
        && let Ok(pu) = Url::parse(raw_proxy)
        && let Some(pw) = pu.password()
    {
        extra_secrets.push(pw.to_string());
        if let Ok(dec) = percent_decode_str(pw).decode_utf8() {
            extra_secrets.push(dec.into_owned());
        }
    }

    let mut _relay_guard: Option<LocalSocksHttpRelay> = None;
    let effective_proxy_arg: String = if is_loopback_url(target_url) {
        // Explicitly pass `--proxy ""` on loopback bypass so env proxies are never used.
        String::new()
    } else if let Some(ref raw_proxy) = opts.route.proxy_url {
        let Some(norm) = normalize_proxy_url(raw_proxy) else {
            return Err(NetError::ProxyTransport(
                "Invalid proxy URL configured for yt-dlp (refusing fail-open direct fallback)"
                    .into(),
            ));
        };
        let parsed_proxy = Url::parse(&norm).map_err(|_| {
            NetError::ProxyTransport("Invalid normalized proxy URL for yt-dlp (fail-closed)".into())
        })?;
        let scheme = parsed_proxy.scheme().to_ascii_lowercase();
        let has_proxy_auth =
            !parsed_proxy.username().is_empty() || parsed_proxy.password().is_some();
        if matches!(scheme.as_str(), "socks5" | "socks5h") && has_proxy_auth {
            let raw_host = parsed_proxy
                .host_str()
                .ok_or_else(|| NetError::ProxyTransport("SOCKS5 proxy missing host".into()))?;
            let host = raw_host
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(raw_host)
                .to_string();
            let port = parsed_proxy
                .port_or_known_default()
                .ok_or_else(|| NetError::ProxyTransport("SOCKS5 proxy missing port".into()))?;
            let user = percent_decode_str(parsed_proxy.username())
                .decode_utf8_lossy()
                .into_owned();
            let pass = parsed_proxy
                .password()
                .map(|p| percent_decode_str(p).decode_utf8_lossy().into_owned())
                .unwrap_or_default();
            if !pass.is_empty() {
                extra_secrets.push(pass.clone());
            }
            let relay = LocalSocksHttpRelay::start(host, port, user, pass)
                .await
                .map_err(|e| {
                    NetError::ProxyTransport(redact_proxy_secrets(
                        &format!("Failed to start local SOCKS5 relay for yt-dlp: {e}"),
                        &extra_secrets,
                    ))
                })?;
            extra_secrets.push(relay.auth_password.clone());
            let relay_url = relay.proxy_url.clone();
            _relay_guard = Some(relay);
            relay_url
        } else {
            norm
        }
    } else {
        String::new()
    };

    if !opts.route.is_direct && effective_proxy_arg.is_empty() && !is_loopback_url(target_url) {
        return Err(NetError::ProxyRequired(
            "Proxy route required for yt-dlp download but proxy_url is empty".into(),
        ));
    }

    let run_once = |use_cookies: bool, use_live_from_start: bool| {
        let ytdlp_bin = ytdlp_bin.clone();
        let ffmpeg_bin = ffmpeg_bin.clone();
        let format_arg = format_arg.clone();
        let outtmpl = outtmpl.clone();
        let stem = stem.clone();
        let clean_name = clean_name.clone();
        let effective_proxy_arg = effective_proxy_arg.clone();
        let extra_secrets = extra_secrets.clone();
        let opts = &opts;

        async move {
            let mut args: Vec<String> = vec![
                "--ignore-config".into(),
                "--newline".into(),
                "--progress".into(),
                "--no-warnings".into(),
                "--continue".into(),
                "--retries".into(),
                "10".into(),
                "--fragment-retries".into(),
                "10".into(),
                "--socket-timeout".into(),
                "30".into(),
                "--progress-template".into(),
                "download:AETHER_PROG|%(progress.downloaded_bytes)s|%(progress.total_bytes)s|%(progress.total_bytes_estimate)s|%(progress.speed)s|%(progress.eta)s|%(info._filename)s".into(),
                "--print".into(),
                "after_move:AETHER_FILE:%(filepath)s".into(),
                format!("--format={format_arg}"),
                "-o".into(),
                outtmpl,
            ];

            if let Some(ref ff) = ffmpeg_bin {
                args.push("--ffmpeg-location".into());
                args.push(ff.to_string_lossy().into_owned());
            }

            if opts.format_id == "audio_mp3" {
                args.extend([
                    "-x".into(),
                    "--audio-format".into(),
                    "mp3".into(),
                    "--audio-quality".into(),
                    "320K".into(),
                ]);
            } else if opts.format_id == "audio_flac" {
                args.extend(["-x".into(), "--audio-format".into(), "flac".into()]);
            } else if !opts.is_live
                && ffmpeg_ok
                && matches!(opts.container.as_str(), "mp4" | "webm" | "mkv")
            {
                args.push("--merge-output-format".into());
                args.push(opts.container.clone());
            }

            let frag_conns = opts.chunks_per_download.clamp(1, 16);
            if opts.is_live {
                args.push("--hls-use-mpegts".into());
                args.push("--hls-prefer-native".into());
                if use_live_from_start {
                    args.push("--live-from-start".into());
                    if frag_conns > 1 {
                        args.push("--concurrent-fragments".into());
                        args.push(frag_conns.to_string());
                    }
                }
            } else {
                args.push("--http-chunk-size".into());
                args.push("10M".into());
                if opts.speed_limit_kbps > 0 {
                    args.push("--limit-rate".into());
                    args.push(format!("{}K", opts.speed_limit_kbps));
                } else {
                    args.push("--throttled-rate".into());
                    args.push("100K".into());
                }
                if frag_conns > 1 {
                    args.push("--concurrent-fragments".into());
                    args.push(frag_conns.to_string());
                }
            }

            let mut _temp_cookie_guard: Option<TempCookieCopyGuard> = None;
            if use_cookies {
                if opts.cookies_browser == "file" && !opts.cookies_file.trim().is_empty() {
                    let staged =
                        TempCookieCopyGuard::stage_copy(Path::new(opts.cookies_file.trim()))?;
                    args.push("--cookies".into());
                    args.push(staged.path.to_string_lossy().into_owned());
                    _temp_cookie_guard = Some(staged);
                } else if let Some(browser_arg) =
                    resolve_ytdlp_cookies_browser_arg(&opts.cookies_browser)
                {
                    args.push("--cookies-from-browser".into());
                    args.push(browser_arg);
                }
            }

            let mut _proxy_cfg_guard: Option<TempYtdlpConfigGuard> = None;
            if effective_proxy_arg.is_empty() {
                args.push("--proxy".into());
                args.push(String::new());
                if opts.route.proxy_url.is_none()
                    && let Some(ref local) = opts.route.local_address
                {
                    let clean = local.trim();
                    if !clean.is_empty() && !is_loopback_url(target_url) {
                        args.push("--source-address".into());
                        args.push(clean.to_string());
                    }
                }
            } else {
                // SECURITY: Never place proxy credentials on process argv!
                // Write `--proxy '...'` to a `0o600` temp file cleaned up on Drop.
                let guard = TempYtdlpConfigGuard::create_proxy_config(&effective_proxy_arg)?;
                args.push("--config-locations".into());
                args.push(guard.path.to_string_lossy().into_owned());
                _proxy_cfg_guard = Some(guard);
            }

            args.push("--".into());
            args.push(target_url.to_string());

            let mut cmd = tokio::process::Command::new(&ytdlp_bin);
            for var in AMBIENT_PROXY_ENV_VARS {
                cmd.env_remove(var);
            }
            cmd.args(&args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            configure_async_background_command(&mut cmd);
            #[cfg(unix)]
            cmd.process_group(0);

            let mut child = spawn_async_command_retry_busy(&mut cmd)
                .await
                .map_err(|e| NetError::Other(format!("Failed to start yt-dlp: {e}")))?;
            let mut proc_guard = ChildProcessTreeGuard::attach(child.id().unwrap_or(0));

            let stdout = child.stdout.take().unwrap();
            let stderr = child.stderr.take().unwrap();

            // Drain BOTH stdout and stderr concurrently with a cancel-safe 64 KiB/line cap
            // and instant pause_notify / cancel_notify wakeup!
            let mut out_lines = BoundedLineReader::new(stdout, MAX_YTDLP_LINE_BYTES);
            let mut err_lines = BoundedLineReader::new(stderr, MAX_YTDLP_LINE_BYTES);
            let mut out_done = false;
            let mut err_done = false;
            let stop_fut = wait_for_stop_signal(
                &opts.pause_token,
                &opts.cancel_token,
                opts.pause_notify.as_ref(),
                opts.cancel_notify.as_ref(),
                None,
            );
            tokio::pin!(stop_fut);

            let mut stream_done: HashMap<String, u64> = HashMap::new();
            let mut stream_total: HashMap<String, u64> = HashMap::new();
            let mut final_file = String::new();
            let mut last_stderr = String::new();

            let mut handle_progress = |trimmed: &str| -> bool {
                if let Some((dl, tot, speed, eta, key)) = parse_ytdlp_progress_line(trimmed) {
                    let entry = stream_done.entry(key.clone()).or_insert(0);
                    if dl > *entry {
                        *entry = dl;
                    }
                    if tot > 0 {
                        stream_total.insert(key, tot);
                    }
                    let agg_done: u64 = stream_done.values().sum();
                    let agg_total: u64 = stream_total.values().sum::<u64>().max(agg_done);
                    if let Some(ref cb) = opts.on_progress {
                        cb(ProgressUpdate {
                            downloaded_bytes: agg_done,
                            total_bytes: agg_total,
                            speed_bps: speed,
                            eta_seconds: eta,
                            chunks: Vec::new(),
                        });
                    }
                    true
                } else {
                    false
                }
            };

            let mut exit_status: Option<std::process::ExitStatus> = None;
            let mut post_exit_deadline: Option<tokio::time::Instant> = None;

            while !out_done || !err_done {
                if opts.cancel_token.load(Ordering::Relaxed) {
                    proc_guard.terminate_async().await;
                    let _ = child.wait().await;
                    return Err(NetError::Cancelled);
                }
                if opts.pause_token.load(Ordering::Relaxed) {
                    proc_guard.terminate_async().await;
                    let _ = child.wait().await;
                    return Err(NetError::Paused);
                }

                tokio::select! {
                    biased;
                    _ = &mut stop_fut => {
                        proc_guard.terminate_async().await;
                        let _ = child.wait().await;
                        return Err(if opts.cancel_token.load(Ordering::Relaxed) {
                            NetError::Cancelled
                        } else {
                            NetError::Paused
                        });
                    }
                    _ = async {
                        if let Some(dl) = post_exit_deadline {
                            tokio::time::sleep_until(dl).await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    }, if post_exit_deadline.is_some() => {
                        // A leaked grandchild (e.g. ffmpeg helper) kept stdout/stderr open past
                        // yt-dlp exit — terminate the whole process tree so we never hang!
                        proc_guard.terminate_async().await;
                        break;
                    }
                    res = child.wait(), if exit_status.is_none() => {
                        let st = res.map_err(|e| NetError::Other(format!("Failed waiting for yt-dlp: {e}")))?;
                        exit_status = Some(st);
                        post_exit_deadline = Some(tokio::time::Instant::now() + Duration::from_secs(2));
                    }
                    res = out_lines.next_line(), if !out_done => {
                        match res {
                            Ok(Some(raw)) => {
                                let line = String::from_utf8_lossy(&raw);
                                let trimmed = line.trim();
                                if let Some(fp) = trimmed.strip_prefix("AETHER_FILE:") {
                                    let clean = fp.trim();
                                    if !clean.is_empty() {
                                        final_file = clean.to_string();
                                    }
                                } else {
                                    handle_progress(trimmed);
                                }
                            }
                            Ok(None) | Err(_) => {
                                out_done = true;
                            }
                        }
                    }
                    res = err_lines.next_line(), if !err_done => {
                        match res {
                            Ok(Some(raw)) => {
                                let line = String::from_utf8_lossy(&raw);
                                let trimmed = line.trim();
                                if !trimmed.is_empty()
                                    && !handle_progress(trimmed)
                                    && !trimmed.starts_with("AETHER_PROG|")
                                {
                                    last_stderr = trimmed.to_string();
                                }
                            }
                            Ok(None) | Err(_) => {
                                err_done = true;
                            }
                        }
                    }
                }
            }

            let status = if let Some(st) = exit_status {
                proc_guard.disarm();
                st
            } else {
                tokio::select! {
                    biased;
                    _ = &mut stop_fut => {
                        proc_guard.terminate_async().await;
                        let _ = child.wait().await;
                        return Err(if opts.cancel_token.load(Ordering::Relaxed) {
                            NetError::Cancelled
                        } else {
                            NetError::Paused
                        });
                    }
                    res = child.wait() => {
                        proc_guard.disarm();
                        res.map_err(|e| NetError::Other(format!("Failed waiting for yt-dlp: {e}")))?
                    }
                }
            };

            if opts.cancel_token.load(Ordering::Relaxed) {
                return Err(NetError::Cancelled);
            }
            if opts.pause_token.load(Ordering::Relaxed) {
                return Err(NetError::Paused);
            }

            if !status.success() {
                let safe_stderr = redact_proxy_secrets(&last_stderr, &extra_secrets);
                let low = safe_stderr.to_ascii_lowercase();
                if low.contains("no space left on device") || low.contains("disk full") {
                    return Err(NetError::InsufficientDiskSpace(
                        "Disk became full during yt-dlp download".into(),
                    ));
                }
                if !effective_proxy_arg.is_empty()
                    && (low.contains("proxy")
                        || low.contains("tunnel")
                        || low.contains("socks")
                        || low.contains("407"))
                {
                    return Err(NetError::ProxyTransport(if safe_stderr.is_empty() {
                        format!("yt-dlp proxy transport error (exit {:?})", status.code())
                    } else {
                        safe_stderr
                    }));
                }
                return Err(NetError::Other(if safe_stderr.is_empty() {
                    format!("yt-dlp exited with code {:?}", status.code())
                } else {
                    safe_stderr
                }));
            }

            let is_safe_saved_file = |cand: &Path| -> bool {
                let Ok(meta) = fs::symlink_metadata(win_long_fs_path(cand)) else {
                    return false;
                };
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return false;
                }
                let Ok(canon_save) = fs::canonicalize(win_long_fs_path(&opts.save_dir)) else {
                    return false;
                };
                let Ok(canon_cand) = fs::canonicalize(win_long_fs_path(cand)) else {
                    return false;
                };
                canon_cand.starts_with(&canon_save)
            };

            if !final_file.is_empty() {
                let cand = PathBuf::from(&final_file);
                if is_safe_saved_file(&cand) {
                    return Ok(cand);
                }
                if fs::symlink_metadata(win_long_fs_path(&cand)).is_ok() {
                    return Err(NetError::Other(
                        "yt-dlp reported an unsafe or out-of-directory output file path".into(),
                    ));
                }
            }
            // Fallback: locate output file matching `<stem>.*`
            for ext in [
                ".mp3", ".flac", ".mp4", ".mkv", ".webm", ".m4a", ".opus", ".ogg", ".ts",
            ] {
                let cand = opts.save_dir.join(format!("{stem}{ext}"));
                if is_safe_saved_file(&cand) {
                    return Ok(cand);
                }
            }
            let default_cand = opts.save_dir.join(&clean_name);
            if is_safe_saved_file(&default_cand) {
                return Ok(default_cand);
            }
            Err(NetError::Other(
                "yt-dlp exited without producing a valid regular output file inside save_dir"
                    .into(),
            ))
        }
    };

    match run_once(has_cookies, opts.is_live && opts.live_from_start).await {
        Ok(p) => Ok(p),
        Err(e @ NetError::Cancelled)
        | Err(e @ NetError::Paused)
        | Err(e @ NetError::InsufficientDiskSpace(_))
        | Err(e @ NetError::ProxyTransport(_)) => Err(e),
        Err(first_err) => {
            // 1. DVR fallback: retry live stream from live edge if --live-from-start failed
            if opts.is_live && opts.live_from_start {
                match run_once(has_cookies, false).await {
                    Ok(p) => return Ok(p),
                    Err(e @ NetError::Cancelled)
                    | Err(e @ NetError::Paused)
                    | Err(e @ NetError::InsufficientDiskSpace(_))
                    | Err(e @ NetError::ProxyTransport(_)) => return Err(e),
                    Err(_) => {}
                }
            }
            // 2. Cookie-less retry fallback on public streams if cookies triggered an error
            let low = first_err.to_string().to_ascii_lowercase();
            let permanent_missing = low.contains("http error 404")
                || low.contains("video unavailable")
                || low.contains("not found");
            if has_cookies && !permanent_missing {
                match run_once(false, false).await {
                    Ok(p) => return Ok(p),
                    Err(e @ NetError::Cancelled)
                    | Err(e @ NetError::Paused)
                    | Err(e @ NetError::InsufficientDiskSpace(_))
                    | Err(e @ NetError::ProxyTransport(_)) => return Err(e),
                    Err(_) => {}
                }
            }
            Err(first_err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use tempfile::tempdir;
    use tokio::net::TcpListener;

    #[test]
    fn data_uri_base64_and_percent_decoded() {
        let dir = tempdir().unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let p1 = download_data_uri(
            "data:text/plain;base64,QWV0aGVyREwgMi4w",
            dir.path(),
            "hello.txt",
            &cancel,
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&p1).unwrap(), "AetherDL 2.0");

        let p2 = download_data_uri(
            "data:text/plain,hello%20world%21",
            dir.path(),
            "pct.txt",
            &cancel,
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&p2).unwrap(), "hello world!");

        // Multi-byte UTF-8 prefix must NEVER panic on byte-index slicing
        assert!(download_data_uri("🔥🚀abc", dir.path(), "bad.txt", &cancel).is_err());
        assert!(download_data_uri("äöü", dir.path(), "bad2.txt", &cancel).is_err());
    }

    #[test]
    fn pasv_and_epsv_validate_octets_and_nonzero_port_and_ipv6_sni() {
        assert_eq!(
            parse_pasv_port("227 Entering Passive Mode (127,0,0,1,195,149)").unwrap(),
            50069
        );
        assert!(parse_pasv_port("227 Entering Passive Mode (127,0,0,1,0,0)").is_err());
        assert!(parse_pasv_port("227 Entering Passive Mode (127,0,0,1,300,1)").is_err());
        assert!(parse_pasv_port("227 Entering Passive Mode (127,0,0,1,10,20,30)").is_err());
        assert!(parse_epsv_port("229 Entering Extended Passive Mode (|||0|)").is_err());
        assert_eq!(
            parse_epsv_port("229 Entering Extended Passive Mode (|||2121|)").unwrap(),
            2121
        );
        // Unbracketed IPv6 works with rustls ServerName
        assert!(ServerName::try_from("::1".to_string()).is_ok());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ytdlp_fails_closed_on_bad_proxy_redacts_stderr_and_relays_auth_socks5() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let mock_bin = dir.path().join("mock-yt-dlp-sec");
        // Print passed args and simulate error leaking proxy password on stderr
        let script = "#!/bin/sh\n\
            echo \"ERROR: proxy connect failed for $* with SUPERSECRET99\" >&2\n\
            exit 1\n";
        fs::write(&mock_bin, script).unwrap();
        fs::set_permissions(&mock_bin, fs::Permissions::from_mode(0o755)).unwrap();

        // 1. Invalid proxy URL must fail closed immediately (never drop --proxy)
        let mut bad_route = RouteSpec::direct();
        bad_route.is_direct = false;
        bad_route.proxy_url = Some("ftp://bad-proxy-scheme:21".into());
        let err_bad = download_ytdlp(YtdlpOptions {
            url: "https://example.com/watch?v=1".into(),
            save_dir: dir.path().to_path_buf(),
            filename: "v.mp4".into(),
            format_id: "best".into(),
            ydl_format_spec: String::new(),
            container: "auto".into(),
            codec: "auto".into(),
            is_live: false,
            live_from_start: false,
            cookies_browser: "none".into(),
            cookies_file: String::new(),
            route: bad_route,
            chunks_per_download: 1,
            speed_limit_kbps: 0,
            known_total_bytes: 0,
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            ytdlp_bin_override: Some(mock_bin.clone()),
        })
        .await
        .unwrap_err();
        assert!(matches!(err_bad, NetError::ProxyTransport(_)));

        // 2. Authenticated SOCKS5 proxy uses LocalSocksHttpRelay AND redacts password from stderr!
        let mut socks_route = RouteSpec::direct();
        socks_route.is_direct = false;
        socks_route.scheme = "socks5h".into();
        socks_route.host = "127.0.0.1".into();
        socks_route.port = 9;
        socks_route.username = "alice".into();
        socks_route.password = "SUPERSECRET99".into();
        socks_route.proxy_url = Some("socks5h://alice:SUPERSECRET99@127.0.0.1:9".into());
        let err_socks = download_ytdlp(YtdlpOptions {
            url: "https://example.com/watch?v=2".into(),
            save_dir: dir.path().to_path_buf(),
            filename: "v2.mp4".into(),
            format_id: "best".into(),
            ydl_format_spec: String::new(),
            container: "auto".into(),
            codec: "auto".into(),
            is_live: false,
            live_from_start: false,
            cookies_browser: "none".into(),
            cookies_file: String::new(),
            route: socks_route,
            chunks_per_download: 1,
            speed_limit_kbps: 0,
            known_total_bytes: 0,
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            ytdlp_bin_override: Some(mock_bin),
        })
        .await
        .unwrap_err();
        let msg = err_socks.to_string();
        assert!(
            !msg.contains("SUPERSECRET99"),
            "upstream password leaked: {msg}"
        );
        assert!(
            !msg.contains("socks5h://"),
            "should have relayed over local HTTP relay: {msg}"
        );

        // 3. Loopback bypass MUST still pass `--proxy ""` so env proxies are never used
        let args_log = dir.path().join("lb_args.txt");
        let lb_bin = dir.path().join("mock-yt-dlp-lb");
        let lb_script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nexit 1\n",
            args_log.display()
        );
        fs::write(&lb_bin, lb_script).unwrap();
        fs::set_permissions(&lb_bin, fs::Permissions::from_mode(0o755)).unwrap();
        let mut lb_route = RouteSpec::direct();
        lb_route.is_direct = false;
        lb_route.proxy_url = Some("http://proxy.example:8080".into());
        let _ = download_ytdlp(YtdlpOptions {
            url: "http://127.0.0.1:8080/local.mp4".into(),
            save_dir: dir.path().to_path_buf(),
            filename: "local.mp4".into(),
            format_id: "best".into(),
            ydl_format_spec: String::new(),
            container: "auto".into(),
            codec: "auto".into(),
            is_live: false,
            live_from_start: false,
            cookies_browser: "none".into(),
            cookies_file: String::new(),
            route: lb_route,
            chunks_per_download: 1,
            speed_limit_kbps: 0,
            known_total_bytes: 0,
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            ytdlp_bin_override: Some(lb_bin),
        })
        .await;
        let recorded: Vec<String> = fs::read_to_string(&args_log)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        let proxy_pos = recorded
            .iter()
            .position(|a| a == "--proxy")
            .expect("loopback bypass must still pass --proxy");
        assert_eq!(recorded.get(proxy_pos + 1).map(String::as_str), Some(""));
    }

    #[test]
    fn ytdlp_template_escaping_and_progress_parsing() {
        // Unix `/` path must keep `/` separator on both Linux and Windows
        let unix_tmpl = escape_ytdlp_output_template(Path::new("/tmp/100%dir"), "video_50%_ok");
        assert_eq!(unix_tmpl, "/tmp/100%%dir/video_50%%_ok.%(ext)s");
        let unix_trailing =
            escape_ytdlp_output_template(Path::new("/tmp/100%dir/"), "video_50%_ok");
        assert_eq!(unix_trailing, "/tmp/100%%dir/video_50%%_ok.%(ext)s");

        // Windows `\` path must keep `\` separator on both Linux and Windows
        let win_tmpl = escape_ytdlp_output_template(Path::new(r"C:\Users\100%dir"), "video_50%_ok");
        assert_eq!(win_tmpl, r"C:\Users\100%%dir\video_50%%_ok.%(ext)s");
        let win_trailing =
            escape_ytdlp_output_template(Path::new(r"C:\Users\100%dir\"), "video_50%_ok");
        assert_eq!(win_trailing, r"C:\Users\100%%dir\video_50%%_ok.%(ext)s");

        let parsed =
            parse_ytdlp_progress_line("AETHER_PROG|1048576|10485760|NA|524288.5|18|movie.mp4")
                .unwrap();
        assert_eq!(parsed.0, 1048576);
        assert_eq!(parsed.1, 10485760);
        assert!((parsed.2 - 524288.5).abs() < 0.01);
        assert_eq!(parsed.3, 18);
        assert_eq!(parsed.4, "movie.mp4");

        // Paths containing `|` must preserve the full path in parts[5] so multi-stream keys stay distinct
        let piped = parse_ytdlp_progress_line(
            "AETHER_PROG|100|500|50|8|downloading|/home/user/Videos | Music/clip.f137.mp4",
        )
        .unwrap();
        assert_eq!(piped.0, 100);
        assert_eq!(piped.1, 500);
        assert!((piped.2 - 8.0).abs() < 0.01);
        assert_eq!(piped.4, "/home/user/Videos | Music/clip.f137.mp4");

        let piped_audio = parse_ytdlp_progress_line(
            "AETHER_PROG|40|200|NA|12.5|9|/home/user/Videos | Music/clip.f140.m4a",
        )
        .unwrap();
        assert_eq!(piped_audio.4, "/home/user/Videos | Music/clip.f140.m4a");
        assert_ne!(piped.4, piped_audio.4);
    }

    #[test]
    fn ftp_peer_ip_ssrf_guard_blocks_remote_rebind_to_internal_ip() {
        use std::net::{Ipv4Addr, Ipv6Addr};

        // Remote hostname resolving to loopback / metadata / RFC1918 -> 403 SSRF blocked
        for internal in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()),
        ] {
            let err = validate_ftp_peer_ip("ftp.example.com", internal).unwrap_err();
            assert!(
                matches!(err, NetError::PermanentHttp { status: 403, .. }),
                "expected 403 SSRF block for {internal}, got {err:?}"
            );
        }

        // Remote hostname -> public IP allowed
        assert!(
            validate_ftp_peer_ip(
                "ftp.example.com",
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))
            )
            .is_ok()
        );
        // Explicit loopback host -> loopback IP allowed
        assert!(validate_ftp_peer_ip("127.0.0.1", IpAddr::V4(Ipv4Addr::LOCALHOST)).is_ok());
        assert!(validate_ftp_peer_ip("localhost", IpAddr::V4(Ipv4Addr::LOCALHOST)).is_ok());
    }

    #[tokio::test]
    async fn ftp_probe_download_and_resume_against_local_mock_server() {
        let payload = Arc::new(b"FTP-PAYLOAD-0123456789-AetherDL".to_vec());
        let ctl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctl_port = ctl_listener.local_addr().unwrap().port();
        let payload_srv = payload.clone();

        tokio::spawn(async move {
            while let Ok((mut ctl, _)) = ctl_listener.accept().await {
                let payload = payload_srv.clone();
                tokio::spawn(async move {
                    let _ = ctl.write_all(b"220 Mock FTP Ready\r\n").await;
                    let mut reader = BufReader::new(ctl);
                    let mut rest_offset = 0usize;
                    let mut data_listener: Option<TcpListener> = None;

                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            break;
                        }
                        let cmd = line.trim();
                        if cmd.starts_with("USER ") {
                            let _ = reader.get_mut().write_all(b"331 Password ok\r\n").await;
                        } else if cmd.starts_with("PASS ") {
                            let _ = reader.get_mut().write_all(b"230 Logged in\r\n").await;
                        } else if cmd == "TYPE I" {
                            let _ = reader.get_mut().write_all(b"200 Binary mode\r\n").await;
                        } else if cmd.starts_with("SIZE ") {
                            let resp = format!("213 {}\r\n", payload.len());
                            let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                        } else if cmd == "EPSV" {
                            let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
                            let dp = dl.local_addr().unwrap().port();
                            data_listener = Some(dl);
                            let resp = format!("229 Entering Extended Passive Mode (|||{dp}|)\r\n");
                            let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                        } else if let Some(off_s) = cmd.strip_prefix("REST ") {
                            rest_offset = off_s.trim().parse().unwrap_or(0);
                            let _ = reader.get_mut().write_all(b"350 Restarting\r\n").await;
                        } else if cmd.starts_with("RETR ") {
                            let _ = reader.get_mut().write_all(b"150 Opening data\r\n").await;
                            if let Some(dl) = data_listener.take()
                                && let Ok((mut ds, _)) = dl.accept().await
                            {
                                let slice = &payload[rest_offset.min(payload.len())..];
                                let _ = ds.write_all(slice).await;
                                let _ = ds.shutdown().await;
                            }
                            let _ = reader
                                .get_mut()
                                .write_all(b"226 Transfer complete\r\n")
                                .await;
                        } else if cmd == "QUIT" {
                            let _ = reader.get_mut().write_all(b"221 Bye\r\n").await;
                            break;
                        }
                    }
                });
            }
        });

        let url = format!("ftp://127.0.0.1:{ctl_port}/pub/test.bin");
        let probe = probe_ftp(&url).await.unwrap();
        assert_eq!(probe.size_bytes, payload.len() as u64);
        assert_eq!(probe.filename, "test.bin");

        // Reject CRLF injection in remote path
        assert!(
            probe_ftp(&format!("ftp://127.0.0.1:{ctl_port}/a%0d%0aDELE%20x"))
                .await
                .is_err()
        );

        // Download with partial resume from byte 12
        let dir = tempdir().unwrap();
        let part = dir.path().join("test.bin.aetherpart");
        fs::write(&part, &payload[..12]).unwrap();

        let out = download_ftp(FtpDownloadOptions {
            url,
            save_dir: dir.path().to_path_buf(),
            filename: "test.bin".into(),
            persisted_downloaded_bytes: 12,
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
        })
        .await
        .unwrap();

        assert_eq!(fs::read(&out.final_path).unwrap(), *payload);

        // Verify FtpControl pins peer_ip and passive data connects directly to that peer_ip
        let parsed = Url::parse(&format!("ftp://127.0.0.1:{ctl_port}/pub/test.bin")).unwrap();
        let mut ctl = FtpControl::connect(&parsed).await.unwrap();
        assert_eq!(ctl.peer_ip, IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        let tcp = ctl.open_passive_tcp().await.unwrap();
        let data = ctl.upgrade_data_stream(tcp).await.unwrap();
        drop(data);
        let _ = ctl.send_cmd("QUIT").await;
    }

    #[tokio::test]
    async fn ftps_sends_retr_before_data_tls_handshake_on_initial_and_retry_paths() {
        use std::sync::atomic::AtomicUsize;

        let ctl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctl_port = ctl_listener.local_addr().unwrap().port();
        let events = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let events_srv = events.clone();
        let retr_150_sent = Arc::new(AtomicBool::new(false));
        let retr_150_srv = retr_150_sent.clone();
        let reject_first_retr = Arc::new(AtomicBool::new(false));
        let reject_first_srv = reject_first_retr.clone();
        let first_data_bytes = Arc::new(AtomicUsize::new(0));
        let first_data_srv = first_data_bytes.clone();

        tokio::spawn(async move {
            while let Ok((ctl, _)) = ctl_listener.accept().await {
                let events = events_srv.clone();
                let retr_150 = retr_150_srv.clone();
                let reject_first = reject_first_srv.clone();
                let first_data = first_data_srv.clone();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(ctl);
                    let mut epsv_seq = 0usize;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            break;
                        }
                        let cmd = line.trim();
                        if cmd == "EPSV" {
                            epsv_seq += 1;
                            let seq = epsv_seq;
                            events.lock().push(format!("EPSV:{seq}"));
                            let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
                            let dp = dl.local_addr().unwrap().port();
                            let ev_d = events.clone();
                            let r150_d = retr_150.clone();
                            let fd_d = first_data.clone();
                            tokio::spawn(async move {
                                if let Ok((mut ds, _)) = dl.accept().await {
                                    let mut first_byte = [0u8; 1];
                                    match tokio::time::timeout(
                                        Duration::from_secs(3),
                                        ds.read(&mut first_byte),
                                    )
                                    .await
                                    {
                                        Ok(Ok(0)) => {
                                            ev_d.lock().push(format!("DATA_EOF_NO_TLS:{seq}"));
                                        }
                                        Ok(Ok(n)) => {
                                            if seq == 1 {
                                                fd_d.store(n, Ordering::SeqCst);
                                            }
                                            let after_150 = r150_d.load(Ordering::SeqCst);
                                            ev_d.lock().push(format!(
                                                "DATA_FIRST_BYTE:{seq}:0x{:02x}:after_150={after_150}",
                                                first_byte[0]
                                            ));
                                            // Close immediately so TLS handshake fails fast instead of hanging
                                            drop(ds);
                                        }
                                        _ => {
                                            ev_d.lock().push(format!("DATA_TIMEOUT:{seq}"));
                                        }
                                    }
                                }
                            });
                            let resp = format!("229 Entering Extended Passive Mode (|||{dp}|)\r\n");
                            let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                        } else if cmd.starts_with("REST ") {
                            events.lock().push("REST".into());
                            let _ = reader.get_mut().write_all(b"350 Restarting\r\n").await;
                        } else if cmd.starts_with("RETR ") {
                            if reject_first.swap(false, Ordering::SeqCst) {
                                events.lock().push("RETR_REJECTED".into());
                                let _ = reader
                                    .get_mut()
                                    .write_all(b"501 REST not supported on RETR\r\n")
                                    .await;
                            } else {
                                events.lock().push("RETR_150".into());
                                retr_150.store(true, Ordering::SeqCst);
                                let _ = reader
                                    .get_mut()
                                    .write_all(b"150 Opening TLS data connection\r\n")
                                    .await;
                            }
                        } else if cmd == "QUIT" {
                            let _ = reader.get_mut().write_all(b"221 Bye\r\n").await;
                            break;
                        }
                    }
                });
            }
        });

        let make_ftps_ctl = || async {
            let tcp = TcpStream::connect(("127.0.0.1", ctl_port)).await.unwrap();
            FtpControl {
                reader: BufReader::new(FtpStream::Plain(tcp)),
                host: "localhost".into(),
                peer_ip: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                is_ftps: true,
                tls_connector: Some(build_webpki_tls_connector().unwrap()),
                ftp_secrets: Vec::new(),
            }
        };

        // 1. Initial RETR path: TLS ClientHello (0x16) MUST arrive strictly AFTER RETR 150!
        let mut ctl1 = make_ftps_ctl().await;
        let mut existing1 = 0u64;
        let err1 = ctl1
            .open_transfer_stream("/pub/secret.bin", &mut existing1)
            .await
            .err()
            .expect("mock closes data socket after observing ClientHello");
        assert!(
            err1.to_string().contains("FTPS data TLS handshake failed"),
            "unexpected error: {err1}"
        );
        // Wait briefly for server data task to record event
        tokio::time::sleep(Duration::from_millis(30)).await;
        let log1 = events.lock().clone();
        assert_eq!(
            log1,
            vec![
                "EPSV:1".to_string(),
                "RETR_150".to_string(),
                "DATA_FIRST_BYTE:1:0x16:after_150=true".to_string()
            ],
            "FTPS must send RETR before initiating data-channel TLS handshake: {log1:?}"
        );

        // 2. REST-rejected retry path: first passive socket MUST close with 0 bytes (no TLS before RETR),
        //    and retry passive socket MUST initiate TLS (0x16) strictly AFTER retry RETR 150!
        events.lock().clear();
        retr_150_sent.store(false, Ordering::SeqCst);
        reject_first_retr.store(true, Ordering::SeqCst);
        first_data_bytes.store(0, Ordering::SeqCst);

        let mut ctl2 = make_ftps_ctl().await;
        let mut existing2 = 512u64;
        let err2 = ctl2
            .open_transfer_stream("/pub/secret.bin", &mut existing2)
            .await
            .err()
            .expect("mock closes retry data socket after observing ClientHello");
        assert_eq!(
            existing2, 0,
            "failed REST retry must reset existing offset to 0"
        );
        assert!(
            err2.to_string().contains("FTPS data TLS handshake failed"),
            "unexpected error: {err2}"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
        let log2 = events.lock().clone();
        assert_eq!(
            first_data_bytes.load(Ordering::SeqCst),
            0,
            "first passive socket must receive 0 bytes when REST+RETR fails: {log2:?}"
        );
        assert!(
            log2.contains(&"DATA_FIRST_BYTE:2:0x16:after_150=true".to_string()),
            "retry FTPS data TLS ClientHello must arrive strictly after retry RETR 150: {log2:?}"
        );
        let retr_pos = log2.iter().position(|e| e == "RETR_150").unwrap();
        let tls_pos = log2
            .iter()
            .position(|e| e == "DATA_FIRST_BYTE:2:0x16:after_150=true")
            .unwrap();
        assert!(
            retr_pos < tls_pos,
            "RETR_150 must precede retry DATA_FIRST_BYTE TLS handshake: {log2:?}"
        );
    }

    #[tokio::test]
    async fn ftp_stream_shutdown_completes_cleanly_on_eof_before_226() {
        // 1. Direct FtpStream::shutdown() completes cleanly on EOF after peer half-closes write side
        let data_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let data_port = data_listener.local_addr().unwrap().port();
        let server_saw_client_eof = Arc::new(AtomicBool::new(false));
        let server_saw_eof_srv = server_saw_client_eof.clone();
        let srv_handle = tokio::spawn(async move {
            let (mut s, _) = data_listener.accept().await.unwrap();
            s.write_all(b"EOF-TEST").await.unwrap();
            s.shutdown().await.unwrap();
            let mut b = [0u8; 8];
            let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut b))
                .await
                .unwrap()
                .unwrap();
            if n == 0 {
                server_saw_eof_srv.store(true, Ordering::SeqCst);
            }
        });
        let tcp = TcpStream::connect(("127.0.0.1", data_port)).await.unwrap();
        let mut ftp_stream = FtpStream::Plain(tcp);
        let mut got = Vec::new();
        ftp_stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"EOF-TEST");
        tokio::time::timeout(Duration::from_secs(2), ftp_stream.shutdown())
            .await
            .expect("shutdown timed out")
            .expect("FtpStream::shutdown must succeed on EOF");
        srv_handle.await.unwrap();
        assert!(
            server_saw_client_eof.load(Ordering::SeqCst),
            "peer must observe client shutdown EOF"
        );

        // 2. Strict mock FTP server that waits for client data-channel shutdown/EOF BEFORE sending 226
        let payload = Arc::new(b"STRICT-RFC4217-226-PAYLOAD".to_vec());
        let ctl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctl_port = ctl_listener.local_addr().unwrap().port();
        let events = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let events_srv = events.clone();
        let payload_srv = payload.clone();

        tokio::spawn(async move {
            if let Ok((mut ctl, _)) = ctl_listener.accept().await {
                let _ = ctl.write_all(b"220 Strict Mock FTP Ready\r\n").await;
                let mut reader = BufReader::new(ctl);
                let mut data_listener: Option<TcpListener> = None;

                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let cmd = line.trim();
                    if cmd.starts_with("USER ") {
                        let _ = reader.get_mut().write_all(b"331 Password ok\r\n").await;
                    } else if cmd.starts_with("PASS ") {
                        let _ = reader.get_mut().write_all(b"230 Logged in\r\n").await;
                    } else if cmd == "TYPE I" {
                        let _ = reader.get_mut().write_all(b"200 Binary mode\r\n").await;
                    } else if cmd.starts_with("SIZE ") {
                        let resp = format!("213 {}\r\n", payload_srv.len());
                        let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                    } else if cmd == "EPSV" {
                        let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
                        let dp = dl.local_addr().unwrap().port();
                        data_listener = Some(dl);
                        let resp = format!("229 Entering Extended Passive Mode (|||{dp}|)\r\n");
                        let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                    } else if cmd.starts_with("RETR ") {
                        let _ = reader.get_mut().write_all(b"150 Opening data\r\n").await;
                        if let Some(dl) = data_listener.take()
                            && let Ok((mut ds, _)) = dl.accept().await
                        {
                            let _ = ds.write_all(&payload_srv).await;
                            let _ = ds.shutdown().await;
                            // Wait strictly for client data_stream.shutdown() EOF before replying 226!
                            let mut eof_buf = [0u8; 16];
                            if let Ok(Ok(0)) =
                                tokio::time::timeout(Duration::from_secs(3), ds.read(&mut eof_buf))
                                    .await
                            {
                                events_srv.lock().push("CLIENT_DATA_SHUTDOWN_EOF".into());
                                events_srv.lock().push("SEND_226".into());
                                let _ = reader
                                    .get_mut()
                                    .write_all(b"226 Transfer complete\r\n")
                                    .await;
                            } else {
                                let _ = reader
                                    .get_mut()
                                    .write_all(b"426 Missing client data shutdown\r\n")
                                    .await;
                            }
                        }
                    } else if cmd == "QUIT" {
                        let _ = reader.get_mut().write_all(b"221 Bye\r\n").await;
                        break;
                    }
                }
            }
        });

        let dir = tempdir().unwrap();
        let out = download_ftp(FtpDownloadOptions {
            url: format!("ftp://127.0.0.1:{ctl_port}/strict.bin"),
            save_dir: dir.path().to_path_buf(),
            filename: "strict.bin".into(),
            persisted_downloaded_bytes: 0,
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
        })
        .await
        .unwrap();

        assert_eq!(fs::read(&out.final_path).unwrap(), *payload);
        assert_eq!(
            *events.lock(),
            vec![
                "CLIENT_DATA_SHUTDOWN_EOF".to_string(),
                "SEND_226".to_string()
            ]
        );
    }

    #[test]
    fn ytdlp_output_stem_resanitizes_win32_reserved_devices_after_truncation() {
        assert_eq!(
            sanitize_ytdlp_output_stem(&format!("NUL{}x.mp4", " ".repeat(190))),
            "_NUL"
        );
        assert_eq!(
            sanitize_ytdlp_output_stem(&format!("CON{}x.mkv", " ".repeat(190))),
            "_CON"
        );
        assert_eq!(
            sanitize_ytdlp_output_stem(&format!("CONIN${}x.webm", " ".repeat(190))),
            "_CONIN$"
        );
        assert_eq!(
            sanitize_ytdlp_output_stem(&format!("COM1{}x.mp4", " ".repeat(215))),
            "_COM1"
        );
        assert_eq!(
            sanitize_ytdlp_output_stem(&format!("{}x.mp4", ".".repeat(190))),
            "media"
        );
        assert_eq!(sanitize_ytdlp_output_stem("sample_clip.mp4"), "sample_clip");
        let long_utf8 = sanitize_ytdlp_output_stem(&format!("v_{}.mp4", "é".repeat(120)));
        assert!(long_utf8.len() <= 190);
        assert!(long_utf8.starts_with("v_"));
    }

    #[tokio::test]
    async fn download_ftp_sanitizes_traversal_filename_and_never_touches_outside_part() {
        let payload = Arc::new(b"FTP-TRAVERSAL-SAFE-PAYLOAD".to_vec());
        let ctl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctl_port = ctl_listener.local_addr().unwrap().port();
        let payload_srv = payload.clone();

        tokio::spawn(async move {
            if let Ok((mut ctl, _)) = ctl_listener.accept().await {
                let _ = ctl.write_all(b"220 Mock FTP Ready\r\n").await;
                let mut reader = BufReader::new(ctl);
                let mut data_listener: Option<TcpListener> = None;

                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let cmd = line.trim();
                    if cmd.starts_with("USER ") {
                        let _ = reader.get_mut().write_all(b"331 Password ok\r\n").await;
                    } else if cmd.starts_with("PASS ") {
                        let _ = reader.get_mut().write_all(b"230 Logged in\r\n").await;
                    } else if cmd == "TYPE I" {
                        let _ = reader.get_mut().write_all(b"200 Binary mode\r\n").await;
                    } else if cmd.starts_with("SIZE ") {
                        let resp = format!("213 {}\r\n", payload_srv.len());
                        let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                    } else if cmd == "EPSV" {
                        let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
                        let dp = dl.local_addr().unwrap().port();
                        data_listener = Some(dl);
                        let resp = format!("229 Entering Extended Passive Mode (|||{dp}|)\r\n");
                        let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                    } else if cmd.starts_with("RETR ") {
                        let _ = reader.get_mut().write_all(b"150 Opening data\r\n").await;
                        if let Some(dl) = data_listener.take()
                            && let Ok((mut ds, _)) = dl.accept().await
                        {
                            let _ = ds.write_all(&payload_srv).await;
                            let _ = ds.shutdown().await;
                            let _ = reader
                                .get_mut()
                                .write_all(b"226 Transfer complete\r\n")
                                .await;
                        }
                    } else if cmd == "QUIT" {
                        let _ = reader.get_mut().write_all(b"221 Bye\r\n").await;
                        break;
                    }
                }
            }
        });

        let root = tempdir().unwrap();
        let save_dir = root.path().join("downloads");
        fs::create_dir_all(&save_dir).unwrap();
        let outside_part = root.path().join("evil_outside.bin.aetherpart");
        let sentinel = b"OUTSIDE-FTP-PART-SENTINEL-MUST-NOT-CHANGE";
        fs::write(&outside_part, sentinel).unwrap();

        let out = download_ftp(FtpDownloadOptions {
            url: format!("ftp://127.0.0.1:{ctl_port}/pub/evil.bin"),
            save_dir: save_dir.clone(),
            filename: "../evil_outside.bin".into(),
            persisted_downloaded_bytes: 12,
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
        })
        .await
        .unwrap();

        assert_eq!(out.filename, "evil_outside.bin");
        assert_eq!(out.final_path, save_dir.join("evil_outside.bin"));
        assert_eq!(fs::read(&out.final_path).unwrap(), *payload);
        assert!(
            !root.path().join("evil_outside.bin").exists(),
            "escaped target outside save_dir must never be created"
        );
        assert_eq!(
            fs::read(&outside_part).unwrap(),
            sentinel,
            "pre-existing .aetherpart outside save_dir must never be touched, truncated, or unlinked"
        );
    }

    #[tokio::test]
    async fn download_ftp_resumed_promotion_never_overwrites_existing_target_file() {
        let payload = Arc::new(b"FTP-RESUMED-COMPLETE-PAYLOAD-DATA".to_vec());
        let ctl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctl_port = ctl_listener.local_addr().unwrap().port();
        let payload_srv = payload.clone();

        tokio::spawn(async move {
            while let Ok((mut ctl, _)) = ctl_listener.accept().await {
                let p = payload_srv.clone();
                tokio::spawn(async move {
                    let _ = ctl.write_all(b"220 Mock FTP Ready\r\n").await;
                    let mut reader = BufReader::new(ctl);
                    let mut data_listener: Option<TcpListener> = None;
                    let mut rest_offset: usize = 0;

                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            break;
                        }
                        let cmd = line.trim();
                        if cmd.starts_with("USER ") {
                            let _ = reader.get_mut().write_all(b"331 Password ok\r\n").await;
                        } else if cmd.starts_with("PASS ") {
                            let _ = reader.get_mut().write_all(b"230 Logged in\r\n").await;
                        } else if cmd == "TYPE I" {
                            let _ = reader.get_mut().write_all(b"200 Binary mode\r\n").await;
                        } else if cmd.starts_with("SIZE ") {
                            let resp = format!("213 {}\r\n", p.len());
                            let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                        } else if cmd == "EPSV" {
                            let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
                            let dp = dl.local_addr().unwrap().port();
                            data_listener = Some(dl);
                            let resp = format!("229 Entering Extended Passive Mode (|||{dp}|)\r\n");
                            let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                        } else if let Some(off_s) = cmd.strip_prefix("REST ") {
                            rest_offset = off_s.trim().parse().unwrap_or(0);
                            let _ = reader.get_mut().write_all(b"350 Restarting\r\n").await;
                        } else if cmd.starts_with("RETR ") {
                            let _ = reader.get_mut().write_all(b"150 Opening data\r\n").await;
                            if let Some(dl) = data_listener.take()
                                && let Ok((mut ds, _)) = dl.accept().await
                            {
                                let start = rest_offset.min(p.len());
                                let _ = ds.write_all(&p[start..]).await;
                                let _ = ds.shutdown().await;
                                let _ = reader
                                    .get_mut()
                                    .write_all(b"226 Transfer complete\r\n")
                                    .await;
                            }
                            rest_offset = 0;
                        } else if cmd == "QUIT" {
                            let _ = reader.get_mut().write_all(b"221 Bye\r\n").await;
                            break;
                        }
                    }
                });
            }
        });

        let dir = tempdir().unwrap();

        // 1. Already-complete short-circuit (existing == total_sz):
        //    must promote to unique `(1)` name instead of overwriting existing destination file!
        let existing_target = dir.path().join("complete.bin");
        let existing_part = dir.path().join("complete.bin.aetherpart");
        fs::write(&existing_target, b"ORIGINAL-EXISTING-FILE").unwrap();
        fs::write(&existing_part, &*payload).unwrap();

        let out_complete = download_ftp(FtpDownloadOptions {
            url: format!("ftp://127.0.0.1:{ctl_port}/pub/complete.bin"),
            save_dir: dir.path().to_path_buf(),
            filename: "complete.bin".into(),
            persisted_downloaded_bytes: payload.len() as u64,
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
        })
        .await
        .unwrap();

        assert_eq!(
            fs::read(&existing_target).unwrap(),
            b"ORIGINAL-EXISTING-FILE"
        );
        assert_eq!(out_complete.filename, "complete (1).bin");
        assert_eq!(out_complete.final_path, dir.path().join("complete (1).bin"));
        assert_eq!(fs::read(&out_complete.final_path).unwrap(), *payload);

        // 2. Resumed-to-completion via REST:
        //    must promote to unique `(1)` name instead of overwriting existing destination file!
        let resumed_target = dir.path().join("resumed.bin");
        let resumed_part = dir.path().join("resumed.bin.aetherpart");
        fs::write(&resumed_target, b"ORIGINAL-RESUMED-DEST").unwrap();
        fs::write(&resumed_part, &payload[..12]).unwrap();

        let out_resumed = download_ftp(FtpDownloadOptions {
            url: format!("ftp://127.0.0.1:{ctl_port}/pub/resumed.bin"),
            save_dir: dir.path().to_path_buf(),
            filename: "resumed.bin".into(),
            persisted_downloaded_bytes: 12,
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
        })
        .await
        .unwrap();

        assert_eq!(fs::read(&resumed_target).unwrap(), b"ORIGINAL-RESUMED-DEST");
        assert_eq!(out_resumed.filename, "resumed (1).bin");
        assert_eq!(out_resumed.final_path, dir.path().join("resumed (1).bin"));
        assert_eq!(fs::read(&out_resumed.final_path).unwrap(), *payload);
    }

    #[tokio::test]
    async fn download_ftp_pause_during_open_transfer_preserves_existing_part_when_rest_rejected() {
        use tokio::sync::Notify;

        let sentinel = b"EXISTING-FTP-PART-SENTINEL-MUST-SURVIVE-PAUSE".to_vec();
        let ctl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctl_port = ctl_listener.local_addr().unwrap().port();
        let retr_seen = Arc::new(Notify::new());
        let allow_150 = Arc::new(Notify::new());
        let drop_on_connect = Arc::new(AtomicBool::new(false));
        let retr_seen_srv = Arc::clone(&retr_seen);
        let allow_150_srv = Arc::clone(&allow_150);
        let drop_on_connect_srv = Arc::clone(&drop_on_connect);

        tokio::spawn(async move {
            while let Ok((mut ctl, _)) = ctl_listener.accept().await {
                let retr_seen_c = Arc::clone(&retr_seen_srv);
                let allow_150_c = Arc::clone(&allow_150_srv);
                let drop_on_connect_c = Arc::clone(&drop_on_connect_srv);
                tokio::spawn(async move {
                    if drop_on_connect_c.load(Ordering::Acquire) {
                        retr_seen_c.notify_one();
                        allow_150_c.notified().await;
                        drop(ctl);
                        return;
                    }
                    let _ = ctl.write_all(b"220 Mock FTP Ready\r\n").await;
                    let mut reader = BufReader::new(ctl);
                    let mut data_listener: Option<TcpListener> = None;

                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            break;
                        }
                        let cmd = line.trim();
                        if cmd.starts_with("USER ") {
                            let _ = reader.get_mut().write_all(b"331 Password ok\r\n").await;
                        } else if cmd.starts_with("PASS ") {
                            let _ = reader.get_mut().write_all(b"230 Logged in\r\n").await;
                        } else if cmd == "TYPE I" {
                            let _ = reader.get_mut().write_all(b"200 Binary mode\r\n").await;
                        } else if cmd.starts_with("SIZE ") {
                            let _ = reader.get_mut().write_all(b"213 4096\r\n").await;
                        } else if cmd == "EPSV" {
                            let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
                            let dp = dl.local_addr().unwrap().port();
                            data_listener = Some(dl);
                            let resp = format!("229 Entering Extended Passive Mode (|||{dp}|)\r\n");
                            let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                        } else if cmd.starts_with("REST ") {
                            // Reject REST so open_transfer_stream sets use_rest = false!
                            let _ = reader
                                .get_mut()
                                .write_all(b"502 REST not implemented\r\n")
                                .await;
                        } else if cmd.starts_with("RETR ") {
                            retr_seen_c.notify_one();
                            allow_150_c.notified().await;
                            let _ = reader.get_mut().write_all(b"150 Opening data\r\n").await;
                            if let Some(dl) = data_listener.take() {
                                let _ =
                                    tokio::time::timeout(Duration::from_millis(200), dl.accept())
                                        .await;
                            }
                            break;
                        } else if cmd == "QUIT" {
                            let _ = reader.get_mut().write_all(b"221 Bye\r\n").await;
                            break;
                        }
                    }
                });
            }
        });

        // 1. Pause during open_transfer_stream when server rejects REST (use_rest == false):
        //    must return Err(NetError::Paused) and preserve pre-existing .aetherpart bytes untouched!
        {
            drop_on_connect.store(false, Ordering::Release);
            let dir = tempdir().unwrap();
            let part = dir.path().join("ftp_pause.bin.aetherpart");
            fs::write(&part, &sentinel).unwrap();

            let pause_tok = Arc::new(AtomicBool::new(false));
            let pause_w = Arc::clone(&pause_tok);
            let retr_seen_w = Arc::clone(&retr_seen);
            let allow_150_w = Arc::clone(&allow_150);
            let pauser = tokio::spawn(async move {
                retr_seen_w.notified().await;
                pause_w.store(true, Ordering::Release);
                allow_150_w.notify_one();
            });

            let err = download_ftp(FtpDownloadOptions {
                url: format!("ftp://127.0.0.1:{ctl_port}/pub/ftp_pause.bin"),
                save_dir: dir.path().to_path_buf(),
                filename: "ftp_pause.bin".into(),
                persisted_downloaded_bytes: sentinel.len() as u64,
                limiter: Arc::new(TokenBucketLimiter::new(0)),
                pause_token: pause_tok,
                cancel_token: Arc::new(AtomicBool::new(false)),
                pause_notify: None,
                cancel_notify: None,
                on_progress: None,
                on_metadata: None,
                on_encryption_detected: None,
            })
            .await
            .unwrap_err();
            pauser.await.unwrap();

            assert!(
                matches!(err, NetError::Paused),
                "expected NetError::Paused when paused during FTP open_transfer_stream, got: {err:?}"
            );
            assert_eq!(
                fs::read(&part).unwrap(),
                sentinel,
                "pre-existing FTP .aetherpart must not be truncated or unlinked when paused during open_transfer_stream"
            );
            assert!(!dir.path().join("ftp_pause.bin").exists());
        }

        // 2. Transient control connection drop during FtpControl::connect after pause_token is set:
        //    must map cleanly to Err(NetError::Paused) and preserve pre-existing .aetherpart untouched!
        {
            drop_on_connect.store(true, Ordering::Release);
            let dir = tempdir().unwrap();
            let part = dir.path().join("ftp_pause_conn.bin.aetherpart");
            fs::write(&part, &sentinel).unwrap();

            let pause_tok = Arc::new(AtomicBool::new(false));
            let pause_w = Arc::clone(&pause_tok);
            let retr_seen_w = Arc::clone(&retr_seen);
            let allow_150_w = Arc::clone(&allow_150);
            let pauser = tokio::spawn(async move {
                retr_seen_w.notified().await;
                pause_w.store(true, Ordering::Release);
                allow_150_w.notify_one();
            });

            let err = download_ftp(FtpDownloadOptions {
                url: format!("ftp://127.0.0.1:{ctl_port}/pub/ftp_pause_conn.bin"),
                save_dir: dir.path().to_path_buf(),
                filename: "ftp_pause_conn.bin".into(),
                persisted_downloaded_bytes: sentinel.len() as u64,
                limiter: Arc::new(TokenBucketLimiter::new(0)),
                pause_token: pause_tok,
                cancel_token: Arc::new(AtomicBool::new(false)),
                pause_notify: None,
                cancel_notify: None,
                on_progress: None,
                on_metadata: None,
                on_encryption_detected: None,
            })
            .await
            .unwrap_err();
            pauser.await.unwrap();

            assert!(
                matches!(err, NetError::Paused),
                "expected NetError::Paused on transient FTP connect error after pause, got: {err:?}"
            );
            assert_eq!(fs::read(&part).unwrap(), sentinel);
        }
    }

    #[tokio::test]
    async fn download_ftp_classifies_retr_4xx_transient_vs_5xx_permanent_and_pauses_cleanly() {
        use tokio::sync::Notify;

        // Mock FTP server that maps requested filename to specific RETR status codes
        // and optionally waits on a Notify before sending the RETR response (for pause tests).
        let ctl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctl_port = ctl_listener.local_addr().unwrap().port();
        let retr_seen = Arc::new(Notify::new());
        let allow_retr = Arc::new(Notify::new());
        let retr_seen_srv = Arc::clone(&retr_seen);
        let allow_retr_srv = Arc::clone(&allow_retr);

        tokio::spawn(async move {
            while let Ok((mut ctl, _)) = ctl_listener.accept().await {
                let retr_seen_c = Arc::clone(&retr_seen_srv);
                let allow_retr_c = Arc::clone(&allow_retr_srv);
                tokio::spawn(async move {
                    let _ = ctl.write_all(b"220 Mock FTP Ready\r\n").await;
                    let mut reader = BufReader::new(ctl);
                    let mut _data_listener: Option<TcpListener> = None;
                    let mut saw_rest = false;

                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            break;
                        }
                        let cmd = line.trim();
                        if cmd.starts_with("USER ") {
                            let _ = reader.get_mut().write_all(b"331 Password ok\r\n").await;
                        } else if cmd.starts_with("PASS ") {
                            let _ = reader.get_mut().write_all(b"230 Logged in\r\n").await;
                        } else if cmd == "TYPE I" {
                            let _ = reader.get_mut().write_all(b"200 Binary mode\r\n").await;
                        } else if cmd.starts_with("SIZE ") {
                            let _ = reader.get_mut().write_all(b"213 1024\r\n").await;
                        } else if cmd == "EPSV" {
                            let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
                            let dp = dl.local_addr().unwrap().port();
                            _data_listener = Some(dl);
                            let resp = format!("229 Entering Extended Passive Mode (|||{dp}|)\r\n");
                            let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                        } else if cmd.starts_with("REST ") {
                            saw_rest = cmd != "REST 0";
                            let _ = reader.get_mut().write_all(b"350 Restarting\r\n").await;
                        } else if let Some(path) = cmd.strip_prefix("RETR ") {
                            if path.contains("pause_450") {
                                retr_seen_c.notify_one();
                                allow_retr_c.notified().await;
                                let _ = reader
                                    .get_mut()
                                    .write_all(b"450 File temporarily unavailable\r\n")
                                    .await;
                                break;
                            }
                            if saw_rest {
                                // First ranged RETR fails so client exercises fallback RETR branch
                                saw_rest = false;
                                let _ = reader
                                    .get_mut()
                                    .write_all(b"504 Ranged RETR unsupported\r\n")
                                    .await;
                                continue;
                            }
                            let reply: &[u8] = if path.contains("421") {
                                b"421 Service not available, try later\r\n"
                            } else if path.contains("450") {
                                b"450 File busy\r\n"
                            } else if path.contains("550") {
                                b"550 File not found\r\n"
                            } else {
                                b"553 File name not allowed\r\n"
                            };
                            let _ = reader.get_mut().write_all(reply).await;
                            break;
                        } else if cmd == "QUIT" {
                            let _ = reader.get_mut().write_all(b"221 Bye\r\n").await;
                            break;
                        }
                    }
                });
            }
        });

        let dir = tempdir().unwrap();

        // 1. Initial RETR: 421 and 450 map to non-permanent NetError::Other
        for (fname, expected_code) in [("err_421.bin", "421"), ("err_450.bin", "450")] {
            let err = download_ftp(FtpDownloadOptions {
                url: format!("ftp://127.0.0.1:{ctl_port}/pub/{fname}"),
                save_dir: dir.path().to_path_buf(),
                filename: fname.into(),
                persisted_downloaded_bytes: 0,
                limiter: Arc::new(TokenBucketLimiter::new(0)),
                pause_token: Arc::new(AtomicBool::new(false)),
                cancel_token: Arc::new(AtomicBool::new(false)),
                pause_notify: None,
                cancel_notify: None,
                on_progress: None,
                on_metadata: None,
                on_encryption_detected: None,
            })
            .await
            .unwrap_err();
            assert!(
                !err.is_permanent(),
                "{fname} must be transient, got: {err:?}"
            );
            assert!(
                matches!(&err, NetError::Other(msg) if msg.contains(expected_code)),
                "expected NetError::Other with {expected_code}, got: {err:?}"
            );
        }

        // 2. Initial RETR: 550 -> PermanentHttp(404), 553 -> PermanentHttp(500)
        let err_550 = download_ftp(FtpDownloadOptions {
            url: format!("ftp://127.0.0.1:{ctl_port}/pub/err_550.bin"),
            save_dir: dir.path().to_path_buf(),
            filename: "err_550.bin".into(),
            persisted_downloaded_bytes: 0,
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
        })
        .await
        .unwrap_err();
        assert!(
            matches!(err_550, NetError::PermanentHttp { status: 404, .. }),
            "550 must map to PermanentHttp(404), got: {err_550:?}"
        );

        let err_553 = download_ftp(FtpDownloadOptions {
            url: format!("ftp://127.0.0.1:{ctl_port}/pub/err_553.bin"),
            save_dir: dir.path().to_path_buf(),
            filename: "err_553.bin".into(),
            persisted_downloaded_bytes: 0,
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
        })
        .await
        .unwrap_err();
        assert!(
            matches!(err_553, NetError::PermanentHttp { status: 500, .. }),
            "553 must map to PermanentHttp(500), got: {err_553:?}"
        );

        // 3. Fallback RETR (after REST retry): 450 stays transient Other; 550 -> 404, 553 -> 500
        for (fname, kind) in [
            ("retry_450.bin", "other"),
            ("retry_550.bin", "404"),
            ("retry_553.bin", "500"),
        ] {
            let p = dir.path().join(format!("{fname}.aetherpart"));
            fs::write(&p, b"0123456789").unwrap();
            let err = download_ftp(FtpDownloadOptions {
                url: format!("ftp://127.0.0.1:{ctl_port}/pub/{fname}"),
                save_dir: dir.path().to_path_buf(),
                filename: fname.into(),
                persisted_downloaded_bytes: 10,
                limiter: Arc::new(TokenBucketLimiter::new(0)),
                pause_token: Arc::new(AtomicBool::new(false)),
                cancel_token: Arc::new(AtomicBool::new(false)),
                pause_notify: None,
                cancel_notify: None,
                on_progress: None,
                on_metadata: None,
                on_encryption_detected: None,
            })
            .await
            .unwrap_err();
            match kind {
                "other" => assert!(
                    matches!(&err, NetError::Other(msg) if msg.contains("450")),
                    "fallback 450 must be transient Other, got: {err:?}"
                ),
                "404" => assert!(
                    matches!(err, NetError::PermanentHttp { status: 404, .. }),
                    "fallback 550 must be PermanentHttp(404), got: {err:?}"
                ),
                _ => assert!(
                    matches!(err, NetError::PermanentHttp { status: 500, .. }),
                    "fallback 553 must be PermanentHttp(500), got: {err:?}"
                ),
            }
        }

        // 4. Pause during RETR returning transient 450 maps cleanly to NetError::Paused
        let pause_tok = Arc::new(AtomicBool::new(false));
        let pause_w = Arc::clone(&pause_tok);
        let retr_seen_w = Arc::clone(&retr_seen);
        let allow_retr_w = Arc::clone(&allow_retr);
        let pauser = tokio::spawn(async move {
            retr_seen_w.notified().await;
            pause_w.store(true, Ordering::Release);
            allow_retr_w.notify_one();
        });
        let err_paused = download_ftp(FtpDownloadOptions {
            url: format!("ftp://127.0.0.1:{ctl_port}/pub/pause_450.bin"),
            save_dir: dir.path().to_path_buf(),
            filename: "pause_450.bin".into(),
            persisted_downloaded_bytes: 0,
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: pause_tok,
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
        })
        .await
        .unwrap_err();
        pauser.await.unwrap();
        assert!(
            matches!(err_paused, NetError::Paused),
            "transient 450 during RETR while paused must return NetError::Paused, got: {err_paused:?}"
        );
    }

    #[tokio::test]
    async fn download_ftp_pause_or_cancel_during_226_wait_and_enospc_flush() {
        use tokio::sync::Notify;

        // 1. Unit check for ENOSPC flush helper used on read-error & 25s stall paths
        struct ErrWriter(std::io::ErrorKind);
        impl Write for ErrWriter {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(self.0, "simulated write failure"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        assert!(matches!(
            flush_ftp_wbuf_checking_enospc(&mut ErrWriter(std::io::ErrorKind::StorageFull), b"abc"),
            Err(NetError::InsufficientDiskSpace(_))
        ));
        assert!(
            flush_ftp_wbuf_checking_enospc(&mut ErrWriter(std::io::ErrorKind::StorageFull), b"")
                .is_ok()
        );
        assert!(
            flush_ftp_wbuf_checking_enospc(&mut ErrWriter(std::io::ErrorKind::BrokenPipe), b"abc")
                .is_ok()
        );

        // 2. Mock FTP server that pauses before sending the post-data 226 completion reply
        let ctl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctl_port = ctl_listener.local_addr().unwrap().port();
        let waiting_226 = Arc::new(Notify::new());
        let allow_226 = Arc::new(Notify::new());
        let waiting_226_srv = Arc::clone(&waiting_226);
        let allow_226_srv = Arc::clone(&allow_226);

        tokio::spawn(async move {
            while let Ok((mut ctl, _)) = ctl_listener.accept().await {
                let waiting_c = Arc::clone(&waiting_226_srv);
                let allow_c = Arc::clone(&allow_226_srv);
                tokio::spawn(async move {
                    let _ = ctl.write_all(b"220 Mock FTP Ready\r\n").await;
                    let mut reader = BufReader::new(ctl);
                    let mut data_listener: Option<TcpListener> = None;

                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            break;
                        }
                        let cmd = line.trim();
                        if cmd.starts_with("USER ") {
                            let _ = reader.get_mut().write_all(b"331 Password ok\r\n").await;
                        } else if cmd.starts_with("PASS ") {
                            let _ = reader.get_mut().write_all(b"230 Logged in\r\n").await;
                        } else if cmd == "TYPE I" {
                            let _ = reader.get_mut().write_all(b"200 Binary mode\r\n").await;
                        } else if let Some(path) = cmd.strip_prefix("SIZE ") {
                            if path.contains("drop_ctrl") {
                                let _ = reader
                                    .get_mut()
                                    .write_all(b"550 SIZE unavailable\r\n")
                                    .await;
                            } else {
                                let _ = reader.get_mut().write_all(b"213 11\r\n").await;
                            }
                        } else if cmd == "EPSV" {
                            let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
                            let dp = dl.local_addr().unwrap().port();
                            data_listener = Some(dl);
                            let resp = format!("229 Entering Extended Passive Mode (|||{dp}|)\r\n");
                            let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                        } else if let Some(path) = cmd.strip_prefix("RETR ") {
                            let _ = reader.get_mut().write_all(b"150 Opening data\r\n").await;
                            if let Some(dl) = data_listener.take()
                                && let Ok((mut ds, _)) = dl.accept().await
                            {
                                let _ = ds.write_all(b"HELLO-FTP!!").await;
                                let _ = ds.shutdown().await;
                                let mut eof_buf = [0u8; 8];
                                let _ = tokio::time::timeout(
                                    Duration::from_secs(2),
                                    ds.read(&mut eof_buf),
                                )
                                .await;
                                // Client is now blocked inside ctl.read_response().await waiting for 226
                                waiting_c.notify_one();
                                allow_c.notified().await;
                                if path.contains("drop_ctrl") {
                                    break;
                                }
                                let _ = reader
                                    .get_mut()
                                    .write_all(b"426 Transfer aborted\r\n")
                                    .await;
                            }
                        } else if cmd == "QUIT" {
                            let _ = reader.get_mut().write_all(b"221 Bye\r\n").await;
                            break;
                        }
                    }
                });
            }
        });

        // (a) Pause during 226 wait when server replies non-2xx (426) -> NetError::Paused
        {
            let dir = tempdir().unwrap();
            let pause_tok = Arc::new(AtomicBool::new(false));
            let pause_w = Arc::clone(&pause_tok);
            let wait_w = Arc::clone(&waiting_226);
            let allow_w = Arc::clone(&allow_226);
            let pauser = tokio::spawn(async move {
                wait_w.notified().await;
                pause_w.store(true, Ordering::Release);
                allow_w.notify_one();
            });
            let err = download_ftp(FtpDownloadOptions {
                url: format!("ftp://127.0.0.1:{ctl_port}/pub/reply_426.bin"),
                save_dir: dir.path().to_path_buf(),
                filename: "reply_426.bin".into(),
                persisted_downloaded_bytes: 0,
                limiter: Arc::new(TokenBucketLimiter::new(0)),
                pause_token: pause_tok,
                cancel_token: Arc::new(AtomicBool::new(false)),
                pause_notify: None,
                cancel_notify: None,
                on_progress: None,
                on_metadata: None,
                on_encryption_detected: None,
            })
            .await
            .unwrap_err();
            pauser.await.unwrap();
            assert!(
                matches!(err, NetError::Paused),
                "pause during 226 wait (426 reply) must return NetError::Paused, got: {err:?}"
            );
            assert!(!dir.path().join("reply_426.bin").exists());
        }

        // (b) Pause during 226 wait when server drops control socket (total_sz == 0) -> NetError::Paused
        {
            let dir = tempdir().unwrap();
            let pause_tok = Arc::new(AtomicBool::new(false));
            let pause_w = Arc::clone(&pause_tok);
            let wait_w = Arc::clone(&waiting_226);
            let allow_w = Arc::clone(&allow_226);
            let pauser = tokio::spawn(async move {
                wait_w.notified().await;
                pause_w.store(true, Ordering::Release);
                allow_w.notify_one();
            });
            let err = download_ftp(FtpDownloadOptions {
                url: format!("ftp://127.0.0.1:{ctl_port}/pub/drop_ctrl.bin"),
                save_dir: dir.path().to_path_buf(),
                filename: "drop_ctrl.bin".into(),
                persisted_downloaded_bytes: 0,
                limiter: Arc::new(TokenBucketLimiter::new(0)),
                pause_token: pause_tok,
                cancel_token: Arc::new(AtomicBool::new(false)),
                pause_notify: None,
                cancel_notify: None,
                on_progress: None,
                on_metadata: None,
                on_encryption_detected: None,
            })
            .await
            .unwrap_err();
            pauser.await.unwrap();
            assert!(
                matches!(err, NetError::Paused),
                "pause during 226 wait (control EOF) must return NetError::Paused, got: {err:?}"
            );
            assert!(!dir.path().join("drop_ctrl.bin").exists());
        }

        // (c) Cancel during 226 wait when server replies non-2xx (426) -> NetError::Cancelled
        {
            let dir = tempdir().unwrap();
            let cancel_tok = Arc::new(AtomicBool::new(false));
            let cancel_w = Arc::clone(&cancel_tok);
            let wait_w = Arc::clone(&waiting_226);
            let allow_w = Arc::clone(&allow_226);
            let canceller = tokio::spawn(async move {
                wait_w.notified().await;
                cancel_w.store(true, Ordering::Release);
                allow_w.notify_one();
            });
            let err = download_ftp(FtpDownloadOptions {
                url: format!("ftp://127.0.0.1:{ctl_port}/pub/cancel_426.bin"),
                save_dir: dir.path().to_path_buf(),
                filename: "cancel_426.bin".into(),
                persisted_downloaded_bytes: 0,
                limiter: Arc::new(TokenBucketLimiter::new(0)),
                pause_token: Arc::new(AtomicBool::new(false)),
                cancel_token: cancel_tok,
                pause_notify: None,
                cancel_notify: None,
                on_progress: None,
                on_metadata: None,
                on_encryption_detected: None,
            })
            .await
            .unwrap_err();
            canceller.await.unwrap();
            assert!(
                matches!(err, NetError::Cancelled),
                "cancel during 226 wait (426 reply) must return NetError::Cancelled, got: {err:?}"
            );
            assert!(!dir.path().join("cancel_426.bin").exists());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ytdlp_proxy_config_hides_creds_strips_env_caps_lines_and_stages_cookies() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let orig_cookies = dir.path().join("user_cookies.txt");
        let original_cookie_text =
            "# Netscape HTTP Cookie File\n.example.com\tTRUE\t/\tTRUE\t0\tsid\tabc123\n";
        fs::write(&orig_cookies, original_cookie_text).unwrap();

        let args_log = dir.path().join("args.log");
        let cfg_copy = dir.path().join("cfg_seen.txt");
        let cfg_mode_log = dir.path().join("cfg_mode.txt");
        let env_log = dir.path().join("env.log");
        let out_file = dir.path().join("sec_clip.mp4");

        // Mock yt-dlp that:
        // 1. Records argv, config-locations content & mode, and ambient proxy env vars
        // 2. Deliberately mutates whatever `--cookies` file it was given (proving original stays untouched!)
        // 3. Emits a >128 KiB garbage line without newline on stderr before succeeding!
        let mock_bin = dir.path().join("mock-yt-dlp-sec");
        let script = format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$@\" > '{args_log}'\n\
             env | grep -iE '^(http_proxy|https_proxy|all_proxy|no_proxy)=' > '{env_log}' || true\n\
             PREV=''\n\
             for a in \"$@\"; do\n\
               if [ \"$PREV\" = '--config-locations' ]; then\n\
                 cat \"$a\" > '{cfg_copy}'\n\
                 stat -c '%a' \"$a\" > '{cfg_mode_log}' 2>/dev/null || echo 600 > '{cfg_mode_log}'\n\
               fi\n\
               if [ \"$PREV\" = '--cookies' ]; then\n\
                 printf 'MUTATED_BY_YTDLP\\n' > \"$a\"\n\
               fi\n\
               PREV=\"$a\"\n\
             done\n\
             awk 'BEGIN{{for(i=0;i<140000;i++) printf \"X\"; printf \"\\n\"}}' >&2\n\
             printf 'MP4DATA' > '{out_file}'\n\
             echo 'AETHER_FILE:{out_file}'\n",
            args_log = args_log.display(),
            env_log = env_log.display(),
            cfg_copy = cfg_copy.display(),
            cfg_mode_log = cfg_mode_log.display(),
            out_file = out_file.display(),
        );
        fs::write(&mock_bin, script).unwrap();
        fs::set_permissions(&mock_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let mut route = RouteSpec::direct();
        route.is_direct = false;
        route.scheme = "http".into();
        route.host = "proxy.example".into();
        route.port = 8080;
        route.username = "bob".into();
        route.password = "TopSecretProxyPw77".into();
        route.proxy_url = Some("http://bob:TopSecretProxyPw77@proxy.example:8080".into());

        let res = download_ytdlp(YtdlpOptions {
            url: "https://example.com/watch?v=sec".into(),
            save_dir: dir.path().to_path_buf(),
            filename: "sec_clip.mp4".into(),
            format_id: "best".into(),
            ydl_format_spec: String::new(),
            container: "mp4".into(),
            codec: "auto".into(),
            is_live: false,
            live_from_start: false,
            cookies_browser: "file".into(),
            cookies_file: orig_cookies.to_string_lossy().into_owned(),
            route,
            chunks_per_download: 1,
            speed_limit_kbps: 0,
            known_total_bytes: 0,
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            ytdlp_bin_override: Some(mock_bin),
        })
        .await
        .unwrap();
        assert_eq!(res, out_file);

        // 1. Proxy credentials NEVER appeared on process argv!
        let argv_txt = fs::read_to_string(&args_log).unwrap();
        assert!(
            !argv_txt.contains("TopSecretProxyPw77"),
            "proxy password MUST NEVER appear in yt-dlp argv: {argv_txt}"
        );
        assert!(
            argv_txt.contains("--config-locations"),
            "proxy must be passed via --config-locations: {argv_txt}"
        );
        // 2. Config file contained `--proxy '...'`, had mode 0600, and was deleted after Drop!
        let cfg_seen = fs::read_to_string(&cfg_copy).unwrap();
        assert!(
            cfg_seen.contains("--proxy 'http://bob:TopSecretProxyPw77@proxy.example:8080"),
            "unexpected yt-dlp proxy config contents: {cfg_seen:?}"
        );
        assert_eq!(fs::read_to_string(&cfg_mode_log).unwrap().trim(), "600");
        let cfg_path_arg = argv_txt
            .lines()
            .skip_while(|l| *l != "--config-locations")
            .nth(1)
            .unwrap();
        assert!(
            !Path::new(cfg_path_arg).exists(),
            "temp yt-dlp proxy config must be deleted on Drop"
        );
        // 3. Ambient proxy env vars were stripped
        assert!(
            fs::read_to_string(&env_log).unwrap().trim().is_empty(),
            "all 8 ambient proxy env vars must be stripped"
        );
        // 4. Original user cookies.txt was NEVER mutated and staged temp copy was deleted on Drop
        assert_eq!(
            fs::read_to_string(&orig_cookies).unwrap(),
            original_cookie_text
        );
        let cookies_path_arg = argv_txt
            .lines()
            .skip_while(|l| *l != "--cookies")
            .nth(1)
            .unwrap();
        assert_ne!(cookies_path_arg, orig_cookies.to_string_lossy());
        assert!(
            !Path::new(cookies_path_arg).exists(),
            "staged temp cookies file must be deleted on Drop"
        );
    }

    #[test]
    fn ytdlp_cookies_browser_maps_librewolf_and_waterfox_to_firefox_profile_root() {
        let dir = tempdir().unwrap();
        let home = dir.path();
        #[cfg(windows)]
        let (lw_prof, wf_prof) = (
            home.join("AppData")
                .join("Roaming")
                .join("librewolf")
                .join("Profiles")
                .join("abc123.default-release"),
            home.join("AppData")
                .join("Roaming")
                .join("Waterfox")
                .join("Profiles")
                .join("xyz789.default"),
        );
        #[cfg(target_os = "macos")]
        let (lw_prof, wf_prof) = (
            home.join("Library")
                .join("Application Support")
                .join("librewolf")
                .join("Profiles")
                .join("abc123.default-release"),
            home.join("Library")
                .join("Application Support")
                .join("Waterfox")
                .join("Profiles")
                .join("xyz789.default"),
        );
        #[cfg(all(unix, not(target_os = "macos")))]
        let (lw_prof, wf_prof) = (
            home.join(".librewolf").join("abc123.default-release"),
            home.join(".waterfox")
                .join("Profiles")
                .join("xyz789.default"),
        );

        // When no profile with cookies.sqlite exists, MUST return None (never nonexistent fallback!)
        assert_eq!(
            resolve_ytdlp_cookies_browser_arg_with_roots("librewolf", Some(home), None, None),
            None
        );
        assert_eq!(
            resolve_ytdlp_cookies_browser_arg_with_roots("waterfox", Some(home), None, None),
            None
        );
        assert_eq!(
            resolve_ytdlp_cookies_browser_arg_with_roots("none", Some(home), None, None),
            None
        );

        fs::create_dir_all(&lw_prof).unwrap();
        fs::write(lw_prof.join("cookies.sqlite"), b"sqlite").unwrap();
        fs::create_dir_all(&wf_prof).unwrap();
        fs::write(wf_prof.join("cookies.sqlite"), b"sqlite").unwrap();

        assert_eq!(
            resolve_ytdlp_cookies_browser_arg_with_roots("firefox", Some(home), None, None)
                .as_deref(),
            Some("firefox")
        );
        assert_eq!(
            resolve_ytdlp_cookies_browser_arg_with_roots("chrome", Some(home), None, None)
                .as_deref(),
            Some("chrome")
        );
        let mapped_lw =
            resolve_ytdlp_cookies_browser_arg_with_roots("librewolf", Some(home), None, None)
                .expect("librewolf profile with cookies.sqlite must resolve");
        assert_eq!(mapped_lw, format!("firefox:{}", lw_prof.display()));
        let mapped_wf =
            resolve_ytdlp_cookies_browser_arg_with_roots("waterfox", Some(home), None, None)
                .expect("waterfox profile with cookies.sqlite must resolve");
        assert_eq!(mapped_wf, format!("firefox:{}", wf_prof.display()));
    }

    #[test]
    fn temp_cookie_copy_guard_caps_at_16_mib() {
        let dir = tempdir().unwrap();
        let big = dir.path().join("huge_cookies.txt");
        let f = File::create(&big).unwrap();
        f.set_len((MAX_STAGED_COOKIES_BYTES + 1) as u64).unwrap();
        let err = TempCookieCopyGuard::stage_copy(&big)
            .err()
            .expect("cookies file > 16 MiB must be rejected");
        assert!(err.to_string().contains("16 MiB"));
    }

    #[tokio::test]
    async fn ftp_detects_tail_64kib_archive_encryption() {
        // Build a 16 KiB synthetic 7z payload whose AES coder ID lives past the initial 8 KiB head!
        let total = 16 * 1024usize;
        let mut payload = vec![0x33u8; total];
        let next_off = (total - 32 - 16) as u64;
        let next_sz = 16u64;
        payload[0..6].copy_from_slice(b"7z\xbc\xaf\x27\x1c");
        payload[12..20].copy_from_slice(&next_off.to_le_bytes());
        payload[20..28].copy_from_slice(&next_sz.to_le_bytes());
        let tail_hdr = 32 + next_off as usize;
        payload[tail_hdr] = 0x17;
        payload[tail_hdr + 2] = 0x24;
        payload[tail_hdr + 3..tail_hdr + 7].copy_from_slice(&[0x06, 0xF1, 0x07, 0x01]);
        let payload = Arc::new(payload);

        let ctl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctl_port = ctl_listener.local_addr().unwrap().port();
        let payload_srv = Arc::clone(&payload);

        tokio::spawn(async move {
            if let Ok((mut ctl_sock, _)) = ctl_listener.accept().await {
                let _ = ctl_sock.write_all(b"220 Ready\r\n").await;
                let mut reader = BufReader::new(&mut ctl_sock);
                let mut data_listener: Option<TcpListener> = None;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let cmd = line.trim().to_string();
                    let upper = cmd.to_ascii_uppercase();
                    if upper.starts_with("USER ") {
                        let _ = reader.get_mut().write_all(b"331 Pass\r\n").await;
                    } else if upper.starts_with("PASS ") {
                        let _ = reader.get_mut().write_all(b"230 Ok\r\n").await;
                    } else if upper.starts_with("TYPE ") {
                        let _ = reader.get_mut().write_all(b"200 Binary\r\n").await;
                    } else if upper.starts_with("SIZE ") {
                        let r = format!("213 {}\r\n", payload_srv.len());
                        let _ = reader.get_mut().write_all(r.as_bytes()).await;
                    } else if upper == "EPSV" {
                        let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
                        let dp = dl.local_addr().unwrap().port();
                        data_listener = Some(dl);
                        let r = format!("229 Entering Extended Passive Mode (|||{dp}|)\r\n");
                        let _ = reader.get_mut().write_all(r.as_bytes()).await;
                    } else if upper.starts_with("RETR ") {
                        let _ = reader.get_mut().write_all(b"150 Sending\r\n").await;
                        if let Some(dl) = data_listener.take()
                            && let Ok((mut ds, _)) = dl.accept().await
                        {
                            let _ = ds.write_all(&payload_srv).await;
                            let _ = ds.shutdown().await;
                        }
                        let _ = reader.get_mut().write_all(b"226 Complete\r\n").await;
                    } else if upper == "QUIT" {
                        let _ = reader.get_mut().write_all(b"221 Bye\r\n").await;
                        break;
                    }
                }
            }
        });

        let dir = tempdir().unwrap();
        let enc_seen = Arc::new(AtomicBool::new(false));
        let enc_flag = Arc::clone(&enc_seen);
        let out = download_ftp(FtpDownloadOptions {
            url: format!("ftp://127.0.0.1:{ctl_port}/pub/tail_enc.7z"),
            save_dir: dir.path().to_path_buf(),
            filename: "tail_enc.7z".into(),
            persisted_downloaded_bytes: 0,
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: Some(Arc::new(move |_| {
                enc_flag.store(true, Ordering::SeqCst);
            })),
        })
        .await
        .unwrap();

        assert!(out.password_protected);
        assert!(enc_seen.load(Ordering::SeqCst));
    }

    #[test]
    fn data_uri_rfc2397_final_base64_token_and_unpadded_decoding() {
        let dir = tempdir().unwrap();
        let cancel = Arc::new(AtomicBool::new(false));

        // 1. Unpadded base64 (`SGVsbG8` = "Hello", normally padded `SGVsbG8=`) and uppercase `;BASE64`
        let p_unpad = download_data_uri(
            "data:text/plain;charset=utf-8;BASE64,SGVsbG8",
            dir.path(),
            "unpad.txt",
            &cancel,
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&p_unpad).unwrap(), "Hello");

        // 2. Padded base64 still decodes identically after stripping trailing `=`
        let p_pad = download_data_uri(
            "data:text/plain;base64,SGVsbG8=",
            dir.path(),
            "pad.txt",
            &cancel,
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&p_pad).unwrap(), "Hello");

        // 3. `;base64` NOT in final token position (e.g. `;base64;charset=utf-8` or `;base64extra`)
        //    MUST be treated as percent-encoded literal text per RFC 2397!
        let p_mid = download_data_uri(
            "data:text/plain;base64;charset=utf-8,hello%20raw",
            dir.path(),
            "mid.txt",
            &cancel,
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&p_mid).unwrap(), "hello raw");

        let p_extra = download_data_uri(
            "data:text/plain;base64extra,plain%21",
            dir.path(),
            "extra.txt",
            &cancel,
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&p_extra).unwrap(), "plain!");
    }

    #[tokio::test]
    async fn ftp_open_transfer_stream_sends_rest_0_before_non_ranged_retr_retry() {
        let ctl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctl_port = ctl_listener.local_addr().unwrap().port();
        let seen_cmds = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let seen_srv = Arc::clone(&seen_cmds);

        tokio::spawn(async move {
            if let Ok((mut ctl, _)) = ctl_listener.accept().await {
                let _ = ctl.write_all(b"220 Mock FTP Ready\r\n").await;
                let mut reader = BufReader::new(ctl);
                let mut data_listener: Option<TcpListener> = None;
                let mut retr_calls = 0u32;

                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let cmd = line.trim().to_string();
                    seen_srv.lock().push(cmd.clone());
                    let upper = cmd.to_ascii_uppercase();
                    if upper.starts_with("USER ") {
                        let _ = reader.get_mut().write_all(b"331 OK\r\n").await;
                    } else if upper.starts_with("PASS ") {
                        let _ = reader.get_mut().write_all(b"230 OK\r\n").await;
                    } else if upper == "TYPE I" {
                        let _ = reader.get_mut().write_all(b"200 OK\r\n").await;
                    } else if upper == "EPSV" {
                        let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
                        let dp = dl.local_addr().unwrap().port();
                        data_listener = Some(dl);
                        let r = format!("229 Entering Extended Passive Mode (|||{dp}|)\r\n");
                        let _ = reader.get_mut().write_all(r.as_bytes()).await;
                    } else if upper.starts_with("REST ") {
                        let _ = reader.get_mut().write_all(b"350 Restarting\r\n").await;
                    } else if upper.starts_with("RETR ") {
                        retr_calls += 1;
                        if retr_calls == 1 {
                            // Reject first ranged RETR so open_transfer_stream falls back to non-ranged
                            let _ = reader
                                .get_mut()
                                .write_all(b"550 Ranged RETR rejected\r\n")
                                .await;
                        } else {
                            let _ = reader.get_mut().write_all(b"150 Sending full\r\n").await;
                            if let Some(dl) = data_listener.take()
                                && let Ok((mut ds, _)) = dl.accept().await
                            {
                                let _ = ds.write_all(b"FULL-PAYLOAD").await;
                                let _ = ds.shutdown().await;
                            }
                            let _ = reader.get_mut().write_all(b"226 Done\r\n").await;
                            break;
                        }
                    } else if upper == "QUIT" {
                        let _ = reader.get_mut().write_all(b"221 Bye\r\n").await;
                        break;
                    }
                }
            }
        });

        let parsed = Url::parse(&format!("ftp://127.0.0.1:{ctl_port}/pub/file.bin")).unwrap();
        let mut ctl = FtpControl::connect(&parsed).await.unwrap();
        let mut existing = 1024u64;
        let (_stream, use_rest) = ctl
            .open_transfer_stream("/pub/file.bin", &mut existing)
            .await
            .unwrap();
        assert!(!use_rest);
        assert_eq!(existing, 0);

        let cmds = seen_cmds.lock().clone();
        let rest_1024_pos = cmds
            .iter()
            .position(|c| c == "REST 1024")
            .expect("expected initial REST 1024");
        let rest_0_pos = cmds
            .iter()
            .position(|c| c == "REST 0")
            .expect("expected REST 0 before non-ranged RETR retry");
        let second_retr_pos = cmds
            .iter()
            .enumerate()
            .filter(|(_, c)| c.starts_with("RETR "))
            .nth(1)
            .map(|(i, _)| i)
            .expect("expected second RETR");
        assert!(
            rest_1024_pos < rest_0_pos && rest_0_pos < second_retr_pos,
            "REST 0 must be sent between failed ranged RETR and second RETR, got: {cmds:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ytdlp_enforces_proxy_required_scheme_validation_and_equals_format_flag() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let args_log = dir.path().join("ytdlp_fmt_args.txt");
        let out_file = dir.path().join("clip.mp4");
        let mock_bin = dir.path().join("mock-yt-dlp-fmt");
        let script = format!(
            "#!/bin/sh\n\
             printf '<%s>\\n' \"$@\" > '{}'\n\
             printf 'OK' > '{}'\n\
             echo 'AETHER_FILE:{}'\n\
             exit 0\n",
            args_log.display(),
            out_file.display(),
            out_file.display()
        );
        fs::write(&mock_bin, script).unwrap();
        fs::set_permissions(&mock_bin, fs::Permissions::from_mode(0o755)).unwrap();

        // 1. Non-http/https scheme MUST be rejected upfront
        for bad_url in ["file:///etc/passwd", "ftp://example.com/v.mp4", "-v"] {
            let err = download_ytdlp(YtdlpOptions {
                url: bad_url.into(),
                save_dir: dir.path().to_path_buf(),
                filename: "clip.mp4".into(),
                format_id: "best".into(),
                ydl_format_spec: String::new(),
                container: "auto".into(),
                codec: "auto".into(),
                is_live: false,
                live_from_start: false,
                cookies_browser: "none".into(),
                cookies_file: String::new(),
                route: RouteSpec::direct(),
                chunks_per_download: 1,
                speed_limit_kbps: 0,
                known_total_bytes: 0,
                pause_token: Arc::new(AtomicBool::new(false)),
                cancel_token: Arc::new(AtomicBool::new(false)),
                pause_notify: None,
                cancel_notify: None,
                on_progress: None,
                ytdlp_bin_override: Some(mock_bin.clone()),
            })
            .await
            .expect_err("non-http/https URL must fail");
            assert!(
                err.to_string().contains("scheme")
                    || err.to_string().contains("Invalid yt-dlp URL"),
                "unexpected error for {bad_url}: {err}"
            );
        }

        // 2. Non-direct route with missing proxy_url on non-loopback URL MUST fail closed with ProxyRequired
        let mut missing_proxy = RouteSpec::direct();
        missing_proxy.is_direct = false;
        missing_proxy.proxy_url = None;
        let err_px = download_ytdlp(YtdlpOptions {
            url: "https://example.com/watch?v=1".into(),
            save_dir: dir.path().to_path_buf(),
            filename: "clip.mp4".into(),
            format_id: "best".into(),
            ydl_format_spec: String::new(),
            container: "auto".into(),
            codec: "auto".into(),
            is_live: false,
            live_from_start: false,
            cookies_browser: "none".into(),
            cookies_file: String::new(),
            route: missing_proxy,
            chunks_per_download: 1,
            speed_limit_kbps: 0,
            known_total_bytes: 0,
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            ytdlp_bin_override: Some(mock_bin.clone()),
        })
        .await
        .expect_err("non-direct route without proxy_url must fail closed");
        assert!(
            matches!(err_px, NetError::ProxyRequired(_)),
            "expected ProxyRequired, got: {err_px:?}"
        );

        // 3. Format spec MUST be passed as single `--format=<spec>` arg (never `-f` + `<spec>`)
        let res = download_ytdlp(YtdlpOptions {
            url: "https://example.com/watch?v=ok".into(),
            save_dir: dir.path().to_path_buf(),
            filename: "clip.mp4".into(),
            format_id: "best".into(),
            ydl_format_spec: "-exec-test".into(),
            container: "auto".into(),
            codec: "auto".into(),
            is_live: false,
            live_from_start: false,
            cookies_browser: "none".into(),
            cookies_file: String::new(),
            route: RouteSpec::direct(),
            chunks_per_download: 1,
            speed_limit_kbps: 0,
            known_total_bytes: 0,
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            ytdlp_bin_override: Some(mock_bin),
        })
        .await
        .unwrap();
        assert_eq!(res, out_file);
        let argv = fs::read_to_string(&args_log).unwrap();
        assert!(
            argv.contains("<--format="),
            "yt-dlp must receive --format=<spec> single arg, got:\n{argv}"
        );
        assert!(
            !argv.contains("<-f>\n"),
            "yt-dlp must never receive separate -f flag, got:\n{argv}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ytdlp_fails_closed_when_output_path_is_symlink_or_outside_save_dir() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let save_dir = dir.path().join("downloads");
        fs::create_dir_all(&save_dir).unwrap();
        let outside = dir.path().join("outside_secret.txt");
        fs::write(&outside, b"top-secret").unwrap();
        let sym_clip = save_dir.join("clip.mp4");
        std::os::unix::fs::symlink(&outside, &sym_clip).unwrap();

        let mock_bin = dir.path().join("mock-yt-dlp-sym");
        let script = format!(
            "#!/bin/sh\necho 'AETHER_FILE:{}'\nexit 0\n",
            sym_clip.display()
        );
        fs::write(&mock_bin, script).unwrap();
        fs::set_permissions(&mock_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let err = download_ytdlp(YtdlpOptions {
            url: "https://example.com/watch?v=sym".into(),
            save_dir: save_dir.clone(),
            filename: "clip.mp4".into(),
            format_id: "best".into(),
            ydl_format_spec: String::new(),
            container: "auto".into(),
            codec: "auto".into(),
            is_live: false,
            live_from_start: false,
            cookies_browser: "none".into(),
            cookies_file: String::new(),
            route: RouteSpec::direct(),
            chunks_per_download: 1,
            speed_limit_kbps: 0,
            known_total_bytes: 0,
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            ytdlp_bin_override: Some(mock_bin),
        })
        .await
        .expect_err("symlinked AETHER_FILE output must fail closed");
        assert!(
            err.to_string().contains("unsafe or out-of-directory"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn build_ytdlp_format_arg_maps_short_and_fourcc_codecs() {
        let mk_opts = |codec: &str| YtdlpOptions {
            url: "https://example.com/watch?v=1".into(),
            save_dir: PathBuf::from("/tmp"),
            filename: "v.mp4".into(),
            format_id: "1080p".into(),
            ydl_format_spec: String::new(),
            container: "auto".into(),
            codec: codec.into(),
            is_live: false,
            live_from_start: false,
            cookies_browser: "none".into(),
            cookies_file: String::new(),
            route: RouteSpec::direct(),
            chunks_per_download: 1,
            speed_limit_kbps: 0,
            known_total_bytes: 0,
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            ytdlp_bin_override: None,
        };

        assert!(
            build_ytdlp_format_arg(&mk_opts("av01"), true)
                .unwrap()
                .contains("[vcodec^=av01]")
        );
        assert!(
            build_ytdlp_format_arg(&mk_opts("avc1"), true)
                .unwrap()
                .contains("[vcodec^=avc1]")
        );
        assert!(
            build_ytdlp_format_arg(&mk_opts("vp9"), true)
                .unwrap()
                .contains("[vcodec~=^vp0?9]")
        );
        assert!(
            build_ytdlp_format_arg(&mk_opts("vp09"), true)
                .unwrap()
                .contains("[vcodec~=^vp0?9]")
        );
        assert!(
            build_ytdlp_format_arg(&mk_opts("hevc"), true)
                .unwrap()
                .contains("[vcodec~=^(?:hev1|hvc1|hevc|h265)]")
        );
        assert!(
            build_ytdlp_format_arg(&mk_opts("hvc1"), true)
                .unwrap()
                .contains("[vcodec~=^(?:hev1|hvc1|hevc|h265)]")
        );
    }
}
