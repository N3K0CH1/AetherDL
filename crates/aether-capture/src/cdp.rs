// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Async Chrome DevTools Protocol (CDP) client over `tokio-tungstenite` with strict loopback
//! WS URL validation, 32 MiB frame caps, `TCP_NODELAY`, session multiplexing, and a cached
//! isolated-world evaluator that never silently falls back to Main World.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use futures::{SinkExt, StreamExt};
use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, broadcast, mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tracing::{debug, trace, warn};
use url::Url;

use crate::CaptureError;
use crate::cookies::StoredCookie;
use crate::policy::build_cdp_fetch_enable_params;

pub const CDP_MAX_MESSAGE_BYTES: usize = 32 * 1024 * 1024;
pub const DEFAULT_ISOLATED_WORLD_NAME: &str = "aether_capture_probe";
const CDP_EVENT_BROADCAST_CAPACITY: usize = 2048;

/// Fast method-prefix filter preventing noisy `Network.*` events from flooding the broadcast ring
/// and triggering `RecvError::Lagged` drops of critical `Fetch.*`/`Target.*`/`Browser.*` events.
fn should_broadcast_cdp_event(method: &str) -> bool {
    method.starts_with("Fetch.")
        || method.starts_with("Browser.")
        || method.starts_with("Target.")
        || method.starts_with("Page.")
        || method.starts_with("Runtime.")
        || method.starts_with("Security.")
}

/// Incoming asynchronous CDP event broadcast to listeners.
#[derive(Debug, Clone)]
pub struct CdpEvent {
    pub method: String,
    pub params: Value,
    pub session_id: Option<String>,
}

/// Parsed response from Chromium's loopback `/json/version` discovery endpoint.
#[derive(Debug, Clone, Deserialize)]
pub struct CdpVersionInfo {
    #[serde(rename = "webSocketDebuggerUrl", default)]
    pub web_socket_debugger_url: String,
    #[serde(rename = "User-Agent", default)]
    pub user_agent: String,
    #[serde(rename = "Browser", default)]
    pub browser: String,
}

/// Strictly validate a CDP debugger WebSocket URL:
/// - Must use `ws://` ONLY (no `wss://`, `http://`, etc.)
/// - Must target loopback host ONLY (`127.0.0.1`, `[::1]`, or `localhost`)
/// - Must have an explicit non-zero port matching `expected_port` when provided
/// - Rejects control chars, whitespace, userinfo (`@`), and fragments (`#`)
pub fn validate_cdp_ws_url(ws_url: &str, expected_port: Option<u16>) -> Result<Url, CaptureError> {
    validate_cdp_ws_url_with_path(ws_url, expected_port, "")
}

/// Same as `validate_cdp_ws_url`, also pinning the WebSocket path when `expected_path` is non-empty.
pub fn validate_cdp_ws_url_with_path(
    ws_url: &str,
    expected_port: Option<u16>,
    expected_path: &str,
) -> Result<Url, CaptureError> {
    if ws_url.is_empty()
        || ws_url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || (c as u32) < 0x20 || (c as u32) == 0x7F)
    {
        return Err(CaptureError::InvalidUrl(
            "invalid CDP WebSocket URL: empty or contains whitespace/control characters".into(),
        ));
    }
    if ws_url.contains('#') {
        return Err(CaptureError::InvalidUrl(
            "refusing CDP WebSocket URL containing fragment".into(),
        ));
    }
    let parsed = Url::parse(ws_url)
        .map_err(|e| CaptureError::InvalidUrl(format!("malformed CDP WebSocket URL: {e}")))?;

    if !parsed.scheme().eq_ignore_ascii_case("ws") {
        return Err(CaptureError::InvalidUrl(format!(
            "refusing non-ws CDP scheme: {}",
            parsed.scheme()
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CaptureError::InvalidUrl(
            "refusing CDP WebSocket URL with userinfo".into(),
        ));
    }
    // Double-check raw authority before path for stray `@`
    if let Some(after_scheme) = ws_url.split_once("://").map(|(_, r)| r) {
        let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
        if authority.contains('@') {
            return Err(CaptureError::InvalidUrl(
                "refusing CDP WebSocket URL with '@' in authority".into(),
            ));
        }
    }
    if parsed.fragment().is_some() {
        return Err(CaptureError::InvalidUrl(
            "refusing CDP WebSocket URL with fragment".into(),
        ));
    }

    let raw_host = parsed
        .host_str()
        .unwrap_or("")
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if !matches!(raw_host.as_str(), "127.0.0.1" | "::1" | "localhost") {
        return Err(CaptureError::InvalidUrl(format!(
            "refusing non-loopback CDP WebSocket host: {raw_host}"
        )));
    }

    let Some(port) = parsed.port() else {
        return Err(CaptureError::InvalidUrl(
            "missing explicit CDP WebSocket port".into(),
        ));
    };
    if port == 0 {
        return Err(CaptureError::InvalidUrl(
            "refusing port 0 in CDP WebSocket URL".into(),
        ));
    }
    if let Some(exp) = expected_port
        && port != exp
    {
        return Err(CaptureError::InvalidUrl(format!(
            "CDP WebSocket port mismatch: {port} != {exp}"
        )));
    }
    if !expected_path.is_empty() && parsed.path() != expected_path {
        return Err(CaptureError::InvalidUrl(format!(
            "CDP WebSocket path mismatch: '{}' != '{}'",
            parsed.path(),
            expected_path
        )));
    }
    Ok(parsed)
}

/// Read Chromium's `DevToolsActivePort` inside a private profile directory (refusing symlinks).
pub fn read_devtools_active_port(profile_dir: &Path) -> Option<(u16, String)> {
    let p = profile_dir.join("DevToolsActivePort");
    let meta = fs::symlink_metadata(&p).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let raw_bytes = {
        #[cfg(unix)]
        {
            use std::io::Read;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&p)
                .ok()?;
            let mut buf = Vec::new();
            f.by_ref().take(4096).read_to_end(&mut buf).ok()?;
            buf
        }
        #[cfg(not(unix))]
        {
            use std::io::Read;
            let mut f = fs::File::open(&p).ok()?;
            let mut buf = Vec::new();
            f.by_ref().take(4096).read_to_end(&mut buf).ok()?;
            buf
        }
    };
    let text = String::from_utf8_lossy(&raw_bytes);
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let port = lines.first()?.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    let ws_path = lines
        .get(1)
        .copied()
        .filter(|s| {
            s.starts_with('/')
                && !s
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || c == '#')
        })
        .unwrap_or("")
        .to_string();
    Some((port, ws_path))
}

/// Wait briefly for `DevToolsActivePort`, verifying port match and returning the pinned WS path.
pub async fn wait_devtools_active_port(
    profile_dir: &Path,
    cdp_port: u16,
    require_present: bool,
    timeout: Duration,
) -> Result<String, CaptureError> {
    let deadline = Instant::now() + timeout;
    let mut found = false;
    let mut last_path = String::new();
    loop {
        if let Some((dt_port, dt_path)) = read_devtools_active_port(profile_dir) {
            if dt_port != cdp_port {
                return Err(CaptureError::CdpProtocol(format!(
                    "CDP port collision detected ({dt_port} != {cdp_port})"
                )));
            }
            found = true;
            last_path = dt_path;
            if !last_path.is_empty() || !require_present {
                return Ok(last_path);
            }
        }
        if !require_present || Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if require_present && (!found || last_path.is_empty()) {
        return Err(CaptureError::CdpProtocol(
            "Chromium DevToolsActivePort missing or incomplete after startup; refusing unverified CDP endpoint"
                .into(),
        ));
    }
    Ok(last_path)
}

/// Maximum HTTP response size accepted from Chromium's local `/json/version` endpoint (256 KiB).
const MAX_CDP_JSON_VERSION_BYTES: usize = 256 * 1024;

/// Decode an HTTP/1.1 `Transfer-Encoding: chunked` body slice, returning `Ok(Some(decoded))`
/// once the terminating `0\r\n...\r\n` chunk is complete, `Ok(None)` if more bytes are needed,
/// or `Err(...)` if the chunk framing is malformed or exceeds `MAX_CDP_JSON_VERSION_BYTES`.
fn try_decode_chunked_body(raw: &[u8]) -> Result<Option<Vec<u8>>, CaptureError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_crlf]).map_err(|_| {
            CaptureError::CdpProtocol("invalid UTF-8 in chunked /json/version length".into())
        })?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|_| {
            CaptureError::CdpProtocol(format!(
                "invalid chunk size in /json/version response: {hex_part:?}"
            ))
        })?;
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            // Wait for empty trailer terminator (`\r\n`) or non-empty trailers ending in `\r\n\r\n`.
            if raw[pos..].starts_with(b"\r\n") || raw[pos..].windows(4).any(|w| w == b"\r\n\r\n") {
                return Ok(Some(out));
            }
            return Ok(None);
        }
        if out.len().saturating_add(chunk_len) > MAX_CDP_JSON_VERSION_BYTES {
            return Err(CaptureError::CdpProtocol(
                "/json/version chunked body exceeds 256 KiB cap".into(),
            ));
        }
        if raw.len() < pos.saturating_add(chunk_len).saturating_add(2) {
            return Ok(None);
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if &raw[pos..pos + 2] != b"\r\n" {
            return Err(CaptureError::CdpProtocol(
                "malformed chunk terminator in /json/version response".into(),
            ));
        }
        pos += 2;
    }
}

/// Fetch `http://127.0.0.1:<port>/json/version` directly over loopback TCP (immune to HTTP_PROXY).
///
/// Uses `HTTP/1.1` (Chrome 159+ rejects `HTTP/1.0` with an immediate 0-byte close) and reads
/// strictly according to `Content-Length` or `Transfer-Encoding: chunked` without waiting for
/// TCP EOF (Chrome's `net::HttpServer` ignores `Connection: close` and keeps the socket open).
pub async fn fetch_cdp_json_version(
    port: u16,
    timeout: Duration,
) -> Result<CdpVersionInfo, CaptureError> {
    tokio::time::timeout(timeout, async move {
        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .map_err(CaptureError::Io)?;
        let _ = stream.set_nodelay(true);
        let req = format!(
            "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
        );
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(CaptureError::Io)?;

        let mut buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 4096];

        // 1. Read incrementally until `\r\n\r\n` terminates the HTTP response headers.
        let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            if buf.len() >= MAX_CDP_JSON_VERSION_BYTES {
                return Err(CaptureError::CdpProtocol(
                    "/json/version headers exceed 256 KiB cap".into(),
                ));
            }
            let max_read = (MAX_CDP_JSON_VERSION_BYTES - buf.len()).min(tmp.len());
            let n = stream
                .read(&mut tmp[..max_read])
                .await
                .map_err(CaptureError::Io)?;
            if n == 0 {
                return Err(CaptureError::CdpProtocol(
                    "incomplete HTTP response from /json/version".into(),
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let head = String::from_utf8_lossy(&buf[..header_end]);
        let mut lines = head.lines();
        let status_line = lines.next().unwrap_or("");
        if !status_line.contains(" 200 ") {
            return Err(CaptureError::CdpProtocol(format!(
                "unexpected /json/version status: {status_line}"
            )));
        }

        let mut content_length: Option<usize> = None;
        let mut is_chunked = false;
        for line in lines {
            if let Some((name, val)) = line.split_once(':') {
                let name = name.trim();
                let val = val.trim();
                if name.eq_ignore_ascii_case("content-length") {
                    if let Ok(len) = val.parse::<usize>() {
                        content_length = Some(len);
                    }
                } else if name.eq_ignore_ascii_case("transfer-encoding")
                    && val.to_ascii_lowercase().contains("chunked")
                {
                    is_chunked = true;
                }
            }
        }

        let body_start = header_end + 4;
        let body_owned: Vec<u8> = if is_chunked {
            loop {
                if let Some(decoded) = try_decode_chunked_body(&buf[body_start..])? {
                    break decoded;
                }
                if buf.len() >= MAX_CDP_JSON_VERSION_BYTES {
                    return Err(CaptureError::CdpProtocol(
                        "/json/version chunked response exceeds 256 KiB cap".into(),
                    ));
                }
                let max_read = (MAX_CDP_JSON_VERSION_BYTES - buf.len()).min(tmp.len());
                let n = stream
                    .read(&mut tmp[..max_read])
                    .await
                    .map_err(CaptureError::Io)?;
                if n == 0 {
                    return Err(CaptureError::CdpProtocol(
                        "truncated chunked HTTP response from /json/version".into(),
                    ));
                }
                buf.extend_from_slice(&tmp[..n]);
            }
        } else if let Some(cl) = content_length {
            if cl > MAX_CDP_JSON_VERSION_BYTES {
                return Err(CaptureError::CdpProtocol(
                    "/json/version Content-Length exceeds 256 KiB cap".into(),
                ));
            }
            let target_len = body_start.saturating_add(cl);
            while buf.len() < target_len {
                let remaining = target_len - buf.len();
                let to_read = remaining.min(tmp.len());
                let n = stream
                    .read(&mut tmp[..to_read])
                    .await
                    .map_err(CaptureError::Io)?;
                if n == 0 {
                    return Err(CaptureError::CdpProtocol(
                        "truncated /json/version body before Content-Length".into(),
                    ));
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            buf[body_start..target_len].to_vec()
        } else {
            // Fallback when neither Content-Length nor chunked encoding is sent: read until EOF.
            while buf.len() < MAX_CDP_JSON_VERSION_BYTES {
                let max_read = (MAX_CDP_JSON_VERSION_BYTES - buf.len()).min(tmp.len());
                let n = stream
                    .read(&mut tmp[..max_read])
                    .await
                    .map_err(CaptureError::Io)?;
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            buf[body_start..].to_vec()
        };

        let parsed: CdpVersionInfo = serde_json::from_slice(&body_owned).map_err(|e| {
            CaptureError::CdpProtocol(format!("invalid /json/version JSON: {e}"))
        })?;
        Ok(parsed)
    })
    .await
    .map_err(|_| CaptureError::CdpTimeout("GET /json/version".into()))?
}

type PendingMap = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value, CaptureError>>>>>;
/// Cache mapping `(session_id, frame_key, world_name)` -> `executionContextId`.
type IsolatedWorldCache = Arc<Mutex<HashMap<(String, String, String), i64>>>;

/// Async Chrome DevTools Protocol client built over `tokio-tungstenite`.
#[derive(Clone)]
pub struct CdpClient {
    tx: mpsc::UnboundedSender<Message>,
    pending: PendingMap,
    events_tx: broadcast::Sender<CdpEvent>,
    isolated_worlds: IsolatedWorldCache,
    next_id: Arc<AtomicU64>,
    closed: Arc<AtomicBool>,
    disconnected: Arc<Notify>,
}

impl CdpClient {
    /// Validate `ws_url` and connect with `TCP_NODELAY` and a 32 MiB message/frame cap.
    pub async fn connect(
        ws_url: &str,
        expected_port: Option<u16>,
        timeout: Duration,
    ) -> Result<Self, CaptureError> {
        Self::connect_with_path(ws_url, expected_port, "", timeout).await
    }

    /// Validate `ws_url` (including optional `expected_path`) and establish the CDP WebSocket.
    pub async fn connect_with_path(
        ws_url: &str,
        expected_port: Option<u16>,
        expected_path: &str,
        timeout: Duration,
    ) -> Result<Self, CaptureError> {
        let parsed = validate_cdp_ws_url_with_path(ws_url, expected_port, expected_path)?;
        let raw_host = parsed
            .host_str()
            .unwrap_or("127.0.0.1")
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        let port = parsed
            .port()
            .ok_or_else(|| CaptureError::InvalidUrl("missing CDP port".into()))?;
        // Connect strictly to the numeric loopback address to prevent DNS rebinding on `localhost`.
        let connect_addr = if raw_host == "::1" {
            format!("[::1]:{port}")
        } else {
            format!("127.0.0.1:{port}")
        };

        let ws_stream = tokio::time::timeout(timeout, async move {
            let tcp = TcpStream::connect(&connect_addr)
                .await
                .map_err(CaptureError::Io)?;
            let _ = tcp.set_nodelay(true);

            let req = ws_url
                .into_client_request()
                .map_err(|e| CaptureError::CdpProtocol(format!("bad WS request: {e}")))?;

            let mut cfg = WebSocketConfig::default();
            cfg.max_message_size = Some(CDP_MAX_MESSAGE_BYTES);
            cfg.max_frame_size = Some(CDP_MAX_MESSAGE_BYTES);

            let (stream, _resp) = tokio_tungstenite::client_async_with_config(req, tcp, Some(cfg))
                .await
                .map_err(|e| CaptureError::CdpProtocol(format!("WS handshake failed: {e}")))?;
            Ok::<_, CaptureError>(stream)
        })
        .await
        .map_err(|_| CaptureError::CdpTimeout("CDP WebSocket connect".into()))??;

        let (mut ws_sink, mut ws_read) = ws_stream.split();
        let (tx, mut rx) = mpsc::unbounded_channel::<Message>();
        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let (events_tx, _) = broadcast::channel(CDP_EVENT_BROADCAST_CAPACITY);
        let isolated_worlds: IsolatedWorldCache = Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let disconnected = Arc::new(Notify::new());

        // Writer task: wakes promptly on disconnect/close so background tasks never leak.
        let closed_w = closed.clone();
        let disc_w = disconnected.clone();
        let pending_w = pending.clone();
        let iso_w = isolated_worlds.clone();
        tokio::spawn(async move {
            loop {
                let notified = disc_w.notified();
                tokio::pin!(notified);
                let _ = notified.as_mut().enable();
                if closed_w.load(Ordering::SeqCst) {
                    while let Ok(msg) = rx.try_recv() {
                        if matches!(msg, Message::Close(_)) {
                            let _ =
                                tokio::time::timeout(Duration::from_millis(250), ws_sink.send(msg))
                                    .await;
                            break;
                        }
                    }
                    break;
                }
                tokio::select! {
                    biased;
                    _ = notified => {
                        while let Ok(msg) = rx.try_recv() {
                            if matches!(msg, Message::Close(_)) {
                                let _ = tokio::time::timeout(
                                    Duration::from_millis(250),
                                    ws_sink.send(msg),
                                )
                                .await;
                                break;
                            }
                        }
                        break;
                    }
                    maybe_msg = rx.recv() => {
                        let Some(msg) = maybe_msg else { break };
                        let is_close = matches!(msg, Message::Close(_));
                        if ws_sink.send(msg).await.is_err() {
                            break;
                        }
                        if is_close {
                            break;
                        }
                    }
                }
            }
            let _ = tokio::time::timeout(Duration::from_millis(250), ws_sink.close()).await;
            let drained: Vec<_> = {
                let mut guard = pending_w.lock();
                closed_w.store(true, Ordering::SeqCst);
                guard.drain().collect()
            };
            iso_w.lock().clear();
            for (_, waiter) in drained {
                let _ = waiter.send(Err(CaptureError::CdpProtocol(
                    "CDP socket disconnected".into(),
                )));
            }
            disc_w.notify_waiters();
        });

        // Reader task
        let pending_r = pending.clone();
        let events_r = events_tx.clone();
        let iso_r = isolated_worlds.clone();
        let closed_r = closed.clone();
        let disc_r = disconnected.clone();
        let tx_pong = tx.clone();

        tokio::spawn(async move {
            loop {
                let notified = disc_r.notified();
                tokio::pin!(notified);
                let _ = notified.as_mut().enable();
                if closed_r.load(Ordering::SeqCst) {
                    break;
                }
                let item = tokio::select! {
                    biased;
                    _ = notified => break,
                    maybe_item = ws_read.next() => {
                        let Some(it) = maybe_item else { break };
                        it
                    }
                };
                match item {
                    Ok(Message::Text(txt)) => {
                        let Ok(val) = serde_json::from_str::<Value>(txt.as_str()) else {
                            continue;
                        };
                        let Some(obj) = val.as_object() else {
                            continue;
                        };
                        if let Some(id_val) = obj.get("id") {
                            if let Some(id) = id_val.as_u64() {
                                let waiter = pending_r.lock().remove(&id);
                                if let Some(tx_res) = waiter {
                                    if let Some(err_v) = obj.get("error") {
                                        let _ = tx_res.send(Err(CaptureError::CdpProtocol(
                                            err_v.to_string(),
                                        )));
                                    } else {
                                        let res =
                                            obj.get("result").cloned().unwrap_or_else(|| json!({}));
                                        let _ = tx_res.send(Ok(res));
                                    }
                                }
                            }
                        } else if let Some(method) = obj.get("method").and_then(|v| v.as_str()) {
                            if !should_broadcast_cdp_event(method) {
                                continue;
                            }
                            let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));
                            let session_id = obj
                                .get("sessionId")
                                .and_then(|v| v.as_str())
                                .map(str::to_string);
                            invalidate_isolated_worlds_on_event(
                                &iso_r,
                                method,
                                &params,
                                session_id.as_deref(),
                            );
                            trace!(method, ?session_id, "CDP event");
                            let _ = events_r.send(CdpEvent {
                                method: method.to_string(),
                                params,
                                session_id,
                            });
                        }
                    }
                    Ok(Message::Ping(payload)) => {
                        let _ = tx_pong.send(Message::Pong(payload));
                    }
                    Ok(Message::Close(_)) => break,
                    Ok(_) => {}
                    Err(err) => {
                        debug!(%err, "CDP WebSocket reader error");
                        break;
                    }
                }
            }

            let drained: Vec<_> = {
                let mut guard = pending_r.lock();
                closed_r.store(true, Ordering::SeqCst);
                guard.drain().collect()
            };
            iso_r.lock().clear();
            for (_, waiter) in drained {
                let _ = waiter.send(Err(CaptureError::CdpProtocol(
                    "CDP socket disconnected".into(),
                )));
            }
            disc_r.notify_waiters();
        });

        Ok(Self {
            tx,
            pending,
            events_tx,
            isolated_worlds,
            next_id: Arc::new(AtomicU64::new(1)),
            closed,
            disconnected,
        })
    }

    pub fn subscribe(&self) -> broadcast::Receiver<CdpEvent> {
        self.events_tx.subscribe()
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Return true if `self` and `other` share the same underlying CDP WebSocket connection.
    pub fn same_connection(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.closed, &other.closed)
    }

    pub async fn wait_disconnected(&self) {
        let notified = self.disconnected.notified();
        tokio::pin!(notified);
        let _ = notified.as_mut().enable();
        if self.is_closed() {
            return;
        }
        notified.await;
    }

    pub async fn close(&self) {
        let drained: Vec<_> = {
            let mut guard = self.pending.lock();
            self.closed.store(true, Ordering::SeqCst);
            guard.drain().collect()
        };
        let _ = self.tx.send(Message::Close(None));
        self.isolated_worlds.lock().clear();
        for (_, waiter) in drained {
            let _ = waiter.send(Err(CaptureError::CdpProtocol("CDP socket closed".into())));
        }
        self.disconnected.notify_waiters();
    }

    /// Send a CDP command without waiting for a response.
    pub fn send_fire_and_forget(
        &self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
    ) -> Result<u64, CaptureError> {
        if self.is_closed() {
            return Err(CaptureError::CdpProtocol("CDP socket closed".into()));
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut msg = json!({
            "id": id,
            "method": method,
            "params": params,
        });
        if let Some(sid) = session_id
            && !sid.is_empty()
        {
            msg["sessionId"] = Value::String(sid.to_string());
        }
        let text = serde_json::to_string(&msg)
            .map_err(|e| CaptureError::CdpProtocol(format!("serialize CDP msg failed: {e}")))?;
        self.tx
            .send(Message::Text(text.into()))
            .map_err(|_| CaptureError::CdpProtocol("CDP writer channel closed".into()))?;
        Ok(id)
    }

    /// Execute a CDP command and await its correlated response with a timeout.
    pub async fn call(
        &self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
        timeout: Duration,
    ) -> Result<Value, CaptureError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut msg = json!({
            "id": id,
            "method": method,
            "params": params,
        });
        if let Some(sid) = session_id
            && !sid.is_empty()
        {
            msg["sessionId"] = Value::String(sid.to_string());
        }
        let text = serde_json::to_string(&msg)
            .map_err(|e| CaptureError::CdpProtocol(format!("serialize CDP msg failed: {e}")))?;

        let (resp_tx, resp_rx) = oneshot::channel();
        {
            let mut guard = self.pending.lock();
            if self.closed.load(Ordering::SeqCst) {
                return Err(CaptureError::CdpProtocol("CDP socket closed".into()));
            }
            guard.insert(id, resp_tx);
        }

        if self.tx.send(Message::Text(text.into())).is_err() {
            self.pending.lock().remove(&id);
            return Err(CaptureError::CdpProtocol(
                "CDP writer channel closed".into(),
            ));
        }
        if self.closed.load(Ordering::SeqCst) && self.pending.lock().remove(&id).is_some() {
            return Err(CaptureError::CdpProtocol("CDP socket closed".into()));
        }

        match tokio::time::timeout(timeout, resp_rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(CaptureError::CdpProtocol(
                "CDP response channel dropped".into(),
            )),
            Err(_) => {
                self.pending.lock().remove(&id);
                Err(CaptureError::CdpTimeout(method.to_string()))
            }
        }
    }

    // -----------------------------------------------------------------------
    // Isolated World Manager (NEVER silently downgrades to Main World!)
    // -----------------------------------------------------------------------

    /// Evict cached isolated-world `executionContextId`(s) for a session (or all sessions).
    pub fn clear_isolated_world_cache(&self, session_id: Option<&str>) {
        let mut cache = self.isolated_worlds.lock();
        match session_id {
            None => cache.clear(),
            Some(sid) => cache.retain(|(s, _, _), _| s != sid),
        }
    }

    /// Return a cached or freshly created isolated world `executionContextId` for `(session_id, frame_id)`.
    /// Calls `Page.createIsolatedWorld(worldName, grantUniveralAccess=false)` and NEVER falls back
    /// to Main World on failure!
    pub async fn get_or_create_isolated_world(
        &self,
        session_id: &str,
        frame_id: Option<&str>,
        world_name: &str,
        timeout: Duration,
    ) -> Result<i64, CaptureError> {
        let wname = if world_name.trim().is_empty() {
            DEFAULT_ISOLATED_WORLD_NAME
        } else {
            world_name.trim()
        };
        let frame_key = frame_id.unwrap_or("").to_string();
        let cache_key = (session_id.to_string(), frame_key.clone(), wname.to_string());
        if let Some(&ctx_id) = self.isolated_worlds.lock().get(&cache_key) {
            return Ok(ctx_id);
        }

        let resolved_frame = if let Some(fid) = frame_id.filter(|s| !s.is_empty()) {
            fid.to_string()
        } else {
            let ft = self
                .page_get_frame_tree_with_timeout(
                    session_id,
                    timeout.min(Duration::from_millis(1500)),
                )
                .await
                .map_err(|e| {
                    CaptureError::IsolatedWorldUnavailable(format!("Page.getFrameTree failed: {e}"))
                })?;
            ft.pointer("/frameTree/frame/id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .ok_or_else(|| {
                    CaptureError::IsolatedWorldUnavailable(
                        "Page.getFrameTree did not return a main frameId".into(),
                    )
                })?
        };

        let iw = self
            .call(
                "Page.createIsolatedWorld",
                json!({
                    "frameId": resolved_frame,
                    "worldName": wname,
                    "grantUniveralAccess": false,
                }),
                Some(session_id),
                timeout.min(Duration::from_millis(1500)),
            )
            .await
            .map_err(|e| {
                CaptureError::IsolatedWorldUnavailable(format!(
                    "Page.createIsolatedWorld failed: {e}"
                ))
            })?;

        let ctx_id = iw
            .get("executionContextId")
            .and_then(|v| v.as_i64())
            .filter(|&id| id > 0)
            .ok_or_else(|| {
                CaptureError::IsolatedWorldUnavailable(
                    "Page.createIsolatedWorld did not return a valid positive executionContextId"
                        .into(),
                )
            })?;

        self.isolated_worlds.lock().insert(cache_key, ctx_id);
        Ok(ctx_id)
    }

    /// Evaluate JavaScript strictly inside a cached CDP isolated world (refreshing once on stale
    /// context errors after navigation — even when the world was just created before an immediate
    /// navigation invalidated it; NEVER downgrading to Main World!).
    pub async fn eval_isolated(
        &self,
        session_id: &str,
        expression: &str,
        world_name: &str,
        return_by_value: bool,
        timeout: Duration,
    ) -> Result<Value, CaptureError> {
        let wname = if world_name.trim().is_empty() {
            DEFAULT_ISOLATED_WORLD_NAME
        } else {
            world_name.trim()
        };
        let cache_key = (session_id.to_string(), String::new(), wname.to_string());
        let ctx_id = self
            .get_or_create_isolated_world(session_id, None, wname, timeout)
            .await?;

        match self
            .runtime_evaluate(
                expression,
                Some(ctx_id),
                return_by_value,
                session_id,
                timeout,
            )
            .await
        {
            Ok(v) => Ok(v),
            Err(err) => {
                let low = err.to_string().to_ascii_lowercase();
                if low.contains("socket closed") || low.contains("disconnected") {
                    self.clear_isolated_world_cache(None);
                    return Err(err);
                }
                if !is_stale_context_error(&low) {
                    return Err(err);
                }
                // Evict stale entry and recreate isolated world once
                {
                    let mut cache = self.isolated_worlds.lock();
                    if cache.get(&cache_key) == Some(&ctx_id) {
                        cache.remove(&cache_key);
                    }
                }
                let fresh_ctx = self
                    .get_or_create_isolated_world(session_id, None, wname, timeout)
                    .await?;
                self.runtime_evaluate(
                    expression,
                    Some(fresh_ctx),
                    return_by_value,
                    session_id,
                    timeout,
                )
                .await
            }
        }
    }

    // -----------------------------------------------------------------------
    // Typed CDP Helpers
    // -----------------------------------------------------------------------

    pub async fn browser_set_download_behavior(
        &self,
        download_path: &Path,
    ) -> Result<Value, CaptureError> {
        self.call(
            "Browser.setDownloadBehavior",
            json!({
                "behavior": "allowAndName",
                "downloadPath": download_path.to_string_lossy(),
                "eventsEnabled": true,
            }),
            None,
            Duration::from_secs(4),
        )
        .await
    }

    pub async fn browser_cancel_download(&self, guid: &str) -> Result<Value, CaptureError> {
        self.call(
            "Browser.cancelDownload",
            json!({ "guid": guid }),
            None,
            Duration::from_secs(2),
        )
        .await
    }

    pub async fn browser_get_window_for_target(
        &self,
        target_id: &str,
    ) -> Result<Value, CaptureError> {
        self.call(
            "Browser.getWindowForTarget",
            json!({ "targetId": target_id }),
            None,
            Duration::from_millis(1500),
        )
        .await
    }

    pub async fn browser_set_window_bounds(
        &self,
        window_id: i64,
        bounds: Value,
    ) -> Result<Value, CaptureError> {
        self.call(
            "Browser.setWindowBounds",
            json!({ "windowId": window_id, "bounds": bounds }),
            None,
            Duration::from_millis(1500),
        )
        .await
    }

    pub async fn browser_close(&self) -> Result<Value, CaptureError> {
        self.call(
            "Browser.close",
            json!({}),
            None,
            Duration::from_millis(1500),
        )
        .await
    }

    pub async fn target_get_targets(&self) -> Result<Vec<Value>, CaptureError> {
        let res = self
            .call("Target.getTargets", json!({}), None, Duration::from_secs(3))
            .await?;
        Ok(res
            .get("targetInfos")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default())
    }

    pub async fn target_set_discover_targets(&self, discover: bool) -> Result<Value, CaptureError> {
        self.call(
            "Target.setDiscoverTargets",
            json!({ "discover": discover }),
            None,
            Duration::from_secs(4),
        )
        .await
    }

    pub async fn target_attach_to_target(&self, target_id: &str) -> Result<String, CaptureError> {
        let res = self
            .call(
                "Target.attachToTarget",
                json!({ "targetId": target_id, "flatten": true }),
                None,
                Duration::from_secs(3),
            )
            .await?;
        res.get("sessionId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or_else(|| {
                CaptureError::CdpProtocol("Target.attachToTarget returned empty sessionId".into())
            })
    }

    pub async fn target_create_target(&self, url: &str) -> Result<String, CaptureError> {
        let res = self
            .call(
                "Target.createTarget",
                json!({ "url": url }),
                None,
                Duration::from_secs(4),
            )
            .await?;
        res.get("targetId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or_else(|| {
                CaptureError::CdpProtocol("Target.createTarget returned empty targetId".into())
            })
    }

    pub fn target_close_target(&self, target_id: &str) -> Result<u64, CaptureError> {
        self.send_fire_and_forget("Target.closeTarget", json!({ "targetId": target_id }), None)
    }

    pub fn target_activate_target(&self, target_id: &str) -> Result<u64, CaptureError> {
        self.send_fire_and_forget(
            "Target.activateTarget",
            json!({ "targetId": target_id }),
            None,
        )
    }

    pub async fn fetch_enable(
        &self,
        handle_auth: bool,
        session_id: Option<&str>,
    ) -> Result<Value, CaptureError> {
        self.call(
            "Fetch.enable",
            build_cdp_fetch_enable_params(handle_auth),
            session_id,
            Duration::from_secs(4),
        )
        .await
    }

    pub fn fetch_continue_request(
        &self,
        request_id: &str,
        session_id: Option<&str>,
    ) -> Result<u64, CaptureError> {
        self.send_fire_and_forget(
            "Fetch.continueRequest",
            json!({ "requestId": request_id }),
            session_id,
        )
    }

    pub fn fetch_continue_response(
        &self,
        request_id: &str,
        session_id: Option<&str>,
    ) -> Result<u64, CaptureError> {
        self.send_fire_and_forget(
            "Fetch.continueResponse",
            json!({ "requestId": request_id }),
            session_id,
        )
    }

    pub async fn fetch_fail_request(
        &self,
        request_id: &str,
        error_reason: &str,
        session_id: Option<&str>,
    ) -> Result<Value, CaptureError> {
        self.call(
            "Fetch.failRequest",
            json!({ "requestId": request_id, "errorReason": error_reason }),
            session_id,
            Duration::from_secs(2),
        )
        .await
    }

    pub fn fetch_continue_with_auth(
        &self,
        request_id: &str,
        auth_challenge_response: Value,
        session_id: Option<&str>,
    ) -> Result<u64, CaptureError> {
        self.send_fire_and_forget(
            "Fetch.continueWithAuth",
            json!({
                "requestId": request_id,
                "authChallengeResponse": auth_challenge_response,
            }),
            session_id,
        )
    }

    pub async fn network_enable(&self, session_id: &str) -> Result<Value, CaptureError> {
        match self
            .call(
                "Network.enable",
                json!({ "maxTotalBufferSize": 0, "maxResourceBufferSize": 0 }),
                Some(session_id),
                Duration::from_millis(2500),
            )
            .await
        {
            Ok(v) => Ok(v),
            Err(_) => {
                self.call(
                    "Network.enable",
                    json!({}),
                    Some(session_id),
                    Duration::from_millis(2500),
                )
                .await
            }
        }
    }

    pub async fn network_set_blocked_urls(
        &self,
        urls: &[&str],
        session_id: &str,
    ) -> Result<Value, CaptureError> {
        self.call(
            "Network.setBlockedURLs",
            json!({ "urls": urls }),
            Some(session_id),
            Duration::from_millis(2500),
        )
        .await
    }

    pub async fn page_enable(&self, session_id: &str) -> Result<Value, CaptureError> {
        self.call(
            "Page.enable",
            json!({}),
            Some(session_id),
            Duration::from_millis(2500),
        )
        .await
    }

    pub async fn page_navigate(&self, url: &str, session_id: &str) -> Result<Value, CaptureError> {
        self.call(
            "Page.navigate",
            json!({ "url": url }),
            Some(session_id),
            Duration::from_secs(4),
        )
        .await
    }

    pub async fn page_add_script_to_evaluate_on_new_document(
        &self,
        source: &str,
        session_id: &str,
    ) -> Result<String, CaptureError> {
        let res = self
            .call(
                "Page.addScriptToEvaluateOnNewDocument",
                json!({ "source": source }),
                Some(session_id),
                Duration::from_millis(2500),
            )
            .await?;
        Ok(res
            .get("identifier")
            .and_then(|v| v.as_str())
            .unwrap_or("1")
            .to_string())
    }

    pub async fn page_remove_script_to_evaluate_on_new_document(
        &self,
        identifier: &str,
        session_id: &str,
    ) -> Result<Value, CaptureError> {
        self.call(
            "Page.removeScriptToEvaluateOnNewDocument",
            json!({ "identifier": identifier }),
            Some(session_id),
            Duration::from_millis(1500),
        )
        .await
    }

    pub fn page_bring_to_front(&self, session_id: &str) -> Result<u64, CaptureError> {
        self.send_fire_and_forget("Page.bringToFront", json!({}), Some(session_id))
    }

    pub async fn page_get_frame_tree(&self, session_id: &str) -> Result<Value, CaptureError> {
        self.page_get_frame_tree_with_timeout(session_id, Duration::from_millis(1500))
            .await
    }

    async fn page_get_frame_tree_with_timeout(
        &self,
        session_id: &str,
        timeout: Duration,
    ) -> Result<Value, CaptureError> {
        self.call("Page.getFrameTree", json!({}), Some(session_id), timeout)
            .await
    }

    pub async fn runtime_evaluate(
        &self,
        expression: &str,
        context_id: Option<i64>,
        return_by_value: bool,
        session_id: &str,
        timeout: Duration,
    ) -> Result<Value, CaptureError> {
        let mut params = json!({
            "expression": expression,
            "returnByValue": return_by_value,
        });
        if let Some(cid) = context_id {
            params["contextId"] = json!(cid);
        }
        self.call("Runtime.evaluate", params, Some(session_id), timeout)
            .await
    }

    pub async fn emulation_set_focus_emulation_enabled(
        &self,
        enabled: bool,
        session_id: &str,
    ) -> Result<Value, CaptureError> {
        self.call(
            "Emulation.setFocusEmulationEnabled",
            json!({ "enabled": enabled }),
            Some(session_id),
            Duration::from_millis(1500),
        )
        .await
    }

    pub async fn emulation_set_user_agent_override(
        &self,
        user_agent: &str,
        metadata: Option<Value>,
        session_id: &str,
    ) -> Result<Value, CaptureError> {
        if let Some(meta) = metadata {
            let res = self
                .call(
                    "Emulation.setUserAgentOverride",
                    json!({ "userAgent": user_agent, "userAgentMetadata": meta }),
                    Some(session_id),
                    Duration::from_millis(1500),
                )
                .await;
            if res.is_ok() {
                return res;
            }
        }
        self.call(
            "Emulation.setUserAgentOverride",
            json!({ "userAgent": user_agent }),
            Some(session_id),
            Duration::from_millis(1500),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn input_dispatch_mouse_event(
        &self,
        event_type: &str,
        x: i32,
        y: i32,
        button: &str,
        buttons: i32,
        click_count: i32,
        session_id: &str,
    ) -> Result<Value, CaptureError> {
        let mut params = json!({
            "type": event_type,
            "x": x,
            "y": y,
            "button": button,
            "buttons": buttons,
        });
        if click_count > 0 {
            params["clickCount"] = json!(click_count);
        }
        self.call(
            "Input.dispatchMouseEvent",
            params,
            Some(session_id),
            Duration::from_millis(1500),
        )
        .await
    }

    /// Dispatch a trusted CDP mouse click, falling back to isolated-world `.click()` on RPC failure.
    pub async fn dispatch_trusted_click(&self, x: i32, y: i32, session_id: &str) {
        let move_ok = self
            .input_dispatch_mouse_event("mouseMoved", x, y, "none", 0, 0, session_id)
            .await
            .is_ok();
        let down_ok = move_ok
            && self
                .input_dispatch_mouse_event("mousePressed", x, y, "left", 1, 1, session_id)
                .await
                .is_ok();
        let up_ok = down_ok
            && self
                .input_dispatch_mouse_event("mouseReleased", x, y, "left", 0, 1, session_id)
                .await
                .is_ok();
        if !up_ok {
            let _ = self
                .eval_isolated(
                    session_id,
                    r#"(() => { const el = window.__aetherLastClickedEl; if (el && el.isConnected) { if (typeof HTMLElement === 'function' && HTMLElement.prototype && typeof HTMLElement.prototype.click === 'function') { HTMLElement.prototype.click.call(el); } else if (typeof el.click === 'function') { el.click(); } } })()"#,
                    DEFAULT_ISOLATED_WORLD_NAME,
                    false,
                    Duration::from_millis(1500),
                )
                .await;
        }
    }

    pub async fn storage_get_cookies(&self) -> Result<Vec<StoredCookie>, CaptureError> {
        let res = self
            .call(
                "Storage.getCookies",
                json!({}),
                None,
                Duration::from_secs(3),
            )
            .await?;
        let raw = res
            .get("cookies")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(parse_cdp_cookies(&raw))
    }

    pub async fn storage_set_cookies(&self, cookies: &[StoredCookie]) -> Result<(), CaptureError> {
        self.storage_set_cookies_with_timeouts(
            cookies,
            Duration::from_secs(3),
            Duration::from_secs(2),
        )
        .await
    }

    async fn storage_set_cookies_with_timeouts(
        &self,
        cookies: &[StoredCookie],
        batch_timeout: Duration,
        per_cookie_timeout: Duration,
    ) -> Result<(), CaptureError> {
        if cookies.is_empty() {
            return Ok(());
        }
        let cdp_cookies: Vec<Value> = cookies.iter().filter_map(format_cdp_cookie_param).collect();
        if cdp_cookies.is_empty() {
            return Ok(());
        }
        match self
            .call(
                "Storage.setCookies",
                json!({ "cookies": cdp_cookies }),
                None,
                batch_timeout,
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(batch_err) => {
                // Only enter per-cookie fallback on a live CDP protocol rejection (e.g. an invalid
                // cookie entry); propagate timeouts and closed-socket errors immediately so we
                // never hang for O(N * 2s) against a stalled or disconnected browser.
                if !matches!(batch_err, CaptureError::CdpProtocol(_))
                    || self.is_closed()
                    || is_cdp_connection_closed_error(&batch_err)
                {
                    return Err(batch_err);
                }
                if cdp_cookies.len() == 1 {
                    let name = cdp_cookies[0]
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    warn!(
                        cookie_name = name,
                        error = %batch_err,
                        "CDP Storage.setCookies rejected cookie entry; skipping"
                    );
                    return Ok(());
                }
                warn!(
                    count = cdp_cookies.len(),
                    error = %batch_err,
                    "CDP Storage.setCookies batch rejected; falling back to per-cookie seeding"
                );
                for entry in cdp_cookies {
                    if self.is_closed() {
                        return Err(CaptureError::CdpProtocol("CDP socket closed".into()));
                    }
                    let name = entry
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    if let Err(err) = self
                        .call(
                            "Storage.setCookies",
                            json!({ "cookies": [entry] }),
                            None,
                            per_cookie_timeout,
                        )
                        .await
                    {
                        if matches!(err, CaptureError::CdpTimeout(_))
                            || !matches!(err, CaptureError::CdpProtocol(_))
                            || self.is_closed()
                            || is_cdp_connection_closed_error(&err)
                        {
                            return Err(err);
                        }
                        warn!(
                            cookie_name = %name,
                            error = %err,
                            "Skipping rejected cookie during per-cookie Storage.setCookies fallback"
                        );
                    }
                }
                Ok(())
            }
        }
    }
}

fn is_cdp_connection_closed_error(err: &CaptureError) -> bool {
    match err {
        CaptureError::CdpProtocol(msg) => {
            let low = msg.to_ascii_lowercase();
            low.contains("socket closed")
                || low.contains("socket disconnected")
                || low.contains("writer channel closed")
                || low.contains("response channel dropped")
                || low.contains("client closed")
        }
        _ => false,
    }
}

/// Format a `StoredCookie` into a CDP `Network.CookieParam` JSON object, preserving IPv6 brackets,
/// `__Host-` host-only URL semantics, and `sameSite` attributes.
pub(crate) fn format_cdp_cookie_param(raw: &StoredCookie) -> Option<Value> {
    let c = raw.sanitized()?;
    let bare_host = c
        .domain
        .trim_start_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']');
    let is_ipv6 = bare_host.parse::<std::net::Ipv6Addr>().is_ok();
    let host_for_url = if is_ipv6 {
        format!("[{bare_host}]")
    } else {
        bare_host.to_string()
    };
    let is_host_prefix = c
        .name
        .as_bytes()
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"__host-"));

    let mut obj = serde_json::Map::new();
    obj.insert("name".into(), json!(c.name));
    obj.insert("value".into(), json!(c.value));
    if is_host_prefix {
        // RFC 6265bis `__Host-` cookies must be host-only (no Domain attribute) on HTTPS with path `/`.
        obj.insert("url".into(), json!(format!("https://{host_for_url}/")));
    } else if is_ipv6 {
        let scheme = if c.secure { "https" } else { "http" };
        obj.insert("domain".into(), json!(host_for_url));
        obj.insert(
            "url".into(),
            json!(format!("{scheme}://{host_for_url}{}", c.path)),
        );
    } else {
        obj.insert("domain".into(), json!(c.domain));
    }
    obj.insert("path".into(), json!(c.path));
    obj.insert("secure".into(), json!(c.secure));
    obj.insert("httpOnly".into(), json!(c.http_only));
    if c.expires > 0 {
        obj.insert("expires".into(), json!(c.expires as f64));
    }
    if let Some(ref ss) = c.same_site {
        obj.insert("sameSite".into(), json!(ss));
    }
    Some(Value::Object(obj))
}

/// Convert raw CDP `Storage.getCookies` JSON entries into sanitized `StoredCookie` records.
pub fn parse_cdp_cookies(raw_cookies: &[Value]) -> Vec<StoredCookie> {
    let mut out = Vec::with_capacity(raw_cookies.len());
    for c in raw_cookies {
        let name = c.get("name").and_then(|v| v.as_str()).unwrap_or("");
        if name.is_empty() {
            continue;
        }
        let domain = c.get("domain").and_then(|v| v.as_str()).unwrap_or("");
        let path = c.get("path").and_then(|v| v.as_str()).unwrap_or("/");
        let value = c.get("value").and_then(|v| v.as_str()).unwrap_or("");
        let secure = c.get("secure").and_then(|v| v.as_bool()).unwrap_or(false);
        let http_only = c.get("httpOnly").and_then(|v| v.as_bool()).unwrap_or(false);
        let expires = c
            .get("expires")
            .and_then(|v| v.as_f64())
            .filter(|f| f.is_finite() && *f > 0.0)
            .map(|f| (f.trunc() as i64).min(crate::cookies::MAX_COOKIE_EXPIRY_UNIX))
            .unwrap_or(0);
        let same_site = c
            .get("sameSite")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let ck = StoredCookie {
            include_subdomains: domain.starts_with('.'),
            domain: domain.to_string(),
            path: path.to_string(),
            secure,
            http_only,
            expires,
            name: name.to_string(),
            value: value.to_string(),
            same_site,
        };
        if let Some(clean) = ck.sanitized() {
            out.push(clean);
        }
    }
    out
}

fn invalidate_isolated_worlds_on_event(
    cache: &IsolatedWorldCache,
    method: &str,
    params: &Value,
    session_id: Option<&str>,
) {
    match method {
        "Page.frameNavigated" => {
            let is_top_level = params
                .pointer("/frame/parentId")
                .filter(|v| !v.is_null() && v.as_str() != Some(""))
                .is_none();
            if is_top_level {
                let mut guard = cache.lock();
                match session_id {
                    Some(sid) => guard.retain(|(s, _, _), _| s != sid),
                    None => guard.clear(),
                }
            } else if let Some(fid) = params
                .pointer("/frame/id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                let mut guard = cache.lock();
                match session_id {
                    Some(sid) => guard.retain(|(s, f, _), _| !(s == sid && f == fid)),
                    None => guard.retain(|(_, f, _), _| f != fid),
                }
            }
        }
        "Runtime.executionContextsCleared" => {
            let mut guard = cache.lock();
            match session_id {
                Some(sid) => guard.retain(|(s, _, _), _| s != sid),
                None => guard.clear(),
            }
        }
        "Runtime.executionContextDestroyed" => {
            if let Some(ctx_id) = params.get("executionContextId").and_then(|v| v.as_i64()) {
                let mut guard = cache.lock();
                match session_id {
                    Some(sid) => guard.retain(|(s, _, _), v| !(s == sid && *v == ctx_id)),
                    None => guard.retain(|_, v| *v != ctx_id),
                }
            }
        }
        _ => {}
    }
}

fn is_stale_context_error(low_err: &str) -> bool {
    if low_err.contains("socket closed")
        || low_err.contains("disconnected")
        || low_err.contains("timed out")
    {
        return false;
    }
    [
        "cannot find context",
        "execution context",
        "context with specified id",
        "unique context id",
        "navigated",
        "-32000",
    ]
    .iter()
    .any(|tok| low_err.contains(tok))
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::{SinkExt, StreamExt};
    use std::sync::atomic::AtomicUsize;
    use tempfile::tempdir;
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_async;

    #[test]
    fn cdp_ws_url_validation_enforces_scheme_loopback_port_ipv6_and_rejects_whitespace() {
        // Valid loopback endpoints
        assert!(
            validate_cdp_ws_url("ws://127.0.0.1:9222/devtools/browser/abc", Some(9222)).is_ok()
        );
        assert!(
            validate_cdp_ws_url("ws://localhost:9222/devtools/browser/abc", Some(9222)).is_ok()
        );
        assert!(validate_cdp_ws_url("ws://[::1]:9222/devtools/browser/abc", Some(9222)).is_ok());
        assert!(
            validate_cdp_ws_url_with_path(
                "ws://127.0.0.1:9222/devtools/browser/uuid-1",
                Some(9222),
                "/devtools/browser/uuid-1"
            )
            .is_ok()
        );

        // Wrong port / missing port
        assert!(
            validate_cdp_ws_url("ws://127.0.0.1:9223/devtools/browser/abc", Some(9222)).is_err()
        );
        assert!(validate_cdp_ws_url("ws://127.0.0.1/devtools/browser/abc", Some(9222)).is_err());
        assert!(validate_cdp_ws_url("ws://127.0.0.1:0/devtools/browser/abc", None).is_err());

        // Path mismatch
        assert!(
            validate_cdp_ws_url_with_path(
                "ws://127.0.0.1:9222/devtools/browser/wrong",
                Some(9222),
                "/devtools/browser/right"
            )
            .is_err()
        );

        // Non-ws schemes
        for bad_scheme in [
            "wss://127.0.0.1:9222/devtools/browser/abc",
            "http://127.0.0.1:9222/devtools/browser/abc",
            "https://127.0.0.1:9222/devtools/browser/abc",
            "file:///etc/passwd",
        ] {
            assert!(
                validate_cdp_ws_url(bad_scheme, Some(9222)).is_err(),
                "should fail: {bad_scheme}"
            );
        }

        // Non-loopback hosts
        for bad_host in [
            "ws://192.168.1.5:9222/devtools/browser/abc",
            "ws://0.0.0.0:9222/devtools/browser/abc",
            "ws://127.0.0.2:9222/devtools/browser/abc",
            "ws://evil.com:9222/devtools/browser/abc",
            "ws://localhost.evil.com:9222/devtools/browser/abc",
            "ws://[::ffff:127.0.0.1]:9222/devtools/browser/abc",
        ] {
            assert!(
                validate_cdp_ws_url(bad_host, Some(9222)).is_err(),
                "should fail: {bad_host}"
            );
        }

        // Whitespace, control chars, userinfo, fragments
        for malformed in [
            "ws://127.0.0.1:9222/devtools/browser/a bc",
            "ws://127.0.0.1:9222/devtools/browser/abc\r\nX-Inject: 1",
            "ws://127.0.0.1:9222/devtools/browser/abc\x00",
            "ws://user:pass@127.0.0.1:9222/devtools/browser/abc",
            "ws://127.0.0.1:9222/devtools/browser/abc#frag",
            "",
        ] {
            assert!(
                validate_cdp_ws_url(malformed, Some(9222)).is_err(),
                "should fail: {malformed:?}"
            );
        }
    }

    #[test]
    fn read_devtools_active_port_parses_and_refuses_symlinks() {
        let dir = tempdir().unwrap();
        let dt = dir.path().join("DevToolsActivePort");
        fs::write(&dt, "9333\n/devtools/browser/test-id\n").unwrap();
        assert_eq!(
            read_devtools_active_port(dir.path()),
            Some((9333, "/devtools/browser/test-id".into()))
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let sym_dir = tempdir().unwrap();
            symlink(&dt, sym_dir.path().join("DevToolsActivePort")).unwrap();
            assert_eq!(read_devtools_active_port(sym_dir.path()), None);
        }
    }

    #[tokio::test]
    async fn cdp_client_isolated_world_caches_refreshes_and_never_downgrades_to_main_world() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let create_world_calls = Arc::new(AtomicUsize::new(0));
        let main_world_eval_seen = Arc::new(AtomicBool::new(false));
        let fail_world_creation = Arc::new(AtomicBool::new(false));

        let cw_srv = create_world_calls.clone();
        let mw_srv = main_world_eval_seen.clone();
        let fw_srv = fail_world_creation.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            let mut stale_once = true;
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap();
                let params = &req["params"];

                let resp = match method {
                    "Page.getFrameTree" => json!({
                        "id": id,
                        "result": { "frameTree": { "frame": { "id": "F1" } } }
                    }),
                    "Page.createIsolatedWorld" => {
                        let count = cw_srv.fetch_add(1, Ordering::SeqCst) + 1;
                        assert_eq!(params["grantUniveralAccess"], json!(false));
                        assert_eq!(params["worldName"], json!(DEFAULT_ISOLATED_WORLD_NAME));
                        if fw_srv.load(Ordering::SeqCst) {
                            json!({ "id": id, "error": { "code": -32000, "message": "frame detached" } })
                        } else {
                            json!({ "id": id, "result": { "executionContextId": 100 + count } })
                        }
                    }
                    "Runtime.evaluate" => {
                        let ctx = params.get("contextId").and_then(|v| v.as_i64());
                        if ctx.is_none() {
                            mw_srv.store(true, Ordering::SeqCst);
                        }
                        if ctx == Some(101)
                            && params["expression"].as_str() == Some("trigger_stale")
                            && stale_once
                        {
                            stale_once = false;
                            json!({ "id": id, "error": { "code": -32000, "message": "Cannot find context with specified id" } })
                        } else {
                            json!({ "id": id, "result": { "result": { "value": format!("ctx:{ctx:?}") } } })
                        }
                    }
                    _ => json!({ "id": id, "result": {} }),
                };
                ws.send(Message::Text(resp.to_string().into()))
                    .await
                    .unwrap();
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/mock");
        let client = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        // First two evals reuse cached isolated world (101)
        let r1 = client
            .eval_isolated(
                "S1",
                "1+1",
                DEFAULT_ISOLATED_WORLD_NAME,
                true,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(r1.pointer("/result/value"), Some(&json!("ctx:Some(101)")));
        let r2 = client
            .eval_isolated(
                "S1",
                "2+2",
                DEFAULT_ISOLATED_WORLD_NAME,
                true,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(r2.pointer("/result/value"), Some(&json!("ctx:Some(101)")));
        assert_eq!(create_world_calls.load(Ordering::SeqCst), 1);

        // Stale context refreshes isolated world once to 102
        let r3 = client
            .eval_isolated(
                "S1",
                "trigger_stale",
                DEFAULT_ISOLATED_WORLD_NAME,
                true,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(r3.pointer("/result/value"), Some(&json!("ctx:Some(102)")));
        assert_eq!(create_world_calls.load(Ordering::SeqCst), 2);

        // When Page.createIsolatedWorld fails, eval_isolated MUST error and NEVER evaluate in Main World!
        client.clear_isolated_world_cache(Some("S1"));
        fail_world_creation.store(true, Ordering::SeqCst);
        let err = client
            .eval_isolated(
                "S1",
                "probe()",
                DEFAULT_ISOLATED_WORLD_NAME,
                true,
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, CaptureError::IsolatedWorldUnavailable(_)));
        assert!(
            !main_world_eval_seen.load(Ordering::SeqCst),
            "MUST NEVER silently downgrade to Main World!"
        );

        client.close().await;
    }
}

#[cfg(test)]
mod extra_cdp_tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn fetch_cdp_json_version_parses_loopback_http_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 512];
            let n = tokio::io::AsyncReadExt::read(&mut sock, &mut req_buf)
                .await
                .unwrap();
            let req = String::from_utf8_lossy(&req_buf[..n]);
            assert!(
                req.starts_with("GET /json/version HTTP/1.1\r\n"),
                "Chrome 159+ rejects HTTP/1.0; must send HTTP/1.1, got: {req:?}"
            );
            let body = format!(
                r#"{{"Browser":"Chrome/159.0","User-Agent":"HeadlessChrome/159.0","webSocketDebuggerUrl":"ws://127.0.0.1:{port}/devtools/browser/abc"}}"#
            );
            // Mirror Chrome 159's exact framing: no space after `Content-Length:` AND keep the
            // TCP socket open (ignoring `Connection: close`) so any EOF-blocking reader hangs.
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length:{}\r\nContent-Type:application/json; charset=UTF-8\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let started = Instant::now();
        let info = fetch_cdp_json_version(port, Duration::from_secs(2))
            .await
            .unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "must return immediately after Content-Length bytes without blocking for TCP EOF"
        );
        assert_eq!(info.browser, "Chrome/159.0");
        assert!(
            info.web_socket_debugger_url
                .ends_with("/devtools/browser/abc")
        );
    }

    #[tokio::test]
    async fn fetch_cdp_json_version_decodes_chunked_keep_alive_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 512];
            let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut req_buf).await;
            let part1 = r#"{"Browser":"Chrome/159.0","webSocketDebuggerUrl":"#;
            let part2 = format!(r#""ws://127.0.0.1:{port}/devtools/browser/chk"}}"#);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                part1.len(),
                part1,
                part2.len(),
                part2
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let started = Instant::now();
        let info = fetch_cdp_json_version(port, Duration::from_secs(2))
            .await
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(
            info.web_socket_debugger_url
                .ends_with("/devtools/browser/chk")
        );
    }

    #[tokio::test]
    async fn cdp_client_same_connection_identifies_clones_vs_distinct_connections() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            for _ in 0..2 {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
                tokio::spawn(async move {
                    use futures::StreamExt;
                    while let Some(Ok(_)) = ws.next().await {}
                });
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/conn");
        let c1 = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();
        let c1_clone = c1.clone();
        let c2 = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        assert!(c1.same_connection(&c1_clone));
        assert!(c1_clone.same_connection(&c1));
        assert!(!c1.same_connection(&c2));
        c1.close().await;
        c2.close().await;
    }

    #[tokio::test]
    async fn cdp_reader_evicts_isolated_world_cache_on_navigation_and_context_events() {
        use futures::{SinkExt, StreamExt};
        use std::sync::atomic::AtomicUsize;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let create_calls = Arc::new(AtomicUsize::new(0));
        let cc_srv = create_calls.clone();
        let (push_tx, mut push_rx) = tokio::sync::mpsc::unbounded_channel::<Value>();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            loop {
                tokio::select! {
                    Some(ev) = push_rx.recv() => {
                        ws.send(Message::Text(ev.to_string().into())).await.unwrap();
                    }
                    msg = ws.next() => {
                        let Some(Ok(Message::Text(txt))) = msg else { break };
                        let req: Value = serde_json::from_str(&txt).unwrap();
                        let id = req["id"].as_u64().unwrap();
                        let method = req["method"].as_str().unwrap();
                        let resp = match method {
                            "Page.getFrameTree" => json!({
                                "id": id,
                                "result": { "frameTree": { "frame": { "id": "MAIN-F" } } }
                            }),
                            "Page.createIsolatedWorld" => {
                                let n = cc_srv.fetch_add(1, Ordering::SeqCst) + 1;
                                json!({ "id": id, "result": { "executionContextId": 200 + n } })
                            }
                            "Runtime.evaluate" => {
                                let ctx = req["params"]["contextId"].as_i64().unwrap();
                                json!({ "id": id, "result": { "result": { "value": ctx } } })
                            }
                            _ => json!({ "id": id, "result": {} }),
                        };
                        ws.send(Message::Text(resp.to_string().into())).await.unwrap();
                    }
                }
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/iso-evict");
        let client = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();
        let mut ev_rx = client.subscribe();

        // Populate cache for S1 (ctx 201) and S2 (ctx 202)
        let r1 = client
            .eval_isolated(
                "S1",
                "1",
                DEFAULT_ISOLATED_WORLD_NAME,
                true,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(r1.pointer("/result/value"), Some(&json!(201)));
        let r2 = client
            .eval_isolated(
                "S2",
                "1",
                DEFAULT_ISOLATED_WORLD_NAME,
                true,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(r2.pointer("/result/value"), Some(&json!(202)));
        assert_eq!(create_calls.load(Ordering::SeqCst), 2);

        // 1. Subframe Page.frameNavigated MUST NOT evict S1's top-level isolated world cache
        push_tx
            .send(json!({
                "method": "Page.frameNavigated",
                "sessionId": "S1",
                "params": { "frame": { "id": "SUB-F", "parentId": "MAIN-F" } }
            }))
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(1), ev_rx.recv())
            .await
            .unwrap();
        let r1_sub = client
            .eval_isolated(
                "S1",
                "1",
                DEFAULT_ISOLATED_WORLD_NAME,
                true,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(r1_sub.pointer("/result/value"), Some(&json!(201)));
        assert_eq!(create_calls.load(Ordering::SeqCst), 2);

        // 2. Top-level Page.frameNavigated (no parentId) MUST evict S1 while preserving S2
        push_tx
            .send(json!({
                "method": "Page.frameNavigated",
                "sessionId": "S1",
                "params": { "frame": { "id": "MAIN-F" } }
            }))
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(1), ev_rx.recv())
            .await
            .unwrap();
        let r1_nav = client
            .eval_isolated(
                "S1",
                "1",
                DEFAULT_ISOLATED_WORLD_NAME,
                true,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(r1_nav.pointer("/result/value"), Some(&json!(203)));
        let r2_still = client
            .eval_isolated(
                "S2",
                "1",
                DEFAULT_ISOLATED_WORLD_NAME,
                true,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(r2_still.pointer("/result/value"), Some(&json!(202)));

        // 3. Runtime.executionContextDestroyed evicts matching ctx_id 203 for S1 only
        push_tx
            .send(json!({
                "method": "Runtime.executionContextDestroyed",
                "sessionId": "S1",
                "params": { "executionContextId": 203 }
            }))
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(1), ev_rx.recv())
            .await
            .unwrap();
        let r1_dest = client
            .eval_isolated(
                "S1",
                "1",
                DEFAULT_ISOLATED_WORLD_NAME,
                true,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(r1_dest.pointer("/result/value"), Some(&json!(204)));
        let r2_still2 = client
            .eval_isolated(
                "S2",
                "1",
                DEFAULT_ISOLATED_WORLD_NAME,
                true,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(r2_still2.pointer("/result/value"), Some(&json!(202)));

        // 4. Runtime.executionContextsCleared evicts S2
        push_tx
            .send(json!({
                "method": "Runtime.executionContextsCleared",
                "sessionId": "S2",
                "params": {}
            }))
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(1), ev_rx.recv())
            .await
            .unwrap();
        let r2_cleared = client
            .eval_isolated(
                "S2",
                "1",
                DEFAULT_ISOLATED_WORLD_NAME,
                true,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(r2_cleared.pointer("/result/value"), Some(&json!(205)));

        client.close().await;
    }

    #[tokio::test]
    async fn cdp_wait_disconnected_returns_promptly_before_and_concurrently_with_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // Server intentionally keeps accepted WebSocket streams alive without echoing Close
        // so we prove `close()` wakes `wait_disconnected()` directly with zero lost wakeups.
        let (hold_tx, mut hold_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                tokio::select! {
                    Ok((tcp, _)) = listener.accept() => {
                        if let Ok(ws) = tokio_tungstenite::accept_async(tcp).await {
                            held.push(ws);
                        }
                    }
                    _ = hold_rx.recv() => break,
                }
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/disc-race");

        // 1. close() called BEFORE wait_disconnected()
        let c_before = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();
        c_before.close().await;
        tokio::time::timeout(Duration::from_millis(500), c_before.wait_disconnected())
            .await
            .expect("wait_disconnected() must return immediately when close() ran first");

        // 2. Multiple waiters parked BEFORE close() runs
        let c_parked = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();
        let w1 = {
            let c = c_parked.clone();
            tokio::spawn(async move { c.wait_disconnected().await })
        };
        let w2 = {
            let c = c_parked.clone();
            tokio::spawn(async move { c.wait_disconnected().await })
        };
        tokio::task::yield_now().await;
        c_parked.close().await;
        tokio::time::timeout(Duration::from_millis(500), async {
            w1.await.unwrap();
            w2.await.unwrap();
        })
        .await
        .expect("parked wait_disconnected() waiters must wake promptly on close()");

        // 3. Tight concurrent race iterations between wait_disconnected() and close()
        for _ in 0..20 {
            let c = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
                .await
                .unwrap();
            let c_wait = c.clone();
            let c_close = c.clone();
            let waiter = tokio::spawn(async move { c_wait.wait_disconnected().await });
            let closer = tokio::spawn(async move { c_close.close().await });
            tokio::time::timeout(Duration::from_millis(500), async {
                closer.await.unwrap();
                waiter.await.unwrap();
            })
            .await
            .expect("concurrent wait_disconnected() + close() must never lose wakeup");
        }

        let _ = hold_tx.send(());
    }

    #[tokio::test]
    async fn dispatch_trusted_click_fallback_checks_is_connected_and_never_queries_dom_marker() {
        use futures::{SinkExt, StreamExt};
        use parking_lot::Mutex as SyncMutex;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let eval_exprs = Arc::new(SyncMutex::new(Vec::<(Option<i64>, String)>::new()));
        let fail_mouse = Arc::new(AtomicBool::new(true));

        let eval_srv = eval_exprs.clone();
        let fm_srv = fail_mouse.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap();
                let params = &req["params"];
                let resp = match method {
                    "Input.dispatchMouseEvent" => {
                        if fm_srv.load(Ordering::SeqCst) {
                            json!({ "id": id, "error": { "code": -32000, "message": "mouse dispatch failed" } })
                        } else {
                            json!({ "id": id, "result": {} })
                        }
                    }
                    "Page.getFrameTree" => json!({
                        "id": id,
                        "result": { "frameTree": { "frame": { "id": "F-CLICK" } } }
                    }),
                    "Page.createIsolatedWorld" => json!({
                        "id": id,
                        "result": { "executionContextId": 301 }
                    }),
                    "Runtime.evaluate" => {
                        let ctx = params.get("contextId").and_then(|v| v.as_i64());
                        let expr = params["expression"].as_str().unwrap_or("").to_string();
                        eval_srv.lock().push((ctx, expr));
                        json!({ "id": id, "result": { "result": { "type": "undefined" } } })
                    }
                    _ => json!({ "id": id, "result": {} }),
                };
                ws.send(Message::Text(resp.to_string().into()))
                    .await
                    .unwrap();
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/click-fallback");
        let client = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        // 1. When Input.dispatchMouseEvent fails, fallback runs in isolated world and ONLY clicks connected __aetherLastClickedEl
        client.dispatch_trusted_click(120, 240, "S1").await;
        {
            let recorded = eval_exprs.lock();
            assert_eq!(
                recorded.len(),
                1,
                "expected exactly 1 fallback Runtime.evaluate call"
            );
            let (ctx, expr) = &recorded[0];
            assert_eq!(
                *ctx,
                Some(301),
                "fallback MUST execute inside isolated world"
            );
            assert!(
                expr.contains("window.__aetherLastClickedEl"),
                "fallback must reference isolated-world __aetherLastClickedEl: {expr}"
            );
            assert!(
                expr.contains("el.isConnected"),
                "fallback must verify el.isConnected before clicking: {expr}"
            );
            assert!(
                expr.contains("HTMLElement.prototype.click.call(el)"),
                "fallback must invoke HTMLElement.prototype.click.call(el) to resist DOM clobbering: {expr}"
            );
            assert!(
                !expr.contains("data-aether-clicked"),
                "fallback MUST NEVER query attacker-controllable [data-aether-clicked]: {expr}"
            );
            assert!(
                !expr.contains("querySelectorAll"),
                "fallback MUST NEVER query DOM elements by selector: {expr}"
            );
        }

        // 2. When Input.dispatchMouseEvent succeeds, no fallback Runtime.evaluate is called
        eval_exprs.lock().clear();
        fail_mouse.store(false, Ordering::SeqCst);
        client.dispatch_trusted_click(120, 240, "S1").await;
        assert!(
            eval_exprs.lock().is_empty(),
            "successful trusted CDP click must not trigger fallback eval"
        );

        client.close().await;
    }

    #[tokio::test]
    async fn cdp_reader_drops_network_event_flood_without_lagging_critical_events() {
        use futures::SinkExt;

        assert!(!should_broadcast_cdp_event("Network.requestWillBeSent"));
        assert!(!should_broadcast_cdp_event("Network.responseReceived"));
        assert!(!should_broadcast_cdp_event("Network.dataReceived"));
        assert!(!should_broadcast_cdp_event("Network.loadingFinished"));
        assert!(!should_broadcast_cdp_event(
            "Network.responseReceivedExtraInfo"
        ));
        assert!(should_broadcast_cdp_event("Fetch.requestPaused"));
        assert!(should_broadcast_cdp_event("Browser.downloadWillBegin"));
        assert!(should_broadcast_cdp_event("Target.targetCreated"));
        assert!(should_broadcast_cdp_event("Page.frameNavigated"));
        assert!(should_broadcast_cdp_event(
            "Runtime.executionContextsCleared"
        ));
        assert!(should_broadcast_cdp_event("Security.securityStateChanged"));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            // Flood 3000 noisy Network.* events (exceeding the 2048 broadcast capacity!)
            for i in 0..3000u32 {
                let method = match i % 4 {
                    0 => "Network.requestWillBeSent",
                    1 => "Network.responseReceived",
                    2 => "Network.dataReceived",
                    _ => "Network.loadingFinished",
                };
                let ev = json!({ "method": method, "params": { "requestId": format!("N-{i}") } });
                ws.send(Message::Text(ev.to_string().into())).await.unwrap();
            }
            // Follow immediately with a critical Fetch.requestPaused event
            let fetch_ev = json!({
                "method": "Fetch.requestPaused",
                "params": { "requestId": "CRITICAL-1" }
            });
            ws.send(Message::Text(fetch_ev.to_string().into()))
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/net-flood");
        let client = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();
        let mut rx = client.subscribe();

        // Even without reading during the 3000-event Network.* flood, the very first event
        // delivered MUST be Fetch.requestPaused with zero RecvError::Lagged!
        let ev = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("must receive critical event promptly")
            .expect("must not suffer RecvError::Lagged from dropped Network.* flood");
        assert_eq!(ev.method, "Fetch.requestPaused");
        assert_eq!(ev.params["requestId"], json!("CRITICAL-1"));
        client.close().await;
    }

    #[tokio::test]
    async fn eval_isolated_recovers_from_stale_context_even_when_uncached() {
        use futures::{SinkExt, StreamExt};
        use std::sync::atomic::AtomicUsize;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let create_calls = Arc::new(AtomicUsize::new(0));
        let cc_srv = create_calls.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let mut fail_first_eval = true;
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap();
                let resp = match method {
                    "Page.getFrameTree" => json!({
                        "id": id,
                        "result": { "frameTree": { "frame": { "id": "F-RACE" } } }
                    }),
                    "Page.createIsolatedWorld" => {
                        let n = cc_srv.fetch_add(1, Ordering::SeqCst) + 1;
                        json!({ "id": id, "result": { "executionContextId": 500 + n } })
                    }
                    "Runtime.evaluate" => {
                        let ctx = req["params"]["contextId"].as_i64().unwrap();
                        if fail_first_eval {
                            fail_first_eval = false;
                            json!({
                                "id": id,
                                "error": { "code": -32000, "message": "Cannot find context with specified id" }
                            })
                        } else {
                            json!({ "id": id, "result": { "result": { "value": ctx } } })
                        }
                    }
                    _ => json!({ "id": id, "result": {} }),
                };
                ws.send(Message::Text(resp.to_string().into()))
                    .await
                    .unwrap();
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/uncached-stale");
        let client = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        // Cache is empty (had_cached == false), yet navigation invalidated ctx 501 immediately.
        // eval_isolated MUST evict 501, recreate 502, and succeed on retry!
        let res = client
            .eval_isolated(
                "S-NEW",
                "probe()",
                DEFAULT_ISOLATED_WORLD_NAME,
                true,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(res.pointer("/result/value"), Some(&json!(502)));
        assert_eq!(create_calls.load(Ordering::SeqCst), 2);
        client.close().await;
    }

    #[tokio::test]
    async fn cdp_call_drains_promptly_on_close_or_disconnect_without_waiting_for_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // Server accepts connections and never replies to commands (simulating hung browser)
        let (hold_tx, mut hold_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                tokio::select! {
                    Ok((tcp, _)) = listener.accept() => {
                        if let Ok(ws) = tokio_tungstenite::accept_async(tcp).await {
                            held.push(ws);
                        }
                    }
                    _ = hold_rx.recv() => break,
                }
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/pending-drain");
        let client = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let c_call = client.clone();
        let call_task = tokio::spawn(async move {
            c_call
                .call(
                    "Target.getTargets",
                    json!({}),
                    None,
                    Duration::from_secs(10),
                )
                .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        client.close().await;

        let res = tokio::time::timeout(Duration::from_millis(500), call_task)
            .await
            .expect("call() MUST wake immediately on close() instead of waiting 10s timeout")
            .unwrap();
        assert!(
            matches!(res, Err(CaptureError::CdpProtocol(_))),
            "expected CdpProtocol error on close, got: {res:?}"
        );

        // Subsequent call after close() must fail immediately
        let res2 = tokio::time::timeout(
            Duration::from_millis(200),
            client.call(
                "Target.getTargets",
                json!({}),
                None,
                Duration::from_secs(10),
            ),
        )
        .await
        .expect("call() after close() must fail immediately");
        assert!(matches!(res2, Err(CaptureError::CdpProtocol(_))));

        let _ = hold_tx.send(());
    }

    #[tokio::test]
    async fn cdp_close_terminates_reader_task_immediately_against_hung_websocket() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // Server accepts WebSocket and never sends any frames or closes its side.
        let (hold_tx, mut hold_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        tokio::spawn(async move {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let Ok(_ws) = tokio_tungstenite::accept_async(tcp).await else {
                return;
            };
            let _ = hold_rx.recv().await;
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/hung-reader");
        let client = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();
        let mut ev_rx = client.subscribe();
        // Drop the client's own strong reference after closing so if the reader task leaked
        // its clone of `events_tx`, `ev_rx.recv()` would hang instead of observing `Closed`!
        let c_close = client.clone();
        drop(client);
        c_close.close().await;
        drop(c_close);

        let recv_res = tokio::time::timeout(Duration::from_millis(500), ev_rx.recv())
            .await
            .expect("reader task MUST exit promptly on close() even against a hung WS server");
        assert!(
            matches!(
                recv_res,
                Err(tokio::sync::broadcast::error::RecvError::Closed)
            ),
            "expected broadcast channel Closed once reader task exits, got: {recv_res:?}"
        );

        let _ = hold_tx.send(());
    }

    #[tokio::test]
    async fn storage_set_cookies_preserves_session_cookies_without_expires_and_sets_persistent_cookies()
     {
        use futures::{SinkExt, StreamExt};
        use parking_lot::Mutex as SyncMutex;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen_cookies = Arc::new(SyncMutex::new(Vec::<Value>::new()));
        let seen_srv = seen_cookies.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap();
                if method == "Storage.setCookies"
                    && let Some(arr) = req.pointer("/params/cookies").and_then(|v| v.as_array())
                {
                    *seen_srv.lock() = arr.clone();
                }
                let resp = json!({ "id": id, "result": {} });
                ws.send(Message::Text(resp.to_string().into()))
                    .await
                    .unwrap();
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/set-cookies");
        let client = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let cookies = vec![
            crate::StoredCookie {
                include_subdomains: true,
                name: "cf_clearance".into(),
                value: "sess-tok".into(),
                domain: ".example.com".into(),
                path: "/".into(),
                expires: 0,
                secure: true,
                http_only: true,
                same_site: Some("None".into()),
            },
            crate::StoredCookie {
                include_subdomains: false,
                name: "pref".into(),
                value: "dark".into(),
                domain: "example.com".into(),
                path: "/dl".into(),
                expires: 1_900_000_000,
                secure: false,
                http_only: false,
                same_site: None,
            },
        ];
        client.storage_set_cookies(&cookies).await.unwrap();

        {
            let sent = seen_cookies.lock();
            assert_eq!(sent.len(), 2);
            assert_eq!(sent[0]["name"], json!("cf_clearance"));
            assert!(
                sent[0].get("expires").is_none(),
                "session cookie (expires == 0) must omit expires field: {:?}",
                sent[0]
            );
            assert_eq!(sent[0]["httpOnly"], json!(true));
            assert_eq!(sent[0]["sameSite"], json!("None"));
            assert_eq!(sent[1]["name"], json!("pref"));
            assert_eq!(sent[1]["expires"], json!(1_900_000_000.0));
            assert_eq!(sent[1]["secure"], json!(false));
            assert!(sent[1].get("sameSite").is_none());
        }

        client.close().await;
    }

    #[tokio::test]
    async fn storage_set_cookies_preserves_ipv6_brackets_samesite_and_falls_back_per_cookie_on_batch_reject()
     {
        use futures::{SinkExt, StreamExt};
        use parking_lot::Mutex as SyncMutex;

        // 1. Roundtrip parse_cdp_cookies -> format_cdp_cookie_param preserves SameSite=None; Secure & IPv6 brackets
        let raw_cdp = vec![
            json!({
                "name": "cf_turnstile",
                "value": "ok123",
                "domain": ".host.example",
                "path": "/",
                "secure": true,
                "httpOnly": true,
                "sameSite": "None"
            }),
            json!({
                "name": "local_v6",
                "value": "abc",
                "domain": "::1",
                "path": "/api",
                "secure": false,
                "httpOnly": false
            }),
            json!({
                "name": "__Host-token",
                "value": "sec",
                "domain": "::1",
                "path": "/",
                "secure": true,
                "httpOnly": true,
                "sameSite": "Strict"
            }),
        ];
        let parsed = parse_cdp_cookies(&raw_cdp);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].same_site.as_deref(), Some("None"));
        assert_eq!(parsed[1].domain, "[::1]");
        assert_eq!(parsed[2].domain, "[::1]");

        let v6_param = format_cdp_cookie_param(&parsed[1]).unwrap();
        assert_eq!(v6_param["domain"], json!("[::1]"));
        assert_eq!(v6_param["url"], json!("http://[::1]/api"));

        let host_v6_param = format_cdp_cookie_param(&parsed[2]).unwrap();
        assert!(host_v6_param.get("domain").is_none());
        assert_eq!(host_v6_param["url"], json!("https://[::1]/"));
        assert_eq!(host_v6_param["sameSite"], json!("Strict"));

        // 2. Batch rejection falls back to per-cookie seeding, saving all valid cookies
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(SyncMutex::new(Vec::<String>::new()));
        let accepted_srv = accepted.clone();
        let rpc_calls = Arc::new(SyncMutex::new(0usize));
        let calls_srv = rpc_calls.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap();
                if method == "Storage.setCookies" {
                    *calls_srv.lock() += 1;
                    let arr = req
                        .pointer("/params/cookies")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();
                    let has_poison = arr
                        .iter()
                        .any(|c| c.get("name").and_then(|v| v.as_str()) == Some("poison_cookie"));
                    if has_poison {
                        let resp = json!({
                            "id": id,
                            "error": { "code": -32602, "message": "Invalid cookie fields" }
                        });
                        ws.send(Message::Text(resp.to_string().into()))
                            .await
                            .unwrap();
                        continue;
                    }
                    for c in &arr {
                        if let Some(n) = c.get("name").and_then(|v| v.as_str()) {
                            accepted_srv.lock().push(n.to_string());
                        }
                    }
                }
                let resp = json!({ "id": id, "result": {} });
                ws.send(Message::Text(resp.to_string().into()))
                    .await
                    .unwrap();
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/fallback-cookies");
        let client = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let jar = vec![
            crate::StoredCookie {
                domain: ".host.example".into(),
                include_subdomains: true,
                path: "/".into(),
                secure: true,
                http_only: true,
                expires: 0,
                name: "good_one".into(),
                value: "v1".into(),
                same_site: Some("None".into()),
            },
            crate::StoredCookie {
                domain: ".host.example".into(),
                include_subdomains: true,
                path: "/".into(),
                secure: false,
                http_only: false,
                expires: 0,
                name: "poison_cookie".into(),
                value: "rejected-by-cdp".into(),
                same_site: None,
            },
            crate::StoredCookie {
                domain: "::1".into(),
                include_subdomains: false,
                path: "/".into(),
                secure: false,
                http_only: false,
                expires: 0,
                name: "good_ipv6".into(),
                value: "v2".into(),
                same_site: None,
            },
            // Invalid semicolon cookie must be filtered BEFORE even hitting CDP
            crate::StoredCookie {
                domain: ".host.example".into(),
                include_subdomains: true,
                path: "/".into(),
                secure: true,
                http_only: false,
                expires: 0,
                name: "semi_bad".into(),
                value: "a;b=c".into(),
                same_site: None,
            },
        ];

        client.storage_set_cookies(&jar).await.unwrap();
        assert_eq!(
            *rpc_calls.lock(),
            4,
            "1 failed batch + 3 individual retries"
        );
        assert_eq!(
            *accepted.lock(),
            vec!["good_one".to_string(), "good_ipv6".to_string()],
            "per-cookie fallback must preserve every valid cookie when one entry fails"
        );

        client.close().await;
    }

    #[tokio::test]
    async fn storage_set_cookies_propagates_cdp_timeout_immediately_without_fallback_loop() {
        use futures::{SinkExt, StreamExt};
        use parking_lot::Mutex as SyncMutex;

        let mk_jar = |n: usize| -> Vec<crate::StoredCookie> {
            (0..n)
                .map(|i| crate::StoredCookie {
                    domain: ".host.example".into(),
                    include_subdomains: true,
                    path: "/".into(),
                    secure: true,
                    http_only: true,
                    expires: 0,
                    name: format!("c{i}"),
                    value: format!("v{i}"),
                    same_site: Some("Lax".into()),
                })
                .collect()
        };

        // 1. Batch Storage.setCookies times out: MUST return Err(CdpTimeout) immediately after 1 RPC!
        let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port1 = listener1.local_addr().unwrap().port();
        let calls1 = Arc::new(SyncMutex::new(0usize));
        let calls1_srv = calls1.clone();
        tokio::spawn(async move {
            let (tcp, _) = listener1.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                if req["method"].as_str() == Some("Storage.setCookies") {
                    *calls1_srv.lock() += 1;
                    // Never reply to simulate hung browser
                }
            }
        });
        let client1 = CdpClient::connect(
            &format!("ws://127.0.0.1:{port1}/devtools/browser/batch-timeout"),
            Some(port1),
            Duration::from_secs(3),
        )
        .await
        .unwrap();

        let err1 = client1
            .storage_set_cookies_with_timeouts(
                &mk_jar(10),
                Duration::from_millis(80),
                Duration::from_millis(80),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err1, CaptureError::CdpTimeout(_)),
            "expected CdpTimeout propagated immediately, got: {err1:?}"
        );
        assert_eq!(
            *calls1.lock(),
            1,
            "batch timeout must NEVER enter O(N) per-cookie fallback loop"
        );
        client1.close().await;

        // 2. Batch fails with CdpProtocol, 1st fallback cookie succeeds, 2nd times out:
        //    MUST abort immediately returning Err(CdpTimeout) without attempting cookies 3..10!
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port2 = listener2.local_addr().unwrap().port();
        let calls2 = Arc::new(SyncMutex::new(0usize));
        let calls2_srv = calls2.clone();
        tokio::spawn(async move {
            let (tcp, _) = listener2.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                if req["method"].as_str() == Some("Storage.setCookies") {
                    let n = {
                        let mut g = calls2_srv.lock();
                        *g += 1;
                        *g
                    };
                    if n == 1 {
                        // Batch protocol error -> triggers fallback
                        let resp = json!({
                            "id": id,
                            "error": { "code": -32602, "message": "Invalid cookie" }
                        });
                        ws.send(Message::Text(resp.to_string().into()))
                            .await
                            .unwrap();
                    } else if n == 2 {
                        // 1st individual cookie succeeds
                        let resp = json!({ "id": id, "result": {} });
                        ws.send(Message::Text(resp.to_string().into()))
                            .await
                            .unwrap();
                    }
                    // 2nd individual cookie (call #3) hangs -> times out
                }
            }
        });
        let client2 = CdpClient::connect(
            &format!("ws://127.0.0.1:{port2}/devtools/browser/fallback-timeout"),
            Some(port2),
            Duration::from_secs(3),
        )
        .await
        .unwrap();

        let err2 = client2
            .storage_set_cookies_with_timeouts(
                &mk_jar(10),
                Duration::from_millis(80),
                Duration::from_millis(80),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err2, CaptureError::CdpTimeout(_)),
            "per-cookie fallback timeout must abort returning CdpTimeout, got: {err2:?}"
        );
        assert_eq!(
            *calls2.lock(),
            3,
            "fallback loop must abort immediately on first CdpTimeout (1 batch + 1 ok + 1 timeout)"
        );
        client2.close().await;
    }

    #[tokio::test]
    async fn wait_devtools_active_port_errors_when_required_and_ws_path_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("DevToolsActivePort"), "9222\n").unwrap();
        let err = wait_devtools_active_port(dir.path(), 9222, true, Duration::from_millis(120))
            .await
            .unwrap_err();
        assert!(
            matches!(err, CaptureError::CdpProtocol(_)),
            "expected CdpProtocol error for empty WS path, got: {err:?}"
        );
    }
}
