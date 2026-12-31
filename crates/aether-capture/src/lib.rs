// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Real Chromium CDP browser capture, isolated-world Flow Assistant automation,
//! security policies, and browser/Netscape cookie management for AetherDL 2.0.

pub mod cdp;
pub mod chromium;
pub mod cookies;
pub mod policy;

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::oneshot;

pub use aether_core::models::{CaptureActivity, CaptureBrowserOption, RouteSpec};
pub use cdp::{CdpClient, CdpEvent, validate_cdp_ws_url};
pub use chromium::{CaptureSessionManager, CaptureSessionRequest};
pub use cookies::{
    CookieBrowserInfo, StoredCookie, capture_cookies_path, clear_browser_cookie_cache,
    clear_capture_cookies, cookie_header_for_url, detect_cookie_browsers, load_browser_cookies,
    load_capture_cookies, parse_netscape_cookies, save_capture_cookies,
    write_netscape_cookies_file,
};
pub use policy::{
    CDP_BLOCKED_AD_URL_PATTERNS, CaptureBrowserDetection, CaptureBrowserKind, CaptureBrowserSpec,
    FlowProbeState, SanitizedFlowProbe, detect_capture_browsers, is_ad_or_tracker_url,
    is_allowed_subframe_download, is_binary_download_response, is_preintercept_bypassed,
    mark_preintercept_bypass, offscreen_window_xy, pick_capture_browser,
    resolve_chromium_capture_root, same_host_family, sanitize_flow_probe_result,
    validate_capture_target_url,
};

/// Structured errors returned by browser capture, CDP transport, and cookie extraction.
#[derive(Debug, Error)]
pub enum CaptureError {
    #[error("capture session cancelled")]
    Cancelled,
    #[error("capture browser manager is shut down")]
    ShutDown,
    #[error("no supported Chromium-based capture browser found")]
    NoBrowserAvailable,
    #[error("capture browser launch error: {0}")]
    Launch(String),
    #[error("active Chromium download stream in progress on another route: {0}")]
    ProxyRouteBusy(String),
    #[error("blocked or invalid capture URL: {0}")]
    InvalidUrl(String),
    #[error("CDP protocol error: {0}")]
    CdpProtocol(String),
    #[error("CDP command timed out: {0}")]
    CdpTimeout(String),
    #[error("CDP isolated world unavailable (refusing Main World fallback): {0}")]
    IsolatedWorldUnavailable(String),
    #[error("cookie error: {0}")]
    Cookie(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Other(String),
}

impl From<anyhow::Error> for CaptureError {
    fn from(err: anyhow::Error) -> Self {
        Self::Other(err.to_string())
    }
}

pub(crate) fn redact_headers_for_debug(
    headers: &HashMap<String, String>,
) -> BTreeMap<&str, &'static str> {
    headers.keys().map(|k| (k.as_str(), "<redacted>")).collect()
}

pub(crate) fn redact_secret_str(raw: &str) -> &'static str {
    if raw.is_empty() { "" } else { "<redacted>" }
}

pub(crate) fn redact_proxy_url_for_debug(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(parsed) = url::Url::parse(trimmed) {
        let has_creds = !parsed.username().is_empty() || parsed.password().is_some();
        let scheme = parsed.scheme();
        if let Some(host) = parsed.host_str() {
            let host_fmt = if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]")
            } else {
                host.to_string()
            };
            let port_part = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
            if has_creds {
                return format!("{scheme}://<redacted>@{host_fmt}{port_part}");
            }
            return format!("{scheme}://{host_fmt}{port_part}");
        }
    }
    "<redacted>".to_string()
}

/// Metadata passed to a `Browser.downloadWillBegin` HTTP probe-and-handoff callback.
#[derive(Clone, Serialize, Deserialize)]
pub struct PreInterceptInfo {
    pub guid: String,
    #[serde(default)]
    pub session_seq: u64,
    pub orig_url: String,
    pub url: String,
    pub filename: String,
    pub referer: String,
    pub user_agent: String,
    pub cookie_header: String,
    pub headers: HashMap<String, String>,
    pub host_key: String,
    pub route_id: String,
    pub premium_multi_chunk: bool,
}

impl fmt::Debug for PreInterceptInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreInterceptInfo")
            .field("guid", &self.guid)
            .field("session_seq", &self.session_seq)
            .field("orig_url", &self.orig_url)
            .field("url", &self.url)
            .field("filename", &self.filename)
            .field("referer", &self.referer)
            .field("user_agent", &self.user_agent)
            .field("cookie_header", &redact_secret_str(&self.cookie_header))
            .field("headers", &redact_headers_for_debug(&self.headers))
            .field("host_key", &self.host_key)
            .field("route_id", &self.route_id)
            .field("premium_multi_chunk", &self.premium_multi_chunk)
            .finish()
    }
}

/// Optional async callback invoked on `Browser.downloadWillBegin` so the native HTTP engine can
/// probe Range support and return `true` to cancel Chromium's single-stream download and take over.
pub type DownloadHandoffCallback =
    Arc<dyn Fn(PreInterceptInfo) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

/// Final metadata produced when a capture session resolves or downloads a file.
#[derive(Clone, Serialize, Deserialize)]
pub struct CaptureResult {
    pub orig_url: String,
    pub final_url: String,
    pub filename: String,
    pub referer: String,
    pub user_agent: String,
    pub cookie_header: String,
    pub headers: HashMap<String, String>,
    pub host_key: String,
    pub route_id: String,
    pub content_length: u64,
    pub supports_range: bool,
    pub downloaded_file: Option<PathBuf>,
}

impl fmt::Debug for CaptureResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaptureResult")
            .field("orig_url", &self.orig_url)
            .field("final_url", &self.final_url)
            .field("filename", &self.filename)
            .field("referer", &self.referer)
            .field("user_agent", &self.user_agent)
            .field("cookie_header", &redact_secret_str(&self.cookie_header))
            .field("headers", &redact_headers_for_debug(&self.headers))
            .field("host_key", &self.host_key)
            .field("route_id", &self.route_id)
            .field("content_length", &self.content_length)
            .field("supports_range", &self.supports_range)
            .field("downloaded_file", &self.downloaded_file)
            .finish()
    }
}

/// Live verdict sent back by the native HTTP download engine during a paused CDP Fetch pre-intercept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreInterceptVerdict {
    /// Native HTTP worker confirmed binary download; abort browser request and hand off cleanly.
    Claimed,
    /// Native HTTP worker hit single-slot contention (503/429/509/slot-busy HTML) while Chromium
    /// held the Response paused; abort Chromium first, wait 450ms, then emit `PreInterceptRetry`.
    SlotContention { reason: String },
    /// Negative verdict (HTML/403/timeout/non-binary); mark exact-URL bypass and resume Chromium.
    Rejected { reason: String },
}

/// Asynchronous lifecycle and interception events emitted by `CaptureSessionManager`.
pub enum CaptureEvent {
    /// Live capture UI status (probing, advancing, countdown, human_gate, streaming, idle).
    Activity(CaptureActivity),
    /// Paused CDP Fetch Request/Response awaiting a live pre-intercept verdict from the native engine.
    PreInterceptDownload {
        url: String,
        filename: String,
        referer: String,
        user_agent: String,
        cookie_header: String,
        headers: HashMap<String, String>,
        host_key: String,
        route_id: String,
        verdict_tx: oneshot::Sender<PreInterceptVerdict>,
    },
    /// Emitted after aborting Chromium's paused Response socket and waiting 450ms to clear single-slot contention.
    PreInterceptRetry {
        url: String,
        filename: String,
        referer: String,
        user_agent: String,
        cookie_header: String,
        headers: HashMap<String, String>,
        host_key: String,
        route_id: String,
        /// Optional confirmation channel so Chromium stays open until the retry actually claims the stream.
        verdict_tx: Option<oneshot::Sender<PreInterceptVerdict>>,
    },
    /// Fallback browser-managed stream started (`Browser.downloadWillBegin`).
    BrowserStreamStarted {
        guid: String,
        url: String,
        filename: String,
        total_bytes: u64,
        headers: HashMap<String, String>,
        host_key: String,
        route_id: String,
    },
    /// Fallback browser-managed stream progress (`Browser.downloadProgress`).
    BrowserStreamProgress {
        guid: String,
        received_bytes: u64,
        total_bytes: u64,
        speed_bps: f64,
    },
    /// Fallback browser-managed stream completed cleanly inside the verified staging directory.
    BrowserStreamFinished {
        guid: String,
        staging_path: PathBuf,
        filename: String,
        total_bytes: u64,
    },
    /// Fallback browser-managed stream failed or was cancelled.
    BrowserStreamFailed { guid: String, error: String },
    /// Strict 0-click human verification gate detected (Turnstile/reCAPTCHA/hCaptcha/Arkose/password).
    CaptchaRequired {
        url: String,
        host: String,
        message: String,
    },
    /// Host free-tier cooldown banner detected on page.
    CooldownDetected {
        orig_url: String,
        current_url: String,
        host_key: String,
        wait_seconds: u64,
        message: String,
    },
    /// Ad-shortener unwrap mode resolved a destination URL.
    UnwrappedUrl { url: String },
    /// Capture succeeded and produced a final download handoff or completed browser file.
    Completed(CaptureResult),
    /// Session cancelled by caller or superseded by a newer capture sequence.
    Cancelled,
    /// Terminal session error.
    Error(String),
}

impl fmt::Debug for CaptureEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Activity(act) => f.debug_tuple("Activity").field(act).finish(),
            Self::PreInterceptDownload {
                url,
                filename,
                referer,
                user_agent,
                cookie_header,
                headers,
                host_key,
                route_id,
                verdict_tx: _,
            } => f
                .debug_struct("PreInterceptDownload")
                .field("url", url)
                .field("filename", filename)
                .field("referer", referer)
                .field("user_agent", user_agent)
                .field("cookie_header", &redact_secret_str(cookie_header))
                .field("headers", &redact_headers_for_debug(headers))
                .field("host_key", host_key)
                .field("route_id", route_id)
                .field("verdict_tx", &"<oneshot::Sender>")
                .finish(),
            Self::PreInterceptRetry {
                url,
                filename,
                referer,
                user_agent,
                cookie_header,
                headers,
                host_key,
                route_id,
                verdict_tx: _,
            } => f
                .debug_struct("PreInterceptRetry")
                .field("url", url)
                .field("filename", filename)
                .field("referer", referer)
                .field("user_agent", user_agent)
                .field("cookie_header", &redact_secret_str(cookie_header))
                .field("headers", &redact_headers_for_debug(headers))
                .field("host_key", host_key)
                .field("route_id", route_id)
                .field("verdict_tx", &"<Option<oneshot::Sender>>")
                .finish(),
            Self::BrowserStreamStarted {
                guid,
                url,
                filename,
                total_bytes,
                headers,
                host_key,
                route_id,
            } => f
                .debug_struct("BrowserStreamStarted")
                .field("guid", guid)
                .field("url", url)
                .field("filename", filename)
                .field("total_bytes", total_bytes)
                .field("headers", &redact_headers_for_debug(headers))
                .field("host_key", host_key)
                .field("route_id", route_id)
                .finish(),
            Self::BrowserStreamProgress {
                guid,
                received_bytes,
                total_bytes,
                speed_bps,
            } => f
                .debug_struct("BrowserStreamProgress")
                .field("guid", guid)
                .field("received_bytes", received_bytes)
                .field("total_bytes", total_bytes)
                .field("speed_bps", speed_bps)
                .finish(),
            Self::BrowserStreamFinished {
                guid,
                staging_path,
                filename,
                total_bytes,
            } => f
                .debug_struct("BrowserStreamFinished")
                .field("guid", guid)
                .field("staging_path", staging_path)
                .field("filename", filename)
                .field("total_bytes", total_bytes)
                .finish(),
            Self::BrowserStreamFailed { guid, error } => f
                .debug_struct("BrowserStreamFailed")
                .field("guid", guid)
                .field("error", error)
                .finish(),
            Self::CaptchaRequired { url, host, message } => f
                .debug_struct("CaptchaRequired")
                .field("url", url)
                .field("host", host)
                .field("message", message)
                .finish(),
            Self::CooldownDetected {
                orig_url,
                current_url,
                host_key,
                wait_seconds,
                message,
            } => f
                .debug_struct("CooldownDetected")
                .field("orig_url", orig_url)
                .field("current_url", current_url)
                .field("host_key", host_key)
                .field("wait_seconds", wait_seconds)
                .field("message", message)
                .finish(),
            Self::UnwrappedUrl { url } => f.debug_struct("UnwrappedUrl").field("url", url).finish(),
            Self::Completed(res) => f.debug_tuple("Completed").field(res).finish(),
            Self::Cancelled => f.write_str("Cancelled"),
            Self::Error(e) => f.debug_tuple("Error").field(e).finish(),
        }
    }
}

/// Compile-time embedded v1.8.14 hardened browser capture JavaScript & CSS assets.
pub mod js_assets {
    use std::sync::OnceLock;

    pub const PRELUDE_TOKEN: &str = "/* __AETHER_CAP_PRELUDE__ */";

    pub const DOMAIN_GATE_PRELUDE_JS: &str = include_str!("../assets/js/domain_gate_prelude.js");
    pub const CMP_HIDE_CSS: &str = include_str!("../assets/js/cmp_hide.css");
    pub const CMP_AUTO_REJECT_RAW_JS: &str = include_str!("../assets/js/cmp_auto_reject.js");
    pub const ANTI_OVERLAY_GUARD_RAW_JS: &str = include_str!("../assets/js/anti_overlay_guard.js");
    pub const FLOW_ASSISTANT_PROBE_RAW_JS: &str =
        include_str!("../assets/js/flow_assistant_probe.js");
    pub const HIDDEN_PROBE_RAW_JS: &str = include_str!("../assets/js/hidden_probe.js");

    pub const HUMAN_GATE_CSS_SELECTOR: &str = concat!(
        r#"iframe[src*="challenges.cloudflare.com"],iframe[src*="turnstile"],iframe[src*="hcaptcha"],"#,
        r#"iframe[src*="recaptcha"],iframe[src*="arkoselabs"],iframe[src*="funcaptcha"],"#,
        r#"iframe[src*="geetest"],iframe[src*="friendlycaptcha"],.cf-turnstile,#turnstile-wrapper,"#,
        r#".h-captcha,.g-recaptcha,.frc-captcha,altcha-widget,#cf-challenge-running,"#,
        r#"#challenge-running,#challenge-stage,.captcha_code,input[name="cf-turnstile-response"],"#,
        r#"[id^="cf-chl-widget-"]"#
    );

    /// Replace `/* __AETHER_CAP_PRELUDE__ */` with `DOMAIN_GATE_PRELUDE_JS`.
    pub fn expand_prelude(raw: &str) -> String {
        if raw.contains(PRELUDE_TOKEN) {
            raw.replace(PRELUDE_TOKEN, DOMAIN_GATE_PRELUDE_JS)
        } else {
            raw.to_string()
        }
    }

    /// Build the human-gate-safe CMP banner CSS injector script.
    pub fn build_cmp_css_injector_js(css_text: &str) -> String {
        let sel_json = serde_json::to_string(HUMAN_GATE_CSS_SELECTOR)
            .expect("static selector serializes to JSON");
        let css_json = serde_json::to_string(css_text).expect("static CSS text serializes to JSON");
        format!(
            "(() => {{\n\
              const injectCmpCss = () => {{\n\
                try {{\n\
                  if (document.querySelector({sel_json})) return;\n\
                  const root = document.head || document.documentElement;\n\
                  if (!root || root.querySelector('style[data-aether-cmp]')) return;\n\
                  const st = document.createElement('style');\n\
                  st.setAttribute('data-aether-cmp', '1');\n\
                  st.textContent = {css_json};\n\
                  root.appendChild(st);\n\
                }} catch (_) {{}}\n\
              }};\n\
              if (document.readyState === 'loading') {{\n\
                document.addEventListener('DOMContentLoaded', injectCmpCss, {{ once: true }});\n\
              }} else {{\n\
                injectCmpCss();\n\
              }}\n\
            }})();"
        )
    }

    pub fn cmp_css_injector_js() -> &'static str {
        static CELL: OnceLock<String> = OnceLock::new();
        CELL.get_or_init(|| build_cmp_css_injector_js(CMP_HIDE_CSS))
    }

    pub fn cmp_auto_reject_js() -> &'static str {
        static CELL: OnceLock<String> = OnceLock::new();
        CELL.get_or_init(|| expand_prelude(CMP_AUTO_REJECT_RAW_JS))
    }

    pub fn anti_overlay_guard_js() -> &'static str {
        static CELL: OnceLock<String> = OnceLock::new();
        CELL.get_or_init(|| expand_prelude(ANTI_OVERLAY_GUARD_RAW_JS))
    }

    pub fn flow_assistant_probe_js() -> &'static str {
        static CELL: OnceLock<String> = OnceLock::new();
        CELL.get_or_init(|| expand_prelude(FLOW_ASSISTANT_PROBE_RAW_JS))
    }

    pub fn hidden_probe_js() -> &'static str {
        static CELL: OnceLock<String> = OnceLock::new();
        CELL.get_or_init(|| expand_prelude(HIDDEN_PROBE_RAW_JS))
    }

    /// Composite new-document guard script matching v1.8.14 `CHROMIUM_NEW_DOC_GUARD_JS`.
    pub fn chromium_new_doc_guard_js() -> &'static str {
        static CELL: OnceLock<String> = OnceLock::new();
        CELL.get_or_init(|| {
            format!(
                "window.__aetherCdpTrustedClick = true;\n{}\n{}\n{}",
                cmp_css_injector_js(),
                cmp_auto_reject_js(),
                anti_overlay_guard_js()
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::js_assets;

    #[test]
    fn embedded_js_and_css_assets_expand_prelude_cleanly() {
        assert!(!js_assets::DOMAIN_GATE_PRELUDE_JS.trim().is_empty());
        assert!(!js_assets::CMP_HIDE_CSS.trim().is_empty());
        assert!(!js_assets::CMP_AUTO_REJECT_RAW_JS.trim().is_empty());
        assert!(!js_assets::ANTI_OVERLAY_GUARD_RAW_JS.trim().is_empty());
        assert!(!js_assets::FLOW_ASSISTANT_PROBE_RAW_JS.trim().is_empty());
        assert!(!js_assets::HIDDEN_PROBE_RAW_JS.trim().is_empty());

        for expanded in [
            js_assets::cmp_auto_reject_js(),
            js_assets::anti_overlay_guard_js(),
            js_assets::flow_assistant_probe_js(),
            js_assets::hidden_probe_js(),
            js_assets::chromium_new_doc_guard_js(),
        ] {
            assert!(
                !expanded.contains(js_assets::PRELUDE_TOKEN),
                "prelude placeholder must be fully expanded"
            );
            assert!(
                expanded.contains("AD_DOMAINS"),
                "expanded script must contain domain_gate_prelude definitions"
            );
        }

        let guard = js_assets::chromium_new_doc_guard_js();
        assert!(guard.contains("window.__aetherCdpTrustedClick = true;"));
        assert!(guard.contains("data-aether-cmp"));
        assert!(guard.contains("__aetherOverlayGuardInstalled"));
    }

    #[test]
    fn embedded_js_assets_include_ancestor_and_prototype_hardening() {
        let prelude = js_assets::DOMAIN_GATE_PRELUDE_JS;
        for sym in [
            "_nativeReflectApply",
            "_nativeError",
            "_nativeRegExpExec",
            "_nativeSetHas",
            "_nativeSetAdd",
            "_nativeDecodeURIComponent",
            "_nativeAssignedSlotGet",
            "_safeAssignedSlot",
            "_safeNodeType",
            "_safeIsElement",
            "_safeTagName",
            "_safeParentElement",
            "_safeParentNode",
            "_safeOwnerDoc",
            "_safeGetRootNode",
            "_safeShadowHost",
            "_safeGetAttrRaw",
            "_safeHasAttr",
            "_safeComposedParent",
            "_safeDocQs",
            "_safeDocQsa",
            "_safeDocBody",
            "_safeDocTitle",
            "_safeDocElement",
            "_safeElementFromPoint",
            "_safeShadowRoot",
            "_safeInnerText",
            "_safeTextContent",
            "_safeReadText",
            "_safeChildNodes",
            "_safeQs",
            "_safeSetAttr",
            "_safeClick",
            "_safeElDisabled",
            "_safeQsa",
            "_safeSplitAsciiWs",
            "_stripUrlHash",
            "_parseJavascriptUrlBodies",
            "_nativeUrlGetters",
            "_safeSplitStr",
            "_safeRegexTest",
            "_safeLocationHostname",
            "_safeLocationHref",
        ] {
            assert!(
                prelude.contains(sym),
                "domain_gate_prelude.js must define intrinsic-safe helper `{sym}`"
            );
        }
        assert!(
            !prelude.contains("list.some(") && !prelude.contains("ALIAS_GROUPS.some("),
            "domain_gate_prelude.js must not rely on tamperable Array.prototype.some"
        );
        assert!(
            !prelude.contains("SHARED_HOSTING_SET.has("),
            "domain_gate_prelude.js must not rely on tamperable Set.prototype.has"
        );
        assert!(
            !prelude.contains("Boolean(") && !prelude.contains("new Error("),
            "domain_gate_prelude.js must not call bare Boolean(...) or new Error(...)"
        );

        let guard = js_assets::ANTI_OVERLAY_GUARD_RAW_JS;
        for sym in [
            "_safeStartsWith",
            "_safeIncludes",
            "_safeRegexTest",
            "_safeLocationHostname",
            "_safeLocationHref",
            "_safeDocQs",
            "_safeDocQsa",
            "_safeDocElement",
            "_safeSetAttr",
            "_safeReadText",
            "_safeComposedParent",
            "safeTarget",
            "safeFeatures",
            "safeUrl = u.href || raw",
        ] {
            assert!(
                guard.contains(sym),
                "anti_overlay_guard.js must use intrinsic-safe helper `{sym}`"
            );
        }
        assert!(
            !guard.contains("q.includes(")
                && !guard.contains("rawLow.startsWith(")
                && !guard.contains("DIRECT_BIN_EXT_RE.test(")
                && !guard.contains("document.querySelector(")
                && !guard.contains("document.documentElement")
                && !guard.contains("Boolean("),
            "anti_overlay_guard.js must not call uncaptured String/RegExp/Document methods or bare Boolean("
        );

        let flow = js_assets::FLOW_ASSISTANT_PROBE_RAW_JS;
        for sym in [
            "getComposedParent",
            "_safeComposedParent",
            "_safeShadowRoot",
            "_safeDocTitle",
            "_safeDocBody",
            "_safeDocElement",
            "_safeElementFromPoint",
            "_safeReadText",
            "_safeChildNodes",
            "_safeQs",
            "_safeSetAttr",
            "_safeClick",
            "_safeElDisabled",
            "hasUnsafeInteractiveAncestor",
            "inspectInlineJsHandler",
            "isPingAttrSafe",
            "if (!isSafeFreeElement(cb)) continue;",
            "assignedElements",
            "_parseJavascriptUrlBodies",
            "guard < 256",
            "onfocusin",
            "onsubmit",
            "onformdata",
            "onreset",
            "onclose",
            "[ping]",
            "[onsubmit]",
            "[onformdata]",
            "[onreset]",
            "details[name]",
            "checkFormAncestorDialogsSafe",
            "checkDetailsNameGroupSafe",
            "_stripUrlHash",
        ] {
            assert!(
                flow.contains(sym),
                "flow_assistant_probe.js must include `{sym}`"
            );
        }
        assert!(
            !flow.contains(".shadowRoot")
                && !flow.contains("document.title")
                && !flow.contains("document.body")
                && !flow.contains("document.documentElement"),
            "flow_assistant_probe.js must use clobber-immune _safe* helpers instead of bare .shadowRoot/document.title/body/documentElement"
        );

        let hidden = js_assets::HIDDEN_PROBE_RAW_JS;
        for sym in [
            "getComposedParent",
            "_safeComposedParent",
            "_safeShadowRoot",
            "_safeDocTitle",
            "_safeDocBody",
            "_safeReadText",
            "_safeChildNodes",
            "_safeClick",
            "_safeElDisabled",
            "hasUnsafeHiddenAncestor",
            "inspectInlineJsHandler",
            "isPingAttrSafe",
            "_stripUrlHash",
            "_parseJavascriptUrlBodies",
            "guard < 256",
            "onfocusin",
            "onsubmit",
            "onformdata",
            "onreset",
            "onclose",
            "checkHiddenFormAncestorDialogsSafe",
            "checkDetailsNameGroupSafe",
        ] {
            assert!(hidden.contains(sym), "hidden_probe.js must include `{sym}`");
        }
        assert!(
            !hidden.contains(".shadowRoot")
                && !hidden.contains("document.title")
                && !hidden.contains("document.body")
                && !hidden.contains("document.documentElement"),
            "hidden_probe.js must use clobber-immune _safe* helpers instead of bare .shadowRoot/document.title/body/documentElement"
        );

        let cmp = js_assets::CMP_AUTO_REJECT_RAW_JS;
        for sym in [
            "_cmpIsSafeRejectClick",
            "_cmpComposedParent",
            "_cmpIsPingAttrSafe",
            "_safeAssignedSlot",
            "_safeSplitAsciiWs",
            "_nativeError",
            "_stripUrlHash",
            "_parseJavascriptUrlBodies",
            "guard < 256",
            "onfocusin",
            "onsubmit",
            "onformdata",
            "onreset",
            "onclose",
            "_cmpGetAttrRaw",
            "_cmpCheckFormAncestorDialogsSafe",
            "_cmpCheckDetailsNameGroupSafe",
            "_cmpListLen",
            "_nativeHtmlCollLenGet",
            "_nativeNodeListLenGet",
            "_nativeNodeParentElementGet",
            "_nativeNodeParentNodeGet",
            "_nativeElTagNameGet",
            "_nativeElClosest",
            "_nativeDocQs",
            "_nativeDocGetById",
            "_nativeFormPropGetters",
            "_cmpIsNotDisplayHidden",
        ] {
            assert!(cmp.contains(sym), "cmp_auto_reject.js must include `{sym}`");
        }
        assert!(
            !cmp.contains("document.querySelector(")
                && !cmp.contains("document.querySelectorAll(")
                && !cmp.contains("Boolean(")
                && !cmp.contains("new Error("),
            "cmp_auto_reject.js must use captured native querySelector/querySelectorAll helpers and must not call bare Boolean(...) or new Error(...)"
        );
    }

    #[test]
    fn node_js_security_behavioral_suite_passes() {
        use std::path::Path;
        use std::process::Command;

        let in_ci = std::env::var_os("CI").is_some();
        match Command::new("node").arg("--version").output() {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                assert!(
                    !in_ci,
                    "Node.js is required in CI for the capture JS security suite (node --version exited with {})",
                    out.status
                );
                eprintln!(
                    "skipping Node.js JS security suite (node --version exited with {})",
                    out.status
                );
                return;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                assert!(
                    !in_ci,
                    "Node.js is required in CI for the capture JS security suite (`node` not found in PATH)"
                );
                eprintln!("skipping Node.js JS security suite (`node` not found in PATH)");
                return;
            }
            Err(err) => panic!("failed to probe `node`: {err}"),
        }

        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let js_dir = manifest_dir.join("assets").join("js");
        for file in [
            "domain_gate_prelude.js",
            "cmp_auto_reject.js",
            "anti_overlay_guard.js",
            "flow_assistant_probe.js",
            "hidden_probe.js",
        ] {
            let path = js_dir.join(file);
            let out = Command::new("node")
                .arg("--check")
                .arg(&path)
                .output()
                .expect("spawn node --check");
            assert!(
                out.status.success(),
                "node --check failed for {}: {}",
                path.display(),
                String::from_utf8_lossy(&out.stderr)
            );
        }

        let test_script = manifest_dir.join("tests").join("js_security_test.js");
        let out = Command::new("node")
            .arg(&test_script)
            .output()
            .expect("spawn node js_security_test.js");
        assert!(
            out.status.success(),
            "Node.js security suite failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn redacting_debug_on_capture_result_event_and_preintercept_info() {
        use super::*;
        let mut headers = HashMap::new();
        headers.insert("Cookie".into(), "auth=SECRET_HDR_COOKIE_999".into());
        headers.insert("Authorization".into(), "Bearer SECRET_BEARER_777".into());

        let res = CaptureResult {
            orig_url: "https://host.example/dl".into(),
            final_url: "https://cdn.host.example/file.zip".into(),
            filename: "file.zip".into(),
            referer: "https://host.example/dl".into(),
            user_agent: "Chrome/131".into(),
            cookie_header: "sid=SECRET_COOKIE_HDR_111".into(),
            headers: headers.clone(),
            host_key: "host".into(),
            route_id: "direct".into(),
            content_length: 1234,
            supports_range: true,
            downloaded_file: None,
        };
        let res_dbg = format!("{res:?}");
        assert!(res_dbg.contains("<redacted>"));
        assert!(!res_dbg.contains("SECRET_COOKIE_HDR_111"));
        assert!(!res_dbg.contains("SECRET_HDR_COOKIE_999"));
        assert!(!res_dbg.contains("SECRET_BEARER_777"));

        let info = PreInterceptInfo {
            guid: "G-1".into(),
            session_seq: 1,
            orig_url: "https://host.example/dl".into(),
            url: "https://cdn.host.example/file.zip".into(),
            filename: "file.zip".into(),
            referer: "https://host.example/dl".into(),
            user_agent: "Chrome/131".into(),
            cookie_header: "sid=SECRET_INFO_COOKIE_222".into(),
            headers: headers.clone(),
            host_key: "host".into(),
            route_id: "direct".into(),
            premium_multi_chunk: false,
        };
        let info_dbg = format!("{info:?}");
        assert!(info_dbg.contains("<redacted>"));
        assert!(!info_dbg.contains("SECRET_INFO_COOKIE_222"));
        assert!(!info_dbg.contains("SECRET_BEARER_777"));

        let (vtx, _vrx) = oneshot::channel();
        let evs = [
            CaptureEvent::PreInterceptDownload {
                url: "https://cdn.host.example/file.zip".into(),
                filename: "file.zip".into(),
                referer: "https://host.example/".into(),
                user_agent: "Chrome/131".into(),
                cookie_header: "sid=SECRET_EV_COOKIE_333".into(),
                headers: headers.clone(),
                host_key: "host".into(),
                route_id: "direct".into(),
                verdict_tx: vtx,
            },
            CaptureEvent::PreInterceptRetry {
                url: "https://cdn.host.example/file.zip".into(),
                filename: "file.zip".into(),
                referer: "https://host.example/".into(),
                user_agent: "Chrome/131".into(),
                cookie_header: "sid=SECRET_EV_COOKIE_333".into(),
                headers: headers.clone(),
                host_key: "host".into(),
                route_id: "direct".into(),
                verdict_tx: None,
            },
            CaptureEvent::BrowserStreamStarted {
                guid: "G-2".into(),
                url: "https://cdn.host.example/file.zip".into(),
                filename: "file.zip".into(),
                total_bytes: 99,
                headers,
                host_key: "host".into(),
                route_id: "direct".into(),
            },
            CaptureEvent::Completed(res),
        ];
        for ev in evs {
            let dbg = format!("{ev:?}");
            assert!(dbg.contains("<redacted>"), "expected redaction in {dbg}");
            assert!(!dbg.contains("SECRET_EV_COOKIE_333"));
            assert!(!dbg.contains("SECRET_COOKIE_HDR_111"));
            assert!(!dbg.contains("SECRET_HDR_COOKIE_999"));
            assert!(!dbg.contains("SECRET_BEARER_777"));
        }

        assert_eq!(
            redact_proxy_url_for_debug("socks5h://alice:s3cr3tPass!@proxy.example:1080"),
            "socks5h://<redacted>@proxy.example:1080"
        );
        assert_eq!(
            redact_proxy_url_for_debug("http://127.0.0.1:8080"),
            "http://127.0.0.1:8080"
        );
    }
}
