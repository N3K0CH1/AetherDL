// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Real Chromium CDP browser capture, isolated-world Flow Assistant automation,
//! security policies, and browser/Netscape cookie management for AetherDL 2.0.

pub mod cdp;
pub mod chromium;
pub mod cookies;
pub mod policy;

use std::collections::HashMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::oneshot;

pub use aether_core::models::{CaptureActivity, CaptureBrowserOption, RouteSpec};
pub use cdp::{validate_cdp_ws_url, CdpClient, CdpEvent};
pub use chromium::{CaptureSessionManager, CaptureSessionRequest};
pub use cookies::{
    capture_cookies_path, clear_capture_cookies, cookie_header_for_url, detect_cookie_browsers,
    load_browser_cookies, load_capture_cookies, parse_netscape_cookies, save_capture_cookies,
    write_netscape_cookies_file, CookieBrowserInfo, StoredCookie,
};
pub use policy::{
    detect_capture_browsers, is_ad_or_tracker_url, is_allowed_subframe_download,
    is_binary_download_response, is_preintercept_bypassed, mark_preintercept_bypass,
    offscreen_window_xy, pick_capture_browser, resolve_chromium_capture_root, same_host_family,
    sanitize_flow_probe_result, validate_capture_target_url, CaptureBrowserDetection,
    CaptureBrowserKind, CaptureBrowserSpec, FlowProbeState, SanitizedFlowProbe,
    CDP_BLOCKED_AD_URL_PATTERNS,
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

/// Final metadata produced when a capture session resolves or downloads a file.
#[derive(Debug, Clone, Serialize, Deserialize)]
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
#[derive(Debug)]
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

/// Compile-time embedded v1.8.14 hardened browser capture JavaScript & CSS assets.
pub mod js_assets {
    use std::sync::OnceLock;

    pub const PRELUDE_TOKEN: &str = "/* __AETHER_CAP_PRELUDE__ */";

    pub const DOMAIN_GATE_PRELUDE_JS: &str =
        include_str!("../assets/js/domain_gate_prelude.js");
    pub const CMP_HIDE_CSS: &str = include_str!("../assets/js/cmp_hide.css");
    pub const CMP_AUTO_REJECT_RAW_JS: &str = include_str!("../assets/js/cmp_auto_reject.js");
    pub const ANTI_OVERLAY_GUARD_RAW_JS: &str =
        include_str!("../assets/js/anti_overlay_guard.js");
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
        let css_json =
            serde_json::to_string(css_text).expect("static CSS text serializes to JSON");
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
            assert!(
                hidden.contains(sym),
                "hidden_probe.js must include `{sym}`"
            );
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
            assert!(
                cmp.contains(sym),
                "cmp_auto_reject.js must include `{sym}`"
            );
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

        match Command::new("node").arg("--version").output() {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                eprintln!(
                    "skipping Node.js JS security suite (node --version exited with {})",
                    out.status
                );
                return;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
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
}
