# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Loader for standalone browser capture & WebView2 JavaScript/CSS assets."""

from __future__ import annotations

from functools import lru_cache
import json
from pathlib import Path
import sys

_PRELUDE_TOKEN = "/* __AETHER_CAP_PRELUDE__ */"

HUMAN_GATE_CSS_SELECTOR: str = (
    'iframe[src*="challenges.cloudflare.com"],iframe[src*="turnstile"],iframe[src*="hcaptcha"],'
    'iframe[src*="recaptcha"],iframe[src*="arkoselabs"],iframe[src*="funcaptcha"],'
    'iframe[src*="geetest"],iframe[src*="friendlycaptcha"],.cf-turnstile,#turnstile-wrapper,'
    '.h-captcha,.g-recaptcha,.frc-captcha,altcha-widget,#cf-challenge-running,'
    '#challenge-running,#challenge-stage,.captcha_code,input[name="cf-turnstile-response"],'
    '[id^="cf-chl-widget-"]'
)


def _resolve_capture_js_dir() -> Path:
    """Resolve `aether_dl/capture/js` across frozen PyInstaller `_MEIPASS` bundles and source checkouts."""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        bundled = Path(meipass) / "aether_dl" / "capture" / "js"
        if bundled.is_dir():
            return bundled
    return Path(__file__).resolve().parent / "js"


@lru_cache(maxsize=16)
def load_capture_asset(filename: str) -> str:
    """Read and cache a UTF-8 `.js` or `.css` asset from `aether_dl/capture/js/`."""
    clean_name = str(filename or "")
    if not clean_name or "/" in clean_name or "\\" in clean_name or clean_name in (".", "..") or ".." in clean_name:
        raise ValueError(f"Invalid capture asset filename: {filename!r}")
    js_dir = _resolve_capture_js_dir().resolve()
    target = (js_dir / clean_name).resolve()
    if not target.is_relative_to(js_dir) or not target.is_file():
        raise ValueError(f"Capture asset path outside asset directory: {filename!r}")
    raw = target.read_text(encoding="utf-8")
    if _PRELUDE_TOKEN in raw:
        prelude = (js_dir / "domain_gate_prelude.js").read_text(encoding="utf-8")
        raw = raw.replace(_PRELUDE_TOKEN, prelude)
    return raw


def build_cmp_css_injector_js(css_text: str) -> str:
    """Build a human-gate-safe CMP banner CSS injector script shared by WebKitGTK and Chromium CDP."""
    return (
        "(() => {\n"
        "  const injectCmpCss = () => {\n"
        "    try {\n"
        f"      if (document.querySelector({json.dumps(HUMAN_GATE_CSS_SELECTOR)})) return;\n"
        "      const root = document.head || document.documentElement;\n"
        "      if (!root || root.querySelector('style[data-aether-cmp]')) return;\n"
        "      const st = document.createElement('style');\n"
        "      st.setAttribute('data-aether-cmp', '1');\n"
        f"      st.textContent = {json.dumps(css_text)};\n"
        "      root.appendChild(st);\n"
        "    } catch (_) {}\n"
        "  };\n"
        "  if (document.readyState === 'loading') {\n"
        "    document.addEventListener('DOMContentLoaded', injectCmpCss, { once: true });\n"
        "  } else {\n"
        "    injectCmpCss();\n"
        "  }\n"
        "})();"
    )


CMP_HIDE_CSS: str = load_capture_asset("cmp_hide.css")
CMP_CSS_INJECTOR_JS: str = build_cmp_css_injector_js(CMP_HIDE_CSS)
CMP_AUTO_REJECT_JS: str = load_capture_asset("cmp_auto_reject.js")
ANTI_OVERLAY_POPUP_GUARD_JS: str = load_capture_asset("anti_overlay_guard.js")
FLOW_ASSISTANT_PROBE_JS: str = load_capture_asset("flow_assistant_probe.js")
HIDDEN_PROBE_JS: str = load_capture_asset("hidden_probe.js")
WEBKIT_SHIM_JS: str = load_capture_asset("webview2_shim.js")

CHROMIUM_NEW_DOC_GUARD_JS: str = (
    "window.__aetherCdpTrustedClick = true;\n"
    + CMP_CSS_INJECTOR_JS
    + "\n"
    + CMP_AUTO_REJECT_JS
    + "\n"
    + ANTI_OVERLAY_POPUP_GUARD_JS
)
