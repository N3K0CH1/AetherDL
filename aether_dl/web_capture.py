# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Compatibility facade for the modular `aether_dl.capture` browser verification & interception package."""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys

import httpx

from .capture.cdp_client import (
    _CdpWebSocket,
    _chromium_capture_root,
    _free_local_port,
    _is_internal_browser_url,
    _signal_process_group,
    _terminate_process_tree,
)
from .capture.chromium_manager import ChromiumCaptureManager
from .capture.js_loader import (
    ANTI_OVERLAY_POPUP_GUARD_JS,
    CHROMIUM_NEW_DOC_GUARD_JS,
    CMP_AUTO_REJECT_JS,
    CMP_CSS_INJECTOR_JS,
    CMP_HIDE_CSS,
    FLOW_ASSISTANT_PROBE_JS,
    HIDDEN_PROBE_JS,
)
from .capture.policy import (
    CAPTURE_BROWSER_PRIORITY,
    CDP_BLOCKED_AD_URL_PATTERNS,
    CONTENT_BLOCKER_RULES_JSON,
    ChromiumProxyBusyError,
    Gio,
    GLib,
    Gtk,
    HUMAN_GATE_BANNER_TEXT,
    VALID_CAPTURE_BROWSERS,
    WebKit,
    _HAS_WEBKIT_GTK,
    _cookie_header_for_url,
    _extract_route_meta,
    _find_browser_binary,
    _find_flatpak_app,
    _find_windows_browser_binary,
    _friendly_package_name,
    _guess_preintercept_filename,
    _has_webkit_gtk,
    _make_capture_download_item,
    _probe_with_optional_proxy,
    _registrable_domain,
    _resolve_chromium_proxy_endpoint,
    _same_host_family,
    _webkit_proxy_uri_from_route,
    classify_cdp_response_download,
    classify_hidden_probe_action,
    detect_capture_browsers,
    is_allowed_capture_navigation,
    is_known_ad_url,
    is_preintercept_bypassed,
    is_preintercept_download_url,
    mark_preintercept_bypass,
    should_handoff_to_http,
    should_keep_browser_stream,
    should_use_hidden_first,
)
from .capture.session_manager import CaptureSessionManager
from .capture.webkit_manager import AetherCaptureWindow, _session_dirs
from .cookies import clear_capture_cookies, save_capture_cookies
from .fs_io import _safe_rmtree
from .models import _sanitize_route_label
from .net_utils import probe_http
from .platform_utils import data_home

__all__ = [
    "ANTI_OVERLAY_POPUP_GUARD_JS",
    "AetherCaptureWindow",
    "CAPTURE_BROWSER_PRIORITY",
    "CDP_BLOCKED_AD_URL_PATTERNS",
    "CHROMIUM_NEW_DOC_GUARD_JS",
    "CMP_AUTO_REJECT_JS",
    "CMP_CSS_INJECTOR_JS",
    "CMP_HIDE_CSS",
    "CONTENT_BLOCKER_RULES_JSON",
    "CaptureSessionManager",
    "ChromiumCaptureManager",
    "ChromiumProxyBusyError",
    "FLOW_ASSISTANT_PROBE_JS",
    "Gio",
    "GLib",
    "Gtk",
    "HIDDEN_PROBE_JS",
    "HUMAN_GATE_BANNER_TEXT",
    "VALID_CAPTURE_BROWSERS",
    "WebKit",
    "_CdpWebSocket",
    "_HAS_WEBKIT_GTK",
    "_chromium_capture_root",
    "_cookie_header_for_url",
    "_extract_route_meta",
    "_find_browser_binary",
    "_find_flatpak_app",
    "_find_windows_browser_binary",
    "_free_local_port",
    "_friendly_package_name",
    "_guess_preintercept_filename",
    "_has_webkit_gtk",
    "_is_internal_browser_url",
    "_make_capture_download_item",
    "_probe_with_optional_proxy",
    "_registrable_domain",
    "_resolve_chromium_proxy_endpoint",
    "_safe_rmtree",
    "_same_host_family",
    "_sanitize_route_label",
    "_session_dirs",
    "_signal_process_group",
    "_terminate_process_tree",
    "_webkit_proxy_uri_from_route",
    "classify_cdp_response_download",
    "classify_hidden_probe_action",
    "clear_capture_cookies",
    "data_home",
    "detect_capture_browsers",
    "httpx",
    "is_allowed_capture_navigation",
    "is_known_ad_url",
    "is_preintercept_bypassed",
    "is_preintercept_download_url",
    "mark_preintercept_bypass",
    "os",
    "probe_http",
    "save_capture_cookies",
    "should_handoff_to_http",
    "should_keep_browser_stream",
    "should_use_hidden_first",
    "shutil",
    "socket",
    "subprocess",
    "sys",
]
