# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Shared dual-patch hook trampolines for browser capture modules (`aether_dl.capture.*`)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..cookies import (
    clear_capture_cookies as _orig_clear_capture_cookies,
    save_capture_cookies as _orig_save_capture_cookies,
)
from ..fs_io import _resolve_facade_attr
from ..platform_utils import data_home as _orig_data_home
from .cdp_client import (
    _chromium_capture_root as _orig_chromium_capture_root,
    _free_local_port as _orig_free_local_port,
    _terminate_process_tree as _orig_terminate_process_tree,
)
from .policy import (
    GLib as _OrigGLib,
    Gtk as _OrigGtk,
    WebKit as _OrigWebKit,
    _has_webkit_gtk as _orig_has_webkit_gtk,
    _probe_with_optional_proxy as _orig_probe_with_optional_proxy,
    detect_capture_browsers as _orig_detect_capture_browsers,
    is_preintercept_download_url as _orig_is_preintercept_download_url,
    should_handoff_to_http as _orig_should_handoff_to_http,
    should_keep_browser_stream as _orig_should_keep_browser_stream,
    should_use_hidden_first as _orig_should_use_hidden_first,
)


def _wc_hook(attr_name: str, orig_val: Any, source_module: str | None = None) -> Any:
    return _resolve_facade_attr("aether_dl.web_capture", attr_name, orig_val, orig_val, source_module)


def _get_glib() -> Any:
    return _wc_hook("GLib", _OrigGLib, "aether_dl.capture.policy")


def _get_gtk() -> Any:
    return _wc_hook("Gtk", _OrigGtk, "aether_dl.capture.policy")


def _get_webkit() -> Any:
    return _wc_hook("WebKit", _OrigWebKit, "aether_dl.capture.policy")


def _has_webkit_gtk() -> bool:
    return bool(_wc_hook("_has_webkit_gtk", _orig_has_webkit_gtk, "aether_dl.capture.policy")())


def detect_capture_browsers(preferred: str = "auto") -> dict[str, Any]:
    return _wc_hook("detect_capture_browsers", _orig_detect_capture_browsers, "aether_dl.capture.policy")(preferred)


def data_home() -> Path:
    return _wc_hook("data_home", _orig_data_home, "aether_dl.platform_utils")()


def clear_capture_cookies() -> Any:
    return _wc_hook("clear_capture_cookies", _orig_clear_capture_cookies, "aether_dl.cookies")()


def save_capture_cookies(cookies: list[dict[str, Any]]) -> Any:
    return _wc_hook("save_capture_cookies", _orig_save_capture_cookies, "aether_dl.cookies")(cookies)


def _chromium_capture_root() -> Path:
    return _wc_hook("_chromium_capture_root", _orig_chromium_capture_root, "aether_dl.capture.cdp_client")()


def _free_local_port() -> int:
    return int(_wc_hook("_free_local_port", _orig_free_local_port, "aether_dl.capture.cdp_client")())


def _terminate_process_tree(proc: Any, **kwargs: Any) -> None:
    _wc_hook("_terminate_process_tree", _orig_terminate_process_tree, "aether_dl.capture.cdp_client")(proc, **kwargs)


def _probe_with_optional_proxy(*args: Any, **kwargs: Any) -> dict[str, Any]:
    return _wc_hook("_probe_with_optional_proxy", _orig_probe_with_optional_proxy, "aether_dl.capture.policy")(
        *args, **kwargs
    )


def is_preintercept_download_url(*args: Any, **kwargs: Any) -> bool:
    return bool(
        _wc_hook("is_preintercept_download_url", _orig_is_preintercept_download_url, "aether_dl.capture.policy")(
            *args, **kwargs
        )
    )


def should_handoff_to_http(*args: Any, **kwargs: Any) -> bool:
    return bool(
        _wc_hook("should_handoff_to_http", _orig_should_handoff_to_http, "aether_dl.capture.policy")(*args, **kwargs)
    )


def should_keep_browser_stream(*args: Any, **kwargs: Any) -> bool:
    return bool(
        _wc_hook("should_keep_browser_stream", _orig_should_keep_browser_stream, "aether_dl.capture.policy")(
            *args, **kwargs
        )
    )


def should_use_hidden_first(*args: Any, **kwargs: Any) -> bool:
    return bool(
        _wc_hook("should_use_hidden_first", _orig_should_use_hidden_first, "aether_dl.capture.policy")(
            *args, **kwargs
        )
    )
