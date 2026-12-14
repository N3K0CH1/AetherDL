# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Modular Bridge mixins for proxy management, LinkGrabber orchestration, and Guided Capture."""

from __future__ import annotations

from typing import Any

from ..fs_io import _resolve_facade_attr
from ..window_common import MAX_TEXT_IMPORT_BYTES

QUALITY_LABELS: dict[str, str] = {
    "best": "Best Quality",
    "2160p": "4K (2160p)",
    "1440p": "2K (1440p)",
    "1080p": "1080p HD",
    "720p": "720p HD",
    "480p": "SD (480p)",
    "360p": "360p",
    "240p": "240p",
    "144p": "144p",
    "audio_mp3": "MP3 320k",
    "audio_flac": "FLAC Lossless",
}


def _validate_bounded_link_text(raw_text: str) -> str:
    """Enforce the 16 MiB UTF-8 link-list payload limit across all bridge entry points."""
    if len(raw_text) > MAX_TEXT_IMPORT_BYTES or len(raw_text.encode("utf-8", errors="replace")) > MAX_TEXT_IMPORT_BYTES:
        raise ValueError("Link list exceeds 16 MB limit.")
    return raw_text


def _br_attr(attr_name: str, local_val: Any, orig_val: Any, source_module: Any = None) -> Any:
    """Resolve a potentially test-monkeypatched symbol from `aether_dl.bridge` or `source_module`."""
    return _resolve_facade_attr("aether_dl.bridge", attr_name, local_val, orig_val, source_module)


def _rpc_action(*names: str) -> Any:
    """Tag a `Bridge` or mixin method for O(1) registration in `_RPC_ACTIONS`."""

    def _decorator(fn: Any) -> Any:
        existing = tuple(getattr(fn, "_rpc_action_names", ()))
        fn._rpc_action_names = existing + tuple(names)
        if names:
            fn._rpc_action_name = names[0]
        return fn

    return _decorator


def collect_rpc_actions(cls: type) -> dict[str, Any]:
    """Collect all `@_rpc_action`-tagged handlers across `cls` and its mixin bases."""
    actions: dict[str, Any] = {}
    for base in reversed(cls.__mro__):
        for attr_val in base.__dict__.values():
            action_names = getattr(attr_val, "_rpc_action_names", None)
            if action_names:
                for action_name in action_names:
                    actions[action_name] = attr_val
    return actions


from .capture_mixin import BridgeCaptureMixin  # noqa: E402
from .grabber_mixin import BridgeGrabberMixin  # noqa: E402
from .proxy_mixin import BridgeProxyMixin  # noqa: E402

__all__ = [
    "QUALITY_LABELS",
    "_br_attr",
    "_rpc_action",
    "_validate_bounded_link_text",
    "collect_rpc_actions",
    "BridgeProxyMixin",
    "BridgeGrabberMixin",
    "BridgeCaptureMixin",
]
