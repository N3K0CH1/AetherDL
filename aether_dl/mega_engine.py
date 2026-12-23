# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Native MEGA (mega.nz) link resolver & streaming AES-128-CTR decryptor with Range resume and HTTP 509 cooldown parsing."""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import ctypes
import json
import os
import re
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

import httpx

from . import net_utils as _net_utils
from .fs_io import (
    _InsufficientDiskSpaceError,
    _O_BINARY,
    _WIN_IO_ARGTYPES,
    _WinOverlapped,
    _fs_exists,
    _fs_mkdir,
    _fs_stat,
    _is_disk_full_error,
    _pwrite_all,
    _win_long_fs_path,
)
from .models import GrabbedItem
from .net_utils import (
    USER_AGENT,
    apply_stream_tcp_nodelay,
    configure_client_tcp_nodelay,
    infer_category,
    is_loopback_url as _is_loopback_url,
    normalize_proxy_url as _normalize_proxy_url,
    redact_proxy_error as _redact_proxy_error,
    sanitize_filename,
)

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
except ImportError:  # pragma: no cover
    Cipher = None  # type: ignore[assignment]
    algorithms = None  # type: ignore[assignment]
    modes = None  # type: ignore[assignment]

MEGA_API_URL = "https://g.api.mega.co.nz/cs"


class MegaQuotaExceeded(RuntimeError):
    """Raised when MEGA returns HTTP 509 Bandwidth Limit Exceeded."""

    def __init__(self, wait_seconds: int, message: str = "") -> None:
        self.wait_seconds = max(5, int(wait_seconds))
        super().__init__(message or f"MEGA bandwidth quota exceeded (resets in {self.wait_seconds}s)")


class MegaPermanentError(RuntimeError):
    """Raised on non-retryable MEGA API errors (deleted, suspended, wrong key)."""

    no_retry = True


_MEGA_PERMANENT_CODES = frozenset({-2, -9, -11, -14, -16})
MEGA_FOLDER_MAX_ITEMS = 500
MEGA_MULTI_CHUNK_THRESHOLD = 2 * 1024 * 1024  # 2 MiB
MEGA_STREAM_CHUNK_THROTTLED = 64 * 1024  # 64 KiB responsive slices under speed limit
MEGA_STREAM_CHUNK_BASE = 256 * 1024  # 256 KiB initial high-throughput slice
MEGA_STREAM_CHUNK_MID = 512 * 1024  # 512 KiB mid-scale slice
MEGA_STREAM_CHUNK_MAX = 1024 * 1024  # 1 MiB peak high-throughput slice


def _sanitize_mega_exc(exc: Exception, proxy_url: str | None) -> Exception:
    """Ensure exceptions escaping MEGA API/stream calls never leak proxy credentials while preserving httpx types."""
    if not proxy_url or isinstance(exc, (MegaQuotaExceeded, MegaPermanentError)):
        return exc
    orig = str(exc)
    cleaned = _redact_proxy_error(orig, proxy_url)
    if cleaned == orig:
        return exc
    wrapped: Exception
    if isinstance(exc, httpx.HTTPError):
        try:
            wrapped = type(exc)(cleaned)
        except Exception:
            wrapped = RuntimeError(cleaned)
    else:
        wrapped = RuntimeError(cleaned)
    if getattr(exc, "no_retry", False):
        wrapped.no_retry = True  # type: ignore[attr-defined]
    return wrapped


def _make_mega_http_client(
    *,
    proxy_url: str | None = None,
    local_address: str | None = None,
    target_url: str = "",
    **kwargs: Any,
) -> httpx.Client:
    """Create an httpx.Client routed via `proxy_url` or bound to `local_address` (never proxying loopback targets)."""
    fn = getattr(_net_utils, "make_http_client", None)
    if callable(fn) and getattr(_net_utils, "httpx", None) is httpx:
        return fn(proxy_url=proxy_url, local_address=local_address, target_url=target_url, **kwargs)
    if target_url and _is_loopback_url(target_url):
        kwargs["proxy"] = None
        kwargs["trust_env"] = False
        return configure_client_tcp_nodelay(httpx.Client(**kwargs))
    norm_proxy = _normalize_proxy_url(proxy_url)
    clean_local = str(local_address or "").strip()
    if norm_proxy:
        kwargs["proxy"] = norm_proxy
        kwargs["trust_env"] = False
    elif clean_local and kwargs.get("transport") is None:
        t_kw: dict[str, Any] = {"local_address": clean_local, "trust_env": False}
        for tk in ("verify", "cert", "http1", "http2", "limits"):
            if tk in kwargs and kwargs[tk] is not None:
                t_kw[tk] = kwargs[tk]
        kwargs["transport"] = httpx.HTTPTransport(**t_kw)
        kwargs["proxy"] = None
        kwargs["trust_env"] = False
    # Direct policy: ambient HTTP(S)_PROXY env vars must never hijack direct MEGA transfers (explicit trust_env wins)
    kwargs.setdefault("trust_env", False)
    return configure_client_tcp_nodelay(httpx.Client(**kwargs))


def _is_rate_throttled(consume_rate: Any = None, throttle: Any = None) -> bool:
    """Return True when an active bandwidth speed limit is in effect."""
    if throttle is not None:
        if isinstance(throttle, bool):
            return throttle
        is_act = getattr(throttle, "is_active", None)
        if callable(is_act):
            return bool(is_act())
        if hasattr(throttle, "_rate_bps"):
            return int(getattr(throttle, "_rate_bps", 0) or 0) > 0
        if isinstance(throttle, (int, float)):
            return throttle > 0
    owner = getattr(consume_rate, "__self__", None)
    if owner is not None and hasattr(owner, "_rate_bps"):
        return int(getattr(owner, "_rate_bps", 0) or 0) > 0
    return False


def _select_mega_chunk_size(bytes_hint: int, *, consume_rate: Any = None, throttle: Any = None) -> int:
    """Return 64 KiB when throttled, or adaptive 256 KiB -> 512 KiB -> 1 MiB when unlimited."""
    if _is_rate_throttled(consume_rate, throttle):
        return MEGA_STREAM_CHUNK_THROTTLED
    if bytes_hint >= 8 * 1024 * 1024:
        return MEGA_STREAM_CHUNK_MAX
    if bytes_hint >= 2 * 1024 * 1024:
        return MEGA_STREAM_CHUNK_MID
    return MEGA_STREAM_CHUNK_BASE


def _consume_rate_responsive(
    consume_rate: Callable[[int, Callable[[], bool]], None],
    num_bytes: int,
    stop_fn: Callable[[], bool],
    *,
    throttle: Any = None,
) -> None:
    """Consume token-bucket bandwidth in <= 64 KiB slices when throttled so dynamic speed caps stay responsive."""
    if num_bytes <= 0:
        return
    if _is_rate_throttled(consume_rate, throttle) and num_bytes > MEGA_STREAM_CHUNK_THROTTLED:
        rem = num_bytes
        while rem > 0 and not stop_fn():
            step = min(MEGA_STREAM_CHUNK_THROTTLED, rem)
            consume_rate(step, stop_fn)
            rem -= step
        return
    consume_rate(num_bytes, stop_fn)


def mega_b64decode(s: str) -> bytes:
    """Decode MEGA URL-safe unpadded Base64."""
    clean = s.strip().replace("-", "+").replace("_", "/")
    clean += "=" * ((4 - len(clean) % 4) % 4)
    return base64.b64decode(clean)


def mega_b64encode(data: bytes) -> str:
    """Encode bytes into MEGA URL-safe unpadded Base64."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def split_file_key(raw_key: bytes) -> tuple[bytes, bytes]:
    """Split a 32-byte MEGA file key into (16-byte AES key, 8-byte CTR nonce)."""
    if len(raw_key) < 32:
        raise ValueError("Invalid MEGA file key length")
    aes_key = bytes(raw_key[i] ^ raw_key[i + 16] for i in range(16))
    iv_nonce = raw_key[16:24]
    return aes_key, iv_nonce


def decrypt_attr(attr_b64: str, aes_key: bytes) -> dict[str, Any]:
    """Decrypt a MEGA base64 attribute payload ('MEGA{...}') using AES-128-CBC."""
    if Cipher is None:
        raise RuntimeError("cryptography library is required for MEGA downloads")
    raw = mega_b64decode(attr_b64)
    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(b"\x00" * 16))
    dec = cipher.decryptor()
    plain = (dec.update(raw) + dec.finalize()).rstrip(b"\x00")
    if not plain.startswith(b"MEGA"):
        raise ValueError("Failed to decrypt MEGA metadata (wrong key)")
    json_bytes = plain[4:]
    end = json_bytes.rfind(b"}")
    if end != -1:
        json_bytes = json_bytes[: end + 1]
    return json.loads(json_bytes.decode("utf-8", errors="replace"))


def _aes_ecb_decrypt(data: bytes, key: bytes) -> bytes:
    if Cipher is None:
        raise RuntimeError("cryptography library is required for MEGA downloads")
    cipher = Cipher(algorithms.AES(key), modes.ECB())
    dec = cipher.decryptor()
    return dec.update(data) + dec.finalize()


def parse_mega_url(url: str) -> dict[str, str] | None:
    """Parse modern and legacy mega.nz/mega.co.nz file or folder URLs."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if not (host in ("mega.nz", "mega.co.nz") or host.endswith(".mega.nz") or host.endswith(".mega.co.nz")):
        return None

    path = parsed.path.strip("/")
    frag = parsed.fragment.strip()

    # Modern: /file/{id}#{key} or /folder/{id}#{key}[/file/{node_id}]
    m_file = re.match(r"^file/([a-zA-Z0-9_-]+)$", path)
    if m_file and frag:
        key_part = frag.split("/", 1)[0].split("?", 1)[0]
        return {"kind": "file", "id": m_file.group(1), "key": key_part, "node_id": ""}

    m_folder = re.match(r"^folder/([a-zA-Z0-9_-]+)$", path)
    if m_folder and frag:
        parts = frag.split("/")
        key_part = parts[0].split("?", 1)[0]
        sub_file = parts[2] if len(parts) >= 3 and parts[1] == "file" else ""
        return {"kind": "folder", "id": m_folder.group(1), "key": key_part, "node_id": sub_file}

    # Legacy: /#!{id}!{key} or /#F!{id}!{key}
    if frag.startswith("!"):
        segs = [s for s in frag[1:].split("!") if s]
        if len(segs) >= 2:
            return {"kind": "file", "id": segs[0], "key": segs[1], "node_id": ""}
    elif frag.startswith("F!"):
        segs = [s for s in frag[2:].split("!") if s]
        if len(segs) >= 2:
            return {"kind": "folder", "id": segs[0], "key": segs[1], "node_id": ""}

    return None


def _api_error_message(code: int) -> str:
    table = {
        -2: "Invalid MEGA link or missing key.",
        -3: "Temporary MEGA server congestion — retry shortly.",
        -4: "MEGA API rate limit reached — wait a moment.",
        -9: "File or folder no longer exists on MEGA.",
        -11: "Access denied by MEGA.",
        -14: "MEGA decryption key mismatch.",
        -16: "This MEGA account or link has been suspended.",
        -17: "MEGA quota limit exceeded.",
        -18: "Resource temporarily unavailable on MEGA.",
    }
    return table.get(code, f"MEGA API error code {code}")


def _mega_api_call(
    payload: list[dict[str, Any]],
    params: dict[str, str] | None = None,
    *,
    proxy_url: str | None = None,
    local_address: str | None = None,
) -> Any:
    """Execute a JSON-RPC POST against MEGA's API endpoint using optional `proxy_url` / `local_address`."""
    req_params = params if params is not None else {"id": "1"}
    try:
        with _make_mega_http_client(
            proxy_url=proxy_url,
            local_address=local_address,
            target_url=MEGA_API_URL,
            timeout=httpx.Timeout(12.0, connect=6.0),
            headers={"User-Agent": USER_AGENT},
        ) as client:
            resp = client.post(MEGA_API_URL, params=req_params, json=payload)
            if resp.status_code == 509:
                raise MegaQuotaExceeded(parse_mega_time_left(resp.headers))
            if resp.status_code >= 400:
                raise RuntimeError(f"MEGA API returned HTTP {resp.status_code}")
            try:
                return resp.json()
            except Exception as exc:
                raise RuntimeError(
                    f"Invalid response from MEGA API: {_redact_proxy_error(str(exc), proxy_url)}"
                ) from None
    except (MegaQuotaExceeded, MegaPermanentError):
        raise
    except Exception as exc:
        sanitized = _sanitize_mega_exc(exc, proxy_url)
        if sanitized is not exc:
            raise sanitized from None
        raise


def fetch_mega_file_download(
    file_id: str,
    raw_key: bytes,
    folder_id: str = "",
    *,
    proxy_url: str | None = None,
    local_address: str | None = None,
) -> dict[str, Any]:
    """Query MEGA API for file metadata and fresh encrypted HTTPS stream URL."""
    aes_key, iv_nonce = split_file_key(raw_key)
    req_obj: dict[str, Any] = {"a": "g", "g": 1}
    params: dict[str, str] = {"id": "1"}
    if folder_id:
        req_obj["n"] = file_id
        params["n"] = folder_id
    else:
        req_obj["p"] = file_id

    data = _mega_api_call([req_obj], params=params, proxy_url=proxy_url, local_address=local_address)

    if isinstance(data, int) and data < 0:
        if data == -17:
            raise MegaQuotaExceeded(3600)
        if data in _MEGA_PERMANENT_CODES:
            raise MegaPermanentError(_api_error_message(data))
        raise RuntimeError(_api_error_message(data))
    if not isinstance(data, list) or not data:
        raise RuntimeError("Unexpected response from MEGA API")
    entry = data[0]
    if isinstance(entry, int) and entry < 0:
        if entry == -17:
            raise MegaQuotaExceeded(3600)
        if entry in _MEGA_PERMANENT_CODES:
            raise MegaPermanentError(_api_error_message(entry))
        raise RuntimeError(_api_error_message(entry))

    dl_url = str(entry.get("g") or "").strip()
    if not dl_url:
        raise RuntimeError("MEGA API returned no download URL for this file")

    attrs = decrypt_attr(str(entry.get("at") or ""), aes_key)
    fname = sanitize_filename(str(attrs.get("n") or f"mega_{file_id}"), unquote_name=False)
    return {
        "filename": fname,
        "size": int(entry.get("s") or 0),
        "dl_url": dl_url,
        "aes_key": aes_key,
        "iv_nonce": iv_nonce,
    }


def resolve_mega_url(
    url: str,
    *,
    proxy_url: str | None = None,
    local_address: str | None = None,
    raise_on_cooldown: bool = False,
) -> list[GrabbedItem]:
    """Resolve a MEGA file or folder URL into GrabbedItems without bypassing anything."""
    parsed = parse_mega_url(url)
    if not parsed:
        return [
            GrabbedItem(
                url=url,
                resolved_url=url,
                filename="mega_link",
                package_name="MEGA",
                engine="mega",
                host_key="mega",
                selected=False,
                status="error",
                error="Missing MEGA decryption key (#...) or invalid link format.",
            )
        ]

    if Cipher is None:
        return [
            GrabbedItem(
                url=url,
                resolved_url=url,
                filename="mega_link",
                package_name="MEGA",
                engine="mega",
                host_key="mega",
                selected=False,
                status="error",
                error="Python 'cryptography' package is required for native MEGA downloads.",
            )
        ]

    try:
        raw_key = mega_b64decode(parsed["key"])
    except Exception:
        return [
            GrabbedItem(
                url=url,
                resolved_url=url,
                filename="mega_link",
                package_name="MEGA",
                engine="mega",
                host_key="mega",
                selected=False,
                status="error",
                error="Invalid Base64 key in MEGA URL.",
            )
        ]

    if parsed["kind"] == "file":
        try:
            meta = fetch_mega_file_download(
                parsed["id"], raw_key, proxy_url=proxy_url, local_address=local_address
            )
            fname = meta["filename"]
            return [
                GrabbedItem(
                    url=url,
                    resolved_url=meta["dl_url"],
                    filename=fname,
                    package_name="MEGA",
                    size_bytes=meta["size"],
                    engine="mega",
                    host_key="mega",
                    category=infer_category(fname),
                    formats=[{"id": "best", "label": "MEGA Encrypted Stream", "ext": Path(fname).suffix.lstrip(".")}],
                    selected_format="best",
                    supports_range=True,
                    status="ready",
                )
            ]
        except MegaQuotaExceeded:
            if raise_on_cooldown:
                raise
            return [
                GrabbedItem(
                    url=url,
                    resolved_url=url,
                    filename=f"mega_{parsed['id']}",
                    package_name="MEGA",
                    engine="mega",
                    host_key="mega",
                    selected=False,
                    status="error",
                    error="MEGA bandwidth quota exceeded — retry later or rotate proxy.",
                )
            ]
        except Exception as exc:
            if raise_on_cooldown and (proxy_url or local_address) and isinstance(
                exc, (httpx.ConnectError, httpx.ConnectTimeout, httpx.ProxyError)
            ):
                raise
            return [
                GrabbedItem(
                    url=url,
                    resolved_url=url,
                    filename=f"mega_{parsed['id']}",
                    package_name="MEGA",
                    engine="mega",
                    host_key="mega",
                    selected=False,
                    status="error",
                    error=_redact_proxy_error(str(exc), proxy_url),
                )
            ]

    # Public folder: list tree via API
    folder_id = parsed["id"]
    if len(raw_key) < 16:
        return [
            GrabbedItem(
                url=url,
                resolved_url=url,
                filename=f"mega_{folder_id}",
                package_name="MEGA",
                engine="mega",
                host_key="mega",
                selected=False,
                status="error",
                error="Invalid MEGA folder key",
            )
        ]
    folder_key = raw_key[:16]
    try:
        data = _mega_api_call(
            [{"a": "f", "c": 1, "r": 1}],
            params={"id": "1", "n": folder_id},
            proxy_url=proxy_url,
            local_address=local_address,
        )
        if isinstance(data, int) and data < 0:
            if data == -17:
                raise MegaQuotaExceeded(3600)
            raise RuntimeError(_api_error_message(data))
        entry = data[0] if isinstance(data, list) and data else {}
        if isinstance(entry, int) and entry < 0:
            if entry == -17:
                raise MegaQuotaExceeded(3600)
            raise RuntimeError(_api_error_message(entry))
        nodes = entry.get("f") if isinstance(entry, dict) else []
        if isinstance(nodes, int) and nodes < 0:
            if nodes == -17:
                raise MegaQuotaExceeded(3600)
            raise RuntimeError(_api_error_message(nodes))
        nodes = nodes or []

        # Find folder title from true root folder node (parent not in returned node set)
        folder_name = f"MEGA ({folder_id})"
        all_node_ids = {str(n.get("h") or "") for n in nodes if isinstance(n, dict) and n.get("h")}
        items: list[GrabbedItem] = []
        only_sub = parsed.get("node_id") or ""

        # First pass: resolve root folder title before capping file list at 150
        for node in nodes:
            if not isinstance(node, dict) or node.get("t") != 1:
                continue
            nid = str(node.get("h") or "")
            raw_k = str(node.get("k") or "")
            if not nid or ":" not in raw_k:
                continue
            is_root_folder = nid == folder_id or str(node.get("p") or "") not in all_node_ids
            if not is_root_folder and folder_name != f"MEGA ({folder_id})":
                continue
            try:
                enc_key_b64 = raw_k.split("/", 1)[0].split(":", 1)[1]
                node_raw_key = _aes_ecb_decrypt(mega_b64decode(enc_key_b64), folder_key)
                f_attrs = decrypt_attr(str(node.get("a") or ""), node_raw_key[:16])
                if f_attrs.get("n"):
                    folder_name = sanitize_filename(str(f_attrs["n"]), folder_name, unquote_name=False)
                    if is_root_folder:
                        break
            except Exception:
                pass

        total_file_nodes = 0
        truncated_count = 0
        for node in nodes:
            if not isinstance(node, dict):
                continue
            ntype = node.get("t")
            nid = str(node.get("h") or "")
            raw_k = str(node.get("k") or "")
            if not nid or ":" not in raw_k:
                continue
            if ntype != 0:
                continue
            if only_sub and nid != only_sub:
                continue
            total_file_nodes += 1
            if len(items) >= MEGA_FOLDER_MAX_ITEMS:
                truncated_count += 1
                continue
            try:
                first_k = raw_k.split("/", 1)[0]
                enc_key_b64 = first_k.split(":", 1)[1]
                node_raw_key = _aes_ecb_decrypt(mega_b64decode(enc_key_b64), folder_key)
            except Exception:
                continue

            try:
                aes_key, _nonce = split_file_key(node_raw_key)
                attrs = decrypt_attr(str(node.get("a") or ""), aes_key)
                fname = sanitize_filename(str(attrs.get("n") or f"mega_{nid}"), unquote_name=False)
            except Exception:
                fname = f"mega_{nid}.bin"

            node_key_b64 = mega_b64encode(node_raw_key)
            node_url = f"https://mega.nz/file/{nid}#{node_key_b64}"
            # Keep folder context encoded in resolved_url marker so download step passes folder_id
            items.append(
                GrabbedItem(
                    url=node_url,
                    resolved_url=f"mega-node://{folder_id}/{nid}",
                    filename=fname,
                    package_name=folder_name,
                    size_bytes=int(node.get("s") or 0),
                    engine="mega",
                    host_key="mega",
                    category=infer_category(fname),
                    formats=[{"id": "best", "label": "MEGA Encrypted Stream", "ext": Path(fname).suffix.lstrip(".")}],
                    selected_format="best",
                    supports_range=True,
                    status="ready",
                )
            )

        for it in items:
            it.package_name = folder_name

        if truncated_count > 0:
            items.append(
                GrabbedItem(
                    url=url,
                    resolved_url=url,
                    filename=f"+ {truncated_count} more files in folder (limit {MEGA_FOLDER_MAX_ITEMS})",
                    package_name=folder_name,
                    engine="mega",
                    host_key="mega",
                    selected=False,
                    status="error",
                    error=(
                        f"MEGA folder contains {total_file_nodes} files; staged the first "
                        f"{MEGA_FOLDER_MAX_ITEMS} files to keep LinkGrabber responsive."
                    ),
                )
            )

        if items:
            return items
        return [
            GrabbedItem(
                url=url,
                resolved_url=url,
                filename=folder_name,
                package_name="MEGA",
                engine="mega",
                host_key="mega",
                selected=False,
                status="error",
                error="No downloadable files found in MEGA folder.",
            )
        ]
    except MegaQuotaExceeded:
        if raise_on_cooldown:
            raise
        return [
            GrabbedItem(
                url=url,
                resolved_url=url,
                filename=f"mega_{folder_id}",
                package_name="MEGA",
                engine="mega",
                host_key="mega",
                selected=False,
                status="error",
                error="MEGA bandwidth quota exceeded — retry later or rotate proxy.",
            )
        ]
    except Exception as exc:
        if raise_on_cooldown and (proxy_url or local_address) and isinstance(
            exc, (httpx.ConnectError, httpx.ConnectTimeout, httpx.ProxyError)
        ):
            raise
        return [
            GrabbedItem(
                url=url,
                resolved_url=url,
                filename=f"mega_{folder_id}",
                package_name="MEGA",
                engine="mega",
                host_key="mega",
                selected=False,
                status="error",
                error=_redact_proxy_error(str(exc), proxy_url),
            )
        ]


def resolve_mega_file(url: str, *, proxy_url: str | None = None) -> list[GrabbedItem]:
    """Resolve a single MEGA file URL into a GrabbedItem using optional `proxy_url`."""
    return resolve_mega_url(url, proxy_url=proxy_url)


def resolve_mega_folder(url: str, *, proxy_url: str | None = None) -> list[GrabbedItem]:
    """Resolve a MEGA public folder URL into GrabbedItems using optional `proxy_url`."""
    return resolve_mega_url(url, proxy_url=proxy_url)


def make_ctr_decryptor(aes_key: bytes, iv_nonce: bytes, offset: int = 0) -> tuple[Any, int]:
    """Create a seekable AES-128-CTR decryptor positioned at exact byte offset."""
    if Cipher is None:
        raise RuntimeError("cryptography library is required for MEGA downloads")
    block_idx = offset // 16
    intra_skip = offset % 16
    base_ctr = int.from_bytes(iv_nonce[:8] + b"\x00" * 8, "big") + block_idx
    counter_bytes = (base_ctr & ((1 << 128) - 1)).to_bytes(16, "big")
    cipher = Cipher(algorithms.AES(aes_key), modes.CTR(counter_bytes))
    dec = cipher.decryptor()
    if intra_skip:
        dec.update(b"\x00" * intra_skip)
    return dec, intra_skip


def parse_retry_after_header(headers: Any) -> tuple[int, bool]:
    """Parse X-MEGA-Time-Left or Retry-After (seconds or RFC 9110 HTTP-date).
    Returns (wait_seconds, exact_parsed).
    """
    raw = str(headers.get("x-mega-time-left") or headers.get("retry-after") or "").strip()
    if raw.isdigit():
        return max(1, int(raw)), True
    if raw:
        try:
            from datetime import datetime, timezone
            from email.utils import parsedate_to_datetime

            dt = parsedate_to_datetime(raw)
            if dt is not None:
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                delta = int(round((dt - datetime.now(timezone.utc)).total_seconds()))
                return max(1, delta), True
        except Exception:
            pass
    return 3600, False


def parse_mega_time_left(headers: Any) -> int:
    """Parse X-MEGA-Time-Left / Retry-After cooldown header (seconds), falling back to 3600s."""
    wait_s, _ = parse_retry_after_header(headers)
    return wait_s


def _pick_primary_parallel_error(errors: list[Exception]) -> Exception:
    """Choose the root-cause worker error (disk full / permanent / proxy / connect) over secondary ReadTimeouts."""
    for err_types in (
        (_InsufficientDiskSpaceError,),
        (MegaPermanentError,),
        (httpx.ProxyError,),
        (httpx.ConnectError, httpx.ConnectTimeout),
    ):
        for err in errors:
            if isinstance(err, err_types):
                return err
    for err in errors:
        if not isinstance(err, httpx.ReadTimeout):
            return err
    return errors[0]


def _stream_mega_parallel(
    dl_url: str,
    aes_key: bytes,
    iv_nonce: bytes,
    part_path: Path,
    total_size: int,
    num_chunks: int,
    consume_rate: Callable[[int, Callable[[], bool]], None],
    should_stop: Callable[[], bool],
    on_chunk: Callable[[int, int], None],
    on_head_bytes: Callable[[bytes, int], None] | None = None,
    preallocate_fn: Callable[[int, int], None] | None = None,
    on_chunks_update: Callable[[list[dict[str, int]], int, int], None] | None = None,
    *,
    proxy_url: str | None = None,
    local_address: str | None = None,
    throttle: Any = None,
    start_offset: int = 0,
) -> bool:
    """Download and AES-128-CTR decrypt a MEGA file across parallel Range workers.

    Returns True if completed or cleanly paused/cancelled; returns False to signal
    clean step-down to single-stream mode (e.g. if storage node rejects parallel sockets).
    Preserves contiguous downloaded prefix on pause, downshift, or HTTP 509 quota errors.
    """
    base_offset = max(0, min(int(start_offset), total_size))
    rem_total = total_size - base_offset
    if rem_total <= 0:
        on_chunk(total_size, total_size)
        return True
    eff_workers = max(1, min(int(num_chunks), rem_total))
    step = rem_total // eff_workers
    chunks: list[dict[str, int]] = []
    for idx in range(eff_workers):
        c_start = base_offset + idx * step
        c_end = (total_size - 1) if idx == eff_workers - 1 else (c_start + step - 1)
        chunks.append({"id": idx, "start": c_start, "end": c_end, "current": c_start})

    def _snapshot_chunks() -> list[dict[str, int]]:
        snap = [dict(ch) for ch in chunks]
        if base_offset > 0:
            snap.insert(0, {"id": -1, "start": 0, "end": base_offset - 1, "current": base_offset})
        return snap

    cb_lock = threading.Lock()
    if on_chunks_update is not None:
        with cb_lock:
            on_chunks_update(_snapshot_chunks(), base_offset, total_size)

    fd: int | None = None
    open_flags = os.O_CREAT | os.O_RDWR | (os.O_TRUNC if base_offset == 0 else 0) | _O_BINARY
    try:
        _fs_mkdir(part_path.parent, parents=True, exist_ok=True)
        fd = os.open(os.fspath(_win_long_fs_path(part_path)), open_flags, 0o644)
        if preallocate_fn is not None:
            preallocate_fn(fd, total_size)
        else:
            os.ftruncate(fd, total_size)
    except Exception:
        if fd is not None:
            try:
                os.ftruncate(fd, base_offset)
            except OSError:
                pass
            try:
                os.close(fd)
            except OSError:
                pass
        if on_chunks_update is not None:
            with cb_lock:
                on_chunks_update([], base_offset, total_size)
        raise

    truncated_flag = [False]
    finished_ok = [False]

    def _truncate_to_prefix() -> int:
        """Shrink a preallocated .aetherpart back to the contiguous decrypted prefix (zero-filled holes never survive)."""
        prefix = base_offset
        for ch in sorted(chunks, key=lambda c: c["start"]):
            if ch["start"] != prefix:
                break
            prefix = ch["current"]
            if ch["current"] <= ch["end"]:
                break
        prefix = max(base_offset, min(prefix, total_size))
        os.ftruncate(fd, prefix)
        truncated_flag[0] = True
        with cb_lock:
            if on_chunks_update is not None:
                on_chunks_update([], prefix, total_size)
            else:
                on_chunk(prefix, total_size)
        return prefix

    try:
        lock = threading.Lock()
        io_fallback_lock = threading.Lock()
        abort_ev = threading.Event()
        downshift_ev = threading.Event()
        errors: list[Exception] = []
        in_flight_end: dict[int, int] = {}
        head_buf = bytearray()
        head_done = [base_offset > 0]
        last_report = [0.0]
        mega_split_min = 2 * 1024 * 1024  # 2 MiB straggler bisection threshold

        def _steal_mega_straggler_locked() -> int | None:
            """Bisect largest remaining MEGA chunk >= 2 MiB safely respecting `in_flight_end` (caller holds `lock`)."""
            if len(chunks) >= 48:
                return None
            best_idx = -1
            best_rem = 0
            for idx, ch in enumerate(chunks):
                eff_cur = max(ch["current"], in_flight_end.get(idx, 0))
                rem = (ch["end"] - eff_cur) + 1
                if rem > best_rem:
                    best_rem = rem
                    best_idx = idx
            if best_idx < 0 or best_rem < mega_split_min:
                return None
            victim = chunks[best_idx]
            cur = max(victim["current"], in_flight_end.get(best_idx, 0))
            old_end = victim["end"]
            mid = cur + ((old_end - cur + 1) // 2)
            if mid <= cur or mid > old_end:
                return None
            victim["end"] = mid - 1
            new_id = len(chunks)
            chunks.append({"id": new_id, "start": mid, "end": old_end, "current": mid})
            return new_id
        pool_limits = httpx.Limits(
            max_connections=max(8, eff_workers * 2),
            max_keepalive_connections=max(4, eff_workers),
            keepalive_expiry=30.0,
        )

        def w_stop() -> bool:
            return should_stop() or abort_ev.is_set() or downshift_ev.is_set()

        def _retry_sleep(delay: float) -> bool:
            """Interruptible retry backoff; returns False if stop/abort/downshift fired."""
            deadline = time.monotonic() + delay
            while not w_stop():
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return True
                abort_ev.wait(min(0.05, rem))
            return False

        with _make_mega_http_client(
            proxy_url=proxy_url,
            local_address=local_address,
            target_url=dl_url,
            follow_redirects=True,
            timeout=httpx.Timeout(30.0, connect=10.0),
            limits=pool_limits,
            headers={"User-Agent": USER_AGENT, "Connection": "keep-alive", "Accept-Encoding": "identity"},
        ) as cli:
            def worker(initial_chunk_idx: int) -> None:
                chunk_idx: int | None = initial_chunk_idx
                out_buf = bytearray(MEGA_STREAM_CHUNK_MAX + 64)
                try:
                    while chunk_idx is not None and not w_stop():
                        with lock:
                            c = chunks[chunk_idx]
                            end = c["end"]
                            pos = c["current"]
                        buf = bytearray()
                        last_flush = time.monotonic()

                        def _flush_buf(dec_obj: Any) -> None:
                            nonlocal pos, end, last_flush, out_buf
                            assert chunk_idx is not None
                            n_in = len(buf)
                            if n_in <= 0:
                                return
                            with lock:
                                cur_end = c["end"]
                                end = cur_end
                                rem_now = (cur_end - pos) + 1
                                if rem_now <= 0:
                                    buf.clear()
                                    return
                                if n_in > rem_now:
                                    del buf[rem_now:]
                                    n_in = rem_now
                                in_flight_end[chunk_idx] = pos + n_in
                            try:
                                if hasattr(dec_obj, "update_into"):
                                    need = n_in + 32
                                    if len(out_buf) < need:
                                        out_buf = bytearray(need)
                                    n_plain = dec_obj.update_into(buf, out_buf)
                                    buf.clear()
                                    mv = memoryview(out_buf)[:n_plain]
                                    try:
                                        try:
                                            _pwrite_all(fd, mv, pos, fallback_lock=io_fallback_lock)
                                        except OSError as io_exc:
                                            if _is_disk_full_error(io_exc):
                                                raise _InsufficientDiskSpaceError(
                                                    "Disk became full while writing MEGA download — free up space and retry."
                                                ) from io_exc
                                            raise
                                        head_slice = bytes(mv[: max(0, 8192 - len(head_buf))]) if (
                                            chunk_idx == 0 and on_head_bytes is not None and not head_done[0] and pos < 8192
                                        ) else b""
                                    finally:
                                        mv.release()
                                else:
                                    plain = dec_obj.update(bytes(buf))
                                    buf.clear()
                                    n_plain = len(plain)
                                    try:
                                        _pwrite_all(fd, plain, pos, fallback_lock=io_fallback_lock)
                                    except OSError as io_exc:
                                        if _is_disk_full_error(io_exc):
                                            raise _InsufficientDiskSpaceError(
                                                "Disk became full while writing MEGA download — free up space and retry."
                                            ) from io_exc
                                        raise
                                    head_slice = plain[: max(0, 8192 - len(head_buf))] if (
                                        chunk_idx == 0 and on_head_bytes is not None and not head_done[0] and pos < 8192
                                    ) else b""
                            except Exception:
                                with lock:
                                    in_flight_end.pop(chunk_idx, None)
                                raise
                            prev_pos = pos
                            pos += n_plain
                            last_flush = time.monotonic()
                            if head_slice:
                                if prev_pos == len(head_buf):
                                    head_buf.extend(head_slice)
                                    if len(head_buf) >= 64:
                                        on_head_bytes(bytes(head_buf), total_size)
                                        if len(head_buf) >= 8192:
                                            head_done[0] = True
                                else:
                                    head_done[0] = True
                            now_t = time.monotonic()
                            report_done: int | None = None
                            snap_ch: list[dict[str, int]] | None = None
                            with lock:
                                c["current"] = pos
                                in_flight_end.pop(chunk_idx, None)
                                end = c["end"]
                                if (now_t - last_report[0]) >= 0.12 or pos > end:
                                    last_report[0] = now_t
                                    report_done = base_offset + sum(ch["current"] - ch["start"] for ch in chunks)
                                    if on_chunks_update is not None:
                                        snap_ch = _snapshot_chunks()
                            if report_done is not None:
                                with cb_lock:
                                    if on_chunks_update is not None and snap_ch is not None:
                                        on_chunks_update(snap_ch, report_done, total_size)
                                    else:
                                        on_chunk(report_done, total_size)

                        for w_try in range(3):
                            with lock:
                                end = c["end"]
                            if pos > end or w_stop():
                                break
                            dec, _ = make_ctr_decryptor(aes_key, iv_nonce, offset=pos)
                            iter_chunk_sz = (
                                MEGA_STREAM_CHUNK_THROTTLED
                                if _is_rate_throttled(consume_rate, throttle)
                                else None
                            )
                            try:
                                req_end = end
                                with cli.stream("GET", dl_url, headers={"Range": f"bytes={pos}-{req_end}"}) as resp:
                                    apply_stream_tcp_nodelay(
                                        resp,
                                        stop_check=w_stop,
                                        stall_timeout_fn=lambda: 12.0 if eff_workers > 1 else 30.0,
                                    )
                                    if resp.status_code == 509:
                                        raise MegaQuotaExceeded(parse_mega_time_left(resp.headers))
                                    if resp.status_code == 200 or resp.status_code == 429:
                                        downshift_ev.set()
                                        return
                                    if resp.status_code in (502, 503):
                                        if w_try < 2 and _retry_sleep(0.35 * (w_try + 1)):
                                            continue
                                        downshift_ev.set()
                                        return
                                    if resp.status_code != 206:
                                        raise RuntimeError(f"MEGA stream returned HTTP {resp.status_code}")
                                    cr = resp.headers.get("content-range") or ""
                                    m_cr = re.match(r"bytes\s+(\d+)-", cr, re.IGNORECASE)
                                    if m_cr is None or int(m_cr.group(1)) != pos:
                                        downshift_ev.set()
                                        return
                                    use_raw_m = (
                                        isinstance(resp, httpx.Response)
                                        and callable(getattr(resp, "iter_raw", None))
                                        and not getattr(resp, "is_stream_consumed", False)
                                        and not getattr(resp, "is_closed", False)
                                        and not hasattr(resp, "_content")
                                        and (resp.headers.get("content-encoding") or "").strip().lower() in ("", "identity")
                                    )
                                    chunk_src = (
                                        resp.iter_raw(chunk_size=iter_chunk_sz)
                                        if use_raw_m
                                        else resp.iter_bytes(chunk_size=iter_chunk_sz)
                                    )
                                    try:
                                        for enc_chunk in chunk_src:
                                            if not enc_chunk:
                                                continue
                                            if w_stop():
                                                break
                                            cur_end_v = c["end"]
                                            end = cur_end_v
                                            rem = (cur_end_v - (pos + len(buf))) + 1
                                            if rem <= 0:
                                                break
                                            if len(enc_chunk) > rem:
                                                enc_chunk = enc_chunk[:rem]
                                            _consume_rate_responsive(
                                                consume_rate, len(enc_chunk), w_stop, throttle=throttle
                                            )
                                            if w_stop():
                                                break
                                            buf.extend(enc_chunk)
                                            transferred_worker = (pos - c["start"]) + len(buf)
                                            coalesce_limit = _select_mega_chunk_size(
                                                transferred_worker, consume_rate=consume_rate, throttle=throttle
                                            )
                                            if (
                                                len(buf) >= coalesce_limit
                                                or (time.monotonic() - last_flush) >= 0.1
                                                or (pos + len(buf)) > cur_end_v
                                            ):
                                                _flush_buf(dec)
                                            if pos > end and end < req_end:
                                                break
                                    finally:
                                        if buf:
                                            _flush_buf(dec)
                                    if not w_stop():
                                        tail = dec.finalize()
                                        if tail and pos <= end:
                                            tail = tail[: (end - pos) + 1]
                                            _pwrite_all(fd, tail, pos, fallback_lock=io_fallback_lock)
                                            pos += len(tail)
                                            with lock:
                                                c["current"] = pos
                                with lock:
                                    end = c["end"]
                                if pos <= end and not w_stop():
                                    if w_try < 2 and _retry_sleep(0.35 * (w_try + 1)):
                                        continue
                                    if w_stop():
                                        return
                                    raise RuntimeError(
                                        f"Incomplete MEGA chunk {chunk_idx} ({pos - c['start']} / {end - c['start'] + 1} bytes)"
                                    )
                                break
                            except (MegaQuotaExceeded, _InsufficientDiskSpaceError, httpx.ProxyError):
                                raise
                            except (httpx.TransportError, httpx.TimeoutException, TimeoutError):
                                # A sibling's abort/downshift (or a user stop) interrupted this socket: exit quietly so a
                                # synthetic "Transfer stopped" ReadTimeout never masks the real failure.
                                if w_stop():
                                    return
                                # Retry transient socket glitches per-worker instead of discarding all 5 healthy peer chunks!
                                if w_try < 2 and not isinstance(
                                    sys.exc_info()[1], (httpx.ConnectError, httpx.ConnectTimeout)
                                ):
                                    if _retry_sleep(0.35 * (w_try + 1)):
                                        continue
                                    return
                                raise
                        if w_stop():
                            break
                        with lock:
                            chunk_idx = _steal_mega_straggler_locked()
                except Exception:
                    abort_ev.set()
                    raise

            with ThreadPoolExecutor(max_workers=eff_workers) as pool:
                futs = [pool.submit(worker, i) for i in range(eff_workers)]
                for f in futs:
                    try:
                        f.result()
                    except Exception as exc:
                        errors.append(exc)
                        abort_ev.set()

        quota_err = next((e for e in errors if isinstance(e, MegaQuotaExceeded)), None)
        if quota_err is not None:
            _truncate_to_prefix()
            raise quota_err

        if should_stop():
            # Preserve contiguous prefix from chunk 0 so single-stream/parallel resume works cleanly
            _truncate_to_prefix()
            return True

        if downshift_ev.is_set() or errors:
            _truncate_to_prefix()
            if downshift_ev.is_set():
                return False
            primary_err = _pick_primary_parallel_error(errors)
            san_err = _sanitize_mega_exc(primary_err, proxy_url)
            if san_err is not primary_err:
                raise san_err from None
            raise primary_err

        final_done = base_offset + sum(ch["current"] - ch["start"] for ch in chunks)
        with cb_lock:
            if on_chunks_update is not None:
                on_chunks_update(_snapshot_chunks(), final_done, total_size)
            else:
                on_chunk(final_done, total_size)
        if final_done < total_size:
            _truncate_to_prefix()
            raise RuntimeError(f"Incomplete MEGA parallel stream ({final_done} / {total_size} bytes received)")
        finished_ok[0] = True
        return True
    except (MegaQuotaExceeded, MegaPermanentError):
        raise
    except Exception as exc:
        san = _sanitize_mega_exc(exc, proxy_url)
        if san is not exc:
            raise san from None
        raise
    finally:
        # CRITICAL: any unexpected failure after preallocation (e.g. proxy client construction error,
        # socksio missing, OSError) must NEVER leave a full-size zero-filled .aetherpart behind, otherwise
        # the single-stream fallback / next route would see st_size == total_size and declare it complete!
        if not finished_ok[0] and not truncated_flag[0]:
            try:
                _truncate_to_prefix()
            except Exception:
                pass
        os.close(fd)


def stream_mega_file(
    url: str,
    resolved_url: str,
    part_path: Path,
    consume_rate: Callable[[int, Callable[[], bool]], None],
    should_stop: Callable[[], bool],
    on_chunk: Callable[[int, int], None],
    *,
    max_chunks: int = 1,
    expected_size: int = 0,
    expected_filename: str = "",
    on_head_bytes: Callable[[bytes, int], None] | None = None,
    preallocate_fn: Callable[[int, int], None] | None = None,
    on_chunks_update: Callable[[list[dict[str, int]], int, int], None] | None = None,
    proxy_url: str | None = None,
    local_address: str | None = None,
    throttle: Any = None,
) -> tuple[str, int]:
    """Download and decrypt a MEGA file with Range resume, parallel AES-CTR chunks, and HTTP 509 cooldown."""
    parsed = parse_mega_url(url)
    if not parsed:
        raise RuntimeError("Invalid MEGA URL")
    raw_key = mega_b64decode(parsed["key"])
    _part_long = _win_long_fs_path(part_path)
    initial_part_bytes = os.stat(_part_long).st_size if os.path.exists(_part_long) else 0

    folder_id = ""
    file_id = parsed["id"]
    if resolved_url.startswith("mega-node://"):
        parts = resolved_url[len("mega-node://") :].split("/", 1)
        if len(parts) == 2:
            folder_id, file_id = parts[0], parts[1]

    # Reuse already-resolved direct gfs stream URL for single files to skip redundant MEGA API roundtrip
    used_preresolved_url = False
    if (
        resolved_url.startswith(("http://", "https://"))
        and resolved_url != url
        and parse_mega_url(resolved_url) is None
        and not folder_id
        and expected_size > 0
        and expected_filename
    ):
        aes_key, iv_nonce = split_file_key(raw_key)
        dl_url = resolved_url
        total_size = int(expected_size)
        filename = expected_filename
        used_preresolved_url = True
    else:
        fm_kw = {"local_address": local_address} if local_address else {}
        meta = fetch_mega_file_download(file_id, raw_key, folder_id=folder_id, proxy_url=proxy_url, **fm_kw)
        dl_url = meta["dl_url"]
        total_size = int(meta["size"])
        aes_key = meta["aes_key"]
        iv_nonce = meta["iv_nonce"]
        filename = meta["filename"]

    _fs_mkdir(part_path.parent, parents=True, exist_ok=True)
    # Try parallel AES-CTR Range streaming for multi-MiB transfers (up to 6 sockets like MEGAsync)
    eff_parallel = max(1, min(int(max_chunks or 1), 6))
    _init_part_long = _win_long_fs_path(part_path)
    existing_init = os.stat(_init_part_long).st_size if os.path.exists(_init_part_long) else 0
    if existing_init > total_size > 0:
        existing_init = 0
    if existing_init == total_size and total_size > 0:
        on_chunk(existing_init, total_size)
        return filename, total_size

    if (
        eff_parallel > 1
        and total_size > 0
        and (total_size - existing_init) >= MEGA_MULTI_CHUNK_THRESHOLD
        and not should_stop()
    ):
        on_chunk(existing_init, total_size)  # Triggers upfront disk-space check before opening parallel sockets
        for _par_try in range(2):
            try:
                done_parallel = _stream_mega_parallel(
                    dl_url,
                    aes_key,
                    iv_nonce,
                    part_path,
                    total_size,
                    eff_parallel,
                    consume_rate=consume_rate,
                    should_stop=should_stop,
                    on_chunk=on_chunk,
                    on_head_bytes=on_head_bytes,
                    preallocate_fn=preallocate_fn,
                    on_chunks_update=on_chunks_update,
                    proxy_url=proxy_url,
                    **({"local_address": local_address} if local_address else {}),
                    throttle=throttle,
                    start_offset=existing_init,
                )
                if done_parallel:
                    return filename, total_size
                break
            except MegaQuotaExceeded:
                if used_preresolved_url and not should_stop():
                    # Stale pre-resolved gfs ticket from prior route: refresh once over current route
                    used_preresolved_url = False
                    fm_kw = {"local_address": local_address} if local_address else {}
                    meta = fetch_mega_file_download(
                        file_id, raw_key, folder_id=folder_id, proxy_url=proxy_url, **fm_kw
                    )
                    dl_url = meta["dl_url"]
                    if meta["size"] > 0:
                        total_size = int(meta["size"])
                    _q_part_long = _win_long_fs_path(part_path)
                    existing_init = os.stat(_q_part_long).st_size if os.path.exists(_q_part_long) else 0
                    if existing_init > total_size > 0:
                        existing_init = 0
                    continue
                raise
            except MegaPermanentError:
                raise
            except Exception as exc:
                _cur_part_long = _win_long_fs_path(part_path)
                cur_part_bytes = os.stat(_cur_part_long).st_size if os.path.exists(_cur_part_long) else 0
                if (
                    getattr(exc, "no_retry", False)
                    or should_stop()
                    or (
                        (proxy_url or local_address)
                        and isinstance(exc, (httpx.ConnectError, httpx.ConnectTimeout, httpx.ProxyError))
                        and cur_part_bytes <= initial_part_bytes
                        and not used_preresolved_url
                    )
                ):
                    san = _sanitize_mega_exc(exc, proxy_url)
                    if san is not exc:
                        raise san from None
                    raise
                was_preresolved = used_preresolved_url
                used_preresolved_url = False
                refreshed_ok = False
                try:
                    fm_kw = {"local_address": local_address} if local_address else {}
                    meta = fetch_mega_file_download(
                        file_id, raw_key, folder_id=folder_id, proxy_url=proxy_url, **fm_kw
                    )
                    dl_url = meta["dl_url"]
                    if meta["size"] > 0:
                        total_size = int(meta["size"])
                    refreshed_ok = True
                except (MegaQuotaExceeded, MegaPermanentError):
                    raise
                except Exception as refresh_exc:
                    if (proxy_url or local_address) and isinstance(
                        refresh_exc, (httpx.ConnectError, httpx.ConnectTimeout, httpx.ProxyError)
                    ):
                        san_r = _sanitize_mega_exc(refresh_exc, proxy_url)
                        if san_r is not refresh_exc:
                            raise san_r from None
                        raise
                # When a stale pre-resolved gfs ticket from a prior IP/proxy returned HTTP 403,
                # retry parallel transfer once with the freshly minted dl_url instead of dropping to 1 socket!
                if was_preresolved and _par_try == 0 and refreshed_ok and not should_stop():
                    _ref_part_long = _win_long_fs_path(part_path)
                    existing_init = os.stat(_ref_part_long).st_size if os.path.exists(_ref_part_long) else 0
                    if existing_init > total_size > 0:
                        existing_init = 0
                    if (total_size - existing_init) >= MEGA_MULTI_CHUNK_THRESHOLD:
                        continue
                break

    last_exc: Exception | None = None
    single_limits = httpx.Limits(
        max_connections=4,
        max_keepalive_connections=2,
        keepalive_expiry=30.0,
    )
    try:
        client_cm = _make_mega_http_client(
            proxy_url=proxy_url,
            local_address=local_address,
            target_url=dl_url,
            follow_redirects=True,
            timeout=httpx.Timeout(30.0, connect=10.0),
            limits=single_limits,
        )
    except Exception as exc:
        san = _sanitize_mega_exc(exc, proxy_url)
        if san is not exc:
            raise san from None
        raise
    force_full_restart = False
    with client_cm as client:
        for attempt in range(3):
            if should_stop():
                break
            _att_part_long = _win_long_fs_path(part_path)
            existing = os.stat(_att_part_long).st_size if os.path.exists(_att_part_long) else 0
            if existing > total_size > 0 or force_full_restart:
                existing = 0

            if existing == total_size and total_size > 0:
                on_chunk(existing, total_size)
                return filename, total_size

            headers = {"User-Agent": USER_AGENT, "Connection": "keep-alive", "Accept-Encoding": "identity"}
            if existing > 0:
                headers["Range"] = f"bytes={existing}-"

            try:
                iter_chunk_sz = (
                    MEGA_STREAM_CHUNK_THROTTLED
                    if _is_rate_throttled(consume_rate, throttle)
                    else None
                )
                with client.stream("GET", dl_url, headers=headers) as resp:
                    apply_stream_tcp_nodelay(resp, stop_check=should_stop)
                    if resp.status_code == 509:
                        wait_s = parse_mega_time_left(resp.headers)
                        if used_preresolved_url and attempt == 0 and not should_stop():
                            used_preresolved_url = False
                            fm_kw = {"local_address": local_address} if local_address else {}
                            meta = fetch_mega_file_download(
                                file_id, raw_key, folder_id=folder_id, proxy_url=proxy_url, **fm_kw
                            )
                            dl_url = meta["dl_url"]
                            if meta["size"] > 0:
                                total_size = int(meta["size"])
                            continue
                        raise MegaQuotaExceeded(wait_s)
                    if resp.status_code >= 400:
                        raise RuntimeError(f"MEGA stream returned HTTP {resp.status_code}")

                    append = False
                    if resp.status_code == 206:
                        cr = resp.headers.get("content-range") or ""
                        m_cr = re.match(r"bytes\s+(\d+)-", cr, re.IGNORECASE) if cr else None
                        cr_start = int(m_cr.group(1)) if m_cr else None
                        if existing > 0:
                            append = bool(cr) and cr_start == existing
                            range_ok = append
                        else:
                            range_ok = (not cr) or cr_start == 0
                        if not range_ok:
                            # Shifted 206 slice: AES-CTR at counter 0 over it would write garbage at offset 0 —
                            # reset and retry the whole file without Range.
                            last_exc = RuntimeError(
                                "MEGA server repeatedly returned a mismatched Content-Range (HTTP 206)"
                            )
                            force_full_restart = True
                            continue
                    offset = existing if append else 0
                    mode = "ab" if append else "wb"
                    if offset == 0:
                        force_full_restart = False
                        try:
                            pre_restart_sz = _fs_stat(part_path).st_size if _fs_exists(part_path) else 0
                        except OSError:
                            pre_restart_sz = 0
                        if pre_restart_sz > 0:
                            # Restarting from byte 0 over a non-empty part: explicit prefix reset so the caller's
                            # progress/speed/quota accounting restarts from 0 instead of freezing at the old size.
                            if on_chunks_update is not None:
                                on_chunks_update([], 0, total_size)
                            else:
                                on_chunk(0, total_size)
                    dec, _ = make_ctr_decryptor(aes_key, iv_nonce, offset=offset)

                    written = offset
                    head_buf = bytearray()
                    head_sent = offset > 0
                    enc_buf = bytearray()
                    plain_out = bytearray(MEGA_STREAM_CHUNK_MAX + 64)
                    last_flush = time.monotonic()

                    def _flush_single(fp_obj: Any, force_report: bool = False) -> None:
                        nonlocal written, last_flush, head_sent, plain_out
                        n_enc = len(enc_buf)
                        if n_enc > 0:
                            if hasattr(dec, "update_into"):
                                need = n_enc + 32
                                if len(plain_out) < need:
                                    plain_out = bytearray(need)
                                n_plain = dec.update_into(enc_buf, plain_out)
                                enc_buf.clear()
                                mv = memoryview(plain_out)[:n_plain]
                                sent = 0
                                try:
                                    try:
                                        while sent < n_plain:
                                            wn = fp_obj.write(mv[sent:])
                                            if not wn or wn <= 0:
                                                raise OSError("Short MEGA write returned 0 bytes")
                                            sent += wn
                                    except OSError as io_exc:
                                        written += sent
                                        if _is_disk_full_error(io_exc):
                                            raise _InsufficientDiskSpaceError(
                                                "Disk became full while writing MEGA download — free up space and retry."
                                            ) from io_exc
                                        raise
                                    head_slice = bytes(mv[: max(0, 8192 - len(head_buf))]) if (
                                        not head_sent and on_head_bytes is not None and written < 8192
                                    ) else b""
                                finally:
                                    mv.release()
                            else:
                                plain_chunk = dec.update(bytes(enc_buf))
                                enc_buf.clear()
                                n_plain = len(plain_chunk)
                                mv_fb = memoryview(plain_chunk)
                                sent = 0
                                try:
                                    while sent < n_plain:
                                        wn = fp_obj.write(mv_fb[sent:])
                                        if not wn or wn <= 0:
                                            raise OSError("Short MEGA write returned 0 bytes")
                                        sent += wn
                                except OSError as io_exc:
                                    written += sent
                                    if _is_disk_full_error(io_exc):
                                        raise _InsufficientDiskSpaceError(
                                            "Disk became full while writing MEGA download — free up space and retry."
                                        ) from io_exc
                                    raise
                                finally:
                                    mv_fb.release()
                                head_slice = plain_chunk[: max(0, 8192 - len(head_buf))] if (
                                    not head_sent and on_head_bytes is not None and written < 8192
                                ) else b""
                            written += n_plain
                            if head_slice:
                                head_buf.extend(head_slice)
                                if len(head_buf) >= 64:
                                    on_head_bytes(bytes(head_buf), total_size)
                                    if len(head_buf) >= 8192:
                                        head_sent = True
                        now_f = time.monotonic()
                        if force_report or (now_f - last_flush) >= 0.1:
                            last_flush = now_f
                            on_chunk(written, total_size)

                    use_raw_s = (
                        isinstance(resp, httpx.Response)
                        and callable(getattr(resp, "iter_raw", None))
                        and not getattr(resp, "is_stream_consumed", False)
                        and not getattr(resp, "is_closed", False)
                        and not hasattr(resp, "_content")
                        and (resp.headers.get("content-encoding") or "").strip().lower() in ("", "identity")
                    )
                    single_src = (
                        resp.iter_raw(chunk_size=iter_chunk_sz)
                        if use_raw_s
                        else resp.iter_bytes(chunk_size=iter_chunk_sz)
                    )
                    with open(_win_long_fs_path(part_path), mode, buffering=0) as fp:
                        if offset == 0 and total_size > 0:
                            try:
                                from .fs_io import _fast_preallocate
                                _fast_preallocate(fp.fileno(), total_size, keep_size=True)
                            except OSError:
                                pass
                        try:
                            for enc_chunk in single_src:
                                if not enc_chunk:
                                    continue
                                if should_stop():
                                    break
                                _consume_rate_responsive(
                                    consume_rate, len(enc_chunk), should_stop, throttle=throttle
                                )
                                if should_stop():
                                    break
                                enc_buf.extend(enc_chunk)
                                transferred_single = (written - offset) + len(enc_buf)
                                coalesce_limit = _select_mega_chunk_size(
                                    transferred_single, consume_rate=consume_rate, throttle=throttle
                                )
                                if len(enc_buf) >= coalesce_limit or (time.monotonic() - last_flush) >= 0.1:
                                    _flush_single(fp, force_report=False)
                        finally:
                            _flush_single(fp, force_report=True)
                            fp.flush()
                        if not should_stop():
                            tail = dec.finalize()
                            if tail:
                                fp.write(tail)
                                fp.flush()
                                written += len(tail)
                                on_chunk(written, total_size)

                    if should_stop():
                        return filename, total_size
                    if total_size > 0 and written < total_size:
                        raise RuntimeError(
                            f"Incomplete MEGA stream ({written} / {total_size} bytes received)"
                        )
                    return filename, total_size
            except (MegaQuotaExceeded, MegaPermanentError):
                raise
            except (httpx.HTTPError, OSError, RuntimeError) as exc:
                if should_stop():
                    return filename, total_size
                san_exc = _sanitize_mega_exc(exc, proxy_url)
                _cur_part_long = _win_long_fs_path(part_path)
                cur_part_bytes = os.stat(_cur_part_long).st_size if os.path.exists(_cur_part_long) else 0
                if getattr(san_exc, "no_retry", False) or (
                    (proxy_url or local_address)
                    and isinstance(exc, (httpx.ConnectError, httpx.ConnectTimeout, httpx.ProxyError))
                    and cur_part_bytes <= initial_part_bytes
                    and not used_preresolved_url
                ):
                    if san_exc is not exc:
                        raise san_exc from None
                    raise
                last_exc = san_exc
                if attempt >= 2:
                    if san_exc is not exc:
                        raise san_exc from None
                    raise
                # Refresh temporary MEGA download URL before retrying (propagate permanent/quota errors!)
                try:
                    used_preresolved_url = False
                    fm_kw = {"local_address": local_address} if local_address else {}
                    meta = fetch_mega_file_download(
                        file_id, raw_key, folder_id=folder_id, proxy_url=proxy_url, **fm_kw
                    )
                    dl_url = meta["dl_url"]
                    if meta["size"] > 0:
                        total_size = int(meta["size"])
                except (MegaQuotaExceeded, MegaPermanentError):
                    raise
                except Exception:
                    pass
                for _ in range(10):
                    if should_stop():
                        return filename, total_size
                    time.sleep(0.15)

    if not should_stop():
        raise last_exc if last_exc is not None else RuntimeError("MEGA stream did not complete")
    return filename, total_size


download_mega_file = stream_mega_file
