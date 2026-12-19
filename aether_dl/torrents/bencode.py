# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Pure-Python bencode codec, BitTorrent v1/v2 metadata & magnet parser, DHT bootstrap, and metadata cache fetch."""

from __future__ import annotations

import base64
import hashlib
import os
import re
import shutil
import socket
import struct
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, urlparse

import httpx

from .. import net_utils as _net_utils
from ..net_utils import sanitize_filename
from .common import (
    DEFAULT_PUBLIC_TRACKERS,
    DHT_BOOTSTRAP_ROUTERS,
    _MAX_TORRENT_B64_CHARS,
    _atomic_write_bytes,
    _max_magnet_torrent_bytes,
    _read_bounded_torrent_bytes,
    _resolve_local_torrent_path,
    _te_attr,
    _torrents_store_dir as _orig_torrents_store_dir,
)

_ORIG_HTTPX = httpx


def _call_torrents_store_dir() -> Path:
    fn = _te_attr(
        "_torrents_store_dir",
        _orig_torrents_store_dir,
        _orig_torrents_store_dir,
        "aether_dl.torrents.common",
    )
    return fn()

def save_torrent_bytes_to_disk(raw: bytes, info_hash: str = "", *, overwrite: bool = True) -> str:
    """Persist raw .torrent bytes to disk (0o600) and return a lightweight torrent-file://<path> URI."""
    h = (info_hash or "").strip().lower()
    if not h:
        try:
            h = str(parse_torrent_bytes(raw).get("info_hash") or "").lower()
        except Exception:
            h = hashlib.sha1(raw).hexdigest()
    safe_h = re.sub(r"[^a-f0-9]", "", h) or hashlib.sha1(raw).hexdigest()
    dest = _call_torrents_store_dir() / f"{safe_h}.torrent"
    if not overwrite and dest.is_file():
        return f"torrent-file://{dest}"
    _atomic_write_bytes(dest, raw, mode=0o600)
    return f"torrent-file://{dest}"


def load_torrent_b64_from_resolved(resolved_url: str) -> str:
    """Return base64-encoded .torrent bytes from torrent-file://, torrent-b64://, or torrent_b64:."""
    if not resolved_url:
        return ""
    if resolved_url.startswith("torrent-file://"):
        p = _resolve_local_torrent_path(resolved_url[len("torrent-file://") :])
        if p.is_file():
            try:
                raw = _read_bounded_torrent_bytes(p, _max_magnet_torrent_bytes())
            except (OSError, ValueError):
                return ""
            return base64.b64encode(raw).decode("ascii")
        return ""
    if resolved_url.startswith("torrent-b64://"):
        b64_payload = resolved_url[len("torrent-b64://") :].strip()
        return b64_payload if len(b64_payload) <= _MAX_TORRENT_B64_CHARS else ""
    if resolved_url.startswith("torrent_b64:"):
        b64_payload = resolved_url[len("torrent_b64:") :].strip()
        return b64_payload if len(b64_payload) <= _MAX_TORRENT_B64_CHARS else ""
    return ""


class _RawBencode:
    """Wrapper carrying verbatim pre-encoded bencode bytes (e.g., original info dict)."""

    __slots__ = ("raw",)

    def __init__(self, raw: bytes) -> None:
        self.raw = raw


_MAX_BENCODE_DEPTH = 64
_REAL_HTTPX_CLIENT_CLS = httpx.Client


def _bdecode_next(
    buf: bytes,
    idx: int,
    *,
    info_span: list[int] | None = None,
    _depth: int = 0,
) -> tuple[Any, int]:
    if _depth > _MAX_BENCODE_DEPTH:
        raise ValueError("Bencode nesting depth limit exceeded")
    if idx >= len(buf):
        raise ValueError("Unexpected end of bencoded data")
    ch = buf[idx : idx + 1]
    if ch == b"i":
        end = buf.index(b"e", idx + 1)
        return int(buf[idx + 1 : end]), end + 1
    if ch == b"l":
        idx += 1
        out: list[Any] = []
        while idx < len(buf) and buf[idx : idx + 1] != b"e":
            val, idx = _bdecode_next(buf, idx, _depth=_depth + 1)
            out.append(val)
        if idx >= len(buf):
            raise ValueError("Unterminated bencode list")
        return out, idx + 1
    if ch == b"d":
        idx += 1
        out_d: dict[bytes, Any] = {}
        while idx < len(buf) and buf[idx : idx + 1] != b"e":
            k, idx = _bdecode_next(buf, idx, _depth=_depth + 1)
            if not isinstance(k, bytes):
                raise ValueError("Bencode dictionary keys must be bytes")
            v_start = idx
            v, idx = _bdecode_next(buf, idx, _depth=_depth + 1)
            if info_span is not None and k == b"info" and not info_span:
                info_span.extend([v_start, idx])
            out_d[k] = v
        if idx >= len(buf):
            raise ValueError("Unterminated bencode dict")
        return out_d, idx + 1
    if ch.isdigit():
        colon = buf.index(b":", idx)
        length = int(buf[idx:colon])
        if length < 0:
            raise ValueError("Negative bencode string length")
        start = colon + 1
        end = start + length
        if end > len(buf):
            raise ValueError("Truncated bencode byte string")
        return buf[start:end], end
    raise ValueError(f"Invalid bencode token at {idx}: {ch!r}")


def bdecode(buf: bytes) -> Any:
    val, _ = _bdecode_next(buf, 0)
    return val


def _bencode_raw(val: Any) -> bytes:
    if isinstance(val, _RawBencode):
        return val.raw
    if isinstance(val, int):
        return f"i{int(val)}e".encode("ascii")
    if isinstance(val, bytes):
        return f"{len(val)}:".encode("ascii") + val
    if isinstance(val, str):
        b = val.encode("utf-8")
        return f"{len(b)}:".encode("ascii") + b
    if isinstance(val, list):
        return b"l" + b"".join(_bencode_raw(x) for x in val) + b"e"
    if isinstance(val, dict):
        items = sorted(
            ((k if isinstance(k, bytes) else str(k).encode("utf-8")), v)
            for k, v in val.items()
        )
        return b"d" + b"".join(_bencode_raw(k) + _bencode_raw(v) for k, v in items) + b"e"
    raise TypeError(f"Unsupported bencode type: {type(val)}")


def _bootstrap_dht_nodes(timeout: float = 1.8) -> tuple[bytes, list[tuple[bytes, bytes, int]]]:
    """Query Mainline DHT bootstrap routers with BEP-5 find_node and return (local_id, nodes)."""
    local_id = os.urandom(20)
    target = os.urandom(20)
    pkt = _bencode_raw(
        {
            b"t": b"fn",
            b"y": b"q",
            b"q": b"find_node",
            b"a": {b"id": local_id, b"target": target},
        }
    )
    nodes: dict[bytes, tuple[bytes, bytes, int]] = {}
    sock: socket.socket | None = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.35)
        # Resolve bootstrap routers concurrently on daemon threads with a tight cap so offline DNS never blocks startup or interpreter exit
        resolved_targets: list[tuple[str, int]] = []
        dns_lock = threading.Lock()
        dns_threads: list[threading.Thread] = []
        dns_deadline = time.monotonic() + min(1.0, max(0.3, float(timeout) * 0.6))

        def _resolve_router(r_host: str, r_port: int) -> None:
            try:
                ip = socket.gethostbyname(r_host)
                if ip:
                    with dns_lock:
                        resolved_targets.append((ip, r_port))
            except Exception:
                pass

        for host, port in DHT_BOOTSTRAP_ROUTERS:
            t_dns = threading.Thread(
                target=_resolve_router,
                args=(host, port),
                name="aether-dht-dns",
                daemon=True,
            )
            dns_threads.append(t_dns)
            t_dns.start()
        for t_dns in dns_threads:
            rem = max(0.0, dns_deadline - time.monotonic())
            if rem <= 0.0:
                break
            t_dns.join(timeout=rem)

        for ip, port in resolved_targets:
            try:
                sock.sendto(pkt, (ip, port))
            except Exception:
                continue
        if not resolved_targets:
            return local_id, []
        deadline = time.monotonic() + max(0.2, float(timeout))
        while time.monotonic() < deadline and len(nodes) < 24:
            try:
                data, _ = sock.recvfrom(4096)
                msg = bdecode(data)
                if not isinstance(msg, dict):
                    continue
                resp = msg.get(b"r")
                raw_nodes = resp.get(b"nodes") if isinstance(resp, dict) else b""
                if not isinstance(raw_nodes, bytes):
                    continue
                for i in range(0, len(raw_nodes) - 25, 26):
                    nid = raw_nodes[i : i + 20]
                    ip_b = raw_nodes[i + 20 : i + 24]
                    pt = struct.unpack("!H", raw_nodes[i + 24 : i + 26])[0]
                    # Filter invalid 0.x.x.x and loopback 127.x.x.x peer records
                    if pt > 0 and ip_b[0] not in (0, 127) and nid not in nodes:
                        nodes[nid] = (nid, ip_b, pt)
                        if len(nodes) >= 24:
                            break
            except socket.timeout:
                if nodes:
                    break
            except Exception:
                continue
    except Exception:
        pass
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
    return local_id, list(nodes.values())


def _write_aria2_dht_dat(path: Path, local_id: bytes, nodes: list[tuple[bytes, bytes, int]]) -> None:
    """Serialize aria2c v3 IPv4 DHT routing table atomically."""
    header = (
        b"\xa1\xa2\x02\x00\x00\x00\x00\x03"
        + struct.pack("!Q", int(time.time()))
        + b"\x00" * 8
        + local_id[:20].ljust(20, b"\x00")
        + b"\x00" * 4
        + struct.pack("!I", len(nodes))
        + b"\x00" * 4
    )
    recs: list[bytes] = []
    for nid, ip_b, port in nodes:
        recs.append(
            b"\x06"
            + b"\x00" * 7
            + ip_b[:4].ljust(4, b"\x00")
            + struct.pack("!H", int(port) & 0xFFFF)
            + b"\x00" * 18
            + nid[:20].ljust(20, b"\x00")
            + b"\x00" * 4
        )
    _atomic_write_bytes(path, header + b"".join(recs))


def _ensure_aria2_dht_bootstrapped(
    dht_path: Path,
    max_age_secs: float = 43200.0,
    timeout: float = 1.8,
) -> bool:
    """Seed aria2c's routing table when missing/stale so DHT works immediately from a cold start."""
    try:
        if dht_path.exists():
            st = dht_path.stat()
            if st.st_size >= 256 and (time.time() - st.st_mtime) < max_age_secs:
                return True
    except Exception:
        pass
    local_id, nodes = _call_bootstrap_dht_nodes(timeout=timeout)
    if nodes:
        try:
            _write_aria2_dht_dat(dht_path, local_id, nodes)
            return True
        except Exception:
            pass
    try:
        need_fallback = (not dht_path.exists()) or (dht_path.stat().st_size < 256)
        fallback = Path.home() / ".cache" / "aria2" / "dht.dat"
        if need_fallback and fallback.exists() and fallback.stat().st_size >= 256:
            shutil.copy2(fallback, dht_path)
            return True
    except Exception:
        pass
    return False


def _walk_v2_file_tree(tree: dict[bytes, Any], prefix: list[str], out: list[dict[str, Any]]) -> int:
    """Walk a BEP 52 BitTorrent v2 `file tree` dictionary and return total byte size."""
    total = 0
    for k, v in tree.items():
        if not isinstance(v, dict):
            continue
        if k == b"" and b"length" in v:
            sz = int(v.get(b"length") or 0)
            out.append({"path": "/".join(prefix), "size": sz})
            total += sz
        else:
            seg = k.decode("utf-8", errors="replace")
            if b"" in v and isinstance(v[b""], dict) and b"length" in v[b""]:
                sz = int(v[b""].get(b"length") or 0)
                out.append({"path": "/".join([*prefix, seg]), "size": sz})
                total += sz
            else:
                total += _walk_v2_file_tree(v, [*prefix, seg], out)
    return total


def parse_torrent_bytes(raw: bytes) -> dict[str, Any]:
    """Parse a v1, hybrid, or v2 .torrent file into name, info_hash, total_size, and file entries."""
    info_span: list[int] = []
    root, _ = _bdecode_next(raw, 0, info_span=info_span)
    if not isinstance(root, dict) or b"info" not in root or not isinstance(root[b"info"], dict):
        raise ValueError("Invalid .torrent file (missing info dictionary)")
    info = root[b"info"]
    if len(info_span) == 2:
        info_bytes = raw[info_span[0] : info_span[1]]
    else:
        info_bytes = _bencode_raw(info)
    has_v2 = info.get(b"meta version") == 2 and isinstance(info.get(b"file tree"), dict)
    is_pure_v2 = has_v2 and b"pieces" not in info
    info_hash_v2 = hashlib.sha256(info_bytes).hexdigest() if has_v2 else ""
    info_hash = info_hash_v2 if is_pure_v2 else hashlib.sha1(info_bytes).hexdigest()
    raw_name = info.get(b"name.utf-8") or info.get(b"name") or b"torrent"
    name = sanitize_filename(
        raw_name.decode("utf-8", errors="replace") if isinstance(raw_name, bytes) else str(raw_name),
        "torrent",
        unquote_name=False,
    )
    files_out: list[dict[str, Any]] = []
    if b"files" in info and isinstance(info[b"files"], list):
        total_size = 0
        for f in info[b"files"]:
            if not isinstance(f, dict):
                continue
            attr = f.get(b"attr")
            if isinstance(attr, bytes) and b"p" in attr:
                continue  # Skip BEP 47 padding files
            raw_parts = f.get(b"path.utf-8") or f.get(b"path") or []
            parts = [p.decode("utf-8", errors="replace") for p in raw_parts if isinstance(p, bytes)]
            if parts and parts[0] == ".pad":
                continue
            sz = int(f.get(b"length") or 0)
            files_out.append({"path": "/".join(parts) or name, "size": sz})
            total_size += sz
    elif isinstance(info.get(b"file tree"), dict):
        total_size = _walk_v2_file_tree(info[b"file tree"], [], files_out)
    else:
        total_size = int(info.get(b"length") or 0)
        files_out.append({"path": name, "size": total_size})
    return {
        "name": name,
        "info_hash": info_hash,
        "info_hash_v2": info_hash_v2,
        "total_size": total_size,
        "files": files_out,
        "is_private": bool(info.get(b"private") in (1, b"1")),
    }


def parse_magnet_url(url: str) -> dict[str, Any]:
    """Extract display name, infohash (v1 btih or v2 btmh), and optional byte size from a magnet:? URI."""
    parsed = urlparse(url)
    qs = parse_qs(parsed.query)
    dn_raw = (qs.get("dn") or [""])[0]
    dn = sanitize_filename(dn_raw, "", unquote_name=False) if dn_raw else ""
    xt_list = qs.get("xt") or []
    info_hash = ""
    v2_hash = ""
    for xt in xt_list:
        xt_low = xt.lower()
        if "urn:btih:" in xt_low and not info_hash:
            info_hash = xt.split(":")[-1].strip()
        elif "urn:btmh:1220" in xt_low and not v2_hash:
            cand_v2 = xt.split(":")[-1].strip()
            if len(cand_v2) == 68 and cand_v2.lower().startswith("1220"):
                v2_hash = cand_v2[4:]
    if not info_hash and v2_hash:
        info_hash = v2_hash
    xl_raw = (qs.get("xl") or ["0"])[0]
    size = int(xl_raw) if xl_raw.isdigit() else 0
    trackers: list[str] = []
    seen_tr: set[str] = set()
    for raw_tr in qs.get("tr") or []:
        clean_tr = raw_tr.strip()
        if clean_tr and clean_tr not in seen_tr:
            seen_tr.add(clean_tr)
            trackers.append(clean_tr)
    return {
        "name": dn or (f"torrent-{info_hash[:10]}" if info_hash else "Magnet Download"),
        "info_hash": info_hash,
        "info_hash_v2": v2_hash,
        "size": size,
        "trackers": trackers,
    }


def _extract_root_trackers(root: dict[bytes, Any]) -> list[str]:
    orig_trackers: list[str] = []
    ann = root.get(b"announce")
    if isinstance(ann, bytes):
        t = ann.decode("utf-8", errors="ignore").strip()
        if t:
            orig_trackers.append(t)
    ann_list = root.get(b"announce-list")
    if isinstance(ann_list, list):
        for tier in ann_list:
            if isinstance(tier, list):
                for item in tier:
                    if isinstance(item, bytes):
                        t = item.decode("utf-8", errors="ignore").strip()
                        if t:
                            orig_trackers.append(t)
    return orig_trackers


def _is_torrent_private(root: dict[bytes, Any], orig_trackers: list[str]) -> bool:
    """Return True if a parsed .torrent declares private=1 (int or bytes) OR carries passkey trackers."""
    info = root.get(b"info")
    if isinstance(info, dict) and info.get(b"private") in (1, b"1"):
        return True
    return _looks_like_private_magnet(orig_trackers)


def _is_raw_torrent_private(raw: bytes, extra_trackers: list[str] | None = None) -> bool:
    """Inspect raw bencoded .torrent bytes for private=1 or private passkey tracker URLs."""
    try:
        root, _ = _bdecode_next(raw, 0)
        if not isinstance(root, dict):
            return False
        trackers = _extract_root_trackers(root)
        if extra_trackers:
            trackers.extend(extra_trackers)
        return _is_torrent_private(root, trackers)
    except Exception:
        return False


def inject_trackers_into_torrent(raw: bytes, extra_trackers: list[str] | None = None) -> bytes:
    """Merge extra + public trackers into a public .torrent dict without altering its info hash bytes."""
    info_span: list[int] = []
    root, _ = _bdecode_next(raw, 0, info_span=info_span)
    if not isinstance(root, dict) or b"info" not in root:
        return raw

    orig_trackers = _extract_root_trackers(root)
    is_private = _is_torrent_private(root, [*orig_trackers, *(extra_trackers or [])])
    if is_private and not extra_trackers:
        return raw

    # Avoid double-injection demoting explicit magnet trackers on the 2nd pass (analyze -> add_torrent_b64)
    if not is_private and not extra_trackers and DEFAULT_PUBLIC_TRACKERS[0] in orig_trackers:
        return raw

    merged: list[str] = []
    seen: set[str] = set()

    def _add(tr_str: str) -> None:
        clean = tr_str.strip()
        if clean and clean not in seen:
            seen.add(clean)
            merged.append(clean)

    # Public torrents: explicit magnet &tr= -> top 6 live DEFAULT_PUBLIC_TRACKERS -> original trackers -> remaining live trackers.
    # Private torrents: never inject public trackers; only preserve original + explicit magnet trackers.
    for t in extra_trackers or []:
        _add(t)
    if is_private:
        for t in orig_trackers:
            _add(t)
    else:
        for t in DEFAULT_PUBLIC_TRACKERS[:6]:
            _add(t)
        for t in orig_trackers:
            _add(t)
        for t in DEFAULT_PUBLIC_TRACKERS[6:]:
            _add(t)

    if merged:
        if not is_private or not root.get(b"announce"):
            root[b"announce"] = merged[0].encode("utf-8")
        root[b"announce-list"] = [[t.encode("utf-8")] for t in merged]
    if len(info_span) == 2:
        root[b"info"] = _RawBencode(raw[info_span[0] : info_span[1]])
    return _bencode_raw(root)


def _normalize_infohash_hex(info_hash: str) -> str:
    """Normalize a 40-char hex, 64-char v2 hex, or 32-char base32 BT infohash into uppercase hex."""
    clean = (info_hash or "").strip()
    if len(clean) in (40, 64) and all(c in "0123456789abcdefABCDEF" for c in clean):
        return clean.upper()
    if len(clean) == 32:
        try:
            decoded = base64.b32decode(clean.upper())
            if len(decoded) == 20:
                return decoded.hex().upper()
        except Exception:
            pass
    return ""


def _make_torrent_http_client(
    *,
    proxy_url: str | None = None,
    target_url: str = "",
    **kwargs: Any,
) -> httpx.Client:
    eff_httpx = _te_attr("httpx", httpx, _ORIG_HTTPX)
    fn = getattr(_net_utils, "make_http_client", None)
    if callable(fn) and getattr(_net_utils, "httpx", None) is eff_httpx:
        return fn(proxy_url=proxy_url, target_url=target_url, **kwargs)
    host = (urlparse(target_url or "").hostname or "").strip("[]").lower()
    if host in ("127.0.0.1", "::1", "localhost"):
        kwargs["proxy"] = None
        kwargs["trust_env"] = False
        return eff_httpx.Client(**kwargs)
    clean_proxy = (proxy_url or "").strip()
    if clean_proxy:
        if clean_proxy.lower().startswith("socks5://"):
            clean_proxy = "socks5h://" + clean_proxy[len("socks5://") :]
        kwargs["proxy"] = clean_proxy
        kwargs["trust_env"] = False
    return eff_httpx.Client(**kwargs)


def fetch_magnet_torrent_bytes(
    info_hash: str,
    timeout: float = 2.5,
    *,
    proxy_url: str | None = None,
) -> bytes | None:
    """Resolve SHA-1 verified .torrent metadata from local cache first, then fast public metadata caches."""
    hex_hash = _normalize_infohash_hex(info_hash)
    if not hex_hash:
        return None
    max_torrent_bytes = _max_magnet_torrent_bytes()
    # 1. Instant 0ms local store hit (populated from previous downloads / P2P metadata resolutions)
    try:
        local_path = _call_torrents_store_dir() / f"{hex_hash.lower()}.torrent"
        if local_path.is_file():
            local_raw = _read_bounded_torrent_bytes(local_path, max_torrent_bytes)
            meta = parse_torrent_bytes(local_raw)
            if str(meta.get("info_hash") or "").lower() == hex_hash.lower():
                return local_raw
    except Exception:
        pass
    if len(hex_hash) != 40:
        return None
    cache_urls = (
        f"https://itorrents.org/torrent/{hex_hash}.torrent",
    )
    headers = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"}
    # Hard wall-clock + size bounds: httpx timeouts are per-socket-operation, so a slow-drip or oversized
    # (possibly proxy-injected) response could otherwise stall LinkGrabber or exhaust memory.
    wall_deadline = time.monotonic() + max(0.5, float(timeout)) * 2.0
    try:
        with _call_make_torrent_http_client(
            proxy_url=proxy_url,
            target_url=cache_urls[0],
            follow_redirects=True,
            timeout=httpx.Timeout(timeout, connect=min(2.0, timeout)),
            headers=headers,
        ) as client:
            for cache_url in cache_urls:
                try:
                    if not isinstance(client, _REAL_HTTPX_CLIENT_CLS):
                        # Minimal / shimmed clients without streaming: bounded post-hoc check only
                        resp_l = client.get(cache_url)
                        raw_l = resp_l.content if resp_l.status_code == 200 else b""
                        if not raw_l or len(raw_l) > max_torrent_bytes:
                            continue
                        meta_l = parse_torrent_bytes(raw_l)
                        if str(meta_l.get("info_hash") or "").lower() == hex_hash.lower():
                            return raw_l
                        continue
                    with client.stream("GET", cache_url) as resp:
                        if resp.status_code != 200:
                            continue
                        clen_raw = (resp.headers.get("content-length") or "").strip()
                        if clen_raw.isdigit() and int(clen_raw) > max_torrent_bytes:
                            continue
                        buf = bytearray()
                        oversized = False
                        for piece in resp.iter_bytes():
                            buf.extend(piece)
                            if len(buf) > max_torrent_bytes or time.monotonic() > wall_deadline:
                                oversized = True
                                break
                        if oversized or not buf:
                            continue
                    raw = bytes(buf)
                    meta = parse_torrent_bytes(raw)
                    if str(meta.get("info_hash") or "").lower() == hex_hash.lower():
                        return raw
                except Exception:
                    continue
    except Exception:
        return None
    return None


_PRIVATE_TRACKER_PARAM_KEYS = frozenset({
    "passkey", "authkey", "token", "key", "secret", "pid", "uid", "pk",
    "torrent_pass", "uk", "auth", "rsskey", "apikey",
})
_PRIVATE_HEX_PATH_RE = re.compile(r"/[0-9a-fA-F]{32,64}(?:/|$)")
_PRIVATE_ALNUM_PASSKEY_RE = re.compile(
    r"(?:/(?=[A-Za-z0-9_-]{24,64}/(?:announce|scrape)(?:\.[a-z0-9]+)?(?:/|$))(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{24,64}/"
    r"|/(?:announce|scrape)(?:\.[a-z0-9]+)?/(?=[A-Za-z0-9_-]{24,64}(?:/|$))(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{24,64}(?:/|$))",
    re.IGNORECASE,
)

def _looks_like_private_magnet(trackers: str | list[str] | tuple[str, ...]) -> bool:
    """Return True if any tracker URL (or magnet URI) carries a private passkey/authkey/token."""
    if isinstance(trackers, str):
        parsed_src = urlparse(trackers)
        tr_list = parse_qs(parsed_src.query).get("tr") or ([trackers] if parsed_src.scheme in ("http", "https", "udp") else [])
    else:
        tr_list = list(trackers or ())
    for tr in tr_list:
        try:
            p = urlparse(str(tr))
            qs = parse_qs(p.query)
            if any(k.lower() in _PRIVATE_TRACKER_PARAM_KEYS for k in qs):
                return True
            path_str = p.path or ""
            path_low = path_str.lower()
            if (
                _PRIVATE_HEX_PATH_RE.search(path_str)
                or _PRIVATE_ALNUM_PASSKEY_RE.search(path_str)
                or any(f"/{seg}/" in path_low for seg in ("passkey", "authkey", "torrent_pass", "pid", "uk"))
            ):
                return True
        except Exception:
            continue
    return False


def _enrich_magnet_trackers(magnet_url: str) -> str:
    """Append missing DEFAULT_PUBLIC_TRACKERS as &tr= query parameters onto public magnet:? URIs."""
    if not magnet_url.lower().startswith("magnet:"):
        return magnet_url
    existing_list = parse_magnet_url(magnet_url).get("trackers") or []
    if _looks_like_private_magnet(existing_list):
        return magnet_url
    existing = set(existing_list)
    extra_parts = [f"tr={quote(tr, safe='')}" for tr in DEFAULT_PUBLIC_TRACKERS if tr not in existing]
    if not extra_parts:
        return magnet_url
    sep = "&" if "?" in magnet_url else "?"
    return f"{magnet_url}{sep}{'&'.join(extra_parts)}"


def _require_magnet_infohash_hex(magnet_url: str) -> str:
    """Extract normalized 40-char uppercase hex infohash from a magnet:? URI or raise ValueError."""
    raw_hash = str(parse_magnet_url(magnet_url).get("info_hash") or "")
    hex_hash = _normalize_infohash_hex(raw_hash)
    if not hex_hash:
        raise ValueError("Magnet URI does not contain a valid btih infohash")
    return hex_hash



_ORIG_BOOTSTRAP_DHT_NODES = _bootstrap_dht_nodes
_ORIG_MAKE_TORRENT_HTTP_CLIENT = _make_torrent_http_client


def _call_bootstrap_dht_nodes(*args: Any, **kwargs: Any) -> tuple[bytes, list[tuple[str, int]]]:
    fn = _te_attr("_bootstrap_dht_nodes", _bootstrap_dht_nodes, _ORIG_BOOTSTRAP_DHT_NODES)
    return fn(*args, **kwargs)


def _call_make_torrent_http_client(**kwargs: Any) -> httpx.Client:
    fn = _te_attr(
        "_make_torrent_http_client",
        _make_torrent_http_client,
        _ORIG_MAKE_TORRENT_HTTP_CLIENT,
        "aether_dl.torrents.bencode",
    )
    return fn(**kwargs)
