"""Native MEGA (mega.nz) link resolver & streaming AES-128-CTR decryptor with Range resume and HTTP 509 cooldown parsing."""

from __future__ import annotations

import base64
import json
import re
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

import httpx

from .models import GrabbedItem
from .net_utils import USER_AGENT, infer_category, sanitize_filename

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
        self.wait_seconds = max(60, int(wait_seconds))
        super().__init__(message or f"MEGA bandwidth quota exceeded (resets in {self.wait_seconds}s)")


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
    if len(raw_key) < 24:
        raise ValueError("Invalid MEGA file key length")
    if len(raw_key) >= 32:
        aes_key = bytes(raw_key[i] ^ raw_key[i + 16] for i in range(16))
        iv_nonce = raw_key[16:24]
        return aes_key, iv_nonce
    return raw_key[:16], b"\x00" * 8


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


def fetch_mega_file_download(file_id: str, raw_key: bytes, folder_id: str = "") -> dict[str, Any]:
    """Query MEGA API for file metadata and fresh encrypted HTTPS stream URL."""
    aes_key, iv_nonce = split_file_key(raw_key)
    req_obj: dict[str, Any] = {"a": "g", "g": 1}
    params: dict[str, str] = {"id": "1"}
    if folder_id:
        req_obj["n"] = file_id
        params["n"] = folder_id
    else:
        req_obj["p"] = file_id

    with httpx.Client(timeout=httpx.Timeout(12.0, connect=6.0), headers={"User-Agent": USER_AGENT}) as client:
        resp = client.post(MEGA_API_URL, params=params, json=[req_obj])
        if resp.status_code == 509:
            raise MegaQuotaExceeded(parse_mega_time_left(resp.headers))
        if resp.status_code >= 400:
            raise RuntimeError(f"MEGA API returned HTTP {resp.status_code}")
        try:
            data = resp.json()
        except Exception as exc:
            raise RuntimeError(f"Invalid response from MEGA API: {exc}") from exc

    if isinstance(data, int) and data < 0:
        if data == -17:
            raise MegaQuotaExceeded(3600)
        raise RuntimeError(_api_error_message(data))
    if not isinstance(data, list) or not data:
        raise RuntimeError("Unexpected response from MEGA API")
    entry = data[0]
    if isinstance(entry, int) and entry < 0:
        if entry == -17:
            raise MegaQuotaExceeded(3600)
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


def resolve_mega_url(url: str) -> list[GrabbedItem]:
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
            meta = fetch_mega_file_download(parsed["id"], raw_key)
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
        except Exception as exc:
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
                    error=str(exc),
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
        with httpx.Client(timeout=httpx.Timeout(12.0, connect=6.0), headers={"User-Agent": USER_AGENT}) as client:
            resp = client.post(
                MEGA_API_URL,
                params={"id": "1", "n": folder_id},
                json=[{"a": "f", "c": 1, "r": 1}],
            )
            if resp.status_code == 509:
                raise MegaQuotaExceeded(parse_mega_time_left(resp.headers))
            if resp.status_code >= 400:
                raise RuntimeError(f"MEGA folder API returned HTTP {resp.status_code}")
            data = resp.json()
        if isinstance(data, int) and data < 0:
            raise RuntimeError(_api_error_message(data))
        entry = data[0] if isinstance(data, list) and data else {}
        if isinstance(entry, int) and entry < 0:
            raise RuntimeError(_api_error_message(entry))
        nodes = entry.get("f") if isinstance(entry, dict) else []
        if isinstance(nodes, int) and nodes < 0:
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
            if len(items) >= 150:
                break

        for it in items:
            it.package_name = folder_name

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
    except Exception as exc:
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
                error=str(exc),
            )
        ]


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
        return max(60, int(raw)), True
    if raw:
        try:
            from datetime import datetime, timezone
            from email.utils import parsedate_to_datetime

            dt = parsedate_to_datetime(raw)
            if dt is not None:
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                delta = int(round((dt - datetime.now(timezone.utc)).total_seconds()))
                return max(60, delta), True
        except Exception:
            pass
    return 3600, False


def parse_mega_time_left(headers: Any) -> int:
    """Parse X-MEGA-Time-Left / Retry-After cooldown header (seconds), falling back to 3600s."""
    wait_s, _ = parse_retry_after_header(headers)
    return wait_s


def stream_mega_file(
    url: str,
    resolved_url: str,
    part_path: Path,
    consume_rate: Callable[[int, Callable[[], bool]], None],
    should_stop: Callable[[], bool],
    on_chunk: Callable[[int, int], None],
) -> tuple[str, int]:
    """Download and decrypt a MEGA file with Range resume and HTTP 509 quota handling."""
    parsed = parse_mega_url(url)
    if not parsed:
        raise RuntimeError("Invalid MEGA URL")
    raw_key = mega_b64decode(parsed["key"])

    folder_id = ""
    file_id = parsed["id"]
    if resolved_url.startswith("mega-node://"):
        parts = resolved_url[len("mega-node://") :].split("/", 1)
        if len(parts) == 2:
            folder_id, file_id = parts[0], parts[1]

    meta = fetch_mega_file_download(file_id, raw_key, folder_id=folder_id)
    dl_url = meta["dl_url"]
    total_size = int(meta["size"])
    aes_key = meta["aes_key"]
    iv_nonce = meta["iv_nonce"]
    filename = meta["filename"]

    part_path.parent.mkdir(parents=True, exist_ok=True)
    last_exc: Exception | None = None
    for attempt in range(3):
        if should_stop():
            break
        existing = part_path.stat().st_size if part_path.exists() else 0
        if existing > total_size > 0:
            existing = 0

        if existing == total_size and total_size > 0:
            on_chunk(existing, total_size)
            return filename, total_size

        headers = {"User-Agent": USER_AGENT}
        if existing > 0:
            headers["Range"] = f"bytes={existing}-"

        try:
            with httpx.Client(follow_redirects=True, timeout=httpx.Timeout(30.0, connect=10.0)) as client:
                with client.stream("GET", dl_url, headers=headers) as resp:
                    if resp.status_code == 509:
                        wait_s = parse_mega_time_left(resp.headers)
                        raise MegaQuotaExceeded(wait_s)
                    if resp.status_code >= 400:
                        raise RuntimeError(f"MEGA stream returned HTTP {resp.status_code}")

                    append = False
                    if resp.status_code == 206 and existing > 0:
                        cr = resp.headers.get("content-range") or ""
                        m_cr = re.match(r"bytes\s+(\d+)-", cr, re.IGNORECASE)
                        if m_cr and int(m_cr.group(1)) == existing:
                            append = True
                    offset = existing if append else 0
                    mode = "ab" if append else "wb"
                    dec, _ = make_ctr_decryptor(aes_key, iv_nonce, offset=offset)

                    written = offset
                    with open(part_path, mode) as fp:
                        for enc_chunk in resp.iter_bytes(chunk_size=65536):
                            if should_stop():
                                break
                            consume_rate(len(enc_chunk), should_stop)
                            if should_stop():
                                break
                            plain_chunk = dec.update(enc_chunk)
                            fp.write(plain_chunk)
                            prev_written = written
                            written += len(plain_chunk)
                            if prev_written < 8192 and written >= 64:
                                fp.flush()
                            on_chunk(written, total_size)
                        if not should_stop():
                            tail = dec.finalize()
                            if tail:
                                fp.write(tail)
                                written += len(tail)
                                on_chunk(written, total_size)

                    if should_stop():
                        return filename, total_size
                    if total_size > 0 and written < total_size:
                        raise RuntimeError(
                            f"Incomplete MEGA stream ({written} / {total_size} bytes received)"
                        )
                    return filename, total_size
        except MegaQuotaExceeded:
            raise
        except (httpx.HTTPError, OSError, RuntimeError) as exc:
            last_exc = exc
            if should_stop() or attempt >= 2:
                raise
            # Refresh temporary MEGA download URL before retrying
            try:
                meta = fetch_mega_file_download(file_id, raw_key, folder_id=folder_id)
                dl_url = meta["dl_url"]
            except MegaQuotaExceeded:
                raise
            except Exception:
                pass
            for _ in range(10):
                if should_stop():
                    return filename, total_size
                time.sleep(0.15)

    if last_exc is not None and not should_stop():
        raise last_exc
    return filename, total_size
