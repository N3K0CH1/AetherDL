"""Multi-chunk HTTP/HTTPS, MEGA AES-CTR, BitTorrent (aria2c), FTP/FTPS, Data-URI, and yt-dlp download engine."""

from __future__ import annotations

import base64
from collections import deque
import ftplib
import hashlib
import os
import re
import shutil
import struct
import subprocess
import tarfile
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable
from urllib.parse import unquote, urlparse

import httpx

from .cookies import load_cookie_jar, ydl_cookie_opts
from .database import Database
from .host_resolvers import is_file_host, resolve_file_host
from .link_analyzer import (
    _SilentYdlLogger,
    normalize_share_url,
)
from .mega_engine import (
    MegaQuotaExceeded,
    parse_mega_time_left,
    parse_retry_after_header,
    resolve_mega_url,
    stream_mega_file,
)
from .models import AppSettings, DownloadItem
from .net_utils import (
    USER_AGENT,
    origin_referer,
    parse_content_disposition,
    sanitize_filename,
)
from .platform_utils import detect_js_runtimes, find_7z, find_unrar, has_ffmpeg
from .quotas import QuotaTracker, host_key_from_url
from .torrent_engine import (
    _normalize_infohash_hex,
    create_torrent_backend,
    has_torrent_engine,
    load_torrent_b64_from_resolved,
    parse_magnet_url,
    parse_torrent_bytes,
    resolve_torrent_engine_id,
    save_torrent_bytes_to_disk,
)

try:
    import yt_dlp
except ImportError:  # pragma: no cover
    yt_dlp = None  # type: ignore[assignment]


ARCHIVE_SUFFIXES = (".zip", ".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2", ".tbz2", ".7z", ".rar")
CHUNK_THRESHOLD_BYTES = 1024 * 1024  # 1 MiB
QUOTA_FLUSH_BYTES = 4 * 1024 * 1024  # 4 MiB
DISK_HEADROOM_BYTES = 64 * 1024 * 1024  # 64 MiB safety margin
MAX_CHUNK_RETRIES = 3

_PART_RAR_RE = re.compile(r"^(?P<base>.+?)\.part(?P<num>\d+)\.rar$", re.IGNORECASE)
_SPLIT_NUM_RE = re.compile(r"^(?P<base>.+?\.(?:7z|zip|rar|tar\.(?:gz|xz|bz2|zst)))\.(?P<num>\d{3})$", re.IGNORECASE)
_OLD_RAR_VOL_RE = re.compile(r"^(?P<base>.+?)\.r(?P<num>\d{2})$", re.IGNORECASE)
_KNOWN_MEDIA_EXTS = (".mp4", ".mkv", ".webm", ".mp3", ".flac", ".m4a", ".opus", ".ogg", ".wav", ".ts", ".mov", ".avi", ".flv")


class SpeedMeter:
    """O(1) sliding-window + EWMA transfer speed meter with accurate warm-up."""

    def __init__(self, window_s: float = 2.0, alpha: float = 0.35) -> None:
        self._window_s = max(0.5, float(window_s))
        self._alpha = alpha
        self._samples: deque[tuple[float, int]] = deque()
        self._window_bytes: int = 0
        self._start_ts: float = time.monotonic()
        self._ewma: float = 0.0

    def add(self, num_bytes: int, now: float | None = None) -> float:
        ts = time.monotonic() if now is None else now
        if num_bytes > 0:
            self._samples.append((ts, int(num_bytes)))
            self._window_bytes += int(num_bytes)
        return self.sample(ts)

    def sample(self, now: float | None = None) -> float:
        ts = time.monotonic() if now is None else now
        cutoff = ts - self._window_s
        while self._samples and self._samples[0][0] < cutoff:
            _, b = self._samples.popleft()
            self._window_bytes -= b
        if self._window_bytes < 0:
            self._window_bytes = 0
        denom = min(self._window_s, max(0.25, ts - self._start_ts))
        instant = self._window_bytes / denom
        if self._ewma <= 0.0 or instant <= 0.0:
            self._ewma = instant
        else:
            self._ewma = (self._alpha * instant) + ((1.0 - self._alpha) * self._ewma)
        return self._ewma


def _ensure_disk_space(target_dir: Path, needed_bytes: int, already_allocated: int = 0) -> None:
    """Verify sufficient free disk space before starting a large transfer or extraction."""
    extra_needed = max(0, int(needed_bytes) - max(0, int(already_allocated)))
    if extra_needed <= 0:
        return
    try:
        probe_dir = target_dir if target_dir.exists() else target_dir.parent
        while not probe_dir.exists() and probe_dir != probe_dir.parent:
            probe_dir = probe_dir.parent
        free_bytes = shutil.disk_usage(probe_dir).free
    except OSError:
        return
    if free_bytes < extra_needed + DISK_HEADROOM_BYTES:
        need_mb = extra_needed / (1024 * 1024)
        free_mb = free_bytes / (1024 * 1024)
        raise RuntimeError(
            f"Not enough disk space in {target_dir} (need ~{need_mb:.1f} MB, only {free_mb:.1f} MB free)"
        )


def _split_archive_info(name: str) -> tuple[str, int] | None:
    """Return (base_key, volume_number) for multi-part archives, or None if single-file."""
    m = _PART_RAR_RE.match(name)
    if m:
        return m.group("base").lower(), int(m.group("num"))
    m = _SPLIT_NUM_RE.match(name)
    if m:
        return m.group("base").lower(), int(m.group("num"))
    m = _OLD_RAR_VOL_RE.match(name)
    if m:
        return m.group("base").lower(), int(m.group("num")) + 2
    return None


def _is_extractable_archive_name(name: str) -> bool:
    low = name.lower()
    if low.endswith(ARCHIVE_SUFFIXES):
        return True
    return bool(_SPLIT_NUM_RE.match(name) or _OLD_RAR_VOL_RE.match(name))


def _sanitize_torrent_root_name(name: str) -> str:
    """Preserve valid Linux characters (like ':' and '%20') in torrent root names while stripping traversal."""
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", "", str(name or "")).strip()
    cleaned = cleaned.split("/")[-1].split("\\")[-1].strip()
    if cleaned in ("", ".", ".."):
        return ""
    return cleaned

HOST_CAP_TTL_SECONDS = 900.0  # 15 min TTL for runtime per-host concurrency caps

# Minimal guard list ONLY for ultra-strict single-use free-tier hosts that can kill an active
# browser stream on a 2nd concurrent socket (or require explicit Accept-Ranges: bytes before probing).
# All other hosts probe multi-chunk dynamically via Stream-First mid-stream splitting — no static blacklist.
SINGLE_CONNECTION_HOSTS: frozenset[str] = frozenset({
    "rapidgator",
    "rg.to",
    "nitroflare",
})

DEBRID_CDN_HINTS: tuple[str, ...] = (
    "real-debrid",
    "rdeb.io",
    "alldebrid",
    "debrid.it",
    "torbox",
    "tb-cdn",
    "debrid-link",
    "debrid.link",
    "premiumize",
    "energycdn",
)


def _host_matches_token(dom: str, token: str) -> bool:
    """Match a host token on exact domain/subdomain or full DNS label boundaries."""
    d = (dom or "").lower().strip(".")
    t = (token or "").lower().strip(".")
    if not d or not t:
        return False
    if "." in t:
        return d == t or d.endswith(f".{t}")
    labels = d.split(".")
    return any(lbl == t or lbl.startswith(f"{t}-") or lbl.endswith(f"-{t}") for lbl in labels)


class _DownloadPaused(Exception):
    """Internal control-flow signal when a user pauses an active download."""


class _DownloadCancelled(Exception):
    """Internal control-flow signal when a user removes an active download."""


class _QuotaCooldownError(Exception):
    """Signals that a file host reported a quota/rate-limit cooldown."""

    def __init__(self, wait_seconds: int, host_key: str, message: str, exact: bool = True) -> None:
        super().__init__(message)
        self.wait_seconds = max(60, int(wait_seconds))
        self.host_key = host_key
        self.exact = exact


class _HtmlResponseError(RuntimeError):
    """Signals that a filehost transfer unexpectedly returned an HTML webpage instead of the file."""


class _PermanentHttpError(RuntimeError):
    """Signals a permanent HTTP client error (e.g. 404/410/403) that should fail immediately without retrying."""


class _DownshiftToSingleStream(Exception):
    """Signals that multi-chunk download hit strict server concurrency limits and should retry as 1 connection."""


class _ArchivePasswordError(RuntimeError):
    """Signals that an archive requires a password that was missing or did not match."""


def _read_rar5_vint(buf: bytes, offset: int) -> tuple[int, int] | None:
    """Decode a RAR5 variable-length unsigned integer at `offset`."""
    val = 0
    shift = 0
    pos = offset
    limit = min(len(buf), offset + 10)
    while pos < limit:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
    return None


def _has_7z_aes_coder(header_bytes: bytes) -> bool:
    """Return True if a 7z Header/EncodedHeader contains the 7zAES coder ID (06 F1 07 01)."""
    aes_id = b"\x06\xf1\x07\x01"
    idx = 0
    while True:
        pos = header_bytes.find(aes_id, idx)
        if pos < 0:
            return False
        if pos > 0 and (header_bytes[pos - 1] & 0x0F) == 4:
            return True
        idx = pos + 1


def detect_archive_encryption(
    head_bytes: bytes,
    tail_bytes: bytes = b"",
    total_bytes: int = 0,
) -> bool | None:
    """Inspect archive header/tail bytes for password protection without full download.

    Returns:
      - True if encryption is detected (ZIP, RAR4, RAR5, or 7z),
      - False if the archive header was parsed and is unencrypted,
      - None if the format is unrecognized or more bytes are needed.
    """
    if not head_bytes or len(head_bytes) < 8:
        return None

    # 1. ZIP (walk all Local File Headers in head_bytes + optional Central Directory in tail_bytes)
    if head_bytes.startswith(b"PK\x03\x04"):
        lfh_pos = 0
        seen_non_dir_lfh = False
        while lfh_pos >= 0 and lfh_pos + 30 <= len(head_bytes):
            flags = struct.unpack_from("<H", head_bytes, lfh_pos + 6)[0]
            if flags & 0x0001:
                return True
            comp_sz = struct.unpack_from("<I", head_bytes, lfh_pos + 18)[0]
            fn_len = struct.unpack_from("<H", head_bytes, lfh_pos + 26)[0]
            ex_len = struct.unpack_from("<H", head_bytes, lfh_pos + 28)[0]
            fn_end = lfh_pos + 30 + fn_len
            is_dir_entry = (
                fn_len > 0
                and fn_end <= len(head_bytes)
                and head_bytes[fn_end - 1 : fn_end] in (b"/", b"\\")
            )
            if not is_dir_entry:
                seen_non_dir_lfh = True
            next_lfh = fn_end + ex_len + comp_sz
            if next_lfh > lfh_pos and next_lfh + 30 <= len(head_bytes) and head_bytes[next_lfh : next_lfh + 4] == b"PK\x03\x04":
                lfh_pos = next_lfh
            elif (flags & 0x0008) and comp_sz == 0:
                # Streaming ZIP with data descriptor: scan forward past filename+extra only when
                # compressed size is deferred, validating plausible LFH fields to avoid payload false positives.
                search_pos = min(len(head_bytes), fn_end + ex_len)
                found_next = -1
                while search_pos >= 0 and search_pos + 30 <= len(head_bytes):
                    cand_pos = head_bytes.find(b"PK\x03\x04", search_pos)
                    if cand_pos < 0 or cand_pos + 30 > len(head_bytes):
                        break
                    ver_needed, _cf, c_method = struct.unpack_from("<HHH", head_bytes, cand_pos + 4)
                    c_fn_len = struct.unpack_from("<H", head_bytes, cand_pos + 26)[0]
                    if (
                        (ver_needed & 0xFF) <= 63
                        and c_method in (0, 8, 9, 12, 14, 93, 99)
                        and c_fn_len > 0
                        and cand_pos + 30 + c_fn_len <= len(head_bytes)
                    ):
                        found_next = cand_pos
                        break
                    search_pos = cand_pos + 4
                lfh_pos = found_next
            else:
                break
        scan_buf = tail_bytes if tail_bytes else head_bytes
        cd_pos = 0
        while True:
            idx = scan_buf.find(b"PK\x01\x02", cd_pos)
            if idx < 0 or idx + 46 > len(scan_buf):
                break
            cd_flags = struct.unpack_from("<H", scan_buf, idx + 8)[0]
            if cd_flags & 0x0001:
                return True
            cd_pos = idx + 46
        if tail_bytes:
            return False
        return False if (len(head_bytes) >= 30 and seen_non_dir_lfh) else None

    # 2. RAR5 (magic Rar!\x1a\x07\x01\x00)
    if head_bytes.startswith(b"Rar!\x1a\x07\x01\x00"):
        pos = 8
        saw_plain_file = False
        while pos + 7 <= len(head_bytes):
            p = pos + 4  # skip 4-byte HEAD_CRC
            res = _read_rar5_vint(head_bytes, p)
            if res is None:
                return None
            head_size, p = res
            block_start = p
            block_end = block_start + head_size
            res = _read_rar5_vint(head_bytes, p)
            if res is None:
                return None
            head_type, p = res
            res = _read_rar5_vint(head_bytes, p)
            if res is None:
                return None
            head_flags, p = res
            if head_type == 4:
                # RAR5 Archive Encryption Header (header-encrypted)
                return True
            extra_size = 0
            data_size = 0
            if head_flags & 0x0001:
                res = _read_rar5_vint(head_bytes, p)
                if res is None:
                    return None
                extra_size, p = res
            if head_flags & 0x0002:
                res = _read_rar5_vint(head_bytes, p)
                if res is None:
                    return None
                data_size, p = res
            if head_type == 2:
                # File Header — check extra area for File Encryption record (type 0x01)
                if block_end > len(head_bytes):
                    return None
                f_flags_res = _read_rar5_vint(head_bytes, p)
                is_dir_entry = bool(f_flags_res and (f_flags_res[0] & 0x01))
                if extra_size > 0 and extra_size <= head_size:
                    ep = block_end - extra_size
                    while ep < block_end:
                        r_sz = _read_rar5_vint(head_bytes, ep)
                        if r_sz is None:
                            break
                        rec_size, ep = r_sz
                        rec_body_start = ep
                        r_tp = _read_rar5_vint(head_bytes, ep)
                        if r_tp is None:
                            break
                        rec_type, _ = r_tp
                        if rec_type == 0x01:
                            return True
                        if rec_size <= 0:
                            break
                        ep = rec_body_start + rec_size
                if not is_dir_entry:
                    saw_plain_file = True
            next_pos = block_end + data_size
            if next_pos <= pos:
                break
            pos = next_pos
        return False if saw_plain_file else None

    # 3. RAR4 (magic Rar!\x1a\x07\x00)
    if head_bytes.startswith(b"Rar!\x1a\x07\x00"):
        pos = 7
        saw_plain_file = False
        while pos + 7 <= len(head_bytes):
            _crc, head_type, head_flags, head_size = struct.unpack_from("<HBHH", head_bytes, pos)
            if head_size < 7:
                break
            if head_type == 0x73:
                if head_flags & 0x0080:  # MHD_PASSWORD (header-encrypted)
                    return True
                pos += head_size
            elif head_type == 0x74:
                if head_flags & 0x0004:  # LHD_PASSWORD (file-encrypted)
                    return True
                is_dir_entry = (head_flags & 0x00E0) == 0x00E0
                if not is_dir_entry:
                    saw_plain_file = True
                pack_size = struct.unpack_from("<I", head_bytes, pos + 7)[0] if pos + 11 <= len(head_bytes) else 0
                next_pos = pos + head_size + pack_size
                if next_pos <= pos:
                    break
                pos = next_pos
            else:
                add_size = 0
                if (head_flags & 0x8000) and pos + 11 <= len(head_bytes):
                    add_size = struct.unpack_from("<I", head_bytes, pos + 7)[0]
                pos += head_size + add_size
        return False if saw_plain_file else None

    # 4. 7z (magic 7z\xbc\xaf\x27\x1c — metadata header at end of file)
    if head_bytes.startswith(b"7z\xbc\xaf\x27\x1c"):
        if len(head_bytes) < 32:
            return None
        next_offset, next_size = struct.unpack_from("<QQ", head_bytes, 12)
        if next_size == 0 or next_size > 16 * 1024 * 1024:
            return None
        hdr_start = 32 + next_offset
        hdr_end = hdr_start + next_size
        nh = b""
        if hdr_end <= len(head_bytes):
            nh = head_bytes[hdr_start:hdr_end]
        elif tail_bytes and total_bytes >= hdr_end:
            tail_start = total_bytes - len(tail_bytes)
            if hdr_start >= tail_start:
                nh = tail_bytes[hdr_start - tail_start : hdr_end - tail_start]
        if not nh:
            return None
        if nh[0:1] in (b"\x01", b"\x17"):
            return _has_7z_aes_coder(nh)
        return None

    return None


def detect_archive_file_encryption(archive_path: Path) -> bool | None:
    """Inspect an archive file on disk for password protection."""
    try:
        size = archive_path.stat().st_size
        if size < 8:
            return None
        with open(archive_path, "rb") as fp:
            head = fp.read(min(8192, size))
            if head.startswith(b"PK\x03\x04"):
                try:
                    with zipfile.ZipFile(archive_path, "r") as zf:
                        infos = zf.infolist()
                        if infos:
                            return any(bool(zi.flag_bits & 0x0001) for zi in infos)
                except Exception:
                    pass
            tail = b""
            if size > 8192:
                tail_len = min(65536, size)
                fp.seek(size - tail_len)
                tail = fp.read(tail_len)
            else:
                tail = head
        return detect_archive_encryption(head, tail_bytes=tail, total_bytes=size)
    except OSError:
        return None


class TokenBucketLimiter:
    """Thread-safe shared bandwidth limiter across all active workers."""

    def __init__(self, kbps: int = 0) -> None:
        self._lock = threading.Lock()
        self._rate_bps = max(0, kbps) * 1024
        self._tokens = float(self._rate_bps)
        self._last = time.monotonic()

    def set_limit_kbps(self, kbps: int) -> None:
        with self._lock:
            self._rate_bps = max(0, int(kbps)) * 1024
            self._tokens = float(self._rate_bps)
            self._last = time.monotonic()

    def consume(self, num_bytes: int, stop_check: Callable[[], bool]) -> None:
        if num_bytes <= 0:
            return
        remaining = float(num_bytes)
        while remaining > 0.0:
            with self._lock:
                if self._rate_bps <= 0:
                    return
                now = time.monotonic()
                elapsed = max(0.0, now - self._last)
                self._last = now
                self._tokens = min(float(self._rate_bps), self._tokens + elapsed * self._rate_bps)
                if self._tokens >= remaining:
                    self._tokens -= remaining
                    return
                if self._tokens >= 1.0:
                    remaining -= self._tokens
                    self._tokens = 0.0
                target_chunk = min(remaining, float(self._rate_bps))
                needed = target_chunk / self._rate_bps
            if stop_check():
                return
            time.sleep(min(0.15, max(0.01, needed)))


def _unique_target_path(
    save_dir: Path,
    filename: str,
    reserved: set[str] | None = None,
) -> Path:
    """Return a non-colliding file path in save_dir."""
    save_dir.mkdir(parents=True, exist_ok=True)
    safe_name = sanitize_filename(filename, "download", unquote_name=False)
    res_low = reserved or set()

    def _is_free(path: Path) -> bool:
        return (
            path.name.lower() not in res_low
            and not path.exists()
            and not Path(f"{path}.aetherpart").exists()
        )

    candidate = save_dir / safe_name
    if _is_free(candidate):
        return candidate

    lower = safe_name.lower()
    stem = safe_name
    suffix = ""
    for multi_ext in (".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst"):
        if lower.endswith(multi_ext):
            stem = safe_name[: -len(multi_ext)]
            suffix = safe_name[-len(multi_ext) :]
            break
    else:
        p = Path(safe_name)
        stem = p.stem
        suffix = p.suffix

    counter = 1
    while True:
        alt = save_dir / f"{stem} ({counter}){suffix}"
        if _is_free(alt):
            return alt
        counter += 1


def _archive_stem(path: Path) -> str:
    name = path.name
    m_rar = _PART_RAR_RE.match(name)
    if m_rar:
        return m_rar.group("base")
    m_num = _SPLIT_NUM_RE.match(name)
    if m_num:
        inner = m_num.group("base")
        lower_in = inner.lower()
        for multi_ext in (".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst"):
            if lower_in.endswith(multi_ext):
                return inner[: -len(multi_ext)]
        return Path(inner).stem
    lower = name.lower()
    for multi_ext in (".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst"):
        if lower.endswith(multi_ext):
            return name[: -len(multi_ext)]
    return path.stem


def _safe_extract_zip(archive_path: Path, dest_dir: Path, password: str = "") -> None:
    dest_resolved = dest_dir.resolve()
    pwd_bytes = password.encode("utf-8") if password else None
    with zipfile.ZipFile(archive_path, "r") as zf:
        total_uncompressed = 0
        for member in zf.infolist():
            target = (dest_dir / member.filename).resolve()
            if not str(target).startswith(str(dest_resolved) + os.sep) and target != dest_resolved:
                raise ValueError(f"Unsafe zip path: {member.filename}")
            total_uncompressed += max(0, int(member.file_size))
        _ensure_disk_space(dest_dir, total_uncompressed)
        zf.extractall(dest_dir, pwd=pwd_bytes)


def _safe_extract_tar(archive_path: Path, dest_dir: Path) -> None:
    dest_resolved = dest_dir.resolve()
    with tarfile.open(archive_path, "r:*") as tf:
        total_uncompressed = 0
        for member in tf.getmembers():
            target = (dest_dir / member.name).resolve()
            if not str(target).startswith(str(dest_resolved) + os.sep) and target != dest_resolved:
                raise ValueError(f"Unsafe tar path: {member.name}")
            if member.isdev() or member.isfifo():
                raise ValueError(f"Unsafe tar special file: {member.name}")
            if member.issym() or member.islnk():
                link_base = target.parent if member.issym() else dest_dir
                link_target = (link_base / member.linkname).resolve()
                if not str(link_target).startswith(str(dest_resolved) + os.sep) and link_target != dest_resolved:
                    raise ValueError(f"Unsafe tar link target: {member.name} -> {member.linkname}")
            total_uncompressed += max(0, int(member.size))
        _ensure_disk_space(dest_dir, total_uncompressed)
        if hasattr(tarfile, "data_filter"):
            tf.extractall(dest_dir, filter="data")
        else:
            tf.extractall(dest_dir)


def _run_extractor_cmd(
    cmd: list[str],
    *,
    register_proc: Callable[[subprocess.Popen[bytes]], None] | None = None,
    unregister_proc: Callable[[subprocess.Popen[bytes]], None] | None = None,
) -> None:
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    if register_proc:
        register_proc(proc)
    try:
        _, stderr_b = proc.communicate(timeout=1800)
        if proc.returncode != 0:
            err_txt = (stderr_b or b"").decode("utf-8", errors="replace").strip()
            tool_name = Path(cmd[0]).name if cmd else "extractor"
            detail = f": {err_txt[:160]}" if err_txt else ""
            raise RuntimeError(f"{tool_name} failed (exit {proc.returncode}){detail}")
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise
    finally:
        if unregister_proc:
            unregister_proc(proc)


def extract_archive(
    archive_path: Path,
    *,
    passwords: list[str] | None = None,
    register_proc: Callable[[subprocess.Popen[bytes]], None] | None = None,
    unregister_proc: Callable[[subprocess.Popen[bytes]], None] | None = None,
    cancel_check: Callable[[], bool] | None = None,
) -> Path | None:
    """Auto-extract supported single and multi-part archives into a sibling subfolder."""
    if not archive_path.is_file():
        return None
    name = archive_path.name
    lower = name.lower()
    if not _is_extractable_archive_name(name):
        return None

    split_info = _split_archive_info(name)
    if split_info is not None and split_info[1] > 1:
        # Continuation volume (.part2.rar, .7z.002, .r00, etc.) — extracted via volume 1
        return None

    dest_dir = archive_path.parent / _archive_stem(archive_path)
    dest_existed = dest_dir.exists()

    def _cleanup_failed_dest() -> None:
        if not dest_existed and dest_dir.is_dir():
            shutil.rmtree(dest_dir, ignore_errors=True)

    def _abort_if_cancelled() -> None:
        if cancel_check is not None and cancel_check():
            _cleanup_failed_dest()
            raise _DownloadCancelled()

    _abort_if_cancelled()

    if lower.endswith((".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2", ".tbz2")):
        dest_dir.mkdir(parents=True, exist_ok=True)
        try:
            _safe_extract_tar(archive_path, dest_dir)
        except Exception:
            _cleanup_failed_dest()
            raise
        return dest_dir

    clean_pwds: list[str] = []
    seen_pwds: set[str] = set()
    for p in passwords or []:
        s = str(p).rstrip("\r\n")
        if s.strip() and s not in seen_pwds:
            seen_pwds.add(s)
            clean_pwds.append(s)

    is_encrypted = detect_archive_file_encryption(archive_path) is True
    if is_encrypted and not clean_pwds:
        raise _ArchivePasswordError(
            "Archive is password-protected (add passwords in Settings → Archive Passwords)"
        )

    candidates = (clean_pwds + [""]) if is_encrypted else ([""] + clean_pwds)
    sevenz = find_7z()
    bsdtar_bin = shutil.which("bsdtar")
    last_exc: Exception | None = None

    def _run_bsdtar(pw: str) -> None:
        assert bsdtar_bin is not None
        cmd = [bsdtar_bin]
        if pw:
            cmd.extend(["--passphrase", pw])
        cmd.extend(["-xf", str(archive_path), "-C", str(dest_dir)])
        _run_extractor_cmd(
            cmd,
            register_proc=register_proc,
            unregister_proc=unregister_proc,
        )

    def _password_failure_error() -> Exception:
        _cleanup_failed_dest()
        err_low = str(last_exc or "").lower()
        looks_pw_err = any(
            tok in err_low
            for tok in (
                "wrong password",
                "incorrect password",
                "bad password",
                "password required",
                "passphrase",
                "encrypted",
                "cannot open encrypted",
            )
        )
        if is_encrypted or looks_pw_err:
            if not clean_pwds:
                return _ArchivePasswordError(
                    "Archive is password-protected (add passwords in Settings → Archive Passwords)"
                )
            noun = "password" if len(clean_pwds) == 1 else "passwords"
            return _ArchivePasswordError(
                f"Archive is password-protected (none of {len(clean_pwds)} saved {noun} matched)"
            )
        return last_exc or RuntimeError("Archive extraction failed")

    if lower.endswith(".zip"):
        dest_dir.mkdir(parents=True, exist_ok=True)
        unzip_bin = shutil.which("unzip")
        unsupported_aes = False
        for pw in candidates:
            _abort_if_cancelled()
            try:
                _safe_extract_zip(archive_path, dest_dir, password=pw)
                return dest_dir
            except ValueError:
                raise
            except NotImplementedError as exc:
                # Python stdlib zipfile does not support WinZip AES (compression method 99)
                unsupported_aes = True
                last_exc = exc
            except Exception as exc:
                _abort_if_cancelled()
                last_exc = exc

            if sevenz:
                _abort_if_cancelled()
                try:
                    _run_extractor_cmd(
                        [sevenz, "x", "-y", f"-p{pw}", f"-o{dest_dir}", str(archive_path)],
                        register_proc=register_proc,
                        unregister_proc=unregister_proc,
                    )
                    return dest_dir
                except Exception as sz_exc:
                    _abort_if_cancelled()
                    last_exc = sz_exc
            if bsdtar_bin and (pw or not is_encrypted):
                _abort_if_cancelled()
                try:
                    _run_bsdtar(pw)
                    return dest_dir
                except Exception as bt_exc:
                    _abort_if_cancelled()
                    last_exc = bt_exc
            if unzip_bin and not unsupported_aes:
                _abort_if_cancelled()
                try:
                    _run_extractor_cmd(
                        [unzip_bin, "-o", "-P", pw, str(archive_path), "-d", str(dest_dir)],
                        register_proc=register_proc,
                        unregister_proc=unregister_proc,
                    )
                    return dest_dir
                except Exception as uz_exc:
                    _abort_if_cancelled()
                    last_exc = uz_exc
        if unsupported_aes and not sevenz and not bsdtar_bin:
            _cleanup_failed_dest()
            raise _ArchivePasswordError(
                "Archive uses AES encryption; install 7z (p7zip) or bsdtar (libarchive) to extract it"
            )
        raise _password_failure_error()

    if lower.endswith(".7z") or _SPLIT_NUM_RE.match(name):
        if sevenz or (bsdtar_bin and lower.endswith(".7z")):
            dest_dir.mkdir(parents=True, exist_ok=True)
            for pw in candidates:
                if sevenz:
                    _abort_if_cancelled()
                    try:
                        _run_extractor_cmd(
                            [sevenz, "x", "-y", f"-p{pw}", f"-o{dest_dir}", str(archive_path)],
                            register_proc=register_proc,
                            unregister_proc=unregister_proc,
                        )
                        return dest_dir
                    except Exception as exc:
                        _abort_if_cancelled()
                        last_exc = exc
                if bsdtar_bin and lower.endswith(".7z") and (pw or not is_encrypted):
                    _abort_if_cancelled()
                    try:
                        _run_bsdtar(pw)
                        return dest_dir
                    except Exception as exc:
                        _abort_if_cancelled()
                        last_exc = exc
            raise _password_failure_error()

    if lower.endswith(".rar"):
        unrar = find_unrar()
        if unrar or sevenz or bsdtar_bin:
            dest_dir.mkdir(parents=True, exist_ok=True)
            for pw in candidates:
                if unrar:
                    _abort_if_cancelled()
                    try:
                        if Path(unrar).name == "unrar-free":
                            rar_cmd = [unrar, "-x", "-f"]
                            if pw:
                                rar_cmd.append(f"-p{pw}")
                            rar_cmd.extend([str(archive_path), str(dest_dir)])
                        else:
                            pw_arg = f"-p{pw}" if pw else "-p-"
                            rar_cmd = [unrar, "x", "-o+", pw_arg, str(archive_path), str(dest_dir) + os.sep]
                        _run_extractor_cmd(rar_cmd, register_proc=register_proc, unregister_proc=unregister_proc)
                        return dest_dir
                    except Exception as exc:
                        _abort_if_cancelled()
                        last_exc = exc
                if sevenz:
                    _abort_if_cancelled()
                    try:
                        _run_extractor_cmd(
                            [sevenz, "x", "-y", f"-p{pw}", f"-o{dest_dir}", str(archive_path)],
                            register_proc=register_proc,
                            unregister_proc=unregister_proc,
                        )
                        return dest_dir
                    except Exception as exc:
                        _abort_if_cancelled()
                        last_exc = exc
                if bsdtar_bin and (pw or not is_encrypted):
                    _abort_if_cancelled()
                    try:
                        _run_bsdtar(pw)
                        return dest_dir
                    except Exception as exc:
                        _abort_if_cancelled()
                        last_exc = exc
            raise _password_failure_error()

    return None


def compute_file_sha256(file_path: Path) -> str:
    """Compute SHA-256 hex digest of a file in 1 MiB streaming blocks."""
    digest = hashlib.sha256()
    with open(file_path, "rb") as fp:
        while True:
            block = fp.read(1024 * 1024)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


class DownloadManager:
    """Schedules and executes concurrent HTTP, FTP, Data-URI, and yt-dlp downloads."""

    def __init__(
        self,
        db: Database,
        settings: AppSettings,
        on_update: Callable[[dict[str, Any]], None] | None = None,
        on_notify: Callable[[str, str], None] | None = None,
        on_toast: Callable[[str, str, str], None] | None = None,
        on_password_detected: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.db = db
        self.settings = settings
        self._on_update = on_update
        self._on_notify = on_notify
        self._on_toast = on_toast
        self._on_password_detected = on_password_detected
        self._item_passwords: dict[str, str] = {}

        self._lock = threading.RLock()
        self._items: dict[str, DownloadItem] = {}
        for item in self.db.get_all_downloads():
            self._items[item.id] = item

        self._active_threads: dict[str, threading.Thread] = {}
        self._extra_threads: set[threading.Thread] = set()
        self._active_extract_procs: dict[str, set[subprocess.Popen[bytes]]] = {}
        self._extracting_sets: set[str] = set()
        self._downloaded_ready_ids: set[str] = set()
        self._manual_extract_cancels: dict[str, threading.Event] = {}
        self._delete_on_cancel: set[str] = set()
        self._stop_seed_flags: dict[str, threading.Event] = {}
        self._pause_flags: dict[str, threading.Event] = {}
        self._cancel_flags: dict[str, threading.Event] = {}
        self._active_part_paths: dict[str, Path] = {}
        self._cancelled_parts: dict[str, Path] = {}
        self._ytdlp_stems: dict[str, tuple[Path, str]] = {}
        self._last_progress_ts: dict[str, float] = {}
        self._webkit_cancels: dict[str, Callable[[], None]] = {}
        self._webkit_last_persist: dict[str, float] = {}
        self._backend_lock = threading.Lock()

        self._limiter = TokenBucketLimiter(settings.speed_limit_kbps)
        self.quotas = QuotaTracker(db)
        self.torrent_rpc = create_torrent_backend(settings.torrent_engine)
        self._single_conn_hosts: set[str] = set()
        self._host_chunk_caps: dict[str, tuple[int, float]] = {}
        self._speed_history: list[float] = [0.0] * 60
        self._peak_speed_bps: float = 0.0
        self._stop_manager = threading.Event()
        self._last_broadcast = 0.0

        self._scheduler_thread = threading.Thread(
            target=self._scheduler_loop, name="aether-scheduler", daemon=True
        )
        self._scheduler_thread.start()

    def set_callbacks(
        self,
        on_update: Callable[[dict[str, Any]], None] | None,
        on_notify: Callable[[str, str], None] | None = None,
        on_toast: Callable[[str, str, str], None] | None = None,
        on_password_detected: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self._on_update = on_update
        self._on_notify = on_notify
        self._on_toast = on_toast
        self._on_password_detected = on_password_detected

    def _candidate_passwords_for(self, download_id: str) -> list[str]:
        """Return ordered candidate archive passwords for `download_id`."""
        out: list[str] = []
        seen: set[str] = set()
        with self._lock:
            item_pw = (self._item_passwords.get(download_id) or "").rstrip("\r\n")
            saved = list(getattr(self.settings, "archive_passwords", []) or [])
        for raw in ([item_pw] if item_pw.strip() else []) + saved:
            s = str(raw).rstrip("\r\n")
            if s.strip() and s not in seen:
                seen.add(s)
                out.append(s)
        return out

    def set_archive_password(
        self,
        download_id: str,
        password: str,
        *,
        save_to_list: bool = True,
        extract_now: bool = False,
    ) -> dict[str, Any]:
        """Attach an archive password to a download, optionally save to Settings, and extract if completed."""
        pw = str(password or "").rstrip("\r\n")
        if not pw.strip():
            raise ValueError("Password cannot be empty")
        settings_updated = False
        extract_targets: list[Path] = []
        extract_set_key = ""
        already_extracting = False
        init_fname = "archive"
        manual_cancel_ev = threading.Event()
        with self._lock:
            it = self._items.get(download_id)
            if not it:
                raise ValueError("Download not found")
            init_fname = it.filename or "archive"
            self._item_passwords[download_id] = pw
            it.password_protected = True
            if save_to_list:
                cur = list(getattr(self.settings, "archive_passwords", []) or [])
                if pw not in cur:
                    cur.append(pw)
                    self.settings.archive_passwords = cur
                    self.db.save_settings(self.settings)
                    settings_updated = True
            if it.status == "completed" and (extract_now or bool(it.auto_extract)):
                safe_fn = (it.filename or "").strip()
                save_root = Path(it.save_dir)
                cand = (save_root / safe_fn) if (safe_fn and safe_fn not in (".", "..")) else Path("")
                is_split_file = False
                set_k = ""
                if safe_fn and safe_fn not in (".", "..") and cand.is_file() and _is_extractable_archive_name(cand.name):
                    sibling_names = {
                        other.filename or ""
                        for other in self._items.values()
                        if other.save_dir == it.save_dir
                    }
                    split_info = self._split_set_key_for_name(cand.name, cand.parent, sibling_names)
                    if split_info is None:
                        extract_targets = [cand]
                        set_k = str(cand.resolve())
                    else:
                        is_split_file = True
                        set_k = f"{cand.parent.resolve()}::{split_info[0]}"
                        v1 = self._find_ready_multipart_volume1(cand, exclude_download_id=download_id)
                        if v1 is not None:
                            extract_targets = [v1]
                elif safe_fn and safe_fn not in (".", "..") and cand.is_dir():
                    try:
                        root_res = save_root.resolve()
                        cand_res = cand.resolve()
                        if cand_res != root_res and cand_res.is_relative_to(root_res):
                            extract_targets = self._find_top_level_archives_in_dir(cand)
                            if extract_targets:
                                set_k = f"dir::{cand_res}"
                    except OSError:
                        extract_targets = []
                if not extract_targets and is_split_file:
                    # Continuation volume waiting for sibling volumes — keep password saved without false extraction
                    self.db.upsert_download(it)
                elif not extract_targets:
                    raise FileNotFoundError(f"Archive not found on disk: {cand}")
                elif set_k and set_k in self._extracting_sets:
                    already_extracting = True
                    extract_targets = []
                    self.db.upsert_download(it)
                else:
                    if set_k:
                        self._extracting_sets.add(set_k)
                        extract_set_key = set_k
                    self._manual_extract_cancels[download_id] = manual_cancel_ev
                    it.status = "extracting"
                    it.error = ""
                    self.db.upsert_download(it)
            else:
                if it.status != "completed":
                    it.auto_extract = True
                self.db.upsert_download(it)

        self._emit_update(force=True)

        if extract_targets:
            def _manual_extract(
                arc_targets: list[Path] = extract_targets,
                fallback_name: str = init_fname,
                set_key: str = extract_set_key,
                m_cancel: threading.Event = manual_cancel_ev,
            ) -> None:
                fname = fallback_name
                extracted_any = False
                try:
                    pwds = self._candidate_passwords_for(download_id)
                    for arc_target in arc_targets:
                        extracted_dir = extract_archive(
                            arc_target,
                            passwords=pwds,
                            register_proc=lambda p: self._register_extract_proc(p, download_id),
                            unregister_proc=lambda p: self._unregister_extract_proc(p, download_id),
                            cancel_check=lambda: self._stop_manager.is_set() or m_cancel.is_set(),
                        )
                        if extracted_dir is not None:
                            extracted_any = True
                    with self._lock:
                        item_done = self._items.get(download_id)
                        if item_done and not m_cancel.is_set():
                            item_done.status = "completed"
                            item_done.error = ""
                            if extracted_any:
                                item_done.password_protected = False
                            self.db.upsert_download(item_done)
                            fname = item_done.filename
                    if extracted_any and not m_cancel.is_set() and self._on_toast:
                        self._on_toast("Archive Extracted", f"{fname} unpacked successfully.", "success")
                except _DownloadCancelled:
                    pass
                except Exception as exc:
                    if self._stop_manager.is_set():
                        # Leave status='extracting' in DB so startup _recover_interrupted warns honestly
                        return
                    if not m_cancel.is_set():
                        with self._lock:
                            item_err = self._items.get(download_id)
                            if item_err:
                                item_err.status = "completed"
                                if isinstance(exc, _ArchivePasswordError):
                                    item_err.password_protected = True
                                item_err.error = f"Download saved, but extraction failed: {str(exc)[:220]}"
                                self.db.upsert_download(item_err)
                                fname = item_err.filename
                        if self._on_toast:
                            self._on_toast("Extraction Failed", f"{fname}: {str(exc)[:180]}", "error")
                finally:
                    with self._lock:
                        if set_key:
                            self._extracting_sets.discard(set_key)
                        if self._manual_extract_cancels.get(download_id) is m_cancel:
                            self._manual_extract_cancels.pop(download_id, None)
                        self._extra_threads.discard(threading.current_thread())
                    self._emit_update(force=True)

            t = threading.Thread(target=_manual_extract, name=f"aether-extract-{download_id}", daemon=True)
            with self._lock:
                self._extra_threads.add(t)
            t.start()

        return {
            "ok": True,
            "settings_updated": settings_updated,
            "extracting": bool(extract_targets) or already_extracting,
        }

    def _check_incoming_archive_bytes(
        self,
        download_id: str,
        head_bytes: bytes,
        tail_bytes: bytes = b"",
        total_bytes: int = 0,
    ) -> bool | None:
        """Detect password-protected archives right as bytes start arriving (zero extra requests)."""
        res = detect_archive_encryption(head_bytes, tail_bytes=tail_bytes, total_bytes=total_bytes)
        if res is True:
            event_payload: dict[str, Any] | None = None
            toast_msg: tuple[str, str, str] | None = None
            with self._lock:
                it = self._items.get(download_id)
                if not it or it.password_protected:
                    return True
                it.password_protected = True
                self.db.upsert_download(it)
                has_pwds = bool(self._candidate_passwords_for(download_id))
                fname = it.filename
                pkg = it.package_name
                split_info = _split_archive_info(fname)
                is_continuation = split_info is not None and split_info[1] > 1
                event_payload = {
                    "id": download_id,
                    "filename": fname,
                    "package_name": pkg,
                    "has_passwords": has_pwds,
                    "is_continuation": is_continuation,
                }
                if has_pwds:
                    toast_msg = (
                        "Password-Protected Archive",
                        f"{fname} is encrypted — will try your saved Archive Passwords on extract.",
                        "warning",
                    )
                else:
                    toast_msg = (
                        "Password-Protected Archive",
                        f"{fname} is encrypted — no passwords saved yet. Click to enter a password.",
                        "warning",
                    )
            self._emit_update(force=True)
            if event_payload and self._on_password_detected:
                try:
                    self._on_password_detected(event_payload)
                except Exception:
                    pass
            elif toast_msg and self._on_toast:
                try:
                    self._on_toast(*toast_msg)
                except Exception:
                    pass
        return res

    def _reserved_filenames(self, save_dir: Path, exclude_id: str) -> set[str]:
        """Return lowercased filenames already owned by other items in save_dir."""
        target_dir = str(save_dir.resolve()) if save_dir.exists() else str(save_dir)
        reserved: set[str] = set()
        with self._lock:
            for did, it in self._items.items():
                if did == exclude_id or not it.filename:
                    continue
                it_dir = str(Path(it.save_dir).resolve()) if Path(it.save_dir).exists() else str(it.save_dir)
                if it_dir == target_dir:
                    reserved.add(it.filename.lower())
        return reserved

    def _register_extract_proc(self, proc: subprocess.Popen[bytes], download_id: str = "") -> None:
        key = download_id or "_global"
        with self._lock:
            self._active_extract_procs.setdefault(key, set()).add(proc)

    def _unregister_extract_proc(self, proc: subprocess.Popen[bytes], download_id: str = "") -> None:
        key = download_id or "_global"
        with self._lock:
            bucket = self._active_extract_procs.get(key)
            if bucket is not None:
                bucket.discard(proc)
                if not bucket:
                    self._active_extract_procs.pop(key, None)

    @staticmethod
    def _split_set_key_for_name(name: str, save_dir: Path, sibling_names: set[str]) -> tuple[str, int] | None:
        """Return (base_key, volume_number) including old-style .rar + .r00 pairs."""
        info = _split_archive_info(name)
        if info is not None:
            return info
        low = name.lower()
        if low.endswith(".rar") and not _PART_RAR_RE.match(name):
            stem = name[:-4].lower()
            has_old_vol = any(
                (m := _OLD_RAR_VOL_RE.match(sn)) is not None and m.group("base").lower() == stem
                for sn in sibling_names
            )
            if not has_old_vol:
                try:
                    has_old_vol = any(
                        p.is_file() and (m := _OLD_RAR_VOL_RE.match(p.name)) is not None and m.group("base").lower() == stem
                        for p in save_dir.iterdir()
                    )
                except OSError:
                    has_old_vol = False
            if has_old_vol:
                return stem, 1
        return None

    @classmethod
    def _find_top_level_archives_in_dir(cls, dir_path: Path) -> list[Path]:
        """Return all top-level extractable archive volume-1 targets inside a directory."""
        targets: list[Path] = []
        try:
            top_files = sorted(
                (p for p in dir_path.iterdir() if p.is_file() and _is_extractable_archive_name(p.name)),
                key=lambda p: p.name.lower(),
            )
            sibling_names = {p.name for p in top_files}
            seen_sets: set[str] = set()
            for cand in top_files:
                split_info = cls._split_set_key_for_name(cand.name, dir_path, sibling_names)
                if split_info is None:
                    targets.append(cand)
                elif split_info[1] == 1 and split_info[0] not in seen_sets:
                    seen_sets.add(split_info[0])
                    targets.append(cand)
        except OSError:
            pass
        return targets

    def _find_ready_multipart_volume1(
        self,
        finished_path: Path,
        *,
        exclude_download_id: str | None = None,
    ) -> Path | None:
        """If finished_path is part of a multi-part archive and all sibling items completed, return volume 1."""
        save_dir = finished_path.parent
        dir_res = str(save_dir.resolve()) if save_dir.exists() else str(save_dir)
        with self._lock:
            same_dir_items = [
                (did, it)
                for did, it in self._items.items()
                if (str(Path(it.save_dir).resolve()) if Path(it.save_dir).exists() else str(it.save_dir)) == dir_res
            ]
            sibling_names = {it.filename or "" for _did, it in same_dir_items}
            info = self._split_set_key_for_name(finished_path.name, save_dir, sibling_names)
            if info is None:
                return None
            base_key, _vol = info
            for did, it in same_dir_items:
                if exclude_download_id and did == exclude_download_id:
                    continue
                it_info = self._split_set_key_for_name(it.filename or "", save_dir, sibling_names)
                if it_info is None or it_info[0] != base_key:
                    continue
                if it.status not in ("completed", "extracting") and did not in self._downloaded_ready_ids:
                    return None
        # Find volume 1 on disk in save_dir (handles .part1.rar, .001, and old-style .rar + .r00)
        try:
            for cand in save_dir.iterdir():
                if not cand.is_file():
                    continue
                c_info = self._split_set_key_for_name(cand.name, save_dir, {finished_path.name})
                if c_info is not None and c_info[0] == base_key and c_info[1] == 1:
                    return cand
        except OSError:
            pass
        return None

    def _has_active_torrents(self, exclude_id: str | None = None) -> bool:
        with self._lock:
            for did, it in self._items.items():
                if did == exclude_id or it.engine != "torrent":
                    continue
                if it.status in ("downloading", "seeding"):
                    return True
                t = self._active_threads.get(did)
                if t is not None and t.is_alive():
                    return True
            return False

    def _sync_torrent_backend(self, exclude_id: str | None = None) -> None:
        """Switch BitTorrent backend cleanly when user preference changes and no other torrent is active."""
        with self._backend_lock:
            with self._lock:
                preferred = self.settings.torrent_engine
                if self._has_active_torrents(exclude_id=exclude_id):
                    return
            desired = resolve_torrent_engine_id(preferred)
            current_id = getattr(self.torrent_rpc, "engine_id", "")
            if desired not in ("", "none") and desired != current_id:
                try:
                    self.torrent_rpc.shutdown()
                except Exception:
                    pass
                self.torrent_rpc = create_torrent_backend(preferred)

    def update_settings(self, settings: AppSettings) -> None:
        with self._lock:
            self.settings = settings
            self._limiter.set_limit_kbps(settings.speed_limit_kbps)
        self._sync_torrent_backend()
        with self._backend_lock:
            rpc = self.torrent_rpc
        rpc.update_global_limits(
            settings.speed_limit_kbps,
            settings.torrent_upload_limit_kbps,
            max_peers=settings.torrent_max_peers,
            sequential=settings.torrent_sequential,
        )

    def _record_zero_if_idle(self) -> None:
        """Append an immediate 0.0 throughput sample when all active transfers stop."""
        with self._lock:
            total_speed = sum(
                i.speed_bps for i in self._items.values() if i.status == "downloading"
            )
            if total_speed <= 0.0 and self._speed_history and self._speed_history[-1] > 0.0:
                self._speed_history.append(0.0)
                if len(self._speed_history) > 60:
                    self._speed_history.pop(0)

    def get_snapshot(self) -> dict[str, Any]:
        with self._lock:
            ordered = sorted(
                self._items.values(),
                key=lambda x: (x.priority, x.created_at),
                reverse=True,
            )
            total_speed = sum(
                item.speed_bps for item in ordered if item.status == "downloading"
            )
            if total_speed > self._peak_speed_bps:
                self._peak_speed_bps = total_speed
            active_count = sum(
                1 for item in ordered if item.status in ("downloading", "extracting", "seeding")
            )
            queued_count = sum(1 for item in ordered if item.status == "queued")
            downloads_list = [item.to_dict(for_ui=True) for item in ordered]
            speed_hist = list(self._speed_history)
            peak_speed = self._peak_speed_bps
        return {
            "downloads": downloads_list,
            "total_speed_bps": total_speed,
            "peak_speed_bps": peak_speed,
            "active_count": active_count,
            "queued_count": queued_count,
            "speed_history": speed_hist,
            "quotas": self.quotas.get_snapshot(),
        }

    def _emit_update(self, force: bool = False) -> None:
        now = time.monotonic()
        if not force and (now - self._last_broadcast) < 0.22:
            return
        self._last_broadcast = now
        if self._on_update:
            try:
                self._on_update(self.get_snapshot())
            except Exception:
                pass

    @staticmethod
    def _torrent_infohash_for_item(item: DownloadItem) -> str:
        """Extract normalized uppercase 40-char hex infohash for a torrent DownloadItem, or ''."""
        if item.engine != "torrent":
            return ""
        for cand in (item.url, item.resolved_url):
            if cand and cand.lower().startswith("magnet:"):
                h = _normalize_infohash_hex(str(parse_magnet_url(cand).get("info_hash") or ""))
                if h:
                    return h
        b64_data = load_torrent_b64_from_resolved(item.resolved_url or "")
        if b64_data:
            try:
                meta = parse_torrent_bytes(base64.b64decode(b64_data))
                h = _normalize_infohash_hex(str(meta.get("info_hash") or ""))
                if h:
                    return h
            except Exception:
                pass
        return ""

    def _has_active_torrent_infohash(self, item: DownloadItem, extra_active: set[str] | None = None) -> tuple[bool, str]:
        """Check whether another live/queued torrent already shares `item`'s infohash (caller holds `_lock`)."""
        if item.engine != "torrent":
            return False, ""
        ih = self._torrent_infohash_for_item(item)
        if not ih:
            return False, ""
        if extra_active is not None and ih in extra_active:
            return True, ih
        for did, existing in self._items.items():
            if did == item.id or existing.engine != "torrent":
                continue
            if existing.status in ("queued", "downloading", "seeding", "extracting"):
                if self._torrent_infohash_for_item(existing) == ih:
                    return True, ih
        return False, ih

    def enqueue_items(self, items: list[DownloadItem]) -> list[DownloadItem]:
        added: list[DownloadItem] = []
        has_any_torrent = any(item.engine == "torrent" for item in items)
        with self._lock:
            existing_hashes: dict[str, DownloadItem] = {}
            if has_any_torrent:
                for existing in self._items.values():
                    if existing.engine == "torrent" and existing.status in ("queued", "downloading", "paused", "seeding", "extracting"):
                        eh = self._torrent_infohash_for_item(existing)
                        if eh:
                            existing_hashes[eh] = existing
            for item in items:
                if item.engine == "torrent":
                    raw_b64_bytes: bytes | None = None
                    ih_new = ""
                    if (item.resolved_url or "").startswith("torrent-b64://"):
                        try:
                            raw_b64_bytes = base64.b64decode(item.resolved_url[len("torrent-b64://") :])
                            meta = parse_torrent_bytes(raw_b64_bytes)
                            ih_new = _normalize_infohash_hex(str(meta.get("info_hash") or ""))
                        except Exception:
                            raw_b64_bytes = None
                    if not ih_new:
                        ih_new = self._torrent_infohash_for_item(item)
                    if ih_new and ih_new in existing_hashes:
                        dup = existing_hashes[ih_new]
                        if dup.status == "paused":
                            dup.status = "queued"
                            dup.error = ""
                            self.db.upsert_download(dup)
                        added.append(dup)
                        continue
                    # Only persist .torrent payload to disk AFTER deduplication confirms this is a new transfer
                    if raw_b64_bytes is not None and ih_new:
                        try:
                            item.resolved_url = save_torrent_bytes_to_disk(raw_b64_bytes, ih_new.lower())
                        except Exception:
                            pass
                    if ih_new:
                        existing_hashes[ih_new] = item
                self._items[item.id] = item
                self.db.upsert_download(item)
                added.append(item)
        self._emit_update(force=True)
        return added

    def move_to_top(self, download_id: str) -> None:
        """Promote a download to highest priority."""
        with self._lock:
            item = self._items.get(download_id)
            if not item:
                return
            max_prio = max((i.priority for i in self._items.values()), default=0)
            item.priority = max_prio + 1
            self.db.upsert_download(item)
        self._emit_update(force=True)

    def force_start(self, download_id: str) -> None:
        """Start a download immediately regardless of max_concurrent slots."""
        with self._lock:
            item = self._items.get(download_id)
            if not item or item.status in ("downloading", "extracting", "seeding", "completed"):
                return
            is_dup, _ih = self._has_active_torrent_infohash(item)
            if is_dup:
                item.error = "This torrent is already active in your download queue"
                self.db.upsert_download(item)
                self._emit_update(force=True)
                return
            max_prio = max((i.priority for i in self._items.values()), default=0)
            item.priority = max_prio + 1
            item.error = ""
            item.quota_reset_at = 0.0
            if download_id in self._active_threads and self._active_threads[download_id].is_alive():
                # Previous worker is still unwinding from pause; queue with top priority so scheduler starts it immediately
                item.status = "queued"
                self.db.upsert_download(item)
                self._emit_update(force=True)
                return
            pause_ev = threading.Event()
            cancel_ev = threading.Event()
            self._pause_flags[item.id] = pause_ev
            self._cancel_flags[item.id] = cancel_ev
            item.status = "downloading"
            self.db.upsert_download(item)
            worker = threading.Thread(
                target=self._run_worker,
                args=(item.id, pause_ev, cancel_ev),
                name=f"aether-dl-force-{item.id}",
                daemon=True,
            )
            self._active_threads[item.id] = worker
            worker.start()
        self._emit_update(force=True)

    def compute_sha256(self, download_id: str) -> str:
        """Compute and persist SHA-256 hash of a completed download file."""
        with self._lock:
            item = self._items.get(download_id)
            if not item:
                raise ValueError("Download not found")
            file_path = Path(item.save_dir) / item.filename

        if not file_path.exists():
            raise FileNotFoundError(f"File not found on disk: {file_path}")
        if file_path.is_dir():
            raise ValueError("SHA-256 verification is only supported for single files, not multi-file folders")

        digest = compute_file_sha256(file_path)
        with self._lock:
            item = self._items.get(download_id)
            if item:
                item.sha256 = digest
                self.db.upsert_download(item)
        self._emit_update(force=True)
        return digest

    def pause(self, download_id: str) -> None:
        torrent_gid = ""
        wk_cancel: Callable[[], None] | None = None
        with self._backend_lock:
            rpc = self.torrent_rpc
        with self._lock:
            item = self._items.get(download_id)
            if not item:
                return
            if download_id in self._stop_seed_flags and self._stop_seed_flags[download_id].is_set():
                return
            if download_id in self._pause_flags:
                self._pause_flags[download_id].set()
            wk_cancel = self._webkit_cancels.pop(download_id, None)
            if item.torrent_gid:
                torrent_gid = item.torrent_gid
            if item.status in ("queued", "downloading", "seeding"):
                item.status = "paused"
                item.speed_bps = 0.0
                item.upload_bps = 0.0
                item.eta_seconds = 0
                if wk_cancel is not None:
                    item.error = "Browser stream paused (use Verify in App to re-capture)"
                self.db.upsert_download(item)
        if wk_cancel:
            try:
                wk_cancel()
            except Exception:
                pass
        if torrent_gid:
            rpc.pause(torrent_gid)
        self._record_zero_if_idle()
        self._emit_update(force=True)

    def stop_seeding(self, download_id: str) -> None:
        """Finish a seeding BitTorrent download cleanly without deleting downloaded files.

        Signals the active worker to stop seeding and run full post-download completion
        (auto-extraction, file-size finalization, and notifications).
        """
        torrent_gid = ""
        has_live_worker = False
        with self._backend_lock:
            rpc = self.torrent_rpc
        with self._lock:
            item = self._items.get(download_id)
            if not item or item.status != "seeding":
                return
            t = self._active_threads.get(download_id)
            has_live_worker = bool(t is not None and t.is_alive())
            if has_live_worker:
                ev = self._stop_seed_flags.setdefault(download_id, threading.Event())
                ev.set()
            else:
                torrent_gid = item.torrent_gid
                item.torrent_gid = ""
                item.status = "completed"
                item.speed_bps = 0.0
                item.upload_bps = 0.0
                item.eta_seconds = 0
                item.completed_at = item.completed_at or time.time()
                self.db.upsert_download(item)
        if not has_live_worker:
            if torrent_gid:
                rpc.remove(torrent_gid)
            self._record_zero_if_idle()
            self._emit_update(force=True)

    def resume(self, download_id: str) -> None:
        with self._lock:
            item = self._items.get(download_id)
            if not item:
                return
            if item.status in ("paused", "failed"):
                is_dup, _ih = self._has_active_torrent_infohash(item)
                if is_dup:
                    item.error = "This torrent is already active in your download queue"
                    self.db.upsert_download(item)
                    self._emit_update(force=True)
                    return
                item.status = "queued"
                item.error = ""
                item.quota_reset_at = 0.0
                item.speed_bps = 0.0
                item.upload_bps = 0.0
                item.eta_seconds = 0
                self.db.upsert_download(item)
        self._emit_update(force=True)

    def retry(self, download_id: str) -> None:
        with self._lock:
            item = self._items.get(download_id)
            if not item or item.status in ("downloading", "extracting", "seeding"):
                return
            is_dup, _ih = self._has_active_torrent_infohash(item)
            if is_dup:
                item.error = "This torrent is already active in your download queue"
                self.db.upsert_download(item)
                self._emit_update(force=True)
                return
            was_failed = item.status == "failed"
            item.status = "queued"
            item.error = ""
            item.quota_reset_at = 0.0
            item.speed_bps = 0.0
            item.upload_bps = 0.0
            item.eta_seconds = 0
            if was_failed and not item.chunks:
                part_cand = Path(item.save_dir) / f"{item.filename}.aetherpart"
                if not (part_cand.exists() and part_cand.stat().st_size > 0):
                    item.downloaded_bytes = 0
            self.db.upsert_download(item)
        self._emit_update(force=True)

    def remove(self, download_id: str, delete_file: bool = False) -> None:
        target_path: Path | None = None
        part_path: Path | None = None
        ytdlp_stem_info: tuple[Path, str] | None = None
        torrent_gid = ""
        wk_cancel: Callable[[], None] | None = None
        extract_procs: list[subprocess.Popen[bytes]] = []
        with self._backend_lock:
            rpc = self.torrent_rpc
        with self._lock:
            item = self._items.get(download_id)
            if not item:
                return
            has_live_worker = download_id in self._active_threads and self._active_threads[download_id].is_alive()
            if delete_file and has_live_worker:
                self._delete_on_cancel.add(download_id)
            if download_id in self._cancel_flags:
                self._cancel_flags[download_id].set()
            if download_id in self._pause_flags:
                self._pause_flags[download_id].set()
            m_cancel = self._manual_extract_cancels.get(download_id)
            if m_cancel is not None:
                m_cancel.set()
            self._downloaded_ready_ids.discard(download_id)
            extract_procs = list(self._active_extract_procs.pop(download_id, set()))
            self._item_passwords.pop(download_id, None)
            wk_cancel = self._webkit_cancels.pop(download_id, None)
            ytdlp_stem_info = self._ytdlp_stems.pop(download_id, None)
            self._last_progress_ts.pop(download_id, None)
            torrent_gid = item.torrent_gid
            torrent_file_ref = (
                item.resolved_url[len("torrent-file://") :]
                if (item.resolved_url or "").startswith("torrent-file://")
                else ""
            )
            safe_fn = (item.filename or "").strip()
            save_root = Path(item.save_dir)
            if safe_fn and safe_fn not in (".", ".."):
                target_path = save_root / safe_fn
                part_path = self._active_part_paths.get(download_id) or Path(f"{target_path}.aetherpart")
            else:
                target_path = None
                part_path = self._active_part_paths.get(download_id)
            if part_path is not None and has_live_worker:
                self._cancelled_parts[download_id] = part_path
            del self._items[download_id]
            still_referenced_tf = bool(
                torrent_file_ref
                and any((it.resolved_url or "") == f"torrent-file://{torrent_file_ref}" for it in self._items.values())
            )
            self.db.delete_download(download_id)
            if torrent_file_ref and not still_referenced_tf:
                try:
                    Path(torrent_file_ref).unlink(missing_ok=True)
                except OSError:
                    pass

        for ep in extract_procs:
            try:
                os.killpg(ep.pid, 15)
            except Exception:
                try:
                    ep.terminate()
                except Exception:
                    pass

        if wk_cancel:
            try:
                wk_cancel()
            except Exception:
                pass
        if torrent_gid:
            try:
                rpc.remove(torrent_gid, delete_files=delete_file)
            except TypeError:
                rpc.remove(torrent_gid)
        if part_path and part_path.exists():
            try:
                part_path.unlink()
            except OSError:
                pass
        if ytdlp_stem_info is not None:
            yd_dir, yd_stem = ytdlp_stem_info
            try:
                for p in yd_dir.iterdir():
                    if p.is_file() and p.name.startswith(f"{yd_stem}.") and (
                        p.name.endswith((".part", ".ytdl")) or ".f" in p.name[len(yd_stem):]
                    ):
                        p.unlink(missing_ok=True)
            except OSError:
                pass
        if delete_file and target_path and target_path.exists():
            try:
                root_res = save_root.resolve()
                tgt_res = target_path.resolve()
                if tgt_res != root_res and tgt_res.is_relative_to(root_res):
                    if target_path.is_dir():
                        shutil.rmtree(target_path, ignore_errors=True)
                    else:
                        target_path.unlink()
            except OSError:
                pass
        self._record_zero_if_idle()
        self._emit_update(force=True)

    def start_all(self) -> None:
        with self._lock:
            claimed_hashes: set[str] = set()
            for item in self._items.values():
                if (item.status in ("failed", "paused")) and item.engine != "webkit":
                    is_dup, ih = self._has_active_torrent_infohash(item, extra_active=claimed_hashes)
                    if is_dup:
                        continue
                    if ih:
                        claimed_hashes.add(ih)
                    item.status = "queued"
                    item.error = ""
                    item.quota_reset_at = 0.0
                    self.db.upsert_download(item)
        self._emit_update(force=True)

    def retry_failed(self) -> int:
        """Re-queue all failed non-webkit downloads and return how many were requeued."""
        count = 0
        with self._lock:
            claimed_hashes: set[str] = set()
            for item in self._items.values():
                if item.status == "failed" and item.engine != "webkit":
                    is_dup, ih = self._has_active_torrent_infohash(item, extra_active=claimed_hashes)
                    if is_dup:
                        continue
                    if ih:
                        claimed_hashes.add(ih)
                    item.status = "queued"
                    item.error = ""
                    item.quota_reset_at = 0.0
                    item.speed_bps = 0.0
                    item.upload_bps = 0.0
                    item.eta_seconds = 0
                    if not item.chunks:
                        part_cand = Path(item.save_dir) / f"{item.filename}.aetherpart"
                        if not (part_cand.exists() and part_cand.stat().st_size > 0):
                            item.downloaded_bytes = 0
                    self.db.upsert_download(item)
                    count += 1
        if count:
            self._emit_update(force=True)
        return count

    def pause_all(self) -> None:
        wk_cancels: list[Callable[[], None]] = []
        torrent_gids: list[str] = []
        with self._lock:
            for did, item in list(self._items.items()):
                if did in self._stop_seed_flags and self._stop_seed_flags[did].is_set():
                    continue
                if did in self._pause_flags:
                    self._pause_flags[did].set()
                wk_cb = self._webkit_cancels.pop(did, None)
                if wk_cb:
                    wk_cancels.append(wk_cb)
                if item.torrent_gid:
                    torrent_gids.append(item.torrent_gid)
                if item.status in ("queued", "downloading", "seeding"):
                    item.status = "paused"
                    item.speed_bps = 0.0
                    item.upload_bps = 0.0
                    item.eta_seconds = 0
                    self.db.upsert_download(item)
        for wk_cb in wk_cancels:
            try:
                wk_cb()
            except Exception:
                pass
        with self._backend_lock:
            rpc = self.torrent_rpc
        for tgid in torrent_gids:
            rpc.pause(tgid)
        self._record_zero_if_idle()
        self._emit_update(force=True)

    # ---------------- WebKit Fallback Transfer Hooks ----------------

    def register_webkit_download(
        self,
        item: DownloadItem,
        cancel_cb: Callable[[], None],
    ) -> DownloadItem:
        """Register an active WebKitGTK Download stream directly into the transfer queue."""
        save_dir = Path(item.save_dir or self.settings.download_dir)
        save_dir.mkdir(parents=True, exist_ok=True)
        with self._lock:
            reserved = self._reserved_filenames(save_dir, item.id)
            unique_target = _unique_target_path(save_dir, item.filename, reserved=reserved)
            item.save_dir = str(save_dir)
            item.filename = unique_target.name
            item.engine = "webkit"
            item.status = "downloading"
            item.error = ""
            item.speed_bps = 0.0
            item.eta_seconds = 0
            self._items[item.id] = item
            self._webkit_cancels[item.id] = cancel_cb
            self._webkit_last_persist[item.id] = time.monotonic()
            self._last_progress_ts[item.id] = time.monotonic()
            self.db.upsert_download(item)
        self._emit_update(force=True)
        return item

    def update_webkit_progress(
        self,
        download_id: str,
        downloaded_bytes: int,
        total_bytes: int,
        speed_bps: float,
    ) -> None:
        now = time.monotonic()
        with self._lock:
            item = self._items.get(download_id)
            if not item or item.status != "downloading":
                return
            item.downloaded_bytes = max(0, int(downloaded_bytes))
            if total_bytes > 0:
                item.total_bytes = int(total_bytes)
            item.speed_bps = max(0.0, float(speed_bps))
            rem = max(0, item.total_bytes - item.downloaded_bytes)
            item.eta_seconds = int(rem / item.speed_bps) if (item.total_bytes > 0 and item.speed_bps > 1) else 0
            last_map = getattr(self, "_webkit_last_persist", None)
            if last_map is None:
                last_map = {}
                self._webkit_last_persist = last_map
            if now - last_map.get(download_id, 0.0) >= 1.5:
                last_map[download_id] = now
                self.db.upsert_download(item)
        self._emit_update()

    def finish_webkit_download(
        self,
        download_id: str,
        part_path: Path,
        target_path: Path,
    ) -> None:
        """Promote a finished WebKit .aetherpart file, record quota, and run optional extraction."""
        do_extract = False
        host_key = ""
        notify_msg: tuple[str, str] | None = None
        final_target = target_path

        with self._lock:
            self._webkit_cancels.pop(download_id, None)
            if hasattr(self, "_webkit_last_persist"):
                self._webkit_last_persist.pop(download_id, None)
            item = self._items.get(download_id)
            if not item:
                if part_path.exists():
                    try:
                        part_path.unlink()
                    except OSError:
                        pass
                return
            if part_path.exists():
                if final_target.exists() and part_path.resolve() != final_target.resolve():
                    reserved = self._reserved_filenames(final_target.parent, download_id)
                    final_target = _unique_target_path(final_target.parent, final_target.name, reserved=reserved)
                try:
                    os.replace(part_path, final_target)
                except OSError:
                    shutil.move(str(part_path), str(final_target))
                actual_size = final_target.stat().st_size
            elif final_target.exists():
                actual_size = final_target.stat().st_size
            else:
                actual_size = item.downloaded_bytes

            item.filename = final_target.name
            item.total_bytes = actual_size if actual_size > 0 else item.total_bytes
            item.downloaded_bytes = item.total_bytes
            item.speed_bps = 0.0
            item.eta_seconds = 0
            host_key = item.host_key
            split_info = self._split_set_key_for_name(
                final_target.name,
                final_target.parent,
                {it.filename or "" for it in self._items.values()},
            )
            extract_target: Path | None = None
            extract_set_key = ""
            if bool(item.auto_extract) and final_target.is_file() and _is_extractable_archive_name(final_target.name):
                if split_info is None:
                    extract_target = final_target
                else:
                    set_k = f"{final_target.parent.resolve()}::{split_info[0]}"
                    if set_k not in self._extracting_sets:
                        cand_v1 = self._find_ready_multipart_volume1(final_target, exclude_download_id=download_id)
                        if cand_v1 is not None:
                            self._extracting_sets.add(set_k)
                            extract_set_key = set_k
                            extract_target = cand_v1
            do_extract = extract_target is not None
            if do_extract:
                item.status = "extracting"
            else:
                item.status = "completed"
                item.completed_at = time.time()
                notify_msg = ("Download Completed", f"{item.filename} is ready in {item.save_dir}")
            self.db.upsert_download(item)

        if host_key and actual_size > 0:
            self.quotas.record_transfer(host_key, actual_size)

        if do_extract and extract_target is not None:
            self._record_zero_if_idle()
            self._emit_update(force=True)

            def _extract_worker(arc_target: Path = extract_target, set_key: str = extract_set_key) -> None:
                try:
                    if detect_archive_file_encryption(arc_target) is True:
                        with self._lock:
                            it_enc = self._items.get(download_id)
                            if it_enc and not it_enc.password_protected:
                                it_enc.password_protected = True
                                self.db.upsert_download(it_enc)
                    first_pwds = self._candidate_passwords_for(download_id)
                    try:
                        extract_archive(
                            arc_target,
                            passwords=first_pwds,
                            register_proc=lambda p: self._register_extract_proc(p, download_id),
                            unregister_proc=lambda p: self._unregister_extract_proc(p, download_id),
                        )
                    except _ArchivePasswordError:
                        retry_pwds = self._candidate_passwords_for(download_id)
                        if retry_pwds != first_pwds and retry_pwds:
                            extract_archive(
                                arc_target,
                                passwords=retry_pwds,
                                register_proc=lambda p: self._register_extract_proc(p, download_id),
                                unregister_proc=lambda p: self._unregister_extract_proc(p, download_id),
                            )
                        else:
                            raise
                    with self._lock:
                        it = self._items.get(download_id)
                        if it:
                            it.status = "completed"
                            it.password_protected = False
                            it.completed_at = time.time()
                            self.db.upsert_download(it)
                            if self._on_notify and self.settings.notifications:
                                self._on_notify("Download Completed", f"{it.filename} is ready in {it.save_dir}")
                except Exception as exc:
                    with self._lock:
                        it = self._items.get(download_id)
                        if it and not self._stop_manager.is_set():
                            # File download itself completed; record non-fatal extraction warning
                            it.status = "completed"
                            it.completed_at = it.completed_at or time.time()
                            if isinstance(exc, _ArchivePasswordError):
                                it.password_protected = True
                            it.error = f"Download saved, but extraction failed: {str(exc)[:220]}"
                            self.db.upsert_download(it)
                finally:
                    with self._lock:
                        if set_key:
                            self._extracting_sets.discard(set_key)
                        self._extra_threads.discard(threading.current_thread())
                    self._record_zero_if_idle()
                    self._emit_update(force=True)

            ext_t = threading.Thread(target=_extract_worker, name=f"aether-wk-ext-{download_id}", daemon=True)
            with self._lock:
                self._extra_threads.add(ext_t)
            ext_t.start()
            return

        if notify_msg and self._on_notify and self.settings.notifications:
            self._on_notify(*notify_msg)
        self._record_zero_if_idle()
        self._emit_update(force=True)

    def fail_webkit_download(self, download_id: str, error: str) -> None:
        with self._lock:
            self._webkit_cancels.pop(download_id, None)
            if hasattr(self, "_webkit_last_persist"):
                self._webkit_last_persist.pop(download_id, None)
            item = self._items.get(download_id)
            if not item or item.status in ("paused", "completed"):
                return
            item.status = "failed"
            item.speed_bps = 0.0
            item.eta_seconds = 0
            item.error = str(error)[:300]
            self.db.upsert_download(item)
            if self._on_notify and self.settings.notifications:
                self._on_notify("Download Failed", f"{item.filename}: {item.error}")
        self._record_zero_if_idle()
        self._emit_update(force=True)

    def clear_completed(self) -> None:
        with self._lock:
            removed_ids = self.db.clear_completed_downloads()
            candidate_refs: list[str] = []
            for did in removed_ids:
                removed = self._items.pop(did, None)
                if removed and (removed.resolved_url or "").startswith("torrent-file://"):
                    candidate_refs.append(removed.resolved_url[len("torrent-file://") :])
            if candidate_refs:
                still_in_use = {
                    it.resolved_url[len("torrent-file://") :]
                    for it in self._items.values()
                    if (it.resolved_url or "").startswith("torrent-file://")
                }
                for ref in set(candidate_refs):
                    if ref and ref not in still_in_use:
                        try:
                            Path(ref).unlink(missing_ok=True)
                        except OSError:
                            pass
        self._emit_update(force=True)

    def shutdown(self) -> None:
        self._stop_manager.set()
        if self._scheduler_thread.is_alive():
            self._scheduler_thread.join(timeout=1.0)
        self.pause_all()
        with self._lock:
            procs = [p for bucket in self._active_extract_procs.values() for p in bucket]
            threads = list(self._active_threads.values()) + list(self._extra_threads)
        for proc in procs:
            try:
                proc.terminate()
            except Exception:
                pass
        deadline = time.monotonic() + 2.5
        for t in threads:
            if t is threading.current_thread():
                continue
            rem = max(0.05, deadline - time.monotonic())
            if rem <= 0.05 and not t.is_alive():
                continue
            t.join(timeout=rem)
        for proc in procs:
            try:
                if proc.poll() is None:
                    proc.kill()
            except Exception:
                pass
        with self._backend_lock:
            self.torrent_rpc.shutdown()

    def _scheduler_loop(self) -> None:
        last_sample = time.monotonic()
        while not self._stop_manager.is_set():
            started_any = False
            with self._lock:
                finished = [did for did, t in self._active_threads.items() if not t.is_alive()]
                for did in finished:
                    self._active_threads.pop(did, None)
                    self._pause_flags.pop(did, None)
                    self._cancel_flags.pop(did, None)

                # Auto-resume quota-paused downloads once their cooldown timer expires
                now_wall = time.time()
                if self.settings.quota_auto_resume:
                    for qitem in self._items.values():
                        if qitem.status == "paused" and 0.0 < qitem.quota_reset_at <= now_wall:
                            if qitem.host_key:
                                self.quotas.clear_cooldown(qitem.host_key)
                            qitem.status = "queued"
                            qitem.quota_reset_at = 0.0
                            qitem.error = ""
                            self.db.upsert_download(qitem)
                            started_any = True

                # Count only active downloads/extractions (not seeding torrents) against max_concurrent slots
                active_count = sum(
                    1
                    for did in self._active_threads
                    if (it_a := self._items.get(did)) is not None and it_a.status != "seeding"
                )
                slots = max(0, self.settings.max_concurrent - active_count)
                if slots > 0:
                    queued = sorted(
                        (
                            i
                            for i in self._items.values()
                            if i.status == "queued"
                            and i.id not in self._active_threads
                            and not (i.host_key and self.quotas.get_active_cooldown(i.host_key) > 0.0)
                        ),
                        key=lambda x: (-x.priority, x.created_at),
                    )
                    for item in queued[:slots]:
                        pause_ev = threading.Event()
                        cancel_ev = threading.Event()
                        self._pause_flags[item.id] = pause_ev
                        self._cancel_flags[item.id] = cancel_ev
                        item.status = "downloading"
                        item.error = ""
                        item.quota_reset_at = 0.0
                        self.db.upsert_download(item)
                        worker = threading.Thread(
                            target=self._run_worker,
                            args=(item.id, pause_ev, cancel_ev),
                            name=f"aether-dl-{item.id}",
                            daemon=True,
                        )
                        self._active_threads[item.id] = worker
                        worker.start()
                        started_any = True

                now = time.monotonic()
                if now - last_sample >= 0.5:
                    last_sample = now
                    # Decay stalled single-stream/MEGA/FTP/yt-dlp speeds to 0 after 2.5s without progress
                    for did, item in self._items.items():
                        if item.status == "downloading" and item.engine in ("http", "mega", "ftp", "ytdlp") and item.speed_bps > 0.0:
                            last_p = self._last_progress_ts.get(did, 0.0)
                            if last_p > 0.0 and (now - last_p) >= 2.5:
                                item.speed_bps = 0.0
                                item.eta_seconds = 0
                    total_speed = sum(
                        i.speed_bps
                        for i in self._items.values()
                        if i.status == "downloading"
                    )
                    if total_speed > self._peak_speed_bps:
                        self._peak_speed_bps = total_speed
                    self._speed_history.append(total_speed)
                    if len(self._speed_history) > 60:
                        self._speed_history.pop(0)
                    has_active = any(
                        i.status in ("downloading", "extracting", "seeding")
                        for i in self._items.values()
                    )
                    graph_draining = any(v > 0.0 for v in self._speed_history)
                else:
                    has_active = False
                    graph_draining = False

            if started_any or has_active or graph_draining:
                self._emit_update(force=started_any)
            time.sleep(0.25)

    def _run_worker(
        self,
        download_id: str,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
    ) -> None:
        with self._lock:
            item = self._items.get(download_id)
            if not item:
                return
            engine = item.engine
            raw_url = item.url

        # Auto-detect protocol if legacy row had engine='http'
        low_url = raw_url.lower()
        if low_url.startswith("data:"):
            engine = "data"
        elif low_url.startswith(("ftp://", "ftps://")):
            engine = "ftp"
        elif low_url.startswith("magnet:"):
            engine = "torrent"

        try:
            if engine == "data":
                final_path = self._download_data_uri(download_id, pause_ev, cancel_ev)
            elif engine == "ftp":
                final_path = self._download_ftp(download_id, pause_ev, cancel_ev)
            elif engine == "mega":
                final_path = self._download_mega(download_id, pause_ev, cancel_ev)
            elif engine == "torrent":
                final_path = self._download_torrent(download_id, pause_ev, cancel_ev)
            elif engine == "ytdlp" and yt_dlp is not None:
                final_path = self._download_ytdlp(download_id, pause_ev, cancel_ev)
            else:
                try:
                    final_path = self._download_http(download_id, pause_ev, cancel_ev)
                except _PermanentHttpError as pexc:
                    if engine == "webkit":
                        raise RuntimeError(
                            "Temporary browser download link expired — click 'Verify in App' to re-capture."
                        ) from pexc
                    raise

            if cancel_ev.is_set():
                return
            torrent_completed = engine == "torrent"
            if (pause_ev.is_set() or self._stop_manager.is_set()) and not torrent_completed:
                raise _DownloadPaused()

            # Optional archive auto-extraction (multi-part aware, atomic sibling claim, non-fatal if extraction fails)
            extract_warning = ""
            extract_targets: list[Path] = []
            extract_set_key = ""
            extracted_ok = False
            skip_extract_for_shutdown = self._stop_manager.is_set()
            with self._lock:
                self._downloaded_ready_ids.add(download_id)
                item = self._items.get(download_id)
                do_extract = bool(item and item.auto_extract) and not skip_extract_for_shutdown
                sibling_names_dir = {it.filename or "" for it in self._items.values()} if do_extract else set()
                if do_extract and final_path and final_path.is_file() and _is_extractable_archive_name(final_path.name):
                    split_info = self._split_set_key_for_name(final_path.name, final_path.parent, sibling_names_dir)
                    if split_info is None:
                        set_k = str(final_path.resolve())
                        if set_k not in self._extracting_sets:
                            self._extracting_sets.add(set_k)
                            extract_set_key = set_k
                            extract_targets = [final_path]
                    else:
                        set_k = f"{final_path.parent.resolve()}::{split_info[0]}"
                        cand_v1 = self._find_ready_multipart_volume1(final_path, exclude_download_id=download_id)
                        if cand_v1 is not None and set_k not in self._extracting_sets:
                            self._extracting_sets.add(set_k)
                            extract_set_key = set_k
                            extract_targets = [cand_v1]
                elif do_extract and final_path and final_path.is_dir():
                    dir_targets = self._find_top_level_archives_in_dir(final_path)
                    if dir_targets:
                        set_k = f"dir::{final_path.resolve()}"
                        if set_k not in self._extracting_sets:
                            self._extracting_sets.add(set_k)
                            extract_set_key = set_k
                            extract_targets = dir_targets
            if extract_targets:
                with self._lock:
                    item = self._items.get(download_id)
                    if item and self._pause_flags.get(download_id) is pause_ev:
                        item.status = "extracting"
                        item.speed_bps = 0.0
                        item.eta_seconds = 0
                        self.db.upsert_download(item)
                self._emit_update(force=True)
                try:
                    for ext_target in extract_targets:
                        if cancel_ev.is_set():
                            raise _DownloadCancelled()
                        if self._stop_manager.is_set():
                            return
                        if detect_archive_file_encryption(ext_target) is True:
                            with self._lock:
                                it_enc = self._items.get(download_id)
                                if it_enc and not it_enc.password_protected:
                                    it_enc.password_protected = True
                                    self.db.upsert_download(it_enc)
                        first_pwds = self._candidate_passwords_for(download_id)
                        try:
                            res_dir = extract_archive(
                                ext_target,
                                passwords=first_pwds,
                                register_proc=lambda p: self._register_extract_proc(p, download_id),
                                unregister_proc=lambda p: self._unregister_extract_proc(p, download_id),
                                cancel_check=lambda: cancel_ev.is_set() or self._stop_manager.is_set(),
                            )
                            if res_dir is not None:
                                extracted_ok = True
                        except _ArchivePasswordError:
                            retry_pwds = self._candidate_passwords_for(download_id)
                            if retry_pwds != first_pwds and retry_pwds:
                                res_dir = extract_archive(
                                    ext_target,
                                    passwords=retry_pwds,
                                    register_proc=lambda p: self._register_extract_proc(p, download_id),
                                    unregister_proc=lambda p: self._unregister_extract_proc(p, download_id),
                                    cancel_check=lambda: cancel_ev.is_set() or self._stop_manager.is_set(),
                                )
                                if res_dir is not None:
                                    extracted_ok = True
                            else:
                                raise
                except _DownloadCancelled:
                    if self._stop_manager.is_set():
                        # Leave status='extracting' in DB so next startup's _recover_interrupted warns honestly
                        return
                    raise
                except Exception as ext_exc:
                    if self._stop_manager.is_set():
                        # Leave status='extracting' in DB so next startup's _recover_interrupted warns honestly
                        return
                    if not cancel_ev.is_set():
                        if isinstance(ext_exc, _ArchivePasswordError):
                            with self._lock:
                                it_pw = self._items.get(download_id)
                                if it_pw:
                                    it_pw.password_protected = True
                                    self.db.upsert_download(it_pw)
                        extract_warning = f"Download saved, but extraction failed: {str(ext_exc)[:220]}"
                finally:
                    if extract_set_key:
                        with self._lock:
                            self._extracting_sets.discard(extract_set_key)

            with self._lock:
                item = self._items.get(download_id)
                if item and not cancel_ev.is_set() and self._pause_flags.get(download_id) is pause_ev:
                    item.status = "completed"
                    item.speed_bps = 0.0
                    item.upload_bps = 0.0
                    item.eta_seconds = 0
                    item.completed_at = time.time()
                    if extracted_ok:
                        item.error = ""
                    if extract_warning:
                        item.error = extract_warning
                    if final_path and final_path.is_file():
                        actual_size = final_path.stat().st_size
                        item.total_bytes = actual_size
                        item.downloaded_bytes = actual_size
                        item.filename = final_path.name
                    elif final_path and final_path.exists():
                        item.filename = final_path.name
                        if item.total_bytes > 0:
                            item.downloaded_bytes = item.total_bytes
                    self.db.upsert_download(item)
                    if self._on_notify and self.settings.notifications:
                        self._on_notify(
                            "Download Completed",
                            f"{item.filename} is ready in {item.save_dir}",
                        )
            self._emit_update(force=True)

        except _DownloadPaused:
            with self._lock:
                item = self._items.get(download_id)
                if (
                    item
                    and not cancel_ev.is_set()
                    and self._pause_flags.get(download_id) is pause_ev
                    and item.status != "queued"
                ):
                    item.status = "paused"
                    item.speed_bps = 0.0
                    item.upload_bps = 0.0
                    item.eta_seconds = 0
                    self.db.upsert_download(item)
            self._emit_update(force=True)

        except _QuotaCooldownError as qexc:
            reset_ts = self.quotas.set_cooldown(
                qexc.host_key,
                qexc.wait_seconds,
                reason=str(qexc),
                exact=qexc.exact,
            )
            with self._lock:
                item = self._items.get(download_id)
                if item and not cancel_ev.is_set() and self._pause_flags.get(download_id) is pause_ev:
                    item.status = "paused"
                    item.speed_bps = 0.0
                    item.upload_bps = 0.0
                    item.eta_seconds = 0
                    item.quota_reset_at = reset_ts
                    item.error = str(qexc)[:300]
                    self.db.upsert_download(item)
                    if self._on_notify and self.settings.notifications:
                        self._on_notify("Host Quota Reached", f"{item.filename}: {item.error}")
            self._emit_update(force=True)

        except _DownloadCancelled:
            with self._lock:
                item = self._items.get(download_id)
                still_exists = item is not None
                tracked_part = self._cancelled_parts.pop(download_id, None) or self._active_part_paths.pop(download_id, None)
                if item is not None and item.status in ("downloading", "seeding") and self._pause_flags.get(download_id) is pause_ev:
                    item.status = "paused"
                    item.speed_bps = 0.0
                    item.upload_bps = 0.0
                    item.eta_seconds = 0
                    self.db.upsert_download(item)
            if not still_exists and tracked_part and tracked_part.exists():
                try:
                    tracked_part.unlink()
                except OSError:
                    pass
            self._record_zero_if_idle()
            self._emit_update(force=True)
            return

        except Exception as exc:
            with self._lock:
                item = self._items.get(download_id)
                if item and not cancel_ev.is_set() and self._pause_flags.get(download_id) is pause_ev:
                    if pause_ev.is_set() or self._stop_manager.is_set():
                        if item.status != "queued":
                            item.status = "paused"
                            item.speed_bps = 0.0
                            item.upload_bps = 0.0
                            item.eta_seconds = 0
                            self.db.upsert_download(item)
                    else:
                        item.status = "failed"
                        item.speed_bps = 0.0
                        item.upload_bps = 0.0
                        item.eta_seconds = 0
                        item.error = str(exc)[:300]
                        self.db.upsert_download(item)
                        if self._on_notify and self.settings.notifications:
                            self._on_notify("Download Failed", f"{item.filename}: {item.error}")
            self._record_zero_if_idle()
            self._emit_update(force=True)
        finally:
            with self._lock:
                self._stop_seed_flags.pop(download_id, None)
                self._delete_on_cancel.discard(download_id)
                self._downloaded_ready_ids.discard(download_id)
                if self._pause_flags.get(download_id) is pause_ev:
                    self._active_part_paths.pop(download_id, None)
                    self._ytdlp_stems.pop(download_id, None)
                    self._last_progress_ts.pop(download_id, None)
            self._record_zero_if_idle()

    def _download_data_uri(
        self,
        download_id: str,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
    ) -> Path:
        with self._lock:
            item = self._items[download_id]
            url = item.url
            save_dir = Path(item.save_dir)
            reserved = self._reserved_filenames(save_dir, download_id)
            target_path = _unique_target_path(save_dir, item.filename, reserved=reserved)
            item.filename = target_path.name

        if cancel_ev.is_set():
            raise _DownloadCancelled()
        if pause_ev.is_set():
            raise _DownloadPaused()

        header, _, payload = url.partition(",")
        is_b64 = ";base64" in header.lower()
        raw = base64.b64decode(unquote(payload)) if is_b64 else unquote(payload).encode("utf-8")
        _ensure_disk_space(save_dir, len(raw))
        target_path.write_bytes(raw)
        with self._lock:
            it = self._items.get(download_id)
            if it:
                it.total_bytes = len(raw)
                it.downloaded_bytes = len(raw)
                self.db.upsert_download(it)
        return target_path

    def _download_mega(
        self,
        download_id: str,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
    ) -> Path:
        with self._lock:
            item = self._items[download_id]
            orig_url = item.url
            resolved_url = item.resolved_url or ""
            save_dir = Path(item.save_dir)
            save_dir.mkdir(parents=True, exist_ok=True)
            part_candidate = save_dir / f"{item.filename}.aetherpart"
            reserved = self._reserved_filenames(save_dir, download_id)
            can_resume = part_candidate.exists() and (item.downloaded_bytes > 0) and (item.filename.lower() not in reserved)
            if can_resume:
                target_path = save_dir / item.filename
            else:
                target_path = _unique_target_path(save_dir, item.filename, reserved=reserved)
                item.filename = target_path.name
                self.db.upsert_download(item)
            part_path = Path(f"{target_path}.aetherpart")
            self._active_part_paths[download_id] = part_path
            if not item.host_key:
                item.host_key = "mega"

        def should_stop() -> bool:
            return pause_ev.is_set() or cancel_ev.is_set() or self._stop_manager.is_set()

        # Resolve initial node metadata only if resolved_url is empty
        if not resolved_url:
            resolved_items = resolve_mega_url(orig_url)
            if not resolved_items:
                raise RuntimeError("Could not resolve MEGA download link")
            chosen = next((x for x in resolved_items if x.filename == target_path.name), resolved_items[0])
            if chosen.status == "error":
                raise RuntimeError(chosen.error or "MEGA link error")
            resolved_url = chosen.resolved_url
            if chosen.url:
                orig_url = chosen.url
            with self._lock:
                it = self._items.get(download_id)
                if it:
                    if chosen.url:
                        it.url = chosen.url
                    it.resolved_url = resolved_url
                    if chosen.size_bytes > 0 and it.total_bytes == 0:
                        it.total_bytes = chosen.size_bytes
                    it.supports_range = True
                    self.db.upsert_download(it)

        meter = SpeedMeter()
        last_persist = [time.monotonic()]
        last_quota_flush = [time.monotonic()]
        quota_buf = [0]
        last_written = [part_path.stat().st_size if part_path.exists() else 0]
        disk_checked = [False]
        enc_checked = [False]

        def on_chunk(written: int, total_bytes: int) -> None:
            if not disk_checked[0] and total_bytes > 0:
                disk_checked[0] = True
                _ensure_disk_space(part_path.parent, total_bytes, already_allocated=last_written[0])
            if not enc_checked[0] and written >= 64 and part_path.exists():
                try:
                    with open(part_path, "rb") as _hfp:
                        _head = _hfp.read(8192)
                    res_enc = self._check_incoming_archive_bytes(download_id, _head, total_bytes=total_bytes)
                    if res_enc is not None or len(_head) >= 8192:
                        enc_checked[0] = True
                except OSError:
                    pass
            delta = max(0, written - last_written[0])
            last_written[0] = written
            now = time.monotonic()
            if delta > 0:
                quota_buf[0] += delta
                if quota_buf[0] >= QUOTA_FLUSH_BYTES or (now - last_quota_flush[0]) >= 5.0:
                    self.quotas.record_transfer("mega", quota_buf[0])
                    quota_buf[0] = 0
                    last_quota_flush[0] = now
            bps = meter.add(delta, now)
            eta = int((total_bytes - written) / bps) if (total_bytes > written and bps > 1) else 0
            with self._lock:
                self._last_progress_ts[download_id] = now
                it = self._items.get(download_id)
                if it:
                    it.downloaded_bytes = written
                    if total_bytes > 0:
                        it.total_bytes = total_bytes
                    it.speed_bps = bps
                    it.eta_seconds = eta
                    if now - last_persist[0] >= 1.5:
                        last_persist[0] = now
                        self.db.upsert_download(it)
            self._emit_update()

        try:
            stream_mega_file(
                orig_url,
                resolved_url,
                part_path,
                consume_rate=self._limiter.consume,
                should_stop=should_stop,
                on_chunk=on_chunk,
            )
        except MegaQuotaExceeded as exc:
            raise _QuotaCooldownError(exc.wait_seconds, "mega", str(exc), exact=True) from exc
        finally:
            if quota_buf[0] > 0:
                self.quotas.record_transfer("mega", quota_buf[0])
                quota_buf[0] = 0

        if cancel_ev.is_set():
            raise _DownloadCancelled()
        if pause_ev.is_set() or self._stop_manager.is_set():
            raise _DownloadPaused()
        if part_path.exists():
            os.replace(part_path, target_path)
        return target_path

    def _download_torrent(
        self,
        download_id: str,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
    ) -> Path:
        if not has_torrent_engine():
            raise RuntimeError(
                "No BitTorrent engine found. Install libtorrent-rasterbar (python3-libtorrent), "
                "qbittorrent-nox, transmission-daemon, rtorrent (libtorrent-rakshasa), or aria2."
            )
        self._sync_torrent_backend(exclude_id=download_id)
        with self._backend_lock:
            rpc = self.torrent_rpc

        with self._lock:
            item = self._items[download_id]
            orig_url = item.url
            resolved_url = item.resolved_url or item.url
            save_dir = Path(item.save_dir)
            save_dir.mkdir(parents=True, exist_ok=True)
            gid = item.torrent_gid
            known_total = item.total_bytes
            known_done = item.downloaded_bytes
            stop_seed_ev = self._stop_seed_flags.setdefault(download_id, threading.Event())

        checked_disk_total = 0
        if known_total > 0:
            _ensure_disk_space(save_dir, known_total, already_allocated=known_done)
            checked_disk_total = known_total

        if cancel_ev.is_set():
            raise _DownloadCancelled()
        if pause_ev.is_set() or self._stop_manager.is_set():
            raise _DownloadPaused()

        rpc.ensure_running(
            dl_limit_kbps=self.settings.speed_limit_kbps,
            ul_limit_kbps=self.settings.torrent_upload_limit_kbps,
            seed_ratio=self.settings.torrent_seed_ratio,
            seed_time_mins=self.settings.torrent_seed_time_mins,
            max_peers=self.settings.torrent_max_peers,
            listen_port=self.settings.torrent_listen_port,
            enable_dht=self.settings.torrent_enable_dht,
            require_encryption=self.settings.torrent_require_encryption,
            sequential=self.settings.torrent_sequential,
        )

        if cancel_ev.is_set():
            raise _DownloadCancelled()
        if pause_ev.is_set() or self._stop_manager.is_set():
            raise _DownloadPaused()

        # Resume existing gid or enqueue magnet / torrent file/base64 into the active BitTorrent backend
        complete_resume_grace = 0
        if gid:
            try:
                st = rpc.tell_status(gid)
                st_state = st.get("status")
                if st_state == "error":
                    try:
                        rpc.remove(gid)
                    except Exception:
                        pass
                    gid = ""
                elif st_state == "removed":
                    gid = ""
                elif st_state == "complete" and st.get("followedBy"):
                    gid = str(st["followedBy"][0])
                    with self._lock:
                        it = self._items.get(download_id)
                        if it:
                            it.torrent_gid = gid
                            self.db.upsert_download(it)
                    st = rpc.tell_status(gid)
                    st_state = st.get("status")
                if gid and st_state == "paused":
                    rpc.unpause(gid)
                elif gid and st_state == "complete":
                    # Paused seeding torrents may report 'complete' until unpaused if seed targets remain
                    target_ratio = float(self.settings.torrent_seed_ratio or 0.0)
                    target_mins = int(self.settings.torrent_seed_time_mins or 0)
                    ul_b = int(st.get("uploadLength") or 0)
                    tot_b = int(st.get("totalLength") or 0)
                    cur_ratio = (ul_b / tot_b) if tot_b > 0 else 0.0
                    if (target_ratio > 0.0 and cur_ratio < target_ratio) or target_mins > 0:
                        rpc.unpause(gid)
                        complete_resume_grace = 3
            except Exception:
                gid = ""

        if not gid:
            b64_data = load_torrent_b64_from_resolved(resolved_url)
            if b64_data:
                gid = rpc.add_torrent_b64(
                    b64_data,
                    str(save_dir),
                    sequential=self.settings.torrent_sequential,
                )
            elif (resolved_url or "").startswith("torrent-file://"):
                raise RuntimeError(
                    "Cached .torrent metadata file is missing from disk — please re-add the .torrent file."
                )
            else:
                magnet = orig_url if orig_url.lower().startswith("magnet:") else resolved_url
                gid = rpc.add_magnet(
                    magnet,
                    str(save_dir),
                    sequential=self.settings.torrent_sequential,
                )
            with self._lock:
                it = self._items.get(download_id)
                if it:
                    it.torrent_gid = gid
                    self.db.upsert_download(it)

        def torrent_stop() -> bool:
            return cancel_ev.is_set() or pause_ev.is_set() or stop_seed_ev.is_set() or self._stop_manager.is_set()

        def _rpc_remove_with_cancel_flag() -> None:
            with self._lock:
                del_f = download_id in self._delete_on_cancel
            try:
                rpc.remove(gid, delete_files=del_f)
            except TypeError:
                rpc.remove(gid)
            except Exception:
                pass

        last_persist = time.monotonic()
        seeding_started_at: float | None = None
        meta_started_at = time.monotonic()
        final_name = ""
        completed_cleanly = False
        removed_polls = 0
        unpause_attempts = 0
        rpc_err_streak = 0

        while not self._stop_manager.is_set():
            if cancel_ev.is_set():
                _rpc_remove_with_cancel_flag()
                raise _DownloadCancelled()
            if stop_seed_ev.is_set():
                try:
                    rpc.remove(gid)
                except Exception:
                    pass
                with self._lock:
                    it = self._items.get(download_id)
                    if it:
                        it.torrent_gid = ""
                        self.db.upsert_download(it)
                completed_cleanly = True
                break
            if pause_ev.is_set():
                rpc.pause(gid)
                raise _DownloadPaused()

            try:
                st = rpc.tell_status(gid)
                rpc_err_streak = 0
            except Exception as exc:
                rpc_err_streak += 1
                if rpc_err_streak < 3 and not torrent_stop():
                    self._sleep_interruptible(1.0, torrent_stop)
                    continue
                try:
                    rpc.pause(gid)
                except Exception:
                    pass
                eng_name = getattr(rpc, "engine_id", "torrent") or "torrent"
                raise RuntimeError(f"{eng_name} RPC error: {exc}") from exc

            a_status = str(st.get("status") or "")
            # Once metadata arrives for a magnet link, aria2c may follow with a real content GID
            followed_by = st.get("followedBy") or []
            if a_status in ("complete", "removed") and followed_by:
                gid = str(followed_by[0])
                removed_polls = 0
                with self._lock:
                    it = self._items.get(download_id)
                    if it:
                        it.torrent_gid = gid
                        self.db.upsert_download(it)
                self._sleep_interruptible(0.25, torrent_stop)
                continue

            if a_status == "error":
                try:
                    rpc.pause(gid)
                except Exception:
                    pass
                raise RuntimeError(str(st.get("errorMessage") or "BitTorrent download error"))
            if a_status == "removed":
                if cancel_ev.is_set():
                    raise _DownloadCancelled()
                removed_polls += 1
                if removed_polls >= 3:
                    raise RuntimeError("Torrent was removed unexpectedly by the BitTorrent backend")
                self._sleep_interruptible(0.5, torrent_stop)
                continue
            removed_polls = 0

            if a_status == "paused":
                if pause_ev.is_set() or self._stop_manager.is_set():
                    raise _DownloadPaused()
                unpause_attempts += 1
                if unpause_attempts <= 3:
                    try:
                        rpc.unpause(gid)
                    except Exception:
                        pass
                    self._sleep_interruptible(0.5, torrent_stop)
                    continue
                err_hint = str(st.get("errorMessage") or "").strip()
                raise RuntimeError(err_hint or "Torrent stayed paused unexpectedly in the BitTorrent backend")
            unpause_attempts = 0

            done = int(st.get("completedLength") or 0)
            total = int(st.get("totalLength") or 0)
            dl_bps = float(st.get("downloadSpeed") or 0)
            ul_bps = float(st.get("uploadSpeed") or 0)
            ul_bytes = int(st.get("uploadLength") or 0)
            seeders = int(st.get("numSeeders") or 0)
            peers = int(st.get("connections") or 0)
            ratio = round(ul_bytes / total, 2) if total > 0 else 0.0
            eta = int((total - done) / dl_bps) if (total > done and dl_bps > 1) else 0

            if total > checked_disk_total:
                try:
                    _ensure_disk_space(save_dir, total, already_allocated=done)
                    checked_disk_total = total
                except Exception:
                    try:
                        rpc.pause(gid)
                    except Exception:
                        pass
                    raise

            bt_info = (st.get("bittorrent") or {}).get("info") or {}
            bt_name = str(bt_info.get("name") or "")
            if bt_name:
                clean_bt = _sanitize_torrent_root_name(bt_name)
                if clean_bt:
                    final_name = clean_bt
            elif not final_name:
                files = st.get("files") or []
                if files and files[0].get("path"):
                    cand = Path(str(files[0]["path"])).name
                    if cand and not cand.startswith("[METADATA]"):
                        clean_cand = _sanitize_torrent_root_name(cand)
                        if clean_cand:
                            final_name = clean_cand

            now = time.monotonic()
            # Guard against dead magnets holding a download slot indefinitely
            if total == 0 and peers == 0 and seeders == 0 and (now - meta_started_at) >= 300.0:
                try:
                    rpc.remove(gid)
                except Exception:
                    pass
                with self._lock:
                    it = self._items.get(download_id)
                    if it:
                        it.torrent_gid = ""
                        self.db.upsert_download(it)
                raise RuntimeError("Magnet metadata timed out after 5 minutes with 0 peers — retry when peers are online")
            if total > 0 or peers > 0 or seeders > 0:
                meta_started_at = now

            seeding_now = total > 0 and done >= total and a_status == "active"
            with self._lock:
                it = self._items.get(download_id)
                cur_pf = self._pause_flags.get(download_id)
                if (
                    it is None
                    or cancel_ev.is_set()
                    or pause_ev.is_set()
                    or self._stop_manager.is_set()
                    or (cur_pf is not None and cur_pf is not pause_ev)
                    or it.status in ("completed", "paused")
                ):
                    break
                if final_name and (it.filename.startswith(("torrent-", "magnet_")) or bt_name):
                    it.filename = final_name
                it.downloaded_bytes = done
                if total > 0:
                    it.total_bytes = total
                it.speed_bps = 0.0 if seeding_now else dl_bps
                it.upload_bps = ul_bps
                it.seeders = seeders
                it.peers = peers
                it.share_ratio = ratio
                it.eta_seconds = 0 if seeding_now else eta
                it.status = "seeding" if seeding_now else "downloading"
                if now - last_persist >= 1.5:
                    last_persist = now
                    self.db.upsert_download(it)
            self._emit_update()

            if seeding_now:
                complete_resume_grace = 0
                if seeding_started_at is None:
                    seeding_started_at = now
                target_ratio = float(self.settings.torrent_seed_ratio or 0.0)
                target_mins = int(self.settings.torrent_seed_time_mins or 0)
                seed_done = (
                    stop_seed_ev.is_set()
                    or (target_ratio <= 0.0 and target_mins <= 0)
                    or (target_ratio > 0.0 and ratio >= target_ratio)
                    or (target_mins > 0 and (now - seeding_started_at) >= target_mins * 60.0)
                )
                if seed_done:
                    rpc.remove(gid)
                    with self._lock:
                        it = self._items.get(download_id)
                        if it:
                            it.torrent_gid = ""
                            self.db.upsert_download(it)
                    completed_cleanly = True
                    break
            else:
                seeding_started_at = None

            if a_status == "complete":
                if complete_resume_grace > 0:
                    complete_resume_grace -= 1
                    self._sleep_interruptible(0.5, torrent_stop)
                    continue
                rpc.remove(gid)
                with self._lock:
                    it = self._items.get(download_id)
                    if it:
                        it.torrent_gid = ""
                        self.db.upsert_download(it)
                completed_cleanly = True
                break

            self._sleep_interruptible(0.5, torrent_stop)

        if not completed_cleanly:
            if cancel_ev.is_set():
                _rpc_remove_with_cancel_flag()
                raise _DownloadCancelled()
            if stop_seed_ev.is_set():
                try:
                    rpc.remove(gid)
                except Exception:
                    pass
                with self._lock:
                    it = self._items.get(download_id)
                    if it:
                        it.torrent_gid = ""
                        self.db.upsert_download(it)
            else:
                try:
                    rpc.pause(gid)
                except Exception:
                    pass
                raise _DownloadPaused()

        with self._lock:
            it = self._items.get(download_id)
            if it is None:
                raise _DownloadCancelled()
            return Path(it.save_dir) / (final_name or it.filename)

    def _download_ftp(
        self,
        download_id: str,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
    ) -> Path:
        with self._lock:
            item = self._items[download_id]
            url = item.resolved_url or item.url
            save_dir = Path(item.save_dir)
            save_dir.mkdir(parents=True, exist_ok=True)
            part_candidate = save_dir / f"{item.filename}.aetherpart"
            reserved = self._reserved_filenames(save_dir, download_id)
            can_resume = part_candidate.exists() and (item.downloaded_bytes > 0) and (item.filename.lower() not in reserved)
            if can_resume:
                target_path = save_dir / item.filename
            else:
                target_path = _unique_target_path(save_dir, item.filename, reserved=reserved)
                item.filename = target_path.name
                self.db.upsert_download(item)
            part_path = Path(f"{target_path}.aetherpart")
            self._active_part_paths[download_id] = part_path

        def should_stop() -> bool:
            return pause_ev.is_set() or cancel_ev.is_set() or self._stop_manager.is_set()

        parsed = urlparse(url)
        host = parsed.hostname or ""
        # ftplib.FTP_TLS uses Explicit FTPS (AUTH TLS on port 21)
        port = parsed.port or 21
        remote_path = unquote(parsed.path)
        existing = part_path.stat().st_size if part_path.exists() else 0

        ftp_cls = ftplib.FTP_TLS if parsed.scheme.lower() == "ftps" else ftplib.FTP
        ftp = ftp_cls()
        ftp.connect(host, port, timeout=20)
        try:
            ftp_user = unquote(parsed.username) if parsed.username else "anonymous"
            ftp_pass = unquote(parsed.password) if parsed.password else "anonymous@"
            ftp.login(ftp_user, ftp_pass)
            if isinstance(ftp, ftplib.FTP_TLS):
                ftp.prot_p()
            ftp.voidcmd("TYPE I")
            total_sz = 0
            try:
                sz = ftp.size(remote_path)
                if sz and sz > 0:
                    total_sz = int(sz)
            except Exception:
                pass

            if total_sz > 0:
                _ensure_disk_space(save_dir, total_sz, already_allocated=existing)
                if existing == total_sz:
                    written = existing
                    conn = None
                else:
                    if existing > total_sz:
                        existing = 0
                    conn = None
            else:
                conn = None

            if total_sz == 0 or existing < total_sz:
                use_rest = existing > 0
                try:
                    conn = ftp.transfercmd(f"RETR {remote_path}", rest=existing if use_rest else None)
                except ftplib.error_perm:
                    if use_rest:
                        existing = 0
                        use_rest = False
                        conn = ftp.transfercmd(f"RETR {remote_path}")
                    else:
                        raise
                mode = "ab" if use_rest else "wb"
                written = existing
                meter = SpeedMeter()
                last_persist = time.monotonic()
                ftp_head_buf = bytearray()
                ftp_enc_done = use_rest

                with open(part_path, mode) as fp:
                    try:
                        while not should_stop():
                            data = conn.recv(65536)
                            if not data:
                                break
                            self._limiter.consume(len(data), should_stop)
                            if should_stop():
                                break
                            fp.write(data)
                            written += len(data)
                            if not ftp_enc_done:
                                ftp_head_buf.extend(data[: max(0, 8192 - len(ftp_head_buf))])
                                if len(ftp_head_buf) >= 64:
                                    res_enc = self._check_incoming_archive_bytes(
                                        download_id, bytes(ftp_head_buf), total_bytes=total_sz
                                    )
                                    if res_enc is not None or len(ftp_head_buf) >= 8192:
                                        ftp_enc_done = True
                            now = time.monotonic()
                            bps = meter.add(len(data), now)
                            eta = int((total_sz - written) / bps) if (total_sz > written and bps > 1) else 0
                            with self._lock:
                                self._last_progress_ts[download_id] = now
                                it = self._items.get(download_id)
                                if it:
                                    it.downloaded_bytes = written
                                    if total_sz > 0:
                                        it.total_bytes = total_sz
                                    it.speed_bps = bps
                                    it.eta_seconds = eta
                                    if now - last_persist >= 1.5:
                                        last_persist = now
                                        self.db.upsert_download(it)
                            self._emit_update()
                    finally:
                        conn.close()
                if not should_stop():
                    try:
                        ftp.voidresp()
                    except Exception:
                        pass
        finally:
            try:
                ftp.close()
            except Exception:
                pass

        if cancel_ev.is_set():
            raise _DownloadCancelled()
        if pause_ev.is_set() or self._stop_manager.is_set():
            raise _DownloadPaused()
        if total_sz > 0 and written < total_sz:
            raise RuntimeError(f"Incomplete FTP stream ({written} / {total_sz} bytes received)")

        with self._lock:
            latest = self._items.get(download_id)
            if latest:
                target_path = Path(latest.save_dir) / latest.filename
        renamed_part = Path(f"{target_path}.aetherpart")
        src_part = renamed_part if renamed_part.exists() else part_path
        src_part.replace(target_path)
        return target_path

    def _http_headers(self, url: str, extra: dict[str, str] | None = None) -> dict[str, str]:
        headers = {
            "User-Agent": USER_AGENT,
            "Accept-Encoding": "identity",
        }
        ref = origin_referer(url)
        if ref:
            headers["Referer"] = ref
        if extra:
            lower_map = {k.lower(): k for k in headers}
            for k, v in extra.items():
                prev = lower_map.get(k.lower())
                if prev and prev != k:
                    del headers[prev]
                headers[k] = v
                lower_map[k.lower()] = k
        return headers

    def _download_http(
        self,
        download_id: str,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
    ) -> Path:
        with self._lock:
            item = self._items[download_id]
            orig_url = item.url
            url = normalize_share_url(item.resolved_url or item.url)
            extra_headers = dict(item.extra_headers or {})
            save_dir = Path(item.save_dir)
            save_dir.mkdir(parents=True, exist_ok=True)
            reserved = self._reserved_filenames(save_dir, download_id)
            part_exists = Path(save_dir / f"{item.filename}.aetherpart").exists()
            resuming = (bool(item.chunks) or (part_exists and item.downloaded_bytes > 0)) and (
                item.filename.lower() not in reserved
            )
            if resuming:
                target_path = save_dir / item.filename
            else:
                target_path = _unique_target_path(save_dir, item.filename, reserved=reserved)
                item.filename = target_path.name
                self.db.upsert_download(item)
            part_path = Path(f"{target_path}.aetherpart")
            self._active_part_paths[download_id] = part_path
            desired_chunks = self.settings.chunks_per_download

        def should_stop() -> bool:
            return pause_ev.is_set() or cancel_ev.is_set() or self._stop_manager.is_set()

        cookie_jar = load_cookie_jar(self.settings.cookies_browser, self.settings.cookies_file)

        # Refresh host-specific direct URL & headers when an unresolved/stale host or Debrid URL is queued
        is_debrid = item.quality_label == "Debrid Direct"
        skip_re_resolve = (is_debrid or item.quality_label == "Captured") and url != orig_url
        needs_re_resolve = is_file_host(orig_url) or (is_debrid and url == orig_url)
        if not resuming and not skip_re_resolve and needs_re_resolve and (url == orig_url or not extra_headers):
            try:
                resolved_list: list[Any] = []
                if is_file_host(orig_url):
                    resolved_list = resolve_file_host(
                        orig_url,
                        debrid_provider=self.settings.debrid_provider,
                        debrid_api_key=self.settings.debrid_api_key,
                        cookies=cookie_jar,
                    )
                elif is_debrid:
                    if not (
                        self.settings.debrid_provider
                        and self.settings.debrid_provider != "none"
                        and (self.settings.debrid_api_key or "").strip()
                    ):
                        raise RuntimeError("Debrid provider is not configured — cannot re-resolve Debrid download link.")
                    from .debrid import unrestrict_link

                    deb_item = unrestrict_link(
                        self.settings.debrid_provider,
                        self.settings.debrid_api_key,
                        orig_url,
                    )
                    if deb_item is None:
                        raise RuntimeError("Debrid provider could not unrestrict this link.")
                    resolved_list = [deb_item]
                if resolved_list:
                    first = next((x for x in resolved_list if x.filename == target_path.name), resolved_list[0])
                    if first.status == "error":
                        raise RuntimeError(first.error or "Failed to resolve host download link")
                    if first.resolved_url:
                        url = first.resolved_url
                        extra_headers = dict(first.extra_headers or {})
                        with self._lock:
                            it = self._items.get(download_id)
                            if it:
                                it.resolved_url = url
                                it.extra_headers = extra_headers
                                if first.speed_tier == "debrid":
                                    is_debrid = True
                                    it.quality_label = "Debrid Direct"
                                    it.host_key = ""
                                elif first.host_key:
                                    it.host_key = first.host_key
                                if first.size_bytes > 0 and it.total_bytes == 0:
                                    it.total_bytes = first.size_bytes
                                if first.supports_range:
                                    it.supports_range = True
                                self.db.upsert_download(it)
            except RuntimeError:
                raise
            except Exception:
                pass

        with self._lock:
            item = self._items[download_id]
            url = normalize_share_url(item.resolved_url or item.url)
            extra_headers = dict(item.extra_headers or {})
            target_path = Path(item.save_dir) / item.filename
            part_path = Path(f"{target_path}.aetherpart")
            total_bytes = item.total_bytes
            supports_range = item.supports_range
            has_saved_chunks = bool(item.chunks) and part_path.exists()
            is_debrid = item.quality_label == "Debrid Direct"
            host_key = "" if is_debrid else (item.host_key or host_key_from_url(orig_url) or host_key_from_url(url))

        if total_bytes > 0:
            existing_alloc = part_path.stat().st_size if part_path.exists() else 0
            _ensure_disk_space(save_dir, total_bytes, already_allocated=existing_alloc)

        eff_chunks = self._effective_chunks_for_item(
            orig_url,
            url,
            host_key,
            desired_chunks,
            quality_label=item.quality_label,
            supports_range=supports_range,
        )
        use_multi_chunk = (
            eff_chunks > 1
            and total_bytes >= CHUNK_THRESHOLD_BYTES
            and (has_saved_chunks or (supports_range and not resuming))
        )
        use_stream_first = (
            not use_multi_chunk
            and eff_chunks > 1
            and not resuming
            and (total_bytes == 0 or (total_bytes >= CHUNK_THRESHOLD_BYTES and not supports_range))
        )

        expect_file = bool(is_file_host(orig_url) or host_key or is_debrid) and not target_path.name.lower().endswith(
            (".html", ".htm", ".xhtml")
        )

        def _refresh_expired_host_url() -> tuple[str, dict[str, str]] | None:
            if not is_file_host(orig_url) and not is_debrid:
                return None
            try:
                refreshed: list[Any] = []
                if is_file_host(orig_url):
                    refreshed = resolve_file_host(
                        orig_url,
                        debrid_provider=self.settings.debrid_provider,
                        debrid_api_key=self.settings.debrid_api_key,
                        cookies=cookie_jar,
                    )
                elif (
                    is_debrid
                    and self.settings.debrid_provider
                    and self.settings.debrid_provider != "none"
                    and (self.settings.debrid_api_key or "").strip()
                ):
                    from .debrid import unrestrict_link

                    deb_item = unrestrict_link(
                        self.settings.debrid_provider,
                        self.settings.debrid_api_key,
                        orig_url,
                    )
                    if deb_item is not None:
                        refreshed = [deb_item]
                if not refreshed:
                    return None
                cand = next((x for x in refreshed if x.filename == target_path.name), refreshed[0])
                if cand.status == "ready" and cand.resolved_url and cand.resolved_url != url:
                    new_u = cand.resolved_url
                    new_hdrs = dict(cand.extra_headers or {})
                    with self._lock:
                        it = self._items.get(download_id)
                        if it:
                            it.resolved_url = new_u
                            it.extra_headers = new_hdrs
                            self.db.upsert_download(it)
                    return new_u, new_hdrs
            except Exception:
                pass
            return None

        def _execute_multi_chunk_with_stepdown(
            mc_url: str,
            mc_headers: dict[str, str],
            mc_part: Path,
            mc_total: int,
            mc_chunks: int,
            mc_supports_range: bool,
        ) -> None:
            cur_chunks = mc_chunks
            url_refreshed_mc = False
            if_range_restarts = 0
            fallback_single = False
            single_preserve_range = mc_supports_range
            while cur_chunks > 1:
                try:
                    self._run_multi_chunk_http(
                        download_id,
                        mc_url,
                        mc_headers,
                        mc_part,
                        mc_total,
                        cur_chunks,
                        pause_ev,
                        cancel_ev,
                        should_stop,
                        host_key=host_key,
                        cookies=cookie_jar,
                        expect_file=expect_file,
                    )
                    break
                except _DownshiftToSingleStream as ds_exc:
                    ds_status = int(getattr(ds_exc, "status_code", 0) or 0)
                    preserve_range = bool(getattr(ds_exc, "preserve_range", True))
                    if_range_mismatch = bool(getattr(ds_exc, "if_range_mismatch", False))
                    single_preserve_range = preserve_range

                    # Remote file changed since pause (If-Range returned 200 OK): refresh total_bytes/validators and restart cleanly
                    if if_range_mismatch and if_range_restarts < 2:
                        if_range_restarts += 1
                        new_total = int(getattr(ds_exc, "new_total_bytes", 0) or 0)
                        new_etag = str(getattr(ds_exc, "new_etag", "") or "")
                        new_lm = str(getattr(ds_exc, "new_last_modified", "") or "")
                        with self._lock:
                            it = self._items.get(download_id)
                            if it:
                                it.chunks = []
                                it.downloaded_bytes = 0
                                it.etag = new_etag
                                it.last_modified = new_lm
                                if new_total > 0:
                                    it.total_bytes = new_total
                                else:
                                    it.total_bytes = 0
                                self.db.upsert_download(it)
                        try:
                            mc_part.unlink(missing_ok=True)
                        except OSError:
                            pass
                        if new_total >= CHUNK_THRESHOLD_BYTES:
                            mc_total = new_total
                            _ensure_disk_space(save_dir, mc_total)
                            continue
                        fallback_single = True
                        single_preserve_range = new_total > 0
                        break

                    # If 403/410 came from an expired temporary host URL, refresh once without stepping down or poisoning host caps
                    if ds_status in (403, 410) and not url_refreshed_mc:
                        refreshed_pair = _refresh_expired_host_url()
                        if refreshed_pair:
                            mc_url, mc_headers = refreshed_pair
                            url_refreshed_mc = True
                            continue

                    # Preserve any contiguous completed prefix from chunk 0 so stepped-down or single-stream resumes cleanly
                    keep_prefix = 0
                    with self._lock:
                        it = self._items.get(download_id)
                        if it and preserve_range and it.chunks and mc_part.exists():
                            for ch in sorted(it.chunks, key=lambda c: c.get("start", 0)):
                                if ch.get("start", 0) != keep_prefix:
                                    break
                                cur = max(ch.get("start", 0), int(ch.get("current", 0)))
                                keep_prefix = cur
                                if cur <= int(ch.get("end", -1)):
                                    break

                    cap_keys = (host_key, (urlparse(mc_url).hostname or "").lower())
                    next_chunks = max(1, cur_chunks // 2) if preserve_range else 1
                    self._record_runtime_host_cap(cap_keys, next_chunks)

                    remaining_bytes = max(0, mc_total - keep_prefix)
                    if preserve_range and next_chunks > 1 and remaining_bytes >= CHUNK_THRESHOLD_BYTES:
                        # Partition the remaining [keep_prefix, mc_total - 1] evenly across all `next_chunks` workers
                        new_chunks: list[dict[str, int]] = []
                        step = remaining_bytes // next_chunks
                        for idx in range(next_chunks):
                            c_start = 0 if idx == 0 else (keep_prefix + idx * step)
                            c_end = (mc_total - 1) if idx == next_chunks - 1 else (keep_prefix + (idx + 1) * step - 1)
                            c_cur = keep_prefix if idx == 0 else c_start
                            new_chunks.append({"id": idx, "start": c_start, "end": c_end, "current": c_cur})
                        with self._lock:
                            it = self._items.get(download_id)
                            if it:
                                it.chunks = new_chunks
                                it.downloaded_bytes = keep_prefix
                                self.db.upsert_download(it)
                        self._emit_update(force=True)
                        cur_chunks = next_chunks
                        self._sleep_interruptible(0.35, should_stop)
                        if cancel_ev.is_set():
                            raise _DownloadCancelled()
                        if pause_ev.is_set() or self._stop_manager.is_set():
                            raise _DownloadPaused()
                        continue

                    with self._lock:
                        it = self._items.get(download_id)
                        if it:
                            it.chunks = []
                            it.downloaded_bytes = keep_prefix
                            if not preserve_range:
                                it.supports_range = False
                                it.etag = ""
                                it.last_modified = ""
                            self.db.upsert_download(it)
                    if keep_prefix > 0 and mc_part.exists():
                        try:
                            with open(mc_part, "r+b") as fp:
                                fp.truncate(keep_prefix)
                        except OSError:
                            keep_prefix = 0
                    if keep_prefix == 0:
                        try:
                            mc_part.unlink(missing_ok=True)
                        except OSError:
                            pass
                    fallback_single = True
                    break

            if fallback_single:
                self._run_single_stream_http(
                    download_id,
                    mc_url,
                    mc_headers,
                    mc_part,
                    single_preserve_range,
                    pause_ev,
                    cancel_ev,
                    should_stop,
                    host_key=host_key,
                    cookies=cookie_jar,
                    expect_file=expect_file,
                    refresh_url_cb=_refresh_expired_host_url,
                )

        if use_multi_chunk:
            _execute_multi_chunk_with_stepdown(url, extra_headers, part_path, total_bytes, eff_chunks, supports_range)
        elif use_stream_first:
            handoff = self._run_stream_first_dynamic_http(
                download_id,
                orig_url,
                url,
                extra_headers,
                save_dir,
                part_path,
                eff_chunks,
                pause_ev,
                cancel_ev,
                should_stop,
                host_key=host_key,
                cookies=cookie_jar,
                expect_file=expect_file,
                refresh_url_cb=_refresh_expired_host_url,
            )
            if handoff is not None:
                mode = handoff[0]
                if mode == "multi_chunk":
                    _, h_url, h_headers, h_part, h_total, h_chunks = handoff
                    _execute_multi_chunk_with_stepdown(h_url, h_headers, h_part, h_total, h_chunks, True)
                elif mode == "single_stream":
                    _, h_url, h_headers, h_part, h_supports_range = handoff
                    self._run_single_stream_http(
                        download_id,
                        h_url,
                        h_headers,
                        h_part,
                        h_supports_range,
                        pause_ev,
                        cancel_ev,
                        should_stop,
                        host_key=host_key,
                        cookies=cookie_jar,
                        expect_file=expect_file,
                        refresh_url_cb=_refresh_expired_host_url,
                    )
        else:
            self._run_single_stream_http(
                download_id,
                url,
                extra_headers,
                part_path,
                supports_range,
                pause_ev,
                cancel_ev,
                should_stop,
                host_key=host_key,
                cookies=cookie_jar,
                expect_file=expect_file,
                refresh_url_cb=_refresh_expired_host_url,
            )

        if cancel_ev.is_set():
            raise _DownloadCancelled()
        if pause_ev.is_set() or self._stop_manager.is_set():
            raise _DownloadPaused()

        with self._lock:
            latest = self._items.get(download_id)
            if latest:
                target_path = Path(latest.save_dir) / latest.filename
        renamed_part = Path(f"{target_path}.aetherpart")
        src_part = renamed_part if renamed_part.exists() else part_path
        src_part.replace(target_path)
        return target_path

    def _apply_http_headers(
        self,
        download_id: str,
        resp: httpx.Response,
        save_dir: Path,
        resuming: bool,
    ) -> None:
        if not (200 <= resp.status_code < 300):
            return
        clen = 0
        content_range = resp.headers.get("content-range") or ""
        if "/" in content_range:
            part = content_range.rsplit("/", 1)[-1].strip()
            if part.isdigit():
                clen = int(part)
        if clen == 0 and resp.status_code != 206 and not content_range:
            raw_len = resp.headers.get("content-length") or ""
            if raw_len.isdigit():
                clen = int(raw_len)
        accept_ranges = (resp.headers.get("accept-ranges") or "").lower()
        supports_range = "bytes" in accept_ranges or (resp.status_code == 206 and bool(content_range))
        cd_name = parse_content_disposition(resp.headers.get("content-disposition"))
        etag = (resp.headers.get("etag") or "").strip()
        last_mod = (resp.headers.get("last-modified") or "").strip()
        with self._lock:
            item = self._items.get(download_id)
            if not item:
                return
            item.resolved_url = str(resp.url)
            if clen > 0:
                item.total_bytes = clen
            if supports_range:
                item.supports_range = True
            if etag and not etag.startswith("W/"):
                item.etag = etag
            if last_mod:
                item.last_modified = last_mod
            if cd_name and not resuming:
                reserved = self._reserved_filenames(save_dir, download_id)
                unique = _unique_target_path(save_dir, cd_name, reserved=reserved)
                item.filename = unique.name
                self._active_part_paths[download_id] = Path(f"{unique}.aetherpart")
            self.db.upsert_download(item)

    def _record_runtime_host_cap(
        self,
        keys: tuple[str, ...],
        max_chunks: int,
        ttl: float = HOST_CAP_TTL_SECONDS,
    ) -> None:
        cap = max(1, int(max_chunks))
        now = time.monotonic()
        exp = now + max(1.0, float(ttl))
        with self._lock:
            for raw in keys:
                k = (raw or "").strip().lower()
                if not k:
                    continue
                prev = self._host_chunk_caps.get(k)
                eff_cap = min(prev[0], cap) if (prev is not None and prev[1] > now) else cap
                self._host_chunk_caps[k] = (eff_cap, exp)
                if eff_cap <= 1:
                    self._single_conn_hosts.add(k)
                else:
                    self._single_conn_hosts.discard(k)

    def _get_runtime_host_cap(self, keys: tuple[str, ...]) -> int | None:
        now = time.monotonic()
        best: int | None = None
        with self._lock:
            for raw in keys:
                k = (raw or "").strip().lower()
                if not k:
                    continue
                entry = self._host_chunk_caps.get(k)
                if entry is not None:
                    cap, exp = entry
                    if exp <= now:
                        self._host_chunk_caps.pop(k, None)
                        self._single_conn_hosts.discard(k)
                    else:
                        best = cap if best is None else min(best, cap)
                elif k in self._single_conn_hosts:
                    best = 1
        return best

    def _effective_chunks_for_item(
        self,
        orig_url: str,
        resolved_url: str,
        host_key: str,
        desired_chunks: int,
        *,
        quality_label: str = "",
        supports_range: bool = False,
    ) -> int:
        if desired_chunks <= 1:
            return 1
        if quality_label == "Debrid Direct":
            return desired_chunks
        low_res = (resolved_url or "").lower()
        if any(hint in low_res for hint in DEBRID_CDN_HINTS):
            return desired_chunks

        hk = (host_key or "").lower()
        doms = tuple(
            d
            for d in (
                (urlparse(orig_url or "").hostname or "").lower(),
                (urlparse(resolved_url or "").hostname or "").lower(),
            )
            if d
        )
        runtime_cap = self._get_runtime_host_cap((hk, *doms))
        cap = desired_chunks if runtime_cap is None else min(desired_chunks, runtime_cap)
        return max(1, cap)

    def _sleep_interruptible(self, seconds: float, should_stop: Callable[[], bool]) -> None:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if should_stop():
                return
            time.sleep(0.08)

    @staticmethod
    def _chunks_valid_for_file(chunks: list[dict[str, int]], total_bytes: int, file_size: int) -> bool:
        if not chunks or total_bytes <= 0 or file_size != total_bytes:
            return False
        ordered = sorted(chunks, key=lambda c: int(c.get("start", -1)))
        expected = 0
        for ch in ordered:
            start = int(ch.get("start", -1))
            end = int(ch.get("end", -1))
            cur = int(ch.get("current", -1))
            if start != expected or end < start or not (start <= cur <= end + 1):
                return False
            expected = end + 1
        return expected == total_bytes

    def _run_multi_chunk_http(
        self,
        download_id: str,
        url: str,
        extra_headers: dict[str, str],
        part_path: Path,
        total_bytes: int,
        num_chunks: int,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
        should_stop: Callable[[], bool],
        *,
        host_key: str = "",
        cookies: Any = None,
        expect_file: bool = False,
    ) -> None:
        if cancel_ev.is_set():
            raise _DownloadCancelled()
        if pause_ev.is_set() or self._stop_manager.is_set():
            raise _DownloadPaused()

        with self._lock:
            item = self._items[download_id]
            saved_chunks = [dict(c) for c in item.chunks] if item.chunks else []
            if_range_val = item.etag or item.last_modified

        part_size = part_path.stat().st_size if part_path.exists() else -1
        reuse_chunks = self._chunks_valid_for_file(saved_chunks, total_bytes, part_size)
        if reuse_chunks:
            chunks = saved_chunks
        else:
            chunks = []
            step = total_bytes // num_chunks
            for idx in range(num_chunks):
                start = idx * step
                end = (total_bytes - 1) if idx == num_chunks - 1 else (start + step - 1)
                chunks.append({"id": idx, "start": start, "end": end, "current": start})
            with self._lock:
                it_init = self._items.get(download_id)
                if it_init:
                    it_init.chunks = chunks
                    self.db.upsert_download(it_init)
            self._emit_update(force=True)

        initial_done = sum(c["current"] - c["start"] for c in chunks)
        part_path.parent.mkdir(parents=True, exist_ok=True)
        if cancel_ev.is_set():
            raise _DownloadCancelled()
        fd = os.open(str(part_path), os.O_CREAT | os.O_RDWR, 0o644)
        try:
            current_size = os.fstat(fd).st_size
            if current_size != total_bytes:
                os.ftruncate(fd, total_bytes)

            chunk_lock = threading.Lock()
            meter = SpeedMeter()
            last_persist = [time.monotonic()]
            last_quota_flush = [time.monotonic()]
            worker_errors: list[Exception] = []
            mc_head_buf = bytearray()
            mc_head_done = [False]
            mc_tail_done = [False]
            downshift_ev = threading.Event()
            downshift_meta: dict[str, Any] = {"status_code": 0, "preserve_range": True}
            abort_ev = threading.Event()
            monitor_stop = threading.Event()
            fallback_host = host_key or (urlparse(url).hostname or "").lower() or "http"

            pending_queue: deque[int] = deque()
            alive_workers: set[int] = {i for i in range(len(chunks)) if chunks[i]["current"] <= chunks[i]["end"]}
            healthy_workers: set[int] = set()
            ever_healthy: set[int] = set()
            peak_healthy = [0]
            rejected_workers: set[int] = set()
            hit_concurrency_cap = [False]
            first_206_ev = threading.Event()
            all_rejected_ev = threading.Event()
            active_initial = len(alive_workers)

            def chunk_stop() -> bool:
                return should_stop() or downshift_ev.is_set() or abort_ev.is_set()

            def download_chunk(worker_id: int) -> None:
                chunk_idx: int | None = worker_id
                try:
                    with httpx.Client(
                        follow_redirects=True,
                        timeout=httpx.Timeout(30.0, connect=10.0),
                        cookies=cookies,
                    ) as client:
                        while chunk_idx is not None and not chunk_stop():
                            c = chunks[chunk_idx]
                            end = c["end"]
                            attempt = 0
                            steal_retry = 0
                            yielded_chunk = False
                            while True:
                                pos = c["current"]
                                if pos > end or chunk_stop():
                                    break
                                headers = self._http_headers(url, extra_headers)
                                headers["Range"] = f"bytes={pos}-{end}"
                                if if_range_val and reuse_chunks:
                                    headers["If-Range"] = if_range_val
                                marked_healthy = False
                                try:
                                    with client.stream("GET", url, headers=headers) as resp:
                                        if resp.status_code == 509 or (
                                            resp.status_code == 429 and (resp.headers.get("retry-after") or resp.headers.get("x-mega-time-left"))
                                        ):
                                            hdrs = dict(resp.headers)
                                            wait_s, exact_hdr = parse_retry_after_header(hdrs)
                                            raise _QuotaCooldownError(
                                                wait_s,
                                                fallback_host,
                                                f"Host quota / rate limit reached (HTTP {resp.status_code})",
                                                exact=exact_hdr,
                                            )
                                        if resp.status_code in (503, 429, 403, 502) and num_chunks > 1:
                                            # If this worker already had an accepted slot and hit a brief close-to-open
                                            # limit_conn race on a stolen chunk, wait briefly and retry once before yielding.
                                            with chunk_lock:
                                                was_self_healthy = worker_id in ever_healthy
                                            if was_self_healthy and steal_retry < 2 and not chunk_stop():
                                                steal_retry += 1
                                                self._sleep_interruptible(0.12 * steal_retry, chunk_stop)
                                                continue
                                            with chunk_lock:
                                                already_ok = bool(ever_healthy)
                                                other_alive = len(alive_workers - {worker_id}) > 0
                                                if not already_ok:
                                                    rejected_workers.add(worker_id)
                                                    if len(rejected_workers) >= max(1, active_initial):
                                                        all_rejected_ev.set()
                                            if not already_ok and other_alive:
                                                # Wait briefly in case peer workers receive 206 right after limit_conn rejects this slot
                                                deadline_w = time.monotonic() + 0.35
                                                while time.monotonic() < deadline_w and not (
                                                    first_206_ev.is_set() or all_rejected_ev.is_set() or chunk_stop()
                                                ):
                                                    time.sleep(0.01)
                                            with chunk_lock:
                                                # Atomically check & discard so we NEVER strand chunks with 0 alive workers
                                                can_yield = bool(ever_healthy) and len(alive_workers - {worker_id}) > 0
                                                if can_yield:
                                                    pending_queue.append(chunk_idx)
                                                    hit_concurrency_cap[0] = True
                                                    alive_workers.discard(worker_id)
                                            if can_yield:
                                                yielded_chunk = True
                                                return
                                            downshift_meta["status_code"] = resp.status_code
                                            downshift_meta["preserve_range"] = True
                                            downshift_ev.set()
                                            return
                                        if resp.status_code == 200 and num_chunks > 1 and (pos > 0 or (if_range_val and reuse_chunks)):
                                            downshift_meta["status_code"] = 200
                                            is_if_range_200 = bool(if_range_val and reuse_chunks and "bytes" in (resp.headers.get("accept-ranges") or "").lower())
                                            downshift_meta["if_range_mismatch"] = is_if_range_200
                                            downshift_meta["preserve_range"] = is_if_range_200
                                            if is_if_range_200:
                                                cl_new = (resp.headers.get("content-length") or "").strip()
                                                if cl_new.isdigit() and int(cl_new) > 0:
                                                    downshift_meta["new_total_bytes"] = int(cl_new)
                                                new_et = (resp.headers.get("etag") or "").strip()
                                                new_lm = (resp.headers.get("last-modified") or "").strip()
                                                if new_et and not new_et.startswith("W/"):
                                                    downshift_meta["new_etag"] = new_et
                                                if new_lm:
                                                    downshift_meta["new_last_modified"] = new_lm
                                            downshift_ev.set()
                                            return
                                        if resp.status_code not in (200, 206):
                                            raise RuntimeError(f"HTTP {resp.status_code} on chunk {chunk_idx}")
                                        if resp.status_code == 206:
                                            cr = resp.headers.get("content-range") or ""
                                            m_cr = re.match(r"bytes\s+(\d+)-", cr, re.IGNORECASE)
                                            if m_cr and int(m_cr.group(1)) != pos:
                                                downshift_meta["status_code"] = 206
                                                downshift_meta["preserve_range"] = False
                                                downshift_ev.set()
                                                return
                                        if expect_file:
                                            ctype = (resp.headers.get("content-type") or "").lower()
                                            cdisp = (resp.headers.get("content-disposition") or "").lower()
                                            if "text/html" in ctype and "attachment" not in cdisp:
                                                raise _HtmlResponseError(
                                                    "Host returned a webpage instead of the file (login, quota, or verification gate) — click 'Verify in App' to download."
                                                )
                                        if resp.status_code == 206:
                                            with chunk_lock:
                                                healthy_workers.add(worker_id)
                                                ever_healthy.add(worker_id)
                                                peak_healthy[0] = max(peak_healthy[0], len(healthy_workers))
                                                first_206_ev.set()
                                            marked_healthy = True
                                        skip_bytes = pos if resp.status_code == 200 else 0
                                        for data in resp.iter_bytes(chunk_size=65536):
                                            if chunk_stop():
                                                return
                                            if skip_bytes > 0:
                                                if len(data) <= skip_bytes:
                                                    skip_bytes -= len(data)
                                                    continue
                                                data = data[skip_bytes:]
                                                skip_bytes = 0

                                            remaining = (end - pos) + 1
                                            if len(data) > remaining:
                                                data = data[:remaining]
                                            if not data:
                                                break

                                            self._limiter.consume(len(data), chunk_stop)
                                            if chunk_stop():
                                                return

                                            os.pwrite(fd, data, pos)
                                            prev_pos = pos
                                            pos += len(data)

                                            if chunk_idx == 0 and not mc_head_done[0] and prev_pos < 8192:
                                                if prev_pos == len(mc_head_buf):
                                                    mc_head_buf.extend(data[: max(0, 8192 - len(mc_head_buf))])
                                                    if len(mc_head_buf) >= 64:
                                                        res_enc = self._check_incoming_archive_bytes(
                                                            download_id, bytes(mc_head_buf), total_bytes=total_bytes
                                                        )
                                                        if res_enc is not None or len(mc_head_buf) >= 8192:
                                                            mc_head_done[0] = True
                                                else:
                                                    mc_head_done[0] = True

                                            with chunk_lock:
                                                c["current"] = pos
                                                meter.add(len(data))

                                            if pos > end:
                                                break
                                    if pos <= end and not chunk_stop():
                                        raise RuntimeError(
                                            f"Incomplete chunk {chunk_idx} ({pos - c['start']} / {end - c['start'] + 1} bytes)"
                                        )
                                    if chunk_idx == len(chunks) - 1 and pos > end and not mc_tail_done[0]:
                                        with chunk_lock:
                                            head_ready = chunks[0]["current"] >= min(8192, total_bytes)
                                        if head_ready:
                                            mc_tail_done[0] = True
                                            try:
                                                head_sample = os.pread(fd, min(8192, total_bytes), 0)
                                                tail_len = min(65536, total_bytes)
                                                tail_sample = os.pread(fd, tail_len, max(0, total_bytes - tail_len))
                                                self._check_incoming_archive_bytes(
                                                    download_id, head_sample, tail_bytes=tail_sample, total_bytes=total_bytes
                                                )
                                            except OSError:
                                                pass
                                    break
                                except (_QuotaCooldownError, _HtmlResponseError):
                                    raise
                                except Exception as exc:
                                    attempt += 1
                                    if chunk_stop() or attempt > MAX_CHUNK_RETRIES:
                                        raise exc
                                    self._sleep_interruptible(float(attempt), chunk_stop)
                                finally:
                                    if marked_healthy:
                                        with chunk_lock:
                                            healthy_workers.discard(worker_id)

                            if yielded_chunk or chunk_stop():
                                return
                            with chunk_lock:
                                chunk_idx = pending_queue.popleft() if pending_queue else None
                                if chunk_idx is None:
                                    # Atomically remove before releasing lock so a peer can never strand a chunk on us
                                    alive_workers.discard(worker_id)
                finally:
                    with chunk_lock:
                        alive_workers.discard(worker_id)

            last_recorded = [initial_done]

            def monitor_progress() -> None:
                while not (monitor_stop.is_set() or should_stop() or downshift_ev.is_set()):
                    now = time.monotonic()
                    with chunk_lock:
                        bps = meter.sample(now)
                        total_done = sum(c["current"] - c["start"] for c in chunks)
                        snapshot_chunks = [dict(c) for c in chunks]
                    delta_q = total_done - last_recorded[0]
                    if host_key and delta_q > 0 and (delta_q >= QUOTA_FLUSH_BYTES or (now - last_quota_flush[0]) >= 5.0):
                        self.quotas.record_transfer(host_key, delta_q)
                        last_recorded[0] = total_done
                        last_quota_flush[0] = now
                    remaining = max(0, total_bytes - total_done)
                    eta = int(remaining / bps) if bps > 1 else 0
                    with self._lock:
                        self._last_progress_ts[download_id] = now
                        it = self._items.get(download_id)
                        if it:
                            it.downloaded_bytes = total_done
                            it.speed_bps = bps
                            it.eta_seconds = eta
                            it.chunks = snapshot_chunks
                            if now - last_persist[0] >= 1.5:
                                last_persist[0] = now
                                self.db.upsert_download(it)
                    self._emit_update()
                    if total_done >= total_bytes:
                        break
                    time.sleep(0.2)

            monitor = threading.Thread(target=monitor_progress, daemon=True)
            monitor.start()

            try:
                active_ids = [i for i in range(len(chunks)) if chunks[i]["current"] <= chunks[i]["end"]]
                if active_ids:
                    with ThreadPoolExecutor(max_workers=len(active_ids)) as pool:
                        futures = [pool.submit(download_chunk, i) for i in active_ids]
                        for f in futures:
                            try:
                                f.result()
                            except Exception as exc:
                                worker_errors.append(exc)
                                abort_ev.set()
            finally:
                monitor_stop.set()
                monitor.join(timeout=1.5)

            final_done = sum(c["current"] - c["start"] for c in chunks)
            if host_key and final_done > last_recorded[0]:
                self.quotas.record_transfer(host_key, final_done - last_recorded[0])
            with self._lock:
                it = self._items.get(download_id)
                if it:
                    it.chunks = [dict(c) for c in chunks]
                    it.downloaded_bytes = final_done
                    self.db.upsert_download(it)

            # Prioritize quota cooldown errors over downshift so rate-limited hosts pause with timer instead of wiping progress
            for werr in worker_errors:
                if isinstance(werr, _QuotaCooldownError) and not cancel_ev.is_set():
                    raise werr
            if downshift_ev.is_set() and not cancel_ev.is_set() and not pause_ev.is_set() and not self._stop_manager.is_set():
                ds = _DownshiftToSingleStream()
                ds.status_code = int(downshift_meta.get("status_code") or 0)  # type: ignore[attr-defined]
                ds.preserve_range = bool(downshift_meta.get("preserve_range", True))  # type: ignore[attr-defined]
                ds.if_range_mismatch = bool(downshift_meta.get("if_range_mismatch", False))  # type: ignore[attr-defined]
                ds.new_total_bytes = int(downshift_meta.get("new_total_bytes") or 0)  # type: ignore[attr-defined]
                ds.new_etag = str(downshift_meta.get("new_etag") or "")  # type: ignore[attr-defined]
                ds.new_last_modified = str(downshift_meta.get("new_last_modified") or "")  # type: ignore[attr-defined]
                raise ds

            if worker_errors and not cancel_ev.is_set():
                raise worker_errors[0]
            if not should_stop() and final_done < total_bytes:
                raise RuntimeError(
                    f"Incomplete multi-chunk transfer ({final_done} / {total_bytes} bytes received)"
                )
            if hit_concurrency_cap[0] and peak_healthy[0] >= 1:
                self._record_runtime_host_cap(
                    (host_key, (urlparse(url).hostname or "").lower()),
                    peak_healthy[0],
                )
        finally:
            os.close(fd)

    def _run_stream_first_dynamic_http(
        self,
        download_id: str,
        orig_url: str,
        url: str,
        extra_headers: dict[str, str],
        save_dir: Path,
        part_path: Path,
        max_chunks: int,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
        should_stop: Callable[[], bool],
        *,
        host_key: str = "",
        cookies: Any = None,
        expect_file: bool = False,
        refresh_url_cb: Callable[[], tuple[str, dict[str, str]] | None] | None = None,
    ) -> tuple[Any, ...] | None:
        """Stream-First dynamic multi-chunk engine:
        1. Opens Connection 0 with ONE virgin GET from byte 0 (zero HEAD / pre-flight probes,
           so single-use tokens can never be burned).
        2. While Connection 0 streams, probes Connection 1 on the tail range.
        3. If Connection 1 proves HTTP 206, dynamically partitions the remaining bytes across up to
           `max_chunks` workers with per-worker work-stealing if the host caps concurrency lower.
        4. If Connection 1 is rejected (503/429/403/200/HTML), Connection 1 exits silently while
           Connection 0 completes the entire file uninterrupted and caches a 15-min cap of 1.
        """
        part_path.parent.mkdir(parents=True, exist_ok=True)
        attempt = 0
        url_refreshed = False
        cd_applied = [False]
        fallback_host = host_key or (urlparse(url).hostname or "").lower() or "http"

        while True:
            if cancel_ev.is_set():
                raise _DownloadCancelled()
            if pause_ev.is_set() or self._stop_manager.is_set():
                raise _DownloadPaused()

            req_headers = self._http_headers(url, extra_headers)
            try:
                with httpx.Client(
                    follow_redirects=True,
                    timeout=httpx.Timeout(30.0, connect=10.0),
                    cookies=cookies,
                ) as client0:
                    with client0.stream("GET", url, headers=req_headers) as resp0:
                        if resp0.status_code in (429, 509):
                            hdrs = dict(resp0.headers)
                            wait_s, exact_hdr = parse_retry_after_header(hdrs)
                            raise _QuotaCooldownError(
                                wait_s,
                                fallback_host,
                                f"Host quota / rate limit reached (HTTP {resp0.status_code})",
                                exact=exact_hdr,
                            )
                        if resp0.status_code in (403, 410) and not url_refreshed and refresh_url_cb is not None:
                            refreshed_pair = refresh_url_cb()
                            if refreshed_pair:
                                url, extra_headers = refreshed_pair
                                url_refreshed = True
                                continue
                        has_req_cookies = bool(cookies) or any(
                            k.lower() == "cookie" and v for k, v in extra_headers.items()
                        )
                        if resp0.status_code == 403 and has_req_cookies:
                            quota_buf = [0]
                            cffi_ok, part_path = self._try_curl_cffi_stream(
                                download_id,
                                url,
                                req_headers,
                                part_path,
                                0,
                                should_stop,
                                host_key,
                                expect_file,
                                quota_buf,
                                cd_applied,
                                cookies=cookies,
                            )
                            if quota_buf[0] > 0 and host_key:
                                self.quotas.record_transfer(host_key, quota_buf[0])
                            if cffi_ok:
                                return None
                        if resp0.status_code in (400, 401, 403, 404, 410, 451):
                            raise _PermanentHttpError(f"HTTP {resp0.status_code} while downloading")
                        if resp0.status_code >= 400:
                            raise RuntimeError(f"HTTP {resp0.status_code} while downloading")

                        raw_cdisp = resp0.headers.get("content-disposition") or ""
                        if expect_file:
                            ctype = (resp0.headers.get("content-type") or "").lower()
                            if "text/html" in ctype and "attachment" not in raw_cdisp.lower():
                                raise _HtmlResponseError(
                                    "Host returned a webpage instead of the file (login, quota, or verification gate) — click 'Verify in App' to download."
                                )

                        stream_url = str(resp0.url) or url
                        raw_clen = (resp0.headers.get("content-length") or "").strip()
                        total_bytes = int(raw_clen) if raw_clen.isdigit() else 0
                        if total_bytes == 0 and resp0.status_code == 206:
                            cr0 = resp0.headers.get("content-range") or ""
                            if "/" in cr0:
                                tot_part = cr0.rsplit("/", 1)[-1].strip()
                                if tot_part.isdigit():
                                    total_bytes = int(tot_part)

                        ar_low = (resp0.headers.get("accept-ranges") or "").lower()
                        resp_etag = (resp0.headers.get("etag") or "").strip()
                        resp_lm = (resp0.headers.get("last-modified") or "").strip()
                        cd_name = parse_content_disposition(raw_cdisp)

                        with self._lock:
                            it_meta = self._items.get(download_id)
                            if it_meta:
                                it_meta.resolved_url = stream_url
                                if total_bytes > 0:
                                    it_meta.total_bytes = total_bytes
                                if "bytes" in ar_low or resp0.status_code == 206:
                                    it_meta.supports_range = True
                                if resp_etag and not resp_etag.startswith("W/"):
                                    it_meta.etag = resp_etag
                                if resp_lm:
                                    it_meta.last_modified = resp_lm
                                if cd_name and not cd_applied[0]:
                                    reserved = self._reserved_filenames(save_dir, download_id)
                                    unique = _unique_target_path(save_dir, cd_name, reserved=reserved)
                                    it_meta.filename = unique.name
                                    part_path = Path(f"{unique}.aetherpart")
                                    self._active_part_paths[download_id] = part_path
                                    cd_applied[0] = True
                                self.db.upsert_download(it_meta)

                        if total_bytes > 0:
                            _ensure_disk_space(save_dir, total_bytes)

                        prem_mc = bool(getattr(self.settings, "premium_multi_chunk", False))
                        is_strict_host = not prem_mc and (
                            (host_key or "").lower() in SINGLE_CONNECTION_HOSTS
                            or any(
                                _host_matches_token((urlparse(u).hostname or "").lower(), tok)
                                for u in (orig_url, stream_url)
                                for tok in SINGLE_CONNECTION_HOSTS
                            )
                        )
                        ar_allows_probe = ("bytes" in ar_low) if is_strict_host else ("none" not in ar_low)
                        can_probe = (
                            max_chunks > 1
                            and total_bytes >= CHUNK_THRESHOLD_BYTES
                            and resp0.status_code == 200
                            and ar_allows_probe
                        )

                        fd = os.open(str(part_path), os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o644)
                        state_lock = threading.Lock()
                        meter = SpeedMeter()
                        chunks: list[dict[str, int]] = [
                            {"id": 0, "start": 0, "end": (total_bytes - 1) if total_bytes > 0 else (1 << 62), "current": 0}
                        ]
                        multi_active = [False]
                        probe_rejected = [False]
                        conn0_done = threading.Event()
                        probe_settled_ev = threading.Event()
                        abort_ev = threading.Event()
                        monitor_stop = threading.Event()
                        worker_errors: list[Exception] = []
                        spawned_threads: list[threading.Thread] = []
                        pending_queue: deque[int] = deque()
                        alive_stealers: set[int] = {0}
                        healthy_workers: set[int] = {0}
                        peak_healthy = [1]
                        hit_concurrency_cap = [False]
                        head_buf = bytearray()
                        head_checked = [False]
                        tail_checked = [False]
                        last_recorded = [0]
                        last_persist = [time.monotonic()]
                        last_quota_flush = [time.monotonic()]
                        stream_dom = (urlparse(stream_url).hostname or "").lower()
                        orig_dom = (urlparse(orig_url).hostname or "").lower()
                        cap_keys = (host_key, stream_dom) if stream_dom else (host_key, orig_dom)

                        def worker_stop() -> bool:
                            return should_stop() or abort_ev.is_set()

                        def _check_tail_archive() -> None:
                            if tail_checked[0] or total_bytes <= 0:
                                return
                            with state_lock:
                                if tail_checked[0] or chunks[0]["current"] < min(8192, total_bytes):
                                    return
                                tail_checked[0] = True
                            try:
                                head_sample = os.pread(fd, min(8192, total_bytes), 0)
                                tail_len = min(65536, total_bytes)
                                tail_sample = os.pread(fd, tail_len, max(0, total_bytes - tail_len))
                                self._check_incoming_archive_bytes(
                                    download_id, head_sample, tail_bytes=tail_sample, total_bytes=total_bytes
                                )
                            except OSError:
                                pass

                        def _steal_range_worker(worker_id: int, initial_chunk_idx: int | None) -> None:
                            c_idx = initial_chunk_idx
                            was_self_ok = worker_id == 0
                            try:
                                with httpx.Client(
                                    follow_redirects=True,
                                    timeout=httpx.Timeout(30.0, connect=10.0),
                                    cookies=cookies,
                                ) as cli_w:
                                    while c_idx is not None and not worker_stop():
                                        with state_lock:
                                            c = chunks[c_idx]
                                            end = c["end"]
                                        attempt_w = 0
                                        steal_retry_w = 0
                                        yielded = False
                                        while True:
                                            with state_lock:
                                                pos = c["current"]
                                            if pos > end or worker_stop():
                                                break
                                            hdrs_w = self._http_headers(stream_url, extra_headers)
                                            hdrs_w["Range"] = f"bytes={pos}-{end}"
                                            marked = False
                                            try:
                                                with cli_w.stream("GET", stream_url, headers=hdrs_w) as r_w:
                                                    if r_w.status_code == 509 or (
                                                        r_w.status_code == 429
                                                        and (r_w.headers.get("retry-after") or r_w.headers.get("x-mega-time-left"))
                                                    ):
                                                        wait_s, exact_hdr = parse_retry_after_header(dict(r_w.headers))
                                                        raise _QuotaCooldownError(
                                                            wait_s,
                                                            fallback_host,
                                                            f"Host quota / rate limit reached (HTTP {r_w.status_code})",
                                                            exact=exact_hdr,
                                                        )
                                                    if r_w.status_code in (503, 429, 403, 502):
                                                        if was_self_ok and steal_retry_w < 2 and not worker_stop():
                                                            steal_retry_w += 1
                                                            self._sleep_interruptible(0.12 * steal_retry_w, worker_stop)
                                                            continue
                                                        with state_lock:
                                                            can_yield_w = len(alive_stealers - {worker_id}) > 0
                                                            if can_yield_w:
                                                                pending_queue.append(c_idx)
                                                                hit_concurrency_cap[0] = True
                                                                alive_stealers.discard(worker_id)
                                                        if can_yield_w:
                                                            yielded = True
                                                            return
                                                        raise RuntimeError(f"HTTP {r_w.status_code} on dynamic chunk {c_idx}")
                                                    if r_w.status_code != 206:
                                                        raise RuntimeError(f"HTTP {r_w.status_code} on dynamic chunk {c_idx}")
                                                    cr_w = r_w.headers.get("content-range") or ""
                                                    m_cr = re.match(r"bytes\s+(\d+)-", cr_w, re.IGNORECASE)
                                                    if m_cr and int(m_cr.group(1)) != pos:
                                                        raise RuntimeError(f"Content-Range mismatch on chunk {c_idx}")
                                                    if expect_file:
                                                        ct_w = (r_w.headers.get("content-type") or "").lower()
                                                        cd_w = (r_w.headers.get("content-disposition") or "").lower()
                                                        if "text/html" in ct_w and "attachment" not in cd_w:
                                                            raise _HtmlResponseError(
                                                                "Host returned a webpage instead of the file — click 'Verify in App' to download."
                                                            )
                                                    was_self_ok = True
                                                    with state_lock:
                                                        healthy_workers.add(worker_id)
                                                        peak_healthy[0] = max(peak_healthy[0], len(healthy_workers))
                                                    marked = True
                                                    for data_w in r_w.iter_bytes(chunk_size=65536):
                                                        if worker_stop():
                                                            return
                                                        rem_w = (end - pos) + 1
                                                        if len(data_w) > rem_w:
                                                            data_w = data_w[:rem_w]
                                                        if not data_w:
                                                            break
                                                        self._limiter.consume(len(data_w), worker_stop)
                                                        if worker_stop():
                                                            return
                                                        os.pwrite(fd, data_w, pos)
                                                        pos += len(data_w)
                                                        with state_lock:
                                                            c["current"] = pos
                                                            meter.add(len(data_w))
                                                        if pos > end:
                                                            break
                                                if pos <= end and not worker_stop():
                                                    raise RuntimeError(
                                                        f"Incomplete dynamic chunk {c_idx} ({pos - c['start']} / {end - c['start'] + 1} bytes)"
                                                    )
                                                if end == total_bytes - 1 and pos > end:
                                                    _check_tail_archive()
                                                break
                                            except (_QuotaCooldownError, _HtmlResponseError) as fatal_w:
                                                with state_lock:
                                                    worker_errors.append(fatal_w)
                                                abort_ev.set()
                                                return
                                            except Exception as exc_w:
                                                attempt_w += 1
                                                if worker_stop() or attempt_w > MAX_CHUNK_RETRIES:
                                                    with state_lock:
                                                        worker_errors.append(exc_w)
                                                    abort_ev.set()
                                                    return
                                                self._sleep_interruptible(float(attempt_w), worker_stop)
                                            finally:
                                                if marked:
                                                    with state_lock:
                                                        healthy_workers.discard(worker_id)

                                        if yielded or worker_stop():
                                            return
                                        with state_lock:
                                            c_idx = pending_queue.popleft() if pending_queue else None
                                            if c_idx is None:
                                                alive_stealers.discard(worker_id)
                            finally:
                                with state_lock:
                                    alive_stealers.discard(worker_id)

                        def _probe_and_scale() -> None:
                            probe_len = max(65536, total_bytes // max_chunks)
                            last_start = (
                                total_bytes // 2
                                if max_chunks == 2
                                else max(total_bytes // 2, total_bytes - probe_len)
                            )
                            hdrs_p = self._http_headers(stream_url, extra_headers)
                            hdrs_p["Range"] = f"bytes={last_start}-{total_bytes - 1}"
                            try:
                                with httpx.Client(
                                    follow_redirects=True,
                                    timeout=httpx.Timeout(30.0, connect=10.0),
                                    cookies=cookies,
                                ) as cli_p:
                                    with cli_p.stream("GET", stream_url, headers=hdrs_p) as r_p:
                                        valid_206 = False
                                        if r_p.status_code == 206:
                                            cr_p = r_p.headers.get("content-range") or ""
                                            m_p = re.match(r"bytes\s+(\d+)-(\d+)/(\d+|\*)", cr_p, re.IGNORECASE)
                                            ct_p = (r_p.headers.get("content-type") or "").lower()
                                            cd_p = (r_p.headers.get("content-disposition") or "").lower()
                                            is_html_p = expect_file and "text/html" in ct_p and "attachment" not in cd_p
                                            if m_p and not is_html_p:
                                                cr_start = int(m_p.group(1))
                                                cr_tot = m_p.group(3)
                                                tot_ok = (cr_tot == "*") or (int(cr_tot) == total_bytes)
                                                if cr_start == last_start and tot_ok:
                                                    valid_206 = True

                                        if not valid_206:
                                            probe_rejected[0] = True
                                            self._record_runtime_host_cap(cap_keys, 1)
                                            probe_settled_ev.set()
                                            return

                                        # 206 proven! Atomically partition [pos0, last_start - 1] + last_chunk
                                        middle_ids: list[int] = []
                                        with state_lock:
                                            pos0_now = chunks[0]["current"]
                                            if conn0_done.is_set() or worker_stop() or pos0_now >= last_start - 65536:
                                                probe_settled_ev.set()
                                                return
                                            rem_front = last_start - pos0_now
                                            n_front = max(1, min(max_chunks - 1, rem_front // 131072))
                                            step_f = rem_front // n_front
                                            split_0_end = (last_start - 1) if n_front == 1 else (pos0_now + step_f - 1)
                                            chunks[0]["end"] = split_0_end
                                            cursor = split_0_end + 1
                                            for m_idx in range(1, n_front):
                                                m_end = (last_start - 1) if m_idx == n_front - 1 else (cursor + step_f - 1)
                                                chunks.append({"id": m_idx, "start": cursor, "end": m_end, "current": cursor})
                                                middle_ids.append(m_idx)
                                                cursor = m_end + 1
                                            tail_id = len(chunks)
                                            chunks.append(
                                                {"id": tail_id, "start": last_start, "end": total_bytes - 1, "current": last_start}
                                            )
                                            os.ftruncate(fd, total_bytes)
                                            multi_active[0] = True
                                            alive_stealers.add(tail_id)
                                            for m_id in middle_ids:
                                                alive_stealers.add(m_id)
                                            healthy_workers.add(tail_id)
                                            peak_healthy[0] = max(peak_healthy[0], len(healthy_workers))
                                            snap_init = [dict(ch) for ch in chunks]

                                        with self._lock:
                                            it_up = self._items.get(download_id)
                                            if it_up:
                                                it_up.supports_range = True
                                                it_up.chunks = snap_init
                                                self.db.upsert_download(it_up)
                                        self._emit_update(force=True)
                                        probe_settled_ev.set()

                                        # Launch middle workers in parallel
                                        for m_idx in middle_ids:
                                            t_mid = threading.Thread(
                                                target=_steal_range_worker,
                                                args=(m_idx, m_idx),
                                                daemon=True,
                                            )
                                            with state_lock:
                                                spawned_threads.append(t_mid)
                                            t_mid.start()

                                        # Reuse this already-open 206 stream for the tail chunk
                                        tail_c = chunks[tail_id]
                                        pos_p = last_start
                                        end_p = total_bytes - 1
                                        try:
                                            for data_p in r_p.iter_bytes(chunk_size=65536):
                                                if worker_stop():
                                                    return
                                                rem_p = (end_p - pos_p) + 1
                                                if len(data_p) > rem_p:
                                                    data_p = data_p[:rem_p]
                                                if not data_p:
                                                    break
                                                self._limiter.consume(len(data_p), worker_stop)
                                                if worker_stop():
                                                    return
                                                os.pwrite(fd, data_p, pos_p)
                                                pos_p += len(data_p)
                                                with state_lock:
                                                    tail_c["current"] = pos_p
                                                    meter.add(len(data_p))
                                                if pos_p > end_p:
                                                    break
                                        finally:
                                            with state_lock:
                                                healthy_workers.discard(tail_id)

                                        if pos_p <= end_p and not worker_stop():
                                            # Resume unfinished tail chunk via range worker retry loop
                                            _steal_range_worker(tail_id, tail_id)
                                        else:
                                            if pos_p > end_p:
                                                _check_tail_archive()
                                            # Help steal any pending chunks yielded by concurrency-capped peers
                                            with state_lock:
                                                next_c = pending_queue.popleft() if pending_queue else None
                                                if next_c is None:
                                                    alive_stealers.discard(tail_id)
                                            if next_c is not None and not worker_stop():
                                                _steal_range_worker(tail_id, next_c)
                            except Exception as p_exc:
                                if not multi_active[0]:
                                    probe_rejected[0] = True
                                    # Do not poison host cap to 1 on user pause/cancel or transient connect timeout
                                    if not worker_stop() and not isinstance(p_exc, httpx.TimeoutException):
                                        self._record_runtime_host_cap(cap_keys, 1)
                                    probe_settled_ev.set()
                                else:
                                    # Tail stream broke after multi_active was already established: retry via range worker
                                    with state_lock:
                                        tail_id_rec = len(chunks) - 1
                                        tail_rem = chunks[tail_id_rec]["current"] <= chunks[tail_id_rec]["end"]
                                    if tail_rem and not worker_stop():
                                        _steal_range_worker(tail_id_rec, tail_id_rec)
                            finally:
                                if multi_active[0]:
                                    with state_lock:
                                        alive_stealers.discard(len(chunks) - 1)

                        def monitor_progress() -> None:
                            while not (monitor_stop.is_set() or worker_stop()):
                                now = time.monotonic()
                                with state_lock:
                                    bps = meter.sample(now)
                                    is_mc = multi_active[0]
                                    total_done = sum(c["current"] - c["start"] for c in chunks)
                                    snap_ch = [dict(c) for c in chunks] if is_mc else []
                                delta_q = total_done - last_recorded[0]
                                if host_key and delta_q > 0 and (
                                    delta_q >= QUOTA_FLUSH_BYTES or (now - last_quota_flush[0]) >= 5.0
                                ):
                                    self.quotas.record_transfer(host_key, delta_q)
                                    last_recorded[0] = total_done
                                    last_quota_flush[0] = now
                                eta = int((total_bytes - total_done) / bps) if (total_bytes > total_done and bps > 1) else 0
                                with self._lock:
                                    self._last_progress_ts[download_id] = now
                                    it_m = self._items.get(download_id)
                                    if it_m:
                                        it_m.downloaded_bytes = total_done
                                        if total_bytes > 0:
                                            it_m.total_bytes = total_bytes
                                        it_m.speed_bps = bps
                                        it_m.eta_seconds = eta
                                        if is_mc:
                                            it_m.chunks = snap_ch
                                        if now - last_persist[0] >= 1.5:
                                            last_persist[0] = now
                                            self.db.upsert_download(it_m)
                                self._emit_update()
                                if total_bytes > 0 and total_done >= total_bytes:
                                    break
                                time.sleep(0.2)

                        monitor = threading.Thread(target=monitor_progress, daemon=True)
                        monitor.start()
                        probe_thread: threading.Thread | None = None
                        if can_probe:
                            probe_thread = threading.Thread(target=_probe_and_scale, daemon=True)
                            probe_thread.start()

                        conn0_err: Exception | None = None
                        pos0 = 0
                        waited_probe = False
                        try:
                            try:
                                for data0 in resp0.iter_bytes(chunk_size=65536):
                                    if not data0:
                                        continue
                                    if worker_stop():
                                        break
                                    with state_lock:
                                        cur_end0 = chunks[0]["end"]
                                    rem0 = (cur_end0 - pos0) + 1
                                    if rem0 <= 0:
                                        break
                                    if len(data0) > rem0:
                                        data0 = data0[:rem0]
                                    self._limiter.consume(len(data0), worker_stop)
                                    if worker_stop():
                                        break
                                    os.pwrite(fd, data0, pos0)
                                    prev_pos0 = pos0
                                    pos0 += len(data0)
                                    if not head_checked[0] and prev_pos0 < 8192:
                                        head_buf.extend(data0[: max(0, 8192 - len(head_buf))])
                                        if len(head_buf) >= 64:
                                            res_enc = self._check_incoming_archive_bytes(
                                                download_id, bytes(head_buf), total_bytes=total_bytes
                                            )
                                            if res_enc is not None or len(head_buf) >= 8192:
                                                head_checked[0] = True
                                    with state_lock:
                                        chunks[0]["current"] = pos0
                                        meter.add(len(data0))
                                        cur_end0 = chunks[0]["end"]
                                    if pos0 > cur_end0:
                                        break
                                    # Brief 50ms yield after first 64 KiB so fast/local servers split cleanly before conn0 finishes
                                    if can_probe and not waited_probe and pos0 >= 65536:
                                        waited_probe = True
                                        probe_settled_ev.wait(timeout=0.05)
                            except Exception as exc0:
                                conn0_err = exc0
                            finally:
                                # Close resp0 IMMEDIATELY so Connection 0 releases its server slot and stops
                                # buffering unread bytes before stealing chunks or waiting for peer workers.
                                try:
                                    resp0.close()
                                except Exception:
                                    pass
                                conn0_done.set()
                                with state_lock:
                                    healthy_workers.discard(0)

                            # If Connection 0 finished its slice in multi-chunk mode, help steal any pending chunks
                            if multi_active[0] and not worker_stop():
                                if conn0_err is not None or pos0 <= chunks[0]["end"]:
                                    # Resume Connection 0's unfinished slice via Range before stealing
                                    _steal_range_worker(0, 0)
                                    conn0_err = None
                                else:
                                    with state_lock:
                                        stolen0 = pending_queue.popleft() if pending_queue else None
                                        if stolen0 is None:
                                            alive_stealers.discard(0)
                                    if stolen0 is not None:
                                        _steal_range_worker(0, stolen0)
                            else:
                                with state_lock:
                                    alive_stealers.discard(0)

                            # Wait for probe & all spawned middle workers before closing fd
                            if probe_thread is not None:
                                probe_thread.join()
                            while True:
                                with state_lock:
                                    pending_threads = [t for t in spawned_threads if t.is_alive()]
                                if not pending_threads:
                                    break
                                for t_w in pending_threads:
                                    t_w.join(timeout=0.5)
                        finally:
                            monitor_stop.set()
                            monitor.join(timeout=1.5)
                            if not multi_active[0] and total_bytes > 0 and pos0 >= total_bytes:
                                _check_tail_archive()
                            with state_lock:
                                final_done = sum(c["current"] - c["start"] for c in chunks)
                                is_mc_final = multi_active[0]
                                final_chunks = [dict(c) for c in chunks] if is_mc_final else []
                            if host_key and final_done > last_recorded[0]:
                                self.quotas.record_transfer(host_key, final_done - last_recorded[0])
                            with self._lock:
                                it_fin = self._items.get(download_id)
                                if it_fin:
                                    it_fin.downloaded_bytes = final_done
                                    if total_bytes > 0:
                                        it_fin.total_bytes = total_bytes
                                    it_fin.chunks = final_chunks
                                    self.db.upsert_download(it_fin)
                            os.close(fd)

                        if cancel_ev.is_set():
                            raise _DownloadCancelled()
                        if pause_ev.is_set() or self._stop_manager.is_set():
                            raise _DownloadPaused()

                        for werr in worker_errors:
                            if isinstance(werr, _QuotaCooldownError):
                                raise werr
                        if worker_errors:
                            if multi_active[0] and total_bytes > 0 and not any(
                                isinstance(e, (_QuotaCooldownError, _HtmlResponseError)) for e in worker_errors
                            ):
                                # Hand off saved multi-chunk progress to _download_http's step-down loop outside this O_TRUNC loop
                                return (
                                    "multi_chunk",
                                    stream_url,
                                    extra_headers,
                                    part_path,
                                    total_bytes,
                                    max(2, len(final_chunks)),
                                )
                            raise worker_errors[0]

                        if not multi_active[0] and (
                            conn0_err is not None or (total_bytes > 0 and final_done < total_bytes)
                        ):
                            # Single-stream connection broke mid-way: hand off cleanly to _run_single_stream_http outside this loop
                            if probe_rejected[0]:
                                self._record_runtime_host_cap(cap_keys, 1)
                            return (
                                "single_stream",
                                stream_url,
                                extra_headers,
                                part_path,
                                ("bytes" in ar_low),
                            )

                        if multi_active[0] and total_bytes > 0 and final_done < total_bytes:
                            return (
                                "multi_chunk",
                                stream_url,
                                extra_headers,
                                part_path,
                                total_bytes,
                                max(2, len(final_chunks)),
                            )
                        if multi_active[0] and hit_concurrency_cap[0] and peak_healthy[0] >= 1:
                            self._record_runtime_host_cap(cap_keys, peak_healthy[0])
                        return None
            except (_DownloadCancelled, _DownloadPaused, _QuotaCooldownError, _HtmlResponseError, _PermanentHttpError):
                raise
            except Exception as exc:
                attempt += 1
                if should_stop() or attempt > MAX_CHUNK_RETRIES:
                    raise exc
                self._sleep_interruptible(float(attempt * 1.5), should_stop)

    def _consume_single_stream_chunks(
        self,
        download_id: str,
        chunk_iter: Any,
        part_path: Path,
        append_mode: bool,
        written_start: int,
        expected_total: int,
        should_stop: Callable[[], bool],
        host_key: str,
        quota_buf: list[int],
    ) -> int:
        mode = "ab" if append_mode else "wb"
        written = written_start
        meter = SpeedMeter()
        last_persist = time.monotonic()
        last_quota_flush = time.monotonic()
        head_buf = bytearray()
        enc_checked = written_start > 0
        with open(part_path, mode) as fp:
            for data in chunk_iter:
                if not data:
                    continue
                if should_stop():
                    break
                self._limiter.consume(len(data), should_stop)
                if should_stop():
                    break
                fp.write(data)
                written += len(data)
                if not enc_checked:
                    head_buf.extend(data[: max(0, 8192 - len(head_buf))])
                    if len(head_buf) >= 64:
                        res_enc = self._check_incoming_archive_bytes(
                            download_id, bytes(head_buf), total_bytes=expected_total
                        )
                        if res_enc is not None or len(head_buf) >= 8192:
                            enc_checked = True
                now = time.monotonic()
                if host_key:
                    quota_buf[0] += len(data)
                    if quota_buf[0] >= QUOTA_FLUSH_BYTES or (now - last_quota_flush) >= 5.0:
                        self.quotas.record_transfer(host_key, quota_buf[0])
                        quota_buf[0] = 0
                        last_quota_flush = now
                bps = meter.add(len(data), now)
                eta = int((expected_total - written) / bps) if (expected_total > written and bps > 1) else 0
                with self._lock:
                    self._last_progress_ts[download_id] = now
                    it = self._items.get(download_id)
                    if it:
                        it.downloaded_bytes = written
                        if expected_total > 0:
                            it.total_bytes = expected_total
                        it.speed_bps = bps
                        it.eta_seconds = eta
                        if now - last_persist >= 1.5:
                            last_persist = now
                            self.db.upsert_download(it)
                self._emit_update()
        return written

    def _try_curl_cffi_stream(
        self,
        download_id: str,
        url: str,
        req_headers: dict[str, str],
        part_path: Path,
        existing: int,
        should_stop: Callable[[], bool],
        host_key: str,
        expect_file: bool,
        quota_buf: list[int],
        cd_applied: list[bool],
        cookies: Any = None,
    ) -> tuple[bool, Path]:
        try:
            from curl_cffi import requests as curl_requests  # type: ignore[import-not-found]
        except Exception:
            return False, part_path
        try:
            with curl_requests.Session(impersonate="chrome") as sess:
                cffi_cookies: Any = None
                if isinstance(cookies, dict):
                    cffi_cookies = cookies
                elif cookies is not None:
                    jar = getattr(cookies, "jar", cookies)
                    now_ts = time.time()
                    p_url = urlparse(url)
                    u_https = p_url.scheme.lower() == "https"
                    set_fn = getattr(getattr(sess, "cookies", None), "set", None)
                    loaded_via_jar = False
                    if callable(set_fn):
                        try:
                            for ck in jar:
                                exp = getattr(ck, "expires", None)
                                if exp is not None and exp < now_ts:
                                    continue
                                is_sec = bool(getattr(ck, "secure", False))
                                if is_sec and not u_https:
                                    continue
                                dom_val = getattr(ck, "domain", "") or ""
                                path_val = getattr(ck, "path", "/") or "/"
                                try:
                                    set_fn(ck.name, ck.value or "", domain=dom_val, path=path_val, secure=is_sec)
                                except TypeError:
                                    # Some curl_cffi versions or minimal shims omit `secure=` kwarg:
                                    # already skipped secure cookies for non-HTTPS URLs above
                                    set_fn(ck.name, ck.value or "", domain=dom_val, path=path_val)
                            loaded_via_jar = True
                        except Exception:
                            loaded_via_jar = False
                            clear_fn = getattr(getattr(sess, "cookies", None), "clear", None)
                            if callable(clear_fn):
                                try:
                                    clear_fn()
                                except Exception:
                                    pass
                    if not loaded_via_jar:
                        try:
                            u_host = (p_url.hostname or "").lower()
                            u_path = p_url.path or "/"
                            matched: dict[str, str] = {}
                            for ck in jar:
                                exp = getattr(ck, "expires", None)
                                if exp is not None and exp < now_ts:
                                    continue
                                if getattr(ck, "secure", False) and not u_https:
                                    continue
                                cdom = (getattr(ck, "domain", "") or "").lower().lstrip(".")
                                if not cdom or (u_host != cdom and not u_host.endswith("." + cdom)):
                                    continue
                                cpath = getattr(ck, "path", "/") or "/"
                                if cpath != "/" and not (u_path == cpath or u_path.startswith(cpath.rstrip("/") + "/")):
                                    continue
                                matched[ck.name] = ck.value or ""
                            if matched:
                                cffi_cookies = matched
                        except Exception:
                            pass
                get_kwargs: dict[str, Any] = {"headers": req_headers, "stream": True, "timeout": 30}
                if cffi_cookies:
                    get_kwargs["cookies"] = cffi_cookies
                resp = sess.get(url, **get_kwargs)
                if resp.status_code >= 400:
                    return False, part_path
                if expect_file:
                    ctype = (resp.headers.get("content-type") or "").lower()
                    cdisp = (resp.headers.get("content-disposition") or "").lower()
                    if "text/html" in ctype and "attachment" not in cdisp:
                        return False, part_path
                append_mode = False
                if resp.status_code == 206 and existing > 0:
                    cr = resp.headers.get("content-range") or ""
                    m_cr = re.match(r"bytes\s+(\d+)-", cr, re.IGNORECASE)
                    if m_cr and int(m_cr.group(1)) == existing:
                        append_mode = True
                written = existing if append_mode else 0
                if "bytes" in (resp.headers.get("accept-ranges") or "").lower() or resp.status_code == 206:
                    with self._lock:
                        it = self._items.get(download_id)
                        if it and not it.supports_range:
                            it.supports_range = True
                raw_cd = resp.headers.get("content-disposition") or ""
                if not append_mode and raw_cd and not cd_applied[0]:
                    cd_name = parse_content_disposition(raw_cd)
                    if cd_name:
                        cd_applied[0] = True
                        with self._lock:
                            it = self._items.get(download_id)
                            if it and it.filename != cd_name:
                                reserved = self._reserved_filenames(part_path.parent, download_id)
                                it.filename = _unique_target_path(part_path.parent, cd_name, reserved=reserved).name
                                part_path = Path(f"{part_path.parent / it.filename}.aetherpart")
                                self._active_part_paths[download_id] = part_path
                                self.db.upsert_download(it)
                clen_raw = resp.headers.get("content-length") or ""
                stream_len = int(clen_raw) if str(clen_raw).isdigit() else 0
                expected_total = (written + stream_len) if (append_mode and stream_len > 0) else stream_len
                if expected_total > 0:
                    _ensure_disk_space(part_path.parent, expected_total, already_allocated=written)
                final_written = self._consume_single_stream_chunks(
                    download_id,
                    resp.iter_content(chunk_size=65536),
                    part_path,
                    append_mode,
                    written,
                    expected_total,
                    should_stop,
                    host_key,
                    quota_buf,
                )
                if expected_total > 0 and not should_stop() and final_written < expected_total:
                    return False, part_path
                return True, part_path
        except Exception:
            return False, part_path

    def _run_single_stream_http(
        self,
        download_id: str,
        url: str,
        extra_headers: dict[str, str],
        part_path: Path,
        supports_range: bool,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
        should_stop: Callable[[], bool],
        *,
        host_key: str = "",
        cookies: Any = None,
        expect_file: bool = False,
        refresh_url_cb: Callable[[], tuple[str, dict[str, str]] | None] | None = None,
    ) -> None:
        part_path.parent.mkdir(parents=True, exist_ok=True)
        attempt = 0
        url_refreshed = False
        cd_applied = [False]
        fallback_host = host_key or (urlparse(url).hostname or "").lower() or "http"

        while True:
            if cancel_ev.is_set():
                raise _DownloadCancelled()
            if pause_ev.is_set() or self._stop_manager.is_set():
                raise _DownloadPaused()

            with self._lock:
                it_meta = self._items.get(download_id)
                known_total = it_meta.total_bytes if it_meta else 0
                if_range_val = (it_meta.etag or it_meta.last_modified) if it_meta else ""
                if it_meta and it_meta.supports_range:
                    supports_range = True
            existing = part_path.stat().st_size if (part_path.exists() and supports_range) else 0
            if known_total > 0 and existing == known_total:
                break
            if known_total > 0 and existing > known_total:
                existing = 0

            req_headers = self._http_headers(url, extra_headers)
            if existing > 0:
                req_headers["Range"] = f"bytes={existing}-"
                if if_range_val:
                    req_headers["If-Range"] = if_range_val

            quota_buf = [0]

            try:
                with httpx.Client(
                    follow_redirects=True,
                    timeout=httpx.Timeout(30.0, connect=10.0),
                    cookies=cookies,
                ) as client:
                    with client.stream("GET", url, headers=req_headers) as resp:
                        if resp.status_code == 416 and existing > 0:
                            cr416 = resp.headers.get("content-range") or ""
                            tot416 = int(cr416.rsplit("/", 1)[-1].strip()) if ("/" in cr416 and cr416.rsplit("/", 1)[-1].strip().isdigit()) else known_total
                            if tot416 > 0 and existing == tot416:
                                break
                            if tot416 > 0 and existing > tot416:
                                # Stale oversized .aetherpart (remote file shrank): wipe & restart cleanly from byte 0
                                with self._lock:
                                    it_r = self._items.get(download_id)
                                    if it_r:
                                        it_r.downloaded_bytes = 0
                                        it_r.total_bytes = tot416
                                        it_r.etag = ""
                                        it_r.last_modified = ""
                                        self.db.upsert_download(it_r)
                                try:
                                    part_path.unlink(missing_ok=True)
                                except OSError:
                                    pass
                                continue
                        if resp.status_code in (429, 509):
                            hdrs = dict(resp.headers)
                            wait_s, exact_hdr = parse_retry_after_header(hdrs)
                            raise _QuotaCooldownError(
                                wait_s,
                                fallback_host,
                                f"Host quota / rate limit reached (HTTP {resp.status_code})",
                                exact=exact_hdr,
                            )
                        # Refresh expired URLs & try curl_cffi TLS impersonation BEFORE ever wiping partial progress!
                        if resp.status_code in (403, 410) and not url_refreshed and refresh_url_cb is not None:
                            refreshed_pair = refresh_url_cb()
                            if refreshed_pair:
                                url, extra_headers = refreshed_pair
                                url_refreshed = True
                                continue
                        has_any_cookie = bool(cookies) or any(k.lower() == "cookie" and v for k, v in extra_headers.items())
                        if resp.status_code == 403 and has_any_cookie:
                            cffi_ok, part_path = self._try_curl_cffi_stream(
                                download_id,
                                url,
                                req_headers,
                                part_path,
                                existing,
                                should_stop,
                                host_key,
                                expect_file,
                                quota_buf,
                                cd_applied,
                                cookies=cookies,
                            )
                            if cffi_ok:
                                break
                        if existing > 0 and "Range" in req_headers and resp.status_code in (403, 416, 503):
                            # Strict host rejected mid-file Range resume: restart cleanly from byte 0 without Range
                            supports_range = False
                            with self._lock:
                                it_r = self._items.get(download_id)
                                if it_r:
                                    it_r.supports_range = False
                                    it_r.downloaded_bytes = 0
                                    self.db.upsert_download(it_r)
                            try:
                                part_path.unlink(missing_ok=True)
                            except OSError:
                                pass
                            continue
                        if resp.status_code in (400, 401, 403, 404, 410, 451):
                            raise _PermanentHttpError(f"HTTP {resp.status_code} while downloading")
                        if resp.status_code >= 400:
                            raise RuntimeError(f"HTTP {resp.status_code} while downloading")
                        raw_cdisp = resp.headers.get("content-disposition") or ""
                        if expect_file:
                            ctype = (resp.headers.get("content-type") or "").lower()
                            cdisp_low = raw_cdisp.lower()
                            if "text/html" in ctype and "attachment" not in cdisp_low:
                                raise _HtmlResponseError(
                                    "Host returned a webpage instead of the file (login, quota, or verification gate) — click 'Verify in App' to download."
                                )
                        resp_etag = (resp.headers.get("etag") or "").strip()
                        resp_lm = (resp.headers.get("last-modified") or "").strip()
                        if "bytes" in (resp.headers.get("accept-ranges") or "").lower() or resp.status_code == 206:
                            supports_range = True
                        with self._lock:
                            it_r = self._items.get(download_id)
                            if it_r:
                                if supports_range and not it_r.supports_range:
                                    it_r.supports_range = True
                                if resp_etag and not resp_etag.startswith("W/"):
                                    it_r.etag = resp_etag
                                if resp_lm:
                                    it_r.last_modified = resp_lm

                        append_mode = False
                        if resp.status_code == 206 and existing > 0:
                            cr = resp.headers.get("content-range") or ""
                            m_cr = re.match(r"bytes\s+(\d+)-", cr, re.IGNORECASE)
                            if m_cr and int(m_cr.group(1)) == existing:
                                append_mode = True
                        written = existing if append_mode else 0

                        if not append_mode and raw_cdisp and not cd_applied[0]:
                            cd_name = parse_content_disposition(raw_cdisp)
                            if cd_name:
                                cd_applied[0] = True
                                with self._lock:
                                    it = self._items.get(download_id)
                                    if it and it.filename != cd_name:
                                        reserved = self._reserved_filenames(part_path.parent, download_id)
                                        it.filename = _unique_target_path(part_path.parent, cd_name, reserved=reserved).name
                                        part_path = Path(f"{part_path.parent / it.filename}.aetherpart")
                                        self._active_part_paths[download_id] = part_path
                                        self.db.upsert_download(it)

                        clen_raw = resp.headers.get("content-length") or ""
                        stream_len = int(clen_raw) if clen_raw.isdigit() else 0
                        expected_total = (written + stream_len) if (append_mode and stream_len > 0) else stream_len
                        if expected_total > 0:
                            _ensure_disk_space(part_path.parent, expected_total, already_allocated=written)

                        final_written = self._consume_single_stream_chunks(
                            download_id,
                            resp.iter_bytes(chunk_size=65536),
                            part_path,
                            append_mode,
                            written,
                            expected_total,
                            should_stop,
                            host_key,
                            quota_buf,
                        )
                        if expected_total > 0 and not should_stop() and final_written < expected_total:
                            raise RuntimeError(
                                f"Incomplete HTTP stream ({final_written} / {expected_total} bytes received)"
                            )
                break
            except (_QuotaCooldownError, _PermanentHttpError, _DownloadCancelled, _DownloadPaused):
                raise
            except _HtmlResponseError:
                try:
                    if part_path.exists() and part_path.stat().st_size == 0:
                        part_path.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
            except Exception as exc:
                attempt += 1
                if should_stop() or attempt > MAX_CHUNK_RETRIES:
                    raise exc
                self._sleep_interruptible(float(attempt), should_stop)
            finally:
                if host_key and quota_buf[0] > 0:
                    self.quotas.record_transfer(host_key, quota_buf[0])
                    quota_buf[0] = 0

        with self._lock:
            it = self._items.get(download_id)
            if it:
                it.downloaded_bytes = part_path.stat().st_size if part_path.exists() else 0
                self.db.upsert_download(it)

    def _download_ytdlp(
        self,
        download_id: str,
        pause_ev: threading.Event,
        cancel_ev: threading.Event,
    ) -> Path:
        if yt_dlp is None:
            raise RuntimeError("yt-dlp is not installed")

        with self._lock:
            item = self._items[download_id]
            url = item.url
            save_dir = Path(item.save_dir)
            save_dir.mkdir(parents=True, exist_ok=True)
            fmt_choice = item.format_id
            ydl_format_spec = item.ydl_format_spec
            container = item.container
            is_live = item.is_live
            live_from_start = item.live_from_start
            raw_clean = sanitize_filename(item.filename, "media", unquote_name=False)
            raw_low = raw_clean.lower()
            base_stem = raw_clean
            for known_ext in _KNOWN_MEDIA_EXTS:
                if raw_low.endswith(known_ext):
                    base_stem = raw_clean[: -len(known_ext)]
                    break
            reserved = self._reserved_filenames(save_dir, download_id)
            ext_hint = ".mp3" if fmt_choice == "audio_mp3" else ".flac" if fmt_choice == "audio_flac" else (
                f".{container}" if container in ("mp4", "webm", "mkv") else ".mp4"
            )
            unique_hint = _unique_target_path(save_dir, f"{base_stem}{ext_hint}", reserved=reserved)
            stem = unique_hint.name[: -len(ext_hint)]
            self._ytdlp_stems[download_id] = (save_dir, stem)
            cookies_browser = self.settings.cookies_browser
            cookies_file = self.settings.cookies_file
            known_total = item.total_bytes

        if known_total > 0:
            _ensure_disk_space(save_dir, known_total)

        format_map = {
            "best": "bestvideo+bestaudio/best",
            "2160p": "bestvideo[height<=2160]+bestaudio/best[height<=2160]/best",
            "1440p": "bestvideo[height<=1440]+bestaudio/best[height<=1440]/best",
            "1080p": "bestvideo[height<=1080]+bestaudio/best[height<=1080]/best",
            "720p": "bestvideo[height<=720]+bestaudio/best[height<=720]/best",
            "480p": "bestvideo[height<=480]+bestaudio/best[height<=480]/best",
            "360p": "bestvideo[height<=360]+bestaudio/best[height<=360]/best",
            "240p": "bestvideo[height<=240]+bestaudio/best[height<=240]/best",
            "144p": "bestvideo[height<=144]+bestaudio/best[height<=144]/best",
            "audio_mp3": "bestaudio/best",
            "audio_flac": "bestaudio/best",
        }
        ffmpeg_ok = has_ffmpeg()
        if not ffmpeg_ok:
            if fmt_choice in ("audio_mp3", "audio_flac"):
                raise RuntimeError("ffmpeg is required for audio conversion. Install ffmpeg and retry.")
            caps = {"2160p": 2160, "1440p": 1440, "1080p": 1080, "720p": 720, "480p": 480, "360p": 360, "240p": 240, "144p": 144}
            cap = caps.get(fmt_choice)
            ydl_format = f"best[height<={cap}]/best" if cap else "best"
        elif ydl_format_spec:
            ydl_format = ydl_format_spec
        else:
            ydl_format = format_map.get(fmt_choice, "bestvideo+bestaudio/best")

        postprocessors: list[dict[str, Any]] = []
        if fmt_choice == "audio_mp3":
            postprocessors.append(
                {
                    "key": "FFmpegExtractAudio",
                    "preferredcodec": "mp3",
                    "preferredquality": "320",
                }
            )
        elif fmt_choice == "audio_flac":
            postprocessors.append(
                {
                    "key": "FFmpegExtractAudio",
                    "preferredcodec": "flac",
                }
            )

        safe_dir_tmpl = str(save_dir).replace("%", "%%")
        safe_stem_tmpl = stem.replace("%", "%%")
        outtmpl = f"{safe_dir_tmpl}/{safe_stem_tmpl}.%(ext)s"
        final_filepath: list[str] = []
        last_persist = [time.monotonic()]
        stream_done_by_file: dict[str, int] = {}
        stream_total_by_file: dict[str, int] = {}

        def progress_hook(d: dict[str, Any]) -> None:
            if cancel_ev.is_set():
                raise _DownloadCancelled()
            if pause_ev.is_set() or self._stop_manager.is_set():
                raise _DownloadPaused()

            status = d.get("status")
            fn_key = str(d.get("filename") or d.get("tmpfilename") or "main")
            if status == "downloading":
                downloaded = int(d.get("downloaded_bytes") or 0)
                total = int(d.get("total_bytes") or d.get("total_bytes_estimate") or 0)
                speed = float(d.get("speed") or 0.0)
                eta = int(d.get("eta") or 0)
                stream_done_by_file[fn_key] = downloaded
                if total > 0:
                    stream_total_by_file[fn_key] = total
                agg_done = sum(stream_done_by_file.values())
                agg_total = sum(stream_total_by_file.values())
                with self._lock:
                    now = time.monotonic()
                    self._last_progress_ts[download_id] = now
                    it = self._items.get(download_id)
                    if it:
                        it.downloaded_bytes = agg_done
                        if agg_total > 0:
                            it.total_bytes = max(agg_total, agg_done)
                        it.speed_bps = speed
                        it.eta_seconds = eta
                        if now - last_persist[0] >= 1.5:
                            last_persist[0] = now
                            self.db.upsert_download(it)
                self._emit_update()
            elif status == "finished":
                fn = d.get("filename")
                if fn:
                    final_filepath.append(str(fn))
                fin_bytes = int(d.get("total_bytes") or d.get("downloaded_bytes") or stream_done_by_file.get(fn_key, 0))
                if fin_bytes > 0:
                    stream_done_by_file[fn_key] = fin_bytes
                    stream_total_by_file[fn_key] = fin_bytes

        def postprocessor_hook(d: dict[str, Any]) -> None:
            if cancel_ev.is_set():
                raise _DownloadCancelled()
            if pause_ev.is_set() or self._stop_manager.is_set():
                raise _DownloadPaused()
            if d.get("status") == "started":
                with self._lock:
                    it = self._items.get(download_id)
                    if it:
                        it.speed_bps = 0.0
                        it.eta_seconds = 0
                self._emit_update()
            info = d.get("info_dict") or {}
            fp = info.get("filepath")
            if fp:
                final_filepath.append(str(fp))

        logger = _SilentYdlLogger()
        ydl_opts: dict[str, Any] = {
            "quiet": True,
            "no_warnings": True,
            "noprogress": True,
            "logger": logger,
            "format": ydl_format,
            "outtmpl": outtmpl,
            "postprocessors": postprocessors,
            "progress_hooks": [progress_hook],
            "postprocessor_hooks": [postprocessor_hook],
            "retries": 5,
            "fragment_retries": 5,
            "continuedl": True,
            "socket_timeout": 30,
            "js_runtimes": detect_js_runtimes(),
            "remote_components": ["ejs:github"],
        }
        if not fmt_choice.startswith("audio_") and not is_live and ffmpeg_ok:
            ydl_opts["merge_output_format"] = (
                container if container in ("mp4", "webm", "mkv") else "mp4"
            )
        if is_live:
            ydl_opts["hls_use_mpegts"] = True
            ydl_opts["hls_prefer_native"] = True
            if live_from_start:
                ydl_opts["live_from_start"] = True
        else:
            frag_conns = max(1, min(int(self.settings.chunks_per_download), 4))
            if frag_conns > 1:
                ydl_opts["concurrent_fragment_downloads"] = frag_conns

        cookie_opts = ydl_cookie_opts(cookies_browser, cookies_file)
        if cookie_opts:
            ydl_opts.update(cookie_opts)
        if self.settings.speed_limit_kbps > 0:
            ydl_opts["ratelimit"] = self.settings.speed_limit_kbps * 1024

        def run_ydl(opts: dict[str, Any]) -> None:
            with yt_dlp.YoutubeDL(opts) as ydl:
                info = ydl.extract_info(url, download=True)
                if info and not final_filepath:
                    prepared = ydl.prepare_filename(info)
                    final_filepath.append(prepared)

        try:
            run_ydl(ydl_opts)
        except (_DownloadCancelled, _DownloadPaused):
            raise
        except Exception as first_exc:
            # If live_from_start was unsupported by the broadcast, retry from current live edge
            if (
                is_live
                and ydl_opts.get("live_from_start")
                and not cancel_ev.is_set()
                and not pause_ev.is_set()
                and not self._stop_manager.is_set()
            ):
                retry_live = {k: v for k, v in ydl_opts.items() if k != "live_from_start"}
                try:
                    run_ydl(retry_live)
                    first_exc = None  # type: ignore[assignment]
                except (_DownloadCancelled, _DownloadPaused):
                    raise
                except Exception as exc2:
                    first_exc = exc2
            if first_exc is not None:
                # If cookies triggered a session/challenge failure on a public stream, retry once without cookies
                if (
                    cookie_opts
                    and not cancel_ev.is_set()
                    and not pause_ev.is_set()
                    and not self._stop_manager.is_set()
                ):
                    no_ck_opts = {k: v for k, v in ydl_opts.items() if k != "cookiefile"}
                    no_ck_opts.pop("live_from_start", None)
                    try:
                        run_ydl(no_ck_opts)
                        first_exc = None  # type: ignore[assignment]
                    except (_DownloadCancelled, _DownloadPaused):
                        raise
                    except Exception:
                        pass
            if first_exc is not None:
                raise RuntimeError(logger.last_error or str(first_exc)) from first_exc

        if final_filepath:
            candidate = Path(final_filepath[-1])
            if fmt_choice == "audio_mp3":
                mp3_cand = candidate.with_suffix(".mp3")
                if mp3_cand.exists():
                    return mp3_cand
            elif fmt_choice == "audio_flac":
                flac_cand = candidate.with_suffix(".flac")
                if flac_cand.exists():
                    return flac_cand
            if candidate.exists():
                return candidate
            for alt_ext in (".ts", ".mp4", ".webm", ".mkv", ".m4a", ".opus", ".ogg", ".wav"):
                alt = candidate.with_suffix(alt_ext)
                if alt.exists():
                    return alt
        return save_dir / item.filename
