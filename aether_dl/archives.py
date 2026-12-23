# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Archive header encryption inspection, path-traversal/Windows-device sanitization, and multi-format extraction."""

from __future__ import annotations

import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import time
import uuid
import zipfile
from pathlib import Path
from typing import Any, Callable

from .fs_io import (
    _DownloadCancelled,
    _InsufficientDiskSpaceError,
    _ensure_disk_space,
    _fs_exists,
    _fs_is_dir,
    _fs_is_file,
    _fs_is_symlink,
    _fs_mkdir,
    _fs_stat,
    _kill_process_tree,
    _norm_cli_path,
    _open_with_win_lock_retry,
    _popen_session_kwargs,
    _resolve_facade_attr,
    _safe_replace,
    _safe_rmtree,
    _safe_unlink,
    _win_long_fs_path,
)
from .net_utils import callable_accepts_kwarg, sanitize_filename
from .platform_utils import find_7z, find_binary, find_bsdtar, find_unrar

try:
    import py7zr  # type: ignore[import-not-found]
except Exception:  # pragma: no cover
    py7zr = None  # type: ignore[assignment]

try:
    import zstandard  # type: ignore[import-not-found]
except Exception:  # pragma: no cover
    zstandard = None  # type: ignore[assignment]

_ORIG_FIND_7Z = find_7z
_ORIG_FIND_UNRAR = find_unrar
_ORIG_FIND_BSDTAR = find_bsdtar
_ORIG_FIND_BINARY = find_binary
_ORIG_PY7ZR = py7zr
_ORIG_ZSTANDARD = zstandard
_ORIG_ENSURE_DISK_SPACE = _ensure_disk_space

ARCHIVE_SUFFIXES = (
    ".zip",
    ".tar.gz",
    ".tgz",
    ".tar.xz",
    ".txz",
    ".tar.bz2",
    ".tbz2",
    ".tar.zst",
    ".tzst",
    ".tar",
    ".7z",
    ".rar",
)

_PART_RAR_RE = re.compile(r"^(?P<base>.+?)\.part(?P<num>\d+)\.rar$", re.IGNORECASE)
_SPLIT_NUM_RE = re.compile(
    r"^(?P<base>.+?\.(?:7z|zip|rar|tgz|txz|tbz2|tzst|tar(?:\.(?:gz|xz|bz2|zst))?))\.(?P<num>\d{3})$",
    re.IGNORECASE,
)
_OLD_RAR_VOL_RE = re.compile(r"^(?P<base>.+?)\.r(?P<num>\d{2})$", re.IGNORECASE)
_WINZIP_VOL_RE = re.compile(r"^(?P<base>.+?)\.z(?P<num>\d{2})$", re.IGNORECASE)
_TAR_FILTER_ERR: type[BaseException] = getattr(tarfile, "FilterError", ValueError)
_TAR_COMPRESSION_ERR: type[BaseException] = getattr(tarfile, "CompressionError", tarfile.ReadError)
_WIN_MEMBER_RESERVED_RE = re.compile(
    r"^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9\u00b9\u00b2\u00b3]|LPT[1-9\u00b9\u00b2\u00b3])$",
    re.IGNORECASE,
)


class _ArchivePasswordError(RuntimeError):
    """Signals that an archive requires a password that was missing or did not match."""


def _dl_attr(
    attr_name: str,
    local_val: Any,
    orig_val: Any,
    source_module: str | None = "aether_dl.archives",
) -> Any:
    return _resolve_facade_attr("aether_dl.downloader", attr_name, local_val, orig_val, source_module)


def _split_archive_info(name: str) -> tuple[str, int] | None:
    """Return `(base_key, volume_number)` for multi-part archives, or None if single-file."""
    m = _PART_RAR_RE.match(name)
    if m:
        return m.group("base").lower(), int(m.group("num"))
    m = _SPLIT_NUM_RE.match(name)
    if m:
        return m.group("base").lower(), int(m.group("num"))
    m = _OLD_RAR_VOL_RE.match(name)
    if m:
        return m.group("base").lower(), int(m.group("num")) + 2
    m = _WINZIP_VOL_RE.match(name)
    if m:
        return m.group("base").lower(), int(m.group("num")) + 1
    return None


def _is_extractable_archive_name(name: str) -> bool:
    low = name.lower()
    if low.endswith(ARCHIVE_SUFFIXES):
        return True
    return bool(_SPLIT_NUM_RE.match(name) or _OLD_RAR_VOL_RE.match(name) or _WINZIP_VOL_RE.match(name))


def _archive_stem(path: Path) -> str:
    name = path.name
    m_rar = _PART_RAR_RE.match(name)
    if m_rar:
        raw_stem = m_rar.group("base")
    else:
        m_num = _SPLIT_NUM_RE.match(name)
        if m_num:
            inner = m_num.group("base")
            lower_in = inner.lower()
            for multi_ext in (".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst"):
                if lower_in.endswith(multi_ext):
                    raw_stem = inner[: -len(multi_ext)]
                    break
            else:
                raw_stem = os.path.splitext(inner)[0]
        else:
            lower = name.lower()
            for multi_ext in (".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst"):
                if lower.endswith(multi_ext):
                    raw_stem = name[: -len(multi_ext)]
                    break
            else:
                raw_stem = path.stem
    return sanitize_filename(raw_stem, "extracted", unquote_name=False)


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
    """Return True if a 7z Header/EncodedHeader contains the 7zAES coder ID (`06 F1 07 01`)."""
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
        saw_cd = False
        while True:
            idx = scan_buf.find(b"PK\x01\x02", cd_pos)
            if idx < 0 or idx + 46 > len(scan_buf):
                break
            saw_cd = True
            cd_flags = struct.unpack_from("<H", scan_buf, idx + 8)[0]
            if cd_flags & 0x0001:
                return True
            cd_pos = idx + 46
        if tail_bytes:
            eocd_idx = tail_bytes.rfind(b"PK\x05\x06")
            if eocd_idx >= 0 and eocd_idx + 22 <= len(tail_bytes):
                cd_size, cd_offset = struct.unpack_from("<II", tail_bytes, eocd_idx + 12)
                if total_bytes > 0 and cd_offset != 0xFFFFFFFF and cd_offset < (total_bytes - len(tail_bytes)):
                    return None
                if cd_size > len(tail_bytes):
                    return None
            if saw_cd or eocd_idx >= 0:
                return False
            return False if (len(head_bytes) >= 30 and seen_non_dir_lfh) else None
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
                if block_end > len(head_bytes):
                    return None
                f_flags_res = _read_rar5_vint(head_bytes, p)
                is_dir_entry = bool(f_flags_res and (f_flags_res[0] & 0x01))
                if 0 < extra_size <= head_size:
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
        if nh[0:1] == b"\x01":
            return _has_7z_aes_coder(nh)
        if nh[0:1] == b"\x17":
            return True if _has_7z_aes_coder(nh) else None
        return None

    return None


def detect_archive_file_encryption(archive_path: Path) -> bool | None:
    """Inspect an archive file on disk for password protection."""
    try:
        long_arc = _win_long_fs_path(archive_path)
        size = os.stat(long_arc).st_size
        if size < 8:
            return None
        with open(long_arc, "rb") as fp:
            head = fp.read(min(8192, size))
            if head.startswith(b"PK\x03\x04"):
                try:
                    with zipfile.ZipFile(long_arc, "r") as zf:
                        infos = zf.infolist()
                        if infos:
                            return any(bool(zi.flag_bits & 0x0001) for zi in infos)
                except Exception:
                    pass
            if head.startswith(b"7z\xbc\xaf\x27\x1c") and len(head) >= 32:
                next_offset, next_size = struct.unpack_from("<QQ", head, 12)
                hdr_start = 32 + next_offset
                if 0 < next_size <= 16 * 1024 * 1024 and hdr_start + next_size <= size:
                    fp.seek(hdr_start)
                    nh = fp.read(next_size)
                    if nh and nh[0:1] == b"\x01":
                        return _has_7z_aes_coder(nh)
                    if nh and nh[0:1] == b"\x17":
                        if _has_7z_aes_coder(nh):
                            return True
                        py7zr_mod = _dl_attr("py7zr", py7zr, _ORIG_PY7ZR)
                        if py7zr_mod is not None:
                            try:
                                with py7zr_mod.SevenZipFile(_win_long_fs_path(archive_path), mode="r") as sz_probe:
                                    if hasattr(sz_probe, "needs_password"):
                                        return bool(sz_probe.needs_password())
                            except Exception as sz_exc:
                                if "password" in type(sz_exc).__name__.lower() or "password" in str(sz_exc).lower():
                                    return True
                        return None
                    return None
            if size > 8192:
                tail_len = min(65536, size)
                fp.seek(size - tail_len)
                tail = fp.read(tail_len)
            else:
                tail = head
        return detect_archive_encryption(head, tail_bytes=tail, total_bytes=size)
    except OSError:
        return None


_ORIG_DETECT_FILE_ENC = detect_archive_file_encryption


def _has_unsafe_member_colon(member_name: str) -> bool:
    """Reject drive-prefixed (`C:foo`) or NTFS Alternate Data Stream (`file.txt:stream`) archive member paths."""
    return any(":" in seg for seg in re.split(r"[\\/]+", member_name) if seg)


def _sanitize_archive_member_for_windows(member_name: str) -> tuple[str, bool]:
    """Sanitize Windows-hostile characters/trailing dots/reserved device names in validated relative member paths."""
    if _has_unsafe_member_colon(member_name):
        raise ValueError(f"Unsafe archive path: {member_name}")
    raw = member_name.replace("\\", "/")
    if raw.startswith("/"):
        raise ValueError(f"Unsafe archive path: {member_name}")
    is_dir = raw.endswith("/")
    segs = [s for s in raw.split("/") if s and s != "."]
    if not segs:
        return "", is_dir
    out_segs: list[str] = []
    changed = "\\" in member_name
    for seg in segs:
        if seg == "..":
            raise ValueError(f"Unsafe archive path: {member_name}")
        cleaned = re.sub(r'[<>"|?*\x00-\x1f]+', "_", seg).rstrip(" .")
        if not cleaned:
            cleaned = "_"
        stem0 = cleaned.split(".", 1)[0].rstrip(" ")
        if stem0 and _WIN_MEMBER_RESERVED_RE.fullmatch(stem0):
            cleaned = f"_{cleaned}"
        if cleaned != seg:
            changed = True
        out_segs.append(cleaned)
    return "/".join(out_segs), changed


def _sanitize_tar_symlink_target_for_windows(linkname: str) -> tuple[str, bool]:
    """Sanitize non-parent segments of a relative symlink target on Windows while preserving `..` traversal checks."""
    if _has_unsafe_member_colon(linkname):
        raise ValueError(f"Unsafe tar link target: {linkname}")
    raw = linkname.replace("\\", "/")
    if raw.startswith("/"):
        raise ValueError(f"Unsafe tar link target: {linkname}")
    changed = "\\" in linkname
    out_segs: list[str] = []
    for seg in raw.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            out_segs.append("..")
            continue
        cleaned = re.sub(r'[<>"|?*\x00-\x1f]+', "_", seg).rstrip(" .")
        if not cleaned:
            cleaned = "_"
        stem0 = cleaned.split(".", 1)[0].rstrip(" ")
        if stem0 and _WIN_MEMBER_RESERVED_RE.fullmatch(stem0):
            cleaned = f"_{cleaned}"
        if cleaned != seg:
            changed = True
        out_segs.append(cleaned)
    return "/".join(out_segs), changed


def _safe_extract_zip(
    archive_path: Path,
    dest_dir: Path,
    password: str = "",
    cancel_check: Callable[[], bool] | None = None,
) -> None:
    dest_resolved = dest_dir.resolve()
    pwd_bytes = password.encode("utf-8") if password else None
    is_win_mode = os.name == "nt" or sys.platform == "win32"
    real_nt_fs = os.name == "nt" and "nt" in sys.builtin_module_names
    ensure_space = _dl_attr("_ensure_disk_space", _ensure_disk_space, _ORIG_ENSURE_DISK_SPACE, "aether_dl.fs_io")
    with _open_with_win_lock_retry(lambda: zipfile.ZipFile(_win_long_fs_path(archive_path), "r")) as zf:
        infos = zf.infolist()
        total_uncompressed = 0
        member_targets: list[tuple[zipfile.ZipInfo, Path, bool, bool]] = []
        for member in infos:
            if is_win_mode and _has_unsafe_member_colon(member.filename):
                raise ValueError(f"Unsafe zip path: {member.filename}")
            norm_raw = member.filename.replace("\\", "/")
            raw_parts = [p for p in norm_raw.split("/") if p]
            if norm_raw.startswith("/") or any(p == ".." for p in raw_parts):
                raise ValueError(f"Unsafe zip path: {member.filename}")
            is_dir_member = member.is_dir() or member.filename.endswith("\\")
            rel_path = member.filename
            needs_manual_write = False
            if is_win_mode:
                san_rel, was_changed = _sanitize_archive_member_for_windows(member.filename)
                if not san_rel:
                    continue
                rel_path = san_rel
                needs_manual_write = was_changed or member.filename.endswith("\\")
            elif not raw_parts:
                continue
            target = (dest_dir / rel_path).resolve()
            if not target.is_relative_to(dest_resolved):
                raise ValueError(f"Unsafe zip path: {member.filename}")
            if real_nt_fs and len(os.fspath(target)) >= 235:
                needs_manual_write = True
            total_uncompressed += max(0, int(member.file_size))
            member_targets.append((member, target, needs_manual_write, is_dir_member))
        ensure_space(dest_dir, total_uncompressed)
        for member, target, manual_write, is_dir_member in member_targets:
            if cancel_check is not None and cancel_check():
                raise _DownloadCancelled()
            if not manual_write:
                zf.extract(member, dest_dir, pwd=pwd_bytes)
                continue
            if is_dir_member:
                os.makedirs(_win_long_fs_path(target), exist_ok=True)
                continue
            os.makedirs(_win_long_fs_path(target.parent), exist_ok=True)
            with zf.open(member, "r", pwd=pwd_bytes) as src_fp, open(_win_long_fs_path(target), "wb") as dst_fp:
                shutil.copyfileobj(src_fp, dst_fp, length=256 * 1024)


def _validate_and_unpack_tar_handle(
    tf: tarfile.TarFile,
    dest_dir: Path,
    dest_resolved: Path,
    *,
    streaming: bool = False,
    cancel_check: Callable[[], bool] | None = None,
) -> None:
    is_win_mode = os.name == "nt" or sys.platform == "win32"
    real_nt_fs = os.name == "nt" and "nt" in sys.builtin_module_names
    use_filter = hasattr(tarfile, "data_filter")
    ensure_space = _dl_attr("_ensure_disk_space", _ensure_disk_space, _ORIG_ENSURE_DISK_SPACE, "aether_dl.fs_io")

    def _validate_tar_member(member: tarfile.TarInfo) -> Path:
        if is_win_mode and _has_unsafe_member_colon(member.name):
            raise ValueError(f"Unsafe tar path: {member.name}")
        norm_raw = member.name.replace("\\", "/")
        if norm_raw.startswith("/") or any(p == ".." for p in norm_raw.split("/") if p):
            raise ValueError(f"Unsafe tar path: {member.name}")
        eff_name = member.name
        if is_win_mode:
            san_rel, changed = _sanitize_archive_member_for_windows(member.name)
            if san_rel:
                eff_name = san_rel
                if changed:
                    member.name = san_rel + ("/" if (member.isdir() and norm_raw.endswith("/")) else "")
            elif all(not s or s == "." for s in norm_raw.split("/")):
                eff_name = "."
        target = (dest_dir / eff_name).resolve()
        if not target.is_relative_to(dest_resolved):
            raise ValueError(f"Unsafe tar path: {member.name}")
        if member.isdev() or member.isfifo():
            raise ValueError(f"Unsafe tar special file: {member.name}")
        if member.issym() or member.islnk():
            if is_win_mode and _has_unsafe_member_colon(member.linkname):
                raise ValueError(f"Unsafe tar link target: {member.name} -> {member.linkname}")
            ln_raw = member.linkname.replace("\\", "/")
            if ln_raw.startswith("/"):
                raise ValueError(f"Unsafe tar link target: {member.name} -> {member.linkname}")
            eff_ln = member.linkname
            if member.islnk():
                if any(p == ".." for p in ln_raw.split("/") if p):
                    raise ValueError(f"Unsafe tar link target: {member.name} -> {member.linkname}")
                if is_win_mode:
                    san_ln, ln_changed = _sanitize_archive_member_for_windows(member.linkname)
                    if san_ln:
                        eff_ln = san_ln
                        if ln_changed:
                            member.linkname = san_ln
                link_base = dest_dir
            else:
                if is_win_mode:
                    san_ln, ln_changed = _sanitize_tar_symlink_target_for_windows(member.linkname)
                    if san_ln:
                        eff_ln = san_ln
                        if ln_changed:
                            member.linkname = san_ln
                link_base = target.parent
            link_target = (link_base / eff_ln).resolve()
            if not link_target.is_relative_to(dest_resolved):
                raise ValueError(f"Unsafe tar link target: {member.name} -> {member.linkname}")
        return target

    if streaming:
        for member in tf:
            if cancel_check is not None and cancel_check():
                raise _DownloadCancelled()
            target = _validate_tar_member(member)
            ensure_space(dest_dir, max(0, int(member.size)))
            extract_dest: Path | str = (
                _win_long_fs_path(dest_dir, force=True) if (real_nt_fs and len(os.fspath(target)) >= 235) else dest_dir
            )
            if use_filter:
                tf.extract(member, extract_dest, filter="data")
            else:
                tf.extract(member, extract_dest)
        return

    members = tf.getmembers()
    total_uncompressed = 0
    for member in members:
        _validate_tar_member(member)
        total_uncompressed += max(0, int(member.size))
    ensure_space(dest_dir, total_uncompressed)
    for member in members:
        if cancel_check is not None and cancel_check():
            raise _DownloadCancelled()
        target = _validate_tar_member(member)
        extract_dest = (
            _win_long_fs_path(dest_dir, force=True) if (real_nt_fs and len(os.fspath(target)) >= 235) else dest_dir
        )
        if use_filter:
            tf.extract(member, extract_dest, filter="data")
        else:
            tf.extract(member, extract_dest)


def _safe_extract_tar(
    archive_path: Path,
    dest_dir: Path,
    cancel_check: Callable[[], bool] | None = None,
) -> None:
    dest_resolved = dest_dir.resolve()
    low_name = archive_path.name.lower()
    is_zst = low_name.endswith((".tar.zst", ".tzst"))
    zstd_mod = _dl_attr("zstandard", zstandard, _ORIG_ZSTANDARD)
    try:
        with _open_with_win_lock_retry(lambda: tarfile.open(_win_long_fs_path(archive_path), "r:*")) as tf:
            _validate_and_unpack_tar_handle(
                tf,
                dest_dir,
                dest_resolved,
                streaming=False,
                cancel_check=cancel_check,
            )
            return
    except tarfile.ReadError:
        if not is_zst or zstd_mod is None:
            raise

    with _open_with_win_lock_retry(lambda: open(_win_long_fs_path(archive_path), "rb")) as raw_fp:
        dctx = zstd_mod.ZstdDecompressor()
        with dctx.stream_reader(raw_fp) as zst_stream:
            with tarfile.open(fileobj=zst_stream, mode="r|") as tf_stream:
                _validate_and_unpack_tar_handle(
                    tf_stream,
                    dest_dir,
                    dest_resolved,
                    streaming=True,
                    cancel_check=cancel_check,
                )


_ORIG_SAFE_EXTRACT_TAR = _safe_extract_tar


def _safe_extract_py7zr(
    archive_path: Path,
    dest_dir: Path,
    password: str = "",
    cancel_check: Callable[[], bool] | None = None,
) -> None:
    """Pure-Python `.7z` (including 7zAES password-protected) extractor fallback via `py7zr`."""
    py7zr_mod = _dl_attr("py7zr", py7zr, _ORIG_PY7ZR)
    if py7zr_mod is None:
        raise RuntimeError("py7zr not installed")
    dest_resolved = dest_dir.resolve()
    is_win_mode = os.name == "nt" or sys.platform == "win32"
    real_nt_fs = os.name == "nt" and "nt" in sys.builtin_module_names
    pw_arg = password if password else None
    ensure_space = _dl_attr("_ensure_disk_space", _ensure_disk_space, _ORIG_ENSURE_DISK_SPACE, "aether_dl.fs_io")
    with _open_with_win_lock_retry(lambda: py7zr_mod.SevenZipFile(_win_long_fs_path(archive_path), mode="r", password=pw_arg)) as szf:
        if cancel_check is not None and cancel_check():
            raise _DownloadCancelled()
        needs_pw = bool(hasattr(szf, "needs_password") and szf.needs_password())
        if needs_pw and not pw_arg:
            raise _ArchivePasswordError(
                "Archive is password-protected (add passwords in Settings → Archive Passwords)"
            )
        infos = szf.list()
        total_uncompressed = 0
        max_target_len = 0
        for info in infos:
            fname = str(getattr(info, "filename", "") or "")
            if bool(getattr(info, "is_symlink", False)):
                raise ValueError(f"Unsafe 7z symlink: {fname}")
            if is_win_mode and _has_unsafe_member_colon(fname):
                raise ValueError(f"Unsafe 7z path: {fname}")
            norm_raw = fname.replace("\\", "/")
            if norm_raw.startswith("/") or any(p == ".." for p in norm_raw.split("/") if p):
                raise ValueError(f"Unsafe 7z path: {fname}")
            eff_rel = fname
            if is_win_mode:
                san_rel, _was_changed = _sanitize_archive_member_for_windows(fname)
                if san_rel:
                    eff_rel = san_rel
            target = (dest_dir / eff_rel).resolve()
            if not target.is_relative_to(dest_resolved):
                raise ValueError(f"Unsafe 7z path: {fname}")
            max_target_len = max(max_target_len, len(os.fspath(target)))
            total_uncompressed += max(0, int(getattr(info, "uncompressed", 0) or 0))
        for f_entry in getattr(szf, "files", ()) or ():
            raw_fn = str(getattr(f_entry, "filename", "") or "")
            if bool(getattr(f_entry, "is_symlink", False)):
                raise ValueError(f"Unsafe 7z symlink: {raw_fn}")
            if is_win_mode and raw_fn:
                san_fn, fn_changed = _sanitize_archive_member_for_windows(raw_fn)
                if fn_changed and san_fn:
                    f_info = getattr(f_entry, "_file_info", None)
                    if isinstance(f_info, dict):
                        f_info["filename"] = san_fn
                    else:
                        try:
                            f_entry.filename = san_fn
                        except AttributeError:
                            pass
        ensure_space(dest_dir, total_uncompressed)
        if cancel_check is not None and cancel_check():
            raise _DownloadCancelled()
        extract_target: Path | str = (
            _win_long_fs_path(dest_dir, force=True) if (real_nt_fs and max_target_len >= 235) else dest_dir
        )
        try:
            szf.extractall(path=extract_target)
        except (_DownloadCancelled, _InsufficientDiskSpaceError, ValueError, OSError):
            raise
        except Exception as exc:
            if needs_pw:
                raise _ArchivePasswordError("Incorrect archive password") from exc
            raise


def _run_extractor_cmd(
    cmd: list[str],
    *,
    register_proc: Callable[[subprocess.Popen[bytes]], None] | None = None,
    unregister_proc: Callable[[subprocess.Popen[bytes]], None] | None = None,
    cancel_check: Callable[[], bool] | None = None,
) -> None:
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        **_popen_session_kwargs(),
    )
    if register_proc:
        register_proc(proc)
    try:
        deadline = time.monotonic() + 1800.0
        stderr_b: bytes = b""
        while True:
            if cancel_check is not None and cancel_check():
                _kill_process_tree(proc)
                raise _DownloadCancelled()
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                _kill_process_tree(proc)
                raise subprocess.TimeoutExpired(cmd, 1800)
            slice_t = min(0.5, rem) if cancel_check is not None else rem
            try:
                _, stderr_b = proc.communicate(timeout=slice_t)
                break
            except subprocess.TimeoutExpired:
                if cancel_check is None:
                    _kill_process_tree(proc)
                    raise
                continue
        if proc.returncode != 0:
            err_txt = (stderr_b or b"").decode("utf-8", errors="replace").strip()
            tool_name = re.split(r"[\\/]", str(cmd[0]))[-1] if cmd else "extractor"
            snippet = err_txt[-400:] if len(err_txt) > 400 else err_txt
            detail = f": {snippet}" if snippet else ""
            raise RuntimeError(f"{tool_name} failed (exit {proc.returncode}){detail}")
    except BaseException:
        if proc.poll() is None:
            _kill_process_tree(proc)
        raise
    finally:
        if proc.stderr is not None:
            try:
                proc.stderr.close()
            except Exception:
                pass
        if unregister_proc:
            unregister_proc(proc)


_ORIG_RUN_EXTRACTOR_CMD = _run_extractor_cmd
_ORIG_SAFE_EXTRACT_ZIP = _safe_extract_zip
_ORIG_SAFE_EXTRACT_PY7ZR = _safe_extract_py7zr


def _strip_symlinks_in_tree(root_dir: Path) -> None:
    """Recursively strip any symlinks inside an isolated staging directory without following them."""
    stack: list[Path] = [root_dir]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(_win_long_fs_path(cur)) as it:
                entries = list(it)
        except OSError:
            continue
        for entry in entries:
            child = cur / entry.name
            try:
                if entry.is_symlink():
                    _safe_unlink(child)
                    continue
                if entry.is_dir(follow_symlinks=False):
                    stack.append(child)
            except OSError:
                pass


def _merge_staged_tree(stage_dir: Path, dest_dir: Path, *, _dest_root: Path | None = None) -> None:
    """Move extracted contents from an isolated staging directory into a pre-existing destination folder safely."""
    _fs_mkdir(dest_dir, parents=True, exist_ok=True)
    root_res = (_dest_root or dest_dir).resolve()
    if not dest_dir.resolve().is_relative_to(root_res):
        raise ValueError("Refusing to merge staged extraction outside destination directory")
    try:
        with os.scandir(_win_long_fs_path(stage_dir)) as it:
            children = [stage_dir / entry.name for entry in it]
    except OSError:
        children = list(stage_dir.iterdir())
    for child in children:
        if _fs_is_symlink(child):
            _safe_unlink(child)
            continue
        target = dest_dir / child.name
        if _fs_is_symlink(target):
            _safe_unlink(target)
        if _fs_is_dir(child):
            if _fs_exists(target) and not _fs_is_dir(target):
                _safe_unlink(target)
            _merge_staged_tree(child, target, _dest_root=root_res)
            _safe_rmtree(child)
        else:
            if _fs_exists(target):
                if _fs_is_dir(target):
                    _safe_rmtree(target)
                else:
                    _safe_unlink(target)
            shutil.move(os.fspath(_win_long_fs_path(child)), os.fspath(_win_long_fs_path(target)))


def extract_archive(
    archive_path: Path,
    *,
    passwords: list[str] | None = None,
    register_proc: Callable[[subprocess.Popen[bytes]], None] | None = None,
    unregister_proc: Callable[[subprocess.Popen[bytes]], None] | None = None,
    cancel_check: Callable[[], bool] | None = None,
    _depth: int = 0,
) -> Path | None:
    """Auto-extract supported single and multi-part archives into a sibling subfolder."""
    if _fs_is_symlink(archive_path) or not _fs_is_file(archive_path):
        return None
    name = archive_path.name
    if not _is_extractable_archive_name(name):
        return None

    split_info = _split_archive_info(name)
    if split_info is not None and split_info[1] > 1:
        # Continuation volume (.part2.rar, .7z.002, .r00, .z01, etc.) — extracted via volume 1
        return None

    stem_dir_name = _archive_stem(archive_path)
    parent_res = archive_path.parent.resolve()
    final_dest_dir = archive_path.parent / stem_dir_name
    if _fs_is_symlink(final_dest_dir) or (_fs_exists(final_dest_dir) and not _fs_is_dir(final_dest_dir)):
        idx_c = 1
        while True:
            alt_dest = archive_path.parent / (
                f"{stem_dir_name}_extracted" if idx_c == 1 else f"{stem_dir_name}_extracted_{idx_c}"
            )
            if not _fs_is_symlink(alt_dest) and (not _fs_exists(alt_dest) or _fs_is_dir(alt_dest)):
                final_dest_dir = alt_dest
                break
            idx_c += 1
    if not final_dest_dir.resolve().is_relative_to(parent_res):
        raise ValueError("Refusing to extract archive outside destination directory")
    dest_existed = _fs_exists(final_dest_dir)
    # Always extract into an isolated sibling staging directory so external CLIs (7z/unrar/bsdtar/unzip)
    # can never overwrite live files or plant symlinks directly into final_dest_dir before sanitization.
    staged_tmp = archive_path.parent / f".__aether_extract_{uuid.uuid4().hex[:8]}"
    try:
        res = _extract_archive_into(
            archive_path,
            staged_tmp,
            dest_existed=False,
            passwords=passwords,
            register_proc=register_proc,
            unregister_proc=unregister_proc,
            cancel_check=cancel_check,
        )
    except BaseException:
        if _fs_is_dir(staged_tmp) or _fs_is_symlink(staged_tmp):
            _safe_rmtree(staged_tmp)
        raise

    if res is None:
        if _fs_is_dir(staged_tmp) or _fs_is_symlink(staged_tmp):
            _safe_rmtree(staged_tmp)
        return None

    try:
        if _fs_is_dir(staged_tmp):
            _strip_symlinks_in_tree(staged_tmp)
        if not dest_existed and not _fs_exists(final_dest_dir) and not _fs_is_symlink(final_dest_dir):
            try:
                os.rename(_win_long_fs_path(staged_tmp), _win_long_fs_path(final_dest_dir))
            except OSError:
                _merge_staged_tree(staged_tmp, final_dest_dir)
        else:
            _merge_staged_tree(staged_tmp, final_dest_dir)
    finally:
        if _fs_is_dir(staged_tmp) or _fs_is_symlink(staged_tmp):
            _safe_rmtree(staged_tmp)

    # Best-effort bounded nested-archive unwrap (e.g., outer.zip wrapping a single inner.zip/.tar/.7z)
    if _depth < 2 and _fs_is_dir(final_dest_dir):
        try:
            entries = [p for p in final_dest_dir.iterdir() if not p.name.startswith(".__aether_")]
            if (
                len(entries) == 1
                and not _fs_is_symlink(entries[0])
                and _fs_is_file(entries[0])
                and _is_extractable_archive_name(entries[0].name)
                and _split_archive_info(entries[0].name) is None
            ):
                try:
                    extract_archive(
                        entries[0],
                        passwords=passwords,
                        register_proc=register_proc,
                        unregister_proc=unregister_proc,
                        cancel_check=cancel_check,
                        _depth=_depth + 1,
                    )
                except (_DownloadCancelled, _InsufficientDiskSpaceError):
                    raise
                except Exception:
                    pass
        except (_DownloadCancelled, _InsufficientDiskSpaceError):
            raise
        except OSError:
            pass
    return final_dest_dir


def _extract_archive_into(
    archive_path: Path,
    dest_dir: Path,
    *,
    dest_existed: bool,
    passwords: list[str] | None = None,
    register_proc: Callable[[subprocess.Popen[bytes]], None] | None = None,
    unregister_proc: Callable[[subprocess.Popen[bytes]], None] | None = None,
    cancel_check: Callable[[], bool] | None = None,
) -> Path | None:
    name = archive_path.name
    lower = name.lower()

    def _cleanup_failed_dest() -> None:
        if not dest_existed and (_fs_is_dir(dest_dir) or _fs_is_symlink(dest_dir)):
            _safe_rmtree(dest_dir)

    def _reset_dest_for_attempt() -> None:
        if not dest_existed and (_fs_is_dir(dest_dir) or _fs_is_symlink(dest_dir)):
            _safe_rmtree(dest_dir)
        _fs_mkdir(dest_dir, parents=True, exist_ok=True)

    def _abort_if_cancelled() -> None:
        if cancel_check is not None and cancel_check():
            _cleanup_failed_dest()
            raise _DownloadCancelled()

    _abort_if_cancelled()

    find_7z_fn = _dl_attr("find_7z", find_7z, _ORIG_FIND_7Z, "aether_dl.platform_utils")
    find_binary_fn = _dl_attr("find_binary", find_binary, _ORIG_FIND_BINARY, "aether_dl.platform_utils")
    find_bsdtar_fn = _dl_attr("find_bsdtar", find_bsdtar, _ORIG_FIND_BSDTAR, "aether_dl.platform_utils")
    find_unrar_fn = _dl_attr("find_unrar", find_unrar, _ORIG_FIND_UNRAR, "aether_dl.platform_utils")
    detect_enc_fn = _dl_attr(
        "detect_archive_file_encryption",
        detect_archive_file_encryption,
        _ORIG_DETECT_FILE_ENC,
    )
    extract_tar_fn = _dl_attr("_safe_extract_tar", _safe_extract_tar, _ORIG_SAFE_EXTRACT_TAR)
    extract_zip_fn = _dl_attr("_safe_extract_zip", _safe_extract_zip, _ORIG_SAFE_EXTRACT_ZIP)
    extract_py7zr_fn = _dl_attr("_safe_extract_py7zr", _safe_extract_py7zr, _ORIG_SAFE_EXTRACT_PY7ZR)
    run_cmd_fn = _dl_attr("_run_extractor_cmd", _run_extractor_cmd, _ORIG_RUN_EXTRACTOR_CMD)
    ensure_space_fn = _dl_attr("_ensure_disk_space", _ensure_disk_space, _ORIG_ENSURE_DISK_SPACE, "aether_dl.fs_io")
    py7zr_mod = _dl_attr("py7zr", py7zr, _ORIG_PY7ZR)

    sevenz = find_7z_fn()
    bsdtar_bin = find_binary_fn("bsdtar") or find_bsdtar_fn()

    if lower.endswith((".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2", ".tbz2", ".tar.zst", ".tzst", ".tar")):
        _fs_mkdir(dest_dir, parents=True, exist_ok=True)
        try:
            extract_tar_fn(archive_path, dest_dir, cancel_check=cancel_check)
            return dest_dir
        except (_DownloadCancelled, _InsufficientDiskSpaceError, ValueError, _TAR_FILTER_ERR):
            _cleanup_failed_dest()
            raise
        except Exception as tar_exc:
            if (
                lower.endswith((".tar.zst", ".tzst"))
                and isinstance(tar_exc, (tarfile.ReadError, _TAR_COMPRESSION_ERR))
                and (bsdtar_bin or sevenz)
            ):
                _tz_run_kw: dict[str, Any] = {
                    "register_proc": register_proc,
                    "unregister_proc": unregister_proc,
                }
                if cancel_check is not None and callable_accepts_kwarg(run_cmd_fn, "cancel_check"):
                    _tz_run_kw["cancel_check"] = cancel_check
                if bsdtar_bin:
                    _abort_if_cancelled()
                    _reset_dest_for_attempt()
                    try:
                        run_cmd_fn(
                            [bsdtar_bin, "-xf", _norm_cli_path(archive_path), "-C", _norm_cli_path(dest_dir)],
                            **_tz_run_kw,
                        )
                        return dest_dir
                    except (_DownloadCancelled, _InsufficientDiskSpaceError, ValueError, _TAR_FILTER_ERR):
                        _cleanup_failed_dest()
                        raise
                    except Exception:
                        _abort_if_cancelled()
                if sevenz:
                    _abort_if_cancelled()
                    _reset_dest_for_attempt()
                    try:
                        run_cmd_fn(
                            [sevenz, "x", "-y", "-p", f"-o{_norm_cli_path(dest_dir)}", _norm_cli_path(archive_path)],
                            **_tz_run_kw,
                        )
                        inner_tars = [
                            p for p in dest_dir.iterdir()
                            if not _fs_is_symlink(p) and _fs_is_file(p) and p.name.lower().endswith(".tar")
                        ]
                        if len(inner_tars) == 1:
                            inner_t = inner_tars[0]
                            extract_tar_fn(inner_t, dest_dir, cancel_check=cancel_check)
                            try:
                                _safe_unlink(inner_t)
                            except OSError:
                                pass
                        return dest_dir
                    except (_DownloadCancelled, _InsufficientDiskSpaceError, ValueError, _TAR_FILTER_ERR):
                        _cleanup_failed_dest()
                        raise
                    except Exception:
                        _abort_if_cancelled()
            _cleanup_failed_dest()
            raise tar_exc

    clean_pwds: list[str] = []
    seen_pwds: set[str] = set()
    for p in passwords or []:
        s = str(p).rstrip("\r\n")
        if s.strip() and s not in seen_pwds:
            seen_pwds.add(s)
            clean_pwds.append(s)

    is_encrypted = detect_enc_fn(archive_path) is True
    if is_encrypted and not clean_pwds:
        raise _ArchivePasswordError(
            "Archive is password-protected (add passwords in Settings → Archive Passwords)"
        )

    candidates = (clean_pwds + [""]) if is_encrypted else ([""] + clean_pwds)
    last_exc: Exception | None = None

    def _invoke_run_cmd(cmd: list[str]) -> None:
        run_kw_all: dict[str, Any] = {
            "register_proc": register_proc,
            "unregister_proc": unregister_proc,
        }
        if cancel_check is not None and callable_accepts_kwarg(run_cmd_fn, "cancel_check"):
            run_kw_all["cancel_check"] = cancel_check
        run_cmd_fn(cmd, **run_kw_all)

    def _run_7z(pw: str, src: Path | None = None) -> None:
        assert sevenz is not None
        # Always pass -p (even empty -p) so 7z exits immediately instead of hanging 30m on /dev/tty or CONIN$
        cmd = [sevenz, "x", "-y", f"-p{pw}", f"-o{_norm_cli_path(dest_dir)}", _norm_cli_path(src if src is not None else archive_path)]
        _invoke_run_cmd(cmd)

    def _run_bsdtar(pw: str, src: Path | None = None) -> None:
        assert bsdtar_bin is not None
        cmd = [bsdtar_bin]
        if pw:
            cmd.extend(["--passphrase", pw])
        cmd.extend(["-xf", _norm_cli_path(src if src is not None else archive_path), "-C", _norm_cli_path(dest_dir)])
        _invoke_run_cmd(cmd)

    def _is_non_password_fatal(exc: Exception) -> bool:
        if isinstance(exc, _InsufficientDiskSpaceError):
            return True
        msg = str(exc or "").lower()
        if any(
            tok in msg
            for tok in (
                "wrong password",
                "incorrect password",
                "bad password",
                "password required",
                "passphrase",
                "encrypted",
                "cannot open encrypted",
            )
        ):
            return False
        return any(
            tok in msg
            for tok in (
                "no space left on device",
                "disk full",
                "cannot find volume",
                "missing volume",
                "unexpected end of archive",
                "is not a zip file",
                "not a rar archive",
                "cannot open the file as archive",
                "headers error",
            )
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
        if isinstance(last_exc, RuntimeError):
            return last_exc
        if last_exc is not None:
            return RuntimeError(str(last_exc))
        return RuntimeError("Archive extraction failed")

    def _join_byte_split_volumes(base_inner: str) -> Path | None:
        """Reassemble contiguous `.001/.002/...` byte-split volumes into a hidden temp file (None when absent)."""
        vols: list[Path] = []
        vol_idx = 1
        total_vol_bytes = 0
        while True:
            cand_v = archive_path.parent / f"{base_inner}.{vol_idx:03d}"
            if not _fs_is_file(cand_v):
                if _fs_exists(Path(f"{cand_v}.aetherpart")) or any(
                    _fs_exists(archive_path.parent / f"{base_inner}.{later_idx:03d}")
                    for later_idx in range(vol_idx + 1, vol_idx + 16)
                ):
                    _cleanup_failed_dest()
                    raise RuntimeError(f"Missing split archive volume: {cand_v.name}")
                break
            vols.append(cand_v)
            total_vol_bytes += _fs_stat(cand_v).st_size
            vol_idx += 1
        if not vols:
            return None
        ensure_space_fn(archive_path.parent, total_vol_bytes)
        safe_inner = sanitize_filename(base_inner, "joined.bin", unquote_name=False)
        join_prefix = f".__aether_joined_{uuid.uuid4().hex[:8]}_"
        max_inner_bytes = max(16, 220 - len(join_prefix.encode("utf-8")))
        if len(safe_inner.encode("utf-8")) > max_inner_bytes:
            inner_low = safe_inner.lower()
            inner_ext = ""
            for me in (".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst"):
                if inner_low.endswith(me):
                    inner_ext = safe_inner[-len(me) :]
                    break
            if not inner_ext:
                _, inner_ext = os.path.splitext(safe_inner)
                if len(inner_ext.encode("utf-8")) > 24:
                    inner_ext = ""
            inner_stem = safe_inner[: len(safe_inner) - len(inner_ext)] if inner_ext else safe_inner
            trimmed_inner = inner_stem.encode("utf-8")[: max(1, max_inner_bytes - len(inner_ext.encode("utf-8")))].decode("utf-8", errors="ignore").rstrip(" .") or "joined"
            safe_inner = f"{trimmed_inner}{inner_ext}"
        joined_tmp = archive_path.parent / f"{join_prefix}{safe_inner}"
        try:
            with open(_win_long_fs_path(joined_tmp), "wb") as out_fp:
                for vp in vols:
                    if cancel_check is not None and cancel_check():
                        raise _DownloadCancelled()
                    with open(_win_long_fs_path(vp), "rb") as in_fp:
                        while True:
                            if cancel_check is not None and cancel_check():
                                raise _DownloadCancelled()
                            blk = in_fp.read(512 * 1024)
                            if not blk:
                                break
                            out_fp.write(blk)
        except BaseException:
            try:
                _safe_unlink(joined_tmp)
            except OSError:
                pass
            _cleanup_failed_dest()
            raise
        return joined_tmp

    if lower.endswith(".zip"):
        has_winzip_vols = False
        try:
            zip_base = archive_path.stem.lower()
            for sib in archive_path.parent.iterdir():
                m_wz = _WINZIP_VOL_RE.match(sib.name)
                if m_wz and m_wz.group("base").lower() == zip_base:
                    has_winzip_vols = True
                    break
        except OSError:
            pass
        if has_winzip_vols and not sevenz and not bsdtar_bin:
            _cleanup_failed_dest()
            raise RuntimeError("Split .zip/.z01 archives require 7-Zip (7z) or bsdtar to extract")
        unzip_bin = find_binary_fn("unzip")
        unsupported_aes = False
        unsupported_method = False
        for pw in candidates:
            if not has_winzip_vols:
                _abort_if_cancelled()
                _reset_dest_for_attempt()
                try:
                    extract_zip_fn(archive_path, dest_dir, password=pw, cancel_check=cancel_check)
                    return dest_dir
                except (_DownloadCancelled, _InsufficientDiskSpaceError):
                    _cleanup_failed_dest()
                    raise
                except ValueError:
                    _cleanup_failed_dest()
                    raise
                except NotImplementedError as exc:
                    last_exc = exc
                    if is_encrypted or "encrypt" in str(exc).lower():
                        unsupported_aes = True
                    else:
                        # Unencrypted Deflate64/LZMA/Zstd member: an unsupported method, not AES — keep `unzip` eligible
                        unsupported_method = True
                except Exception as exc:
                    _abort_if_cancelled()
                    last_exc = exc
                    if _is_non_password_fatal(exc):
                        _cleanup_failed_dest()
                        if isinstance(exc, RuntimeError):
                            raise
                        raise RuntimeError(str(exc)) from exc

            if sevenz:
                _abort_if_cancelled()
                _reset_dest_for_attempt()
                try:
                    _run_7z(pw)
                    return dest_dir
                except Exception as sz_exc:
                    _abort_if_cancelled()
                    last_exc = sz_exc
                    if _is_non_password_fatal(sz_exc):
                        _cleanup_failed_dest()
                        raise
            if bsdtar_bin and (pw or not is_encrypted):
                _abort_if_cancelled()
                _reset_dest_for_attempt()
                try:
                    _run_bsdtar(pw)
                    return dest_dir
                except Exception as bt_exc:
                    _abort_if_cancelled()
                    last_exc = bt_exc
                    if _is_non_password_fatal(bt_exc):
                        _cleanup_failed_dest()
                        raise
            if unzip_bin and not unsupported_aes and not has_winzip_vols:
                _abort_if_cancelled()
                _reset_dest_for_attempt()
                try:
                    uz_cmd = [unzip_bin, "-o"]
                    if pw:
                        uz_cmd.extend(["-P", pw])
                    uz_cmd.extend([_norm_cli_path(archive_path), "-d", _norm_cli_path(dest_dir)])
                    _invoke_run_cmd(uz_cmd)
                    return dest_dir
                except Exception as uz_exc:
                    _abort_if_cancelled()
                    last_exc = uz_exc
                    if _is_non_password_fatal(uz_exc):
                        _cleanup_failed_dest()
                        raise
        if unsupported_aes and not sevenz and not bsdtar_bin:
            _cleanup_failed_dest()
            raise _ArchivePasswordError(
                "Archive uses AES encryption; install 7z (p7zip) or bsdtar (libarchive) to extract it"
            )
        if unsupported_method and not unsupported_aes and not sevenz and not bsdtar_bin and not unzip_bin:
            _cleanup_failed_dest()
            raise RuntimeError(
                "Archive uses an unsupported ZIP compression method (e.g. Deflate64/LZMA/Zstandard); install 7-Zip or bsdtar to extract it"
            )
        raise _password_failure_error()

    is_split_rar_num = bool(re.search(r"\.rar\.\d{3}$", lower))
    is_split_zip_num = bool(re.search(r"\.zip\.\d{3}$", lower))
    is_split_tar_num = bool(
        re.search(r"\.(?:tgz|txz|tbz2|tzst|tar(?:\.(?:gz|xz|bz2|zst))?)\.\d{3}$", lower)
    )

    if lower.endswith(".rar") or is_split_rar_num:
        unrar = find_unrar_fn()
        if is_encrypted and not unrar and not sevenz:
            _cleanup_failed_dest()
            raise RuntimeError(
                "Encrypted RAR archives require 7-Zip or WinRAR (Windows tar.exe / bsdtar cannot decrypt RAR)"
            )
        if unrar or sevenz or bsdtar_bin:
            rar_src = archive_path
            rar_joined: Path | None = None

            def _ensure_joined_rar_src() -> Path:
                nonlocal rar_joined, rar_src
                if is_split_rar_num and rar_joined is None:
                    m_rar_split = _SPLIT_NUM_RE.match(name)
                    if m_rar_split is not None:
                        rar_joined = _join_byte_split_volumes(m_rar_split.group("base"))
                        if rar_joined is not None:
                            rar_src = rar_joined
                return rar_src

            def _run_unrar_file(src_path: Path, pw: str) -> None:
                assert unrar is not None
                unrar_name = re.split(r"[\\/]", str(unrar))[-1].lower()
                norm_arc = _norm_cli_path(src_path)
                norm_dest = _norm_cli_path(dest_dir)
                if unrar_name in ("unrar-free", "unrar-free.exe"):
                    rar_cmd = [unrar, "-x", "-f"]
                    if pw:
                        rar_cmd.append(f"-p{pw}")
                    rar_cmd.extend([norm_arc, norm_dest])
                else:
                    pw_arg = f"-p{pw}" if pw else "-p-"
                    sep_ch = (
                        "\\"
                        if ("\\" in norm_dest or (os.name == "nt" and "nt" in sys.builtin_module_names))
                        else os.sep
                    )
                    dest_with_sep = norm_dest if norm_dest.endswith(("\\", "/")) else (norm_dest + sep_ch)
                    rar_cmd = [unrar, "x", "-y", "-o+", "-ol-", pw_arg, norm_arc, dest_with_sep]
                _invoke_run_cmd(rar_cmd)

            if is_split_rar_num and not sevenz:
                # Byte-split `.rar.001/.002` (not native RAR volumes): reassemble into a temp `.rar` for unrar/bsdtar
                _ensure_joined_rar_src()
            # 7-Zip natively reassembles `.001` byte-splits, so it must run before unrar on `.rar.NNN`
            rar_tools = ("7z", "unrar", "bsdtar") if is_split_rar_num else ("unrar", "7z", "bsdtar")
            try:
                for pw in candidates:
                    for tool in rar_tools:
                        if tool == "unrar" and not (unrar and pw != "-"):
                            continue
                        if tool == "7z" and not sevenz:
                            continue
                        if tool == "bsdtar" and not (bsdtar_bin and not is_encrypted and not pw):
                            continue
                        _abort_if_cancelled()
                        _reset_dest_for_attempt()
                        try:
                            if tool == "7z":
                                _run_7z(pw)
                                if is_split_rar_num:
                                    # 7z treats `.rar.001` as a Split wrapper and only outputs `dest_dir/<name>.rar`
                                    # (ignoring `-p{pw}`); unpack that reassembled `.rar` directly and remove it so
                                    # wrong passwords fail loudly instead of being swallowed by nested-unwrap.
                                    inner_rars = [
                                        p for p in dest_dir.iterdir()
                                        if not _fs_is_symlink(p) and _fs_is_file(p) and p.name.lower().endswith(".rar")
                                    ]
                                    if len(inner_rars) == 1 and len(list(dest_dir.iterdir())) == 1:
                                        inner_enc = detect_enc_fn(inner_rars[0]) is True
                                        if inner_enc and not clean_pwds:
                                            _cleanup_failed_dest()
                                            raise _ArchivePasswordError(
                                                "Archive is password-protected (add passwords in Settings → Archive Passwords)"
                                            )
                                        reassembled_rar = dest_dir.parent / f".aether-unwrap-{uuid.uuid4().hex[:12]}.rar"
                                        _safe_replace(inner_rars[0], reassembled_rar)
                                        try:
                                            inner_cands = (clean_pwds + [""]) if inner_enc else candidates
                                            inner_ok = False
                                            inner_last: Exception | None = None
                                            for ipw in inner_cands:
                                                for itool in ("unrar", "7z", "bsdtar"):
                                                    if itool == "unrar" and not (unrar and ipw != "-"):
                                                        continue
                                                    if itool == "7z" and not sevenz:
                                                        continue
                                                    if itool == "bsdtar" and not (bsdtar_bin and not inner_enc and not ipw):
                                                        continue
                                                    _abort_if_cancelled()
                                                    _reset_dest_for_attempt()
                                                    try:
                                                        if itool == "unrar":
                                                            _run_unrar_file(reassembled_rar, ipw)
                                                        elif itool == "7z":
                                                            _run_7z(ipw, reassembled_rar)
                                                        else:
                                                            _run_bsdtar("", reassembled_rar)
                                                        inner_ok = True
                                                        break
                                                    except Exception as iexc:
                                                        _abort_if_cancelled()
                                                        inner_last = iexc
                                                        if _is_non_password_fatal(iexc):
                                                            _cleanup_failed_dest()
                                                            raise
                                                if inner_ok:
                                                    break
                                            if not inner_ok:
                                                is_encrypted = is_encrypted or bool(inner_enc)
                                                last_exc = inner_last
                                                _cleanup_failed_dest()
                                                raise _password_failure_error()
                                        finally:
                                            try:
                                                _safe_unlink(reassembled_rar)
                                            except OSError:
                                                pass
                            elif tool == "bsdtar":
                                _run_bsdtar("", _ensure_joined_rar_src())
                            else:
                                _run_unrar_file(_ensure_joined_rar_src(), pw)
                            return dest_dir
                        except (_ArchivePasswordError, _DownloadCancelled, _InsufficientDiskSpaceError, ValueError):
                            _cleanup_failed_dest()
                            raise
                        except Exception as exc:
                            _abort_if_cancelled()
                            last_exc = exc
                            if _is_non_password_fatal(exc):
                                _cleanup_failed_dest()
                                raise
                raise _password_failure_error()
            finally:
                if rar_joined is not None:
                    try:
                        _safe_unlink(rar_joined)
                    except OSError:
                        pass
        raise RuntimeError(
            "No RAR extractor available (install 7-Zip, WinRAR, or ensure Windows System32\\tar.exe / libarchive bsdtar is available)"
        )

    m_split_num = _SPLIT_NUM_RE.match(name)
    if lower.endswith(".7z") or m_split_num:
        has_py7zr = py7zr_mod is not None
        if lower.endswith(".7z") and is_encrypted and not sevenz and not has_py7zr:
            _cleanup_failed_dest()
            raise RuntimeError(
                "Encrypted 7z archives require 7-Zip or py7zr (Windows tar.exe / bsdtar cannot decrypt 7z)"
            )
        if lower.endswith(".7z") and (sevenz or has_py7zr or bsdtar_bin):
            for pw in candidates:
                prefer_py7zr = has_py7zr and (not is_encrypted) and (not pw)
                tools_7z = ("py7zr", "7z", "bsdtar") if prefer_py7zr else ("7z", "py7zr", "bsdtar")
                for tool_7z in tools_7z:
                    if tool_7z == "py7zr" and has_py7zr:
                        _abort_if_cancelled()
                        _reset_dest_for_attempt()
                        try:
                            extract_py7zr_fn(archive_path, dest_dir, password=pw, cancel_check=cancel_check)
                            return dest_dir
                        except (_DownloadCancelled, _InsufficientDiskSpaceError, ValueError):
                            _cleanup_failed_dest()
                            raise
                        except Exception as p7_exc:
                            _abort_if_cancelled()
                            last_exc = p7_exc
                            if not sevenz and _is_non_password_fatal(p7_exc):
                                _cleanup_failed_dest()
                                raise
                    elif tool_7z == "7z" and sevenz:
                        _abort_if_cancelled()
                        _reset_dest_for_attempt()
                        try:
                            _run_7z(pw)
                            return dest_dir
                        except (_DownloadCancelled, _InsufficientDiskSpaceError, ValueError):
                            _cleanup_failed_dest()
                            raise
                        except Exception as exc:
                            _abort_if_cancelled()
                            last_exc = exc
                            if _is_non_password_fatal(exc):
                                _cleanup_failed_dest()
                                raise
                    elif tool_7z == "bsdtar" and bsdtar_bin and not is_encrypted and not pw:
                        _abort_if_cancelled()
                        _reset_dest_for_attempt()
                        try:
                            _run_bsdtar("")
                            return dest_dir
                        except Exception as exc:
                            _abort_if_cancelled()
                            last_exc = exc
                            if _is_non_password_fatal(exc):
                                _cleanup_failed_dest()
                                raise
            raise _password_failure_error()

        if m_split_num:
            if sevenz:
                for pw in candidates:
                    _abort_if_cancelled()
                    _reset_dest_for_attempt()
                    try:
                        _run_7z(pw)
                        if is_split_zip_num:
                            # 7z treats `.zip.001` as a Split wrapper and only outputs `dest_dir/<name>.zip`
                            # (ignoring `-p{pw}`); unwrap it directly so encrypted `.zip.001` fails loudly if locked!
                            inner_zips = [
                                p for p in dest_dir.iterdir()
                                if not _fs_is_symlink(p) and _fs_is_file(p) and p.name.lower().endswith(".zip")
                            ]
                            if len(inner_zips) == 1 and len(list(dest_dir.iterdir())) == 1:
                                inner_enc_z = detect_enc_fn(inner_zips[0]) is True
                                if inner_enc_z and not clean_pwds:
                                    _cleanup_failed_dest()
                                    raise _ArchivePasswordError(
                                        "Archive is password-protected (add passwords in Settings → Archive Passwords)"
                                    )
                                reassembled_zip = dest_dir.parent / f".aether-unwrap-{uuid.uuid4().hex[:12]}.zip"
                                _safe_replace(inner_zips[0], reassembled_zip)
                                try:
                                    inner_cands_z = (clean_pwds + [""]) if inner_enc_z else candidates
                                    inner_ok_z = False
                                    inner_last_z: Exception | None = None
                                    for ipw in inner_cands_z:
                                        _abort_if_cancelled()
                                        _reset_dest_for_attempt()
                                        try:
                                            _run_7z(ipw, reassembled_zip)
                                            inner_ok_z = True
                                            break
                                        except Exception as iz_exc:
                                            _abort_if_cancelled()
                                            inner_last_z = iz_exc
                                            if _is_non_password_fatal(iz_exc):
                                                _cleanup_failed_dest()
                                                raise
                                        _reset_dest_for_attempt()
                                        try:
                                            extract_zip_fn(reassembled_zip, dest_dir, password=ipw, cancel_check=cancel_check)
                                            inner_ok_z = True
                                            break
                                        except (_DownloadCancelled, _InsufficientDiskSpaceError, ValueError):
                                            _cleanup_failed_dest()
                                            raise
                                        except Exception as iz_exc2:
                                            _abort_if_cancelled()
                                            inner_last_z = iz_exc2
                                            if _is_non_password_fatal(iz_exc2):
                                                _cleanup_failed_dest()
                                                raise
                                    if not inner_ok_z:
                                        is_encrypted = is_encrypted or bool(inner_enc_z)
                                        last_exc = inner_last_z
                                        _cleanup_failed_dest()
                                        raise _password_failure_error()
                                finally:
                                    try:
                                        _safe_unlink(reassembled_zip)
                                    except OSError:
                                        pass
                        if is_split_tar_num:
                            inner_files = [
                                p for p in dest_dir.iterdir()
                                if not _fs_is_symlink(p) and _fs_is_file(p)
                            ]
                            if len(inner_files) == 1 and inner_files[0].name.lower().endswith(
                                (".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2", ".tbz2", ".tar.zst", ".tzst", ".tar")
                            ):
                                reassembled = inner_files[0]
                                try:
                                    extract_tar_fn(reassembled, dest_dir, cancel_check=cancel_check)
                                except (tarfile.ReadError, _TAR_COMPRESSION_ERR):
                                    if not reassembled.name.lower().endswith((".tar.zst", ".tzst")):
                                        raise
                                    zst_ok = False
                                    if bsdtar_bin:
                                        try:
                                            _run_bsdtar("", reassembled)
                                            zst_ok = True
                                        except (_DownloadCancelled, _InsufficientDiskSpaceError, ValueError, _TAR_FILTER_ERR):
                                            raise
                                        except Exception:
                                            _abort_if_cancelled()
                                    if not zst_ok and sevenz:
                                        _run_7z("", reassembled)
                                        inner_tars = [
                                            p for p in dest_dir.iterdir()
                                            if not _fs_is_symlink(p) and _fs_is_file(p) and p.name.lower().endswith(".tar") and p != reassembled
                                        ]
                                        if len(inner_tars) == 1:
                                            inner_t = inner_tars[0]
                                            extract_tar_fn(inner_t, dest_dir, cancel_check=cancel_check)
                                            try:
                                                _safe_unlink(inner_t)
                                            except OSError:
                                                pass
                                        zst_ok = True
                                    if not zst_ok:
                                        raise
                                try:
                                    _safe_unlink(reassembled)
                                except OSError:
                                    pass
                        return dest_dir
                    except (_ArchivePasswordError, _DownloadCancelled, _InsufficientDiskSpaceError, ValueError, _TAR_FILTER_ERR):
                        _cleanup_failed_dest()
                        raise
                    except Exception as exc:
                        _abort_if_cancelled()
                        last_exc = exc
                        if _is_non_password_fatal(exc):
                            _cleanup_failed_dest()
                            raise
                raise _password_failure_error()

            # Pure-Python contiguous .001/.002/... byte-split volume reassembly fallback when 7-Zip is absent
            base_inner = m_split_num.group("base")
            if not base_inner.lower().endswith(".rar"):
                joined_tmp_opt = _join_byte_split_volumes(base_inner)
                if joined_tmp_opt is not None:
                    joined_tmp = joined_tmp_opt
                    try:
                        if not is_encrypted and detect_enc_fn(joined_tmp) is True:
                            is_encrypted = True
                            if not clean_pwds:
                                raise _ArchivePasswordError(
                                    "Archive is password-protected (add passwords in Settings → Archive Passwords)"
                                )
                            candidates = clean_pwds + [""]
                        joined_low = base_inner.lower()
                        if joined_low.endswith(".zip"):
                            split_unsupported_aes = False
                            for pw in candidates:
                                _abort_if_cancelled()
                                _reset_dest_for_attempt()
                                try:
                                    extract_zip_fn(joined_tmp, dest_dir, password=pw, cancel_check=cancel_check)
                                    break
                                except (_DownloadCancelled, _InsufficientDiskSpaceError, ValueError):
                                    raise
                                except NotImplementedError as z_ni:
                                    last_exc = z_ni
                                    if is_encrypted or "encrypt" in str(z_ni).lower():
                                        split_unsupported_aes = True
                                    if bsdtar_bin and (pw or not is_encrypted):
                                        _reset_dest_for_attempt()
                                        try:
                                            _invoke_run_cmd(
                                                [bsdtar_bin, "--passphrase", pw, "-xf", _norm_cli_path(joined_tmp), "-C", _norm_cli_path(dest_dir)]
                                                if pw
                                                else [bsdtar_bin, "-xf", _norm_cli_path(joined_tmp), "-C", _norm_cli_path(dest_dir)]
                                            )
                                            break
                                        except Exception as b_exc:
                                            _abort_if_cancelled()
                                            last_exc = b_exc
                                            if _is_non_password_fatal(b_exc):
                                                raise
                                except Exception as z_exc:
                                    _abort_if_cancelled()
                                    last_exc = z_exc
                                    if _is_non_password_fatal(z_exc):
                                        raise
                                    if bsdtar_bin and (pw or not is_encrypted):
                                        _reset_dest_for_attempt()
                                        try:
                                            _invoke_run_cmd(
                                                [bsdtar_bin, "--passphrase", pw, "-xf", _norm_cli_path(joined_tmp), "-C", _norm_cli_path(dest_dir)]
                                                if pw
                                                else [bsdtar_bin, "-xf", _norm_cli_path(joined_tmp), "-C", _norm_cli_path(dest_dir)]
                                            )
                                            break
                                        except Exception as b_exc:
                                            _abort_if_cancelled()
                                            last_exc = b_exc
                                            if _is_non_password_fatal(b_exc):
                                                raise
                            else:
                                if split_unsupported_aes and not bsdtar_bin:
                                    raise _ArchivePasswordError(
                                        "Archive uses AES encryption; install 7z (p7zip) or bsdtar (libarchive) to extract it"
                                    )
                                raise _password_failure_error()
                        elif joined_low.endswith(
                            (".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2", ".tbz2", ".tar.zst", ".tzst", ".tar")
                        ):
                            _reset_dest_for_attempt()
                            try:
                                extract_tar_fn(joined_tmp, dest_dir, cancel_check=cancel_check)
                            except (_DownloadCancelled, _InsufficientDiskSpaceError, ValueError, _TAR_FILTER_ERR):
                                raise
                            except (tarfile.ReadError, _TAR_COMPRESSION_ERR):
                                if joined_low.endswith((".tar.zst", ".tzst")) and bsdtar_bin:
                                    _reset_dest_for_attempt()
                                    _invoke_run_cmd(
                                        [bsdtar_bin, "-xf", _norm_cli_path(joined_tmp), "-C", _norm_cli_path(dest_dir)]
                                    )
                                else:
                                    raise
                        elif joined_low.endswith(".7z"):
                            if is_encrypted and not has_py7zr:
                                raise RuntimeError(
                                    "Encrypted split 7z archives require 7-Zip or py7zr (Windows tar.exe / bsdtar cannot decrypt 7z)"
                                )
                            if not has_py7zr and not bsdtar_bin:
                                raise RuntimeError("No 7-Zip / py7zr / bsdtar extractor available for split 7z archive")
                            for pw in candidates:
                                _abort_if_cancelled()
                                if has_py7zr:
                                    _reset_dest_for_attempt()
                                    try:
                                        extract_py7zr_fn(joined_tmp, dest_dir, password=pw, cancel_check=cancel_check)
                                        break
                                    except (_DownloadCancelled, _InsufficientDiskSpaceError, ValueError):
                                        raise
                                    except Exception as p7_exc:
                                        _abort_if_cancelled()
                                        last_exc = p7_exc
                                        if _is_non_password_fatal(p7_exc):
                                            raise
                                if bsdtar_bin and not is_encrypted and not pw:
                                    _reset_dest_for_attempt()
                                    try:
                                        _invoke_run_cmd(
                                            [bsdtar_bin, "-xf", _norm_cli_path(joined_tmp), "-C", _norm_cli_path(dest_dir)]
                                        )
                                        break
                                    except Exception as b_exc:
                                        _abort_if_cancelled()
                                        last_exc = b_exc
                                        if _is_non_password_fatal(b_exc):
                                            raise
                            else:
                                raise _password_failure_error()
                        else:
                            raise RuntimeError("No 7-Zip / bsdtar extractor available for split archive")
                    except BaseException:
                        try:
                            _safe_unlink(joined_tmp)
                        except OSError:
                            pass
                        _cleanup_failed_dest()
                        raise
                    try:
                        _safe_unlink(joined_tmp)
                    except OSError:
                        pass
                    return dest_dir

        raise RuntimeError(
            "No 7z archive extractor available (install 7-Zip or ensure Windows System32\\tar.exe / py7zr is available)"
        )

    return None
