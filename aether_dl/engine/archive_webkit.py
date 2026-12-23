# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Archive password/multipart coordination and live browser-capture stream lifecycle mixin."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import threading
import time
from typing import Any, Callable

from ..archives import (
    _OLD_RAR_VOL_RE,
    _PART_RAR_RE,
    _WINZIP_VOL_RE,
    _ArchivePasswordError,
    _is_extractable_archive_name,
    _split_archive_info,
)
from ..fs_io import (
    _DownloadCancelled,
    _fs_exists,
    _fs_is_dir,
    _fs_is_file,
    _fs_is_symlink,
    _fs_mkdir,
    _fs_stat,
    _safe_replace,
    _safe_unlink,
    _unique_target_path,
    _win_long_fs_path,
)
from ..models import DownloadItem
from ..net_utils import infer_category
from .constants import _scrub_cookie_header
from .hooks import detect_archive_encryption, detect_archive_file_encryption, extract_archive


class _ArchiveAndWebKitMixin:
    """Archive pre-flight/password retry helpers and live WebKit/CDP browser download stream callbacks."""

    def _split_set_key_for_item_locked(self, it: DownloadItem) -> str:
        """Compute canonical split-archive set key for an item (caller holds `_lock`)."""
        fname = (it.filename or "").strip()
        if not fname:
            return ""
        save_dir = Path(it.save_dir)
        sibling_names = {
            other.filename or ""
            for other in self._items.values()
            if other.save_dir == it.save_dir
        }
        info = self._split_set_key_for_name(fname, save_dir, sibling_names)
        if info is None:
            return ""
        dir_key = str(save_dir.resolve()) if _fs_exists(save_dir) else str(save_dir)
        return f"{dir_key}::{info[0]}"

    def _clear_sibling_archive_flags_locked(
        self,
        set_key: str,
        exclude_id: str = "",
        *,
        extracted_dir: str = "",
    ) -> list[DownloadItem]:
        """Mark sibling volumes extracted & clear stale extraction errors across all sibling volumes of `set_key`."""
        if not set_key or "::" not in set_key or set_key.startswith("dir::"):
            return []
        dir_key, base_key = set_key.rsplit("::", 1)
        resolved_cache: dict[str, str] = {}
        same_dir_items: list[DownloadItem] = []
        for it in self._items.values():
            sd = it.save_dir
            if sd not in resolved_cache:
                p = Path(sd)
                resolved_cache[sd] = str(p.resolve()) if _fs_exists(p) else sd
            if resolved_cache[sd] == dir_key:
                same_dir_items.append(it)
        sibling_names = {it.filename or "" for it in same_dir_items}
        save_dir = Path(dir_key)
        updated: list[DownloadItem] = []
        for it in same_dir_items:
            if it.id == exclude_id:
                continue
            info = self._split_set_key_for_name(it.filename or "", save_dir, sibling_names)
            if info is not None and info[0] == base_key:
                changed = False
                if it.password_protected and not it.auto_extract:
                    it.auto_extract = True
                    changed = True
                if it.error.startswith("Download saved, but extraction failed:"):
                    it.error = ""
                    changed = True
                if extracted_dir and it.extracted_dir != extracted_dir:
                    it.extracted_dir = extracted_dir
                    changed = True
                if changed:
                    updated.append(it)
        return updated

    def _candidate_passwords_for(self, download_id: str) -> list[str]:
        """Return ordered candidate archive passwords for `download_id` (including split-archive siblings)."""
        out: list[str] = []
        seen: set[str] = set()
        with self._lock:
            item_pw = (self._item_passwords.get(download_id) or "").rstrip("\r\n")
            set_pw = ""
            it = self._items.get(download_id)
            if it is not None:
                sk = self._split_set_key_for_item_locked(it)
                if sk:
                    set_pw = (self._set_passwords.get(sk) or "").rstrip("\r\n")
            saved = list(getattr(self.settings, "archive_passwords", []) or [])
        seed_list: list[str] = []
        if item_pw.strip():
            seed_list.append(item_pw)
        if set_pw.strip():
            seed_list.append(set_pw)
        for raw in seed_list + saved:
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
            want_extract_now = bool(it.status == "completed" and (extract_now or bool(it.auto_extract)))
            is_split_file = False
            set_k = ""
            if want_extract_now:
                safe_fn = (it.filename or "").strip()
                save_root = Path(it.save_dir)
                cand = (save_root / safe_fn) if (safe_fn and safe_fn not in (".", "..")) else Path("")
                if safe_fn and safe_fn not in (".", "..") and not _fs_is_symlink(cand) and _fs_is_file(cand) and _is_extractable_archive_name(cand.name):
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
                elif safe_fn and safe_fn not in (".", "..") and _fs_is_dir(cand):
                    try:
                        root_res = save_root.resolve()
                        cand_res = cand.resolve()
                        if cand_res != root_res and cand_res.is_relative_to(root_res):
                            extract_targets = self._find_top_level_archives_in_dir(cand)
                            if extract_targets:
                                set_k = f"dir::{cand_res}"
                    except OSError:
                        extract_targets = []
                if not extract_targets and not is_split_file:
                    raise FileNotFoundError(f"Archive not found on disk: {cand}")

            self._item_passwords[download_id] = pw
            item_set_k = self._split_set_key_for_item_locked(it)
            if item_set_k:
                self._set_passwords[item_set_k] = pw
            it.password_protected = True
            pw_save_cb: Callable[[str], None] | None = None
            if save_to_list:
                cur = list(getattr(self.settings, "archive_passwords", []) or [])
                if pw not in cur:
                    cb_ref = getattr(self, "_on_archive_passwords_changed", None)
                    if callable(cb_ref):
                        pw_save_cb = cb_ref
                        settings_updated = True
                    else:
                        cur.append(pw)
                        self.settings.archive_passwords = cur
                        self.db.save_settings(self.settings)
                        settings_updated = True
            if want_extract_now:
                if not extract_targets and is_split_file:
                    # Continuation volume waiting for sibling volumes — keep password saved without false extraction
                    self.db.upsert_download(it)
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

        if pw_save_cb is not None:
            try:
                pw_save_cb(pw)
            except Exception:  # noqa: BLE001
                pass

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
                last_ext_dir = ""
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
                            last_ext_dir = str(extracted_dir)
                    with self._lock:
                        item_done = self._items.get(download_id)
                        changed_items: list[DownloadItem] = []
                        if item_done and not m_cancel.is_set():
                            item_done.status = "completed"
                            item_done.error = ""
                            if extracted_any:
                                item_done.auto_extract = True
                                if last_ext_dir:
                                    item_done.extracted_dir = last_ext_dir
                                changed_items.extend(
                                    self._clear_sibling_archive_flags_locked(
                                        set_key,
                                        exclude_id=download_id,
                                        extracted_dir=last_ext_dir,
                                    )
                                )
                            changed_items.append(item_done)
                            self.db.upsert_downloads_batch(changed_items)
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
        target_dir = str(save_dir.resolve()) if _fs_exists(save_dir) else str(save_dir)
        reserved: set[str] = set()
        resolved_cache: dict[str, str] = {}
        with self._lock:
            for did, it in self._items.items():
                if did == exclude_id or not it.filename:
                    continue
                sd = it.save_dir
                it_dir = resolved_cache.get(sd)
                if it_dir is None:
                    p = Path(sd)
                    it_dir = str(p.resolve()) if _fs_exists(p) else sd
                    resolved_cache[sd] = it_dir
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
                        _fs_is_file(p) and (m := _OLD_RAR_VOL_RE.match(p.name)) is not None and m.group("base").lower() == stem
                        for p in save_dir.iterdir()
                    )
                except OSError:
                    has_old_vol = False
            if has_old_vol:
                return stem, 1
        if low.endswith(".zip"):
            stem = name[:-4].lower()
            has_zvol = any(
                (m := _WINZIP_VOL_RE.match(sn)) is not None and m.group("base").lower() == stem
                for sn in sibling_names
            )
            if not has_zvol:
                try:
                    has_zvol = any(
                        _fs_is_file(p) and (m := _WINZIP_VOL_RE.match(p.name)) is not None and m.group("base").lower() == stem
                        for p in save_dir.iterdir()
                    )
                except OSError:
                    has_zvol = False
            if has_zvol:
                return stem, 1
        return None

    @classmethod
    def _find_top_level_archives_in_dir(cls, dir_path: Path) -> list[Path]:
        """Return all top-level extractable archive volume-1 targets inside a directory."""
        targets: list[Path] = []
        try:
            top_files = sorted(
                (p for p in dir_path.iterdir() if not _fs_is_symlink(p) and _fs_is_file(p) and _is_extractable_archive_name(p.name)),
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
        dir_res = str(save_dir.resolve()) if _fs_exists(save_dir) else str(save_dir)
        # Snapshot raw item metadata quickly under _lock so Path.resolve() & iterdir() run OUTSIDE global _lock
        with self._lock:
            raw_items = [
                (did, it.save_dir, it.filename or "", it.status, did in self._downloaded_ready_ids)
                for did, it in self._items.items()
            ]
        resolved_cache: dict[str, str] = {}
        same_dir_items: list[tuple[str, str, str, bool]] = []
        for did, sd, fname, status, is_ready in raw_items:
            it_dir = resolved_cache.get(sd)
            if it_dir is None:
                p = Path(sd)
                it_dir = str(p.resolve()) if p.exists() else sd
                resolved_cache[sd] = it_dir
            if it_dir == dir_res:
                same_dir_items.append((did, fname, status, is_ready))
        sibling_names = {fname for _did, fname, _st, _rdy in same_dir_items}
        info = self._split_set_key_for_name(finished_path.name, save_dir, sibling_names)
        if info is None:
            return None
        base_key, _vol = info
        for did, fname, status, is_ready in same_dir_items:
            if exclude_download_id and did == exclude_download_id:
                continue
            it_info = self._split_set_key_for_name(fname, save_dir, sibling_names)
            if it_info is None or it_info[0] != base_key:
                continue
            if status not in ("completed", "extracting") and not is_ready:
                return None
        # Find volume 1 on disk in save_dir (handles .part1.rar, .001, and old-style .rar + .r00)
        try:
            disk_entries = [p for p in save_dir.iterdir() if _fs_is_file(p)]
            all_names = sibling_names | {p.name for p in disk_entries}
            for cand in disk_entries:
                c_info = self._split_set_key_for_name(cand.name, save_dir, all_names)
                if c_info is not None and c_info[0] == base_key and c_info[1] == 1:
                    return cand
        except OSError:
            pass
        return None

    def register_webkit_download(
        self,
        item: DownloadItem,
        cancel_cb: Callable[[], None],
    ) -> DownloadItem:
        """Register an active WebKitGTK Download stream directly into the transfer queue."""
        save_dir = Path(item.save_dir or self.settings.download_dir)
        _fs_mkdir(save_dir, parents=True, exist_ok=True)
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
            self.db.upsert_download(item, allow_resurrect=True)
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
        persist_snap: tuple[int, int, float, int] | None = None
        with self._lock:
            item = self._items.get(download_id)
            if not item or item.status != "downloading":
                return
            self._last_progress_ts[download_id] = now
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
                persist_snap = (item.total_bytes, item.downloaded_bytes, item.speed_bps, item.eta_seconds)
        if persist_snap is not None:
            self.db.update_download_progress(
                download_id,
                total_bytes=persist_snap[0],
                downloaded_bytes=persist_snap[1],
                speed_bps=persist_snap[2],
                eta_seconds=persist_snap[3],
            )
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
                has_item = False
                reserved_names: set[str] = set()
            else:
                has_item = True
                reserved_names = self._reserved_filenames(final_target.parent, download_id)
        if not has_item:
            if _fs_exists(part_path):
                try:
                    _safe_unlink(part_path)
                except OSError:
                    pass
            return

        # Perform potentially multi-GB file move & archive header inspection OUTSIDE self._lock!
        if _fs_exists(part_path):
            if _fs_exists(final_target) and part_path.resolve() != final_target.resolve():
                final_target = _unique_target_path(final_target.parent, final_target.name, reserved=reserved_names)
            try:
                _safe_replace(part_path, final_target)
            except OSError:
                shutil.move(os.fspath(_win_long_fs_path(part_path)), os.fspath(_win_long_fs_path(final_target)))
            actual_size = _fs_stat(final_target).st_size
        elif _fs_exists(final_target):
            actual_size = _fs_stat(final_target).st_size
        else:
            self.fail_webkit_download(download_id, "Downloaded file is missing from disk")
            return

        pre_detected_enc: bool | None = None
        if _fs_is_file(final_target) and _is_extractable_archive_name(final_target.name):
            try:
                pre_detected_enc = detect_archive_file_encryption(final_target)
            except Exception:
                pre_detected_enc = None

        removed_mid_promote = False
        with self._lock:
            item = self._items.get(download_id)
            if not item:
                removed_mid_promote = True
            else:
                if actual_size <= 0:
                    actual_size = item.downloaded_bytes
                item.filename = final_target.name
                item.category = infer_category(final_target.name)
                item.extra_headers = _scrub_cookie_header(item.extra_headers)
                item.total_bytes = actual_size if actual_size > 0 else item.total_bytes
                item.downloaded_bytes = item.total_bytes
                item.speed_bps = 0.0
                item.eta_seconds = 0
                host_key = item.host_key
                same_dir_names = {
                    it.filename or ""
                    for it in self._items.values()
                    if it.save_dir == item.save_dir
                }
                split_info = self._split_set_key_for_name(
                    final_target.name,
                    final_target.parent,
                    same_dir_names,
                )
                extract_target: Path | None = None
                extract_set_key = ""
                if bool(item.auto_extract) and _fs_is_file(final_target) and _is_extractable_archive_name(final_target.name):
                    if split_info is None:
                        set_k = str(final_target.resolve())
                        if set_k not in self._extracting_sets:
                            self._extracting_sets.add(set_k)
                            extract_set_key = set_k
                            extract_target = final_target
                    else:
                        set_k = f"{final_target.parent.resolve()}::{split_info[0]}"
                        if set_k not in self._extracting_sets:
                            cand_v1 = self._find_ready_multipart_volume1(final_target, exclude_download_id=download_id)
                            if cand_v1 is not None:
                                self._extracting_sets.add(set_k)
                                extract_set_key = set_k
                                extract_target = cand_v1
                elif pre_detected_enc is True and not item.password_protected:
                    item.password_protected = True
                do_extract = extract_target is not None
                wk_extract_cancel = threading.Event()
                if do_extract:
                    item.status = "extracting"
                    self._manual_extract_cancels[download_id] = wk_extract_cancel
                else:
                    item.status = "completed"
                    item.completed_at = time.time()
                    notify_msg = ("Download Completed", f"{item.filename} is ready in {item.save_dir}")
                self.db.upsert_download(item)

        if removed_mid_promote:
            self._discard_cancelled_output(download_id, final_target, str(final_target.parent))
            return

        if host_key and actual_size > 0:
            self.quotas.record_transfer(host_key, actual_size)

        if do_extract and extract_target is not None:
            self._record_zero_if_idle()
            self._emit_update(force=True)

            def _extract_worker(
                arc_target: Path = extract_target,
                set_key: str = extract_set_key,
                m_cancel: threading.Event = wk_extract_cancel,
            ) -> None:
                def _wk_cancel_check() -> bool:
                    return self._stop_manager.is_set() or m_cancel.is_set()

                try:
                    if detect_archive_file_encryption(arc_target) is True:
                        with self._lock:
                            it_enc = self._items.get(download_id)
                            if it_enc and not it_enc.password_protected:
                                it_enc.password_protected = True
                                self.db.upsert_download(it_enc)
                    first_pwds = self._candidate_passwords_for(download_id)
                    wk_ext_dir: Path | None = None
                    try:
                        wk_ext_dir = extract_archive(
                            arc_target,
                            passwords=first_pwds,
                            register_proc=lambda p: self._register_extract_proc(p, download_id),
                            unregister_proc=lambda p: self._unregister_extract_proc(p, download_id),
                            cancel_check=_wk_cancel_check,
                        )
                    except _ArchivePasswordError:
                        retry_pwds = self._candidate_passwords_for(download_id)
                        if retry_pwds != first_pwds and retry_pwds:
                            wk_ext_dir = extract_archive(
                                arc_target,
                                passwords=retry_pwds,
                                register_proc=lambda p: self._register_extract_proc(p, download_id),
                                unregister_proc=lambda p: self._unregister_extract_proc(p, download_id),
                                cancel_check=_wk_cancel_check,
                            )
                        else:
                            raise
                    wk_ext_str = str(wk_ext_dir) if wk_ext_dir is not None else ""
                    with self._lock:
                        it = self._items.get(download_id)
                        if it and not m_cancel.is_set():
                            it.status = "completed"
                            it.error = ""
                            it.auto_extract = True
                            if wk_ext_str:
                                it.extracted_dir = wk_ext_str
                            it.completed_at = time.time()
                            changed_sibs = self._clear_sibling_archive_flags_locked(
                                set_key,
                                exclude_id=download_id,
                                extracted_dir=wk_ext_str,
                            )
                            changed_sibs.append(it)
                            self.db.upsert_downloads_batch(changed_sibs)
                            ext_done_notify = (
                                ("Download Completed", f"{it.filename} is ready in {it.save_dir}")
                                if (self._on_notify and self.settings.notifications)
                                else None
                            )
                        else:
                            ext_done_notify = None
                    if ext_done_notify is not None and self._on_notify:
                        self._on_notify(*ext_done_notify)
                except _DownloadCancelled:
                    pass
                except Exception as exc:
                    with self._lock:
                        it = self._items.get(download_id)
                        if it and not self._stop_manager.is_set() and not m_cancel.is_set():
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
                        if self._manual_extract_cancels.get(download_id) is m_cancel:
                            self._manual_extract_cancels.pop(download_id, None)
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
        wk_fail_notify: tuple[str, str] | None = None
        with self._lock:
            self._webkit_cancels.pop(download_id, None)
            if hasattr(self, "_webkit_last_persist"):
                self._webkit_last_persist.pop(download_id, None)
            item = self._items.get(download_id)
            if not item or item.status in ("paused", "completed", "extracting"):
                return
            item.status = "failed"
            item.speed_bps = 0.0
            item.eta_seconds = 0
            item.error = self._redact_err(error)[:300]
            self.db.upsert_download(item)
            if self._on_notify and self.settings.notifications:
                wk_fail_notify = ("Download Failed", f"{item.filename}: {item.error}")
        if wk_fail_notify is not None and self._on_notify:
            self._on_notify(*wk_fail_notify)
        self._record_zero_if_idle()
        self._emit_update(force=True)
