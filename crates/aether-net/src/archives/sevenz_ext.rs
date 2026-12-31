// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

use super::*;

/// Inspect a 7z `ArchiveEntry`'s Win32 + Unix attributes for symlinks, reparse points, or
/// special device/FIFO/socket nodes (matching ZIP/TAR/CLI symlink rejection).
pub(super) fn is_7z_entry_unsafe_link_or_special(entry: &ArchiveEntry) -> bool {
    if !entry.has_windows_attributes {
        return false;
    }
    let attrs = entry.windows_attributes;
    // Win32 FILE_ATTRIBUTE_REPARSE_POINT (symlink / NTFS junction)
    if (attrs & 0x0400) != 0 {
        return true;
    }
    // Unix `st_mode` packed into upper 16 bits by 7-Zip / p7zip
    let posix_mode = (attrs >> 16) & 0xFFFF;
    let file_type = posix_mode & 0o170000;
    matches!(
        file_type,
        0o120000 // S_IFLNK
            | 0o060000 // S_IFBLK
            | 0o020000 // S_IFCHR
            | 0o010000 // S_IFIFO
            | 0o140000 // S_IFSOCK
    )
}

pub(super) fn safe_extract_7z(
    archive_path: &Path,
    dest_dir: &Path,
    password: &str,
    cancel: &Option<CancelToken>,
    budget: Option<ArchiveBudget>,
) -> Result<(), ArchiveError> {
    let file =
        open_regular_file_nofollow(archive_path).map_err(|e| map_io_err(e, "Failed to open 7z"))?;
    safe_extract_7z_reader(file, dest_dir, password, cancel, budget)
}

pub(super) fn map_7z_extract_error(e: SevenZError, is_encrypted: bool) -> ArchiveError {
    match e {
        SevenZError::PasswordRequired => {
            ArchiveError::PasswordRequired("7z archive requires a password".into())
        }
        SevenZError::MaxMemLimited { max_kb, actaul_kb } => ArchiveError::ArchiveBomb(format!(
            "7z archive exceeded safe memory limit ({actaul_kb} KiB > {max_kb} KiB)"
        )),
        SevenZError::EntryLimitExceeded { max, actual } => ArchiveError::ArchiveBomb(format!(
            "7z archive exceeds maximum entry limit ({actual} > {max})"
        )),
        SevenZError::TotalSizeLimitExceeded { max, actual } => ArchiveError::ArchiveBomb(format!(
            "7z archive exceeds total size limit ({actual} > {max} bytes)"
        )),
        SevenZError::MaybeBadPassword(ref io_e) if is_unsafe_file_io_err(io_e) => {
            ArchiveError::UnsafePath(format!("Refusing unsafe file while extracting 7z: {io_e}"))
        }
        SevenZError::Io(ref io_e, _) if is_unsafe_file_io_err(io_e) => {
            ArchiveError::UnsafePath(format!("Refusing unsafe file while extracting 7z: {io_e}"))
        }
        SevenZError::MaybeBadPassword(ref io_e) if is_enospc(io_e) => {
            ArchiveError::InsufficientDiskSpace("Disk became full while extracting 7z".into())
        }
        SevenZError::Io(ref io_e, _) if is_enospc(io_e) => {
            ArchiveError::InsufficientDiskSpace("Disk became full while extracting 7z".into())
        }
        SevenZError::MaybeBadPassword(_) | SevenZError::ChecksumVerificationFailed
            if is_encrypted =>
        {
            ArchiveError::WrongPassword("Incorrect 7z password".into())
        }
        SevenZError::MaybeBadPassword(io_e) => {
            ArchiveError::Failed(format!("7z extraction failed: {io_e}"))
        }
        SevenZError::ChecksumVerificationFailed => {
            ArchiveError::Failed("7z checksum verification failed (corrupt archive)".into())
        }
        other => ArchiveError::Failed(format!("7z extraction failed: {other}")),
    }
}

pub(super) fn safe_extract_7z_reader<R: Read + Seek>(
    mut source: R,
    dest_dir: &Path,
    password: &str,
    cancel: &Option<CancelToken>,
    budget: Option<ArchiveBudget>,
) -> Result<(), ArchiveError> {
    let archive_disk_size = source
        .seek(SeekFrom::End(0))
        .map_err(|e| map_io_err(e, "Failed to measure 7z size"))?;
    source
        .seek(SeekFrom::Start(0))
        .map_err(|e| map_io_err(e, "Failed to rewind 7z reader"))?;
    let eff_budget = budget.unwrap_or_else(|| ArchiveBudget::for_archive(archive_disk_size));

    let pw = if password.is_empty() {
        Password::empty()
    } else {
        Password::from(password)
    };

    // Bound 7z header/dictionary memory upfront and inspect entries for path safety,
    // symlinks/special nodes, bomb limits & disk space!
    let mut reader = sevenz_rust2::ArchiveReader::new_with_memory_limit(
        source,
        pw.clone(),
        SEVENZ_EXTRACT_MEM_LIMIT_KB,
    )
    .map_err(|e| match e {
        SevenZError::PasswordRequired => {
            ArchiveError::PasswordRequired("7z archive requires a password".into())
        }
        SevenZError::MaxMemLimited { max_kb, actaul_kb } => ArchiveError::ArchiveBomb(format!(
            "7z header exceeded safe memory limit ({actaul_kb} KiB > {max_kb} KiB)"
        )),
        SevenZError::EntryLimitExceeded { max, actual } => ArchiveError::ArchiveBomb(format!(
            "7z archive exceeds maximum entry limit ({actual} > {max})"
        )),
        SevenZError::TotalSizeLimitExceeded { max, actual } => ArchiveError::ArchiveBomb(format!(
            "7z archive exceeds total size limit ({actual} > {max} bytes)"
        )),
        SevenZError::MaybeBadPassword(ref io_e) if is_unsafe_file_io_err(io_e) => {
            ArchiveError::UnsafePath(format!("Refusing unsafe file while opening 7z: {io_e}"))
        }
        SevenZError::Io(ref io_e, _) if is_unsafe_file_io_err(io_e) => {
            ArchiveError::UnsafePath(format!("Refusing unsafe file while opening 7z: {io_e}"))
        }
        SevenZError::MaybeBadPassword(ref io_e) if is_enospc(io_e) => {
            ArchiveError::InsufficientDiskSpace("Disk became full while opening 7z".into())
        }
        SevenZError::Io(ref io_e, _) if is_enospc(io_e) => {
            ArchiveError::InsufficientDiskSpace("Disk became full while opening 7z".into())
        }
        SevenZError::MaybeBadPassword(_) => {
            ArchiveError::WrongPassword("Incorrect 7z password".into())
        }
        other => ArchiveError::Failed(format!("Failed to open 7z archive: {other}")),
    })?;

    let mut total_uncompressed = 0u64;
    let mut encrypted_entry_names: HashSet<String> = HashSet::new();
    let archive_has_encrypted = {
        let arc = reader.archive();
        if arc.files.len() > MAX_ARCHIVE_ENTRIES {
            return Err(ArchiveError::ArchiveBomb(format!(
                "7z archive exceeds maximum entry limit ({MAX_ARCHIVE_ENTRIES})"
            )));
        }
        let mut any_enc = false;
        for (idx, entry) in arc.files.iter().enumerate() {
            if is_7z_entry_unsafe_link_or_special(entry) {
                return Err(ArchiveError::UnsafePath(format!(
                    "7z symlink/reparse or special entry rejected: {}",
                    entry.name()
                )));
            }
            let _ = validate_archive_member_path(entry.name(), dest_dir)?;
            total_uncompressed = total_uncompressed.saturating_add(entry.size());
            if arc.is_file_encrypted(idx) {
                any_enc = true;
                encrypted_entry_names.insert(entry.name().to_string());
            }
        }
        any_enc
    };
    if eff_budget.exceeds_limit(total_uncompressed, Some(archive_disk_size)) {
        return Err(ArchiveError::ArchiveBomb(format!(
            "7z archive exceeded safe expansion limit ({} cumulative bytes declared from {}-byte root archive, max {MAX_ARCHIVE_EXPANSION_RATIO}x)",
            eff_budget
                .prior_extracted_bytes
                .saturating_add(total_uncompressed),
            eff_budget.root_archive_disk_size
        )));
    }
    ensure_disk_space(dest_dir, total_uncompressed, None)
        .map_err(ArchiveError::InsufficientDiskSpace)?;

    let cancel_err = Arc::new(AtomicBool::new(false));
    let cancel_err_cb = cancel_err.clone();
    let unsafe_err: Arc<parking_lot::Mutex<Option<String>>> =
        Arc::new(parking_lot::Mutex::new(None));
    let unsafe_err_cb = Arc::clone(&unsafe_err);
    let bomb_err: Arc<parking_lot::Mutex<Option<String>>> = Arc::new(parking_lot::Mutex::new(None));
    let bomb_err_cb = Arc::clone(&bomb_err);
    let saw_any_entry = AtomicBool::new(false);
    let cur_entry_encrypted = AtomicBool::new(archive_has_encrypted);
    let mut entry_count: usize = 0;
    let mut total_written: u64 = 0;
    let mut copy_buf = vec![0u8; 256 * 1024];

    let res = reader.for_each_entries_with_decision(|entry: &ArchiveEntry, data: &mut dyn Read| {
        saw_any_entry.store(true, Ordering::Relaxed);
        cur_entry_encrypted.store(
            encrypted_entry_names.contains(entry.name()),
            Ordering::Relaxed,
        );
        entry_count = entry_count.saturating_add(1);
        if entry_count > MAX_ARCHIVE_ENTRIES {
            *bomb_err_cb.lock() = Some(format!(
                "7z extraction exceeded maximum entry limit ({MAX_ARCHIVE_ENTRIES})"
            ));
            return Ok(EntryDecision::Stop);
        }
        if cancel
            .as_ref()
            .map(|c| c.load(Ordering::Relaxed))
            .unwrap_or(false)
        {
            cancel_err_cb.store(true, Ordering::Relaxed);
            return Ok(EntryDecision::Stop);
        }
        if is_7z_entry_unsafe_link_or_special(entry) {
            *unsafe_err_cb.lock() = Some(format!(
                "7z symlink/reparse or special entry rejected: {}",
                entry.name()
            ));
            return Ok(EntryDecision::Stop);
        }
        let rel = match validate_archive_member_path(entry.name(), dest_dir) {
            Ok(r) => r,
            Err(e) => {
                *unsafe_err_cb.lock() = Some(e.to_string());
                return Ok(EntryDecision::Stop);
            }
        };
        if rel.as_os_str().is_empty() {
            return Ok(EntryDecision::Continue);
        }
        let target = dest_dir.join(rel);
        if entry.is_directory() {
            fs::create_dir_all(win_long_fs_path(&target))?;
            return Ok(EntryDecision::Continue);
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(win_long_fs_path(parent))?;
        }
        let mut out = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(win_long_fs_path(&target))?;
        if entry.has_stream() {
            let declared_size = entry.size();
            let mut entry_written: u64 = 0;
            loop {
                if cancel
                    .as_ref()
                    .map(|c| c.load(Ordering::Relaxed))
                    .unwrap_or(false)
                {
                    cancel_err_cb.store(true, Ordering::Relaxed);
                    return Ok(EntryDecision::Stop);
                }
                let n = data.read(&mut copy_buf)?;
                if n == 0 {
                    break;
                }
                entry_written = entry_written.saturating_add(n as u64);
                if entry_written > declared_size {
                    *bomb_err_cb.lock() = Some(format!(
                        "7z entry exceeded declared uncompressed size ({entry_written} > {declared_size} bytes; possible lying-header 7z bomb)"
                    ));
                    return Ok(EntryDecision::Stop);
                }
                total_written = total_written.saturating_add(n as u64);
                if eff_budget.exceeds_limit(total_written, Some(archive_disk_size)) {
                    *bomb_err_cb.lock() = Some(format!(
                        "7z extraction exceeded safe expansion limit ({} cumulative bytes written from {}-byte root archive, max {MAX_ARCHIVE_EXPANSION_RATIO}x)",
                        eff_budget.prior_extracted_bytes.saturating_add(total_written),
                        eff_budget.root_archive_disk_size
                    ));
                    return Ok(EntryDecision::Stop);
                }
                out.write_all(&copy_buf[..n])?;
            }
        }
        Ok(EntryDecision::Continue)
    });

    if cancel_err.load(Ordering::Relaxed) {
        return Err(ArchiveError::Cancelled);
    }
    if let Some(msg) = unsafe_err.lock().take() {
        return Err(ArchiveError::UnsafePath(msg));
    }
    if let Some(msg) = bomb_err.lock().take() {
        return Err(ArchiveError::ArchiveBomb(msg));
    }

    let active_entry_encrypted = if saw_any_entry.load(Ordering::Relaxed) {
        cur_entry_encrypted.load(Ordering::Relaxed)
    } else {
        archive_has_encrypted
    };
    res.map_err(|e| map_7z_extract_error(e, active_entry_encrypted))
}
