// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

use super::*;

pub(super) fn map_zip_open_err(e: zip::result::ZipError) -> ArchiveError {
    match e {
        zip::result::ZipError::UnsupportedArchive(msg)
            if msg.to_ascii_lowercase().contains("password") =>
        {
            ArchiveError::PasswordRequired(msg.to_string())
        }
        zip::result::ZipError::InvalidPassword => {
            ArchiveError::WrongPassword("Incorrect ZIP password".into())
        }
        zip::result::ZipError::DecompressedSizeLimitExceeded { .. } => {
            ArchiveError::ArchiveBomb(format!("ZIP entry exceeded decompressed size limit: {e}"))
        }
        zip::result::ZipError::Io(ref io_e) if is_unsafe_file_io_err(io_e) => {
            ArchiveError::UnsafePath(format!("Refusing unsafe file while opening ZIP: {io_e}"))
        }
        zip::result::ZipError::Io(ref io_e) if is_enospc(io_e) => {
            ArchiveError::InsufficientDiskSpace("Disk became full while opening ZIP entry".into())
        }
        zip::result::ZipError::Io(ref io_e) if is_decompressor_oom_or_mem_limit_io(io_e) => {
            ArchiveError::ArchiveBomb(format!(
                "ZIP entry exceeded safe decompressor memory limit: {io_e}"
            ))
        }
        other => {
            if is_decompressor_oom_or_mem_limit_msg(&other.to_string()) {
                ArchiveError::ArchiveBomb(format!(
                    "ZIP entry exceeded safe decompressor memory limit: {other}"
                ))
            } else {
                ArchiveError::Failed(format!("ZIP entry open failed: {other}"))
            }
        }
    }
}

/// Validates the 9-byte PKWARE APPNOTE 5.8.8 ZIP LZMA header on an unencrypted entry before
/// handing it to `zip`'s unbounded `LzmaReader::new_with_props`:
/// - `[0..2]`: LZMA SDK version (ignored)
/// - `[2..4]`: properties size (must equal 5)
/// - `[4]`: LZMA `props` byte (must be `<= LZMA_MAX_PROPS_BYTE`)
/// - `[5..9]`: little-endian `dict_size` (must fit `DICT_SIZE_MAX` and `SEVENZ_EXTRACT_MEM_LIMIT_KB`)
pub(super) fn validate_unencrypted_zip_lzma_header<R: Read>(
    mut raw_entry: R,
) -> Result<(), ArchiveError> {
    let mut hdr = [0u8; 9];
    raw_entry
        .read_exact(&mut hdr)
        .map_err(|e| map_io_err(e, "ZIP LZMA header read error"))?;
    let props_size = u16::from_le_bytes([hdr[2], hdr[3]]);
    if props_size != 5 {
        return Err(ArchiveError::Failed(format!(
            "Invalid ZIP LZMA properties size: expected 5, got {props_size}"
        )));
    }
    let props = hdr[4];
    let dict_size = u32::from_le_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]);
    if dict_size > lzma_rust2::DICT_SIZE_MAX {
        return Err(ArchiveError::ArchiveBomb(format!(
            "ZIP LZMA entry declared excessive dictionary size ({dict_size} bytes > max {})",
            lzma_rust2::DICT_SIZE_MAX
        )));
    }
    if props > LZMA_MAX_PROPS_BYTE {
        return Err(ArchiveError::Failed(format!(
            "Invalid ZIP LZMA properties byte: {props}"
        )));
    }
    let needed_kb = lzma_rust2::lzma_get_memory_usage_by_props(dict_size, props)
        .map_err(|e| ArchiveError::Failed(format!("Invalid ZIP LZMA header parameters: {e}")))?;
    let limit_kb = SEVENZ_EXTRACT_MEM_LIMIT_KB as u32;
    if needed_kb > limit_kb {
        return Err(ArchiveError::ArchiveBomb(format!(
            "ZIP LZMA entry exceeded safe decompressor memory limit ({needed_kb} KiB > {limit_kb} KiB; dict_size={dict_size} bytes)"
        )));
    }
    Ok(())
}

/// For encrypted ZIP LZMA entries, the 9-byte LZMA header is encrypted so `by_index_raw` cannot
/// inspect `dict_size` prior to decryption. However, `zip-9.10.1` uses `LazyDecompressor` (so
/// `by_index_decrypt` validates the password without allocating the LZMA decoder) and
/// `lzma_rust2::LzmaReader::new_with_props` clamps the allocated dictionary window to
/// `min(dict_size, declared_size)` whenever `declared_size <= u64::MAX / 2` (and rejects
/// `dict_size > DICT_SIZE_MAX` before allocation). Checking worst-case LZMA memory usage
/// (`lc = 8, lp = 4`, `dict_size = declared_size`) therefore bounds peak allocation to
/// `<= SEVENZ_EXTRACT_MEM_LIMIT_KB` while preserving normal password-protected LZMA extraction.
pub(super) fn zip_encrypted_lzma_within_mem_limit(declared_size: u64) -> bool {
    if declared_size > u64::from(lzma_rust2::DICT_SIZE_MAX) {
        return false;
    }
    match lzma_rust2::lzma_get_memory_usage(declared_size as u32, 8, 4) {
        Ok(needed_kb) => needed_kb <= SEVENZ_EXTRACT_MEM_LIMIT_KB as u32,
        Err(_) => false,
    }
}

pub(super) fn safe_extract_zip(
    archive_path: &Path,
    dest_dir: &Path,
    password: &str,
    cancel: &Option<CancelToken>,
    budget: Option<ArchiveBudget>,
) -> Result<(), ArchiveError> {
    let file = open_regular_file_nofollow(archive_path)
        .map_err(|e| map_io_err(e, "Failed to open ZIP"))?;
    safe_extract_zip_reader(file, dest_dir, password, cancel, budget)
}

pub(super) fn safe_extract_zip_reader<R: Read + Seek>(
    mut reader: R,
    dest_dir: &Path,
    password: &str,
    cancel: &Option<CancelToken>,
    budget: Option<ArchiveBudget>,
) -> Result<(), ArchiveError> {
    let archive_disk_size = reader
        .seek(SeekFrom::End(0))
        .map_err(|e| map_io_err(e, "Failed to measure ZIP size"))?;
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|e| map_io_err(e, "Failed to rewind ZIP reader"))?;
    let eff_budget = budget.unwrap_or_else(|| ArchiveBudget::for_archive(archive_disk_size));

    let mut archive = zip::ZipArchive::new(reader).map_err(|e| match e {
        zip::result::ZipError::Io(ref io_e) if is_unsafe_file_io_err(io_e) => {
            ArchiveError::UnsafePath(format!("Refusing unsafe file in ZIP archive: {io_e}"))
        }
        zip::result::ZipError::Io(ref io_e) if is_enospc(io_e) => {
            ArchiveError::InsufficientDiskSpace("Disk became full while opening ZIP".into())
        }
        other => ArchiveError::Failed(format!("Invalid ZIP archive: {other}")),
    })?;

    if archive.len() > MAX_ARCHIVE_ENTRIES {
        return Err(ArchiveError::ArchiveBomb(format!(
            "ZIP archive exceeds maximum entry limit ({MAX_ARCHIVE_ENTRIES})"
        )));
    }

    let mut total_uncompressed = 0u64;
    let mut total_compressed = 0u64;
    let mut validated: Vec<(usize, PathBuf, bool, u64)> = Vec::with_capacity(archive.len());
    for idx in 0..archive.len() {
        let entry = archive.by_index_data(idx).map_err(map_zip_open_err)?;
        if entry.is_symlink() {
            let nm = entry.name().map(|c| c.into_owned()).unwrap_or_default();
            return Err(ArchiveError::UnsafePath(format!("symlink {nm}")));
        }
        let raw_name = entry
            .name()
            .map_err(|e| ArchiveError::Failed(format!("Invalid ZIP entry name: {e}")))?
            .into_owned();
        let rel = validate_archive_member_path(&raw_name, dest_dir)?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let is_dir = entry.is_dir() || raw_name.ends_with('/') || raw_name.ends_with('\\');
        let declared_size = entry.size();
        total_uncompressed = total_uncompressed.saturating_add(declared_size);
        total_compressed = total_compressed.saturating_add(entry.compressed_size());
        validated.push((idx, dest_dir.join(rel), is_dir, declared_size));
    }

    let comp_limit = total_compressed
        .max(1)
        .saturating_mul(MAX_ARCHIVE_EXPANSION_RATIO);
    let exceeds_comp =
        total_uncompressed >= ARCHIVE_BOMB_RATIO_FLOOR_BYTES && total_uncompressed > comp_limit;
    if exceeds_comp || eff_budget.exceeds_limit(total_uncompressed, Some(archive_disk_size)) {
        return Err(ArchiveError::ArchiveBomb(format!(
            "ZIP archive exceeded safe decompression ratio limit ({} bytes cumulative / {} layer from {} compressed / {} root bytes, max {}x)",
            eff_budget
                .prior_extracted_bytes
                .saturating_add(total_uncompressed),
            total_uncompressed,
            total_compressed,
            eff_budget.root_archive_disk_size,
            MAX_ARCHIVE_EXPANSION_RATIO
        )));
    }

    ensure_disk_space(dest_dir, total_uncompressed, None)
        .map_err(ArchiveError::InsufficientDiskSpace)?;

    let pwd_bytes = if password.is_empty() {
        None
    } else {
        Some(password.as_bytes())
    };
    let mut copy_buf = vec![0u8; 256 * 1024];
    let mut total_written: u64 = 0;

    for (idx, target, is_dir, declared_size) in validated {
        check_cancelled(cancel)?;
        if is_dir {
            fs::create_dir_all(win_long_fs_path(&target))
                .map_err(|e| map_io_err(e, "Failed to create directory"))?;
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(win_long_fs_path(parent))
                .map_err(|e| map_io_err(e, "Failed to create parent directory"))?;
        }
        // Inspect raw entry BEFORE calling `by_index` / `by_index_decrypt`:
        // - `zip`'s built-in `CompressionMethod::Xz` path constructs `XzReader::new(..., false)`
        //   without a memory limit, allowing a 4 GiB LZMA2 dictionary OOM DoS. Decode XZ manually
        //   with `XzReader::new_mem_limit` + IEEE CRC32 verification and fail closed on encrypted XZ.
        // - `zip`'s built-in `CompressionMethod::Lzma` path calls `LzmaReader::new_with_props`
        //   without a memory limit, allowing up to ~4 GiB dictionary declarations. Pre-validate
        //   unencrypted LZMA 9-byte headers against `SEVENZ_EXTRACT_MEM_LIMIT_KB`, and bound
        //   encrypted LZMA entries before the first `zf.read(...)` instantiates `LazyDecompressor`.
        let raw_entry = archive.by_index_raw(idx).map_err(map_zip_open_err)?;
        let entry_compression = raw_entry.compression();
        if entry_compression == zip::CompressionMethod::Xz {
            if raw_entry.encrypted() {
                return Err(ArchiveError::ArchiveBomb(
                    "Encrypted XZ-compressed ZIP entries are unsupported (cannot safely bound XZ decompressor memory limit)".into(),
                ));
            }
            let expected_crc = raw_entry.crc32();
            let mut xz_reader = lzma_rust2::XzReader::new_mem_limit(
                raw_entry,
                false,
                SEVENZ_EXTRACT_MEM_LIMIT_KB as u32,
            );
            let mut crc = flate2::Crc::new();
            let mut out = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(win_long_fs_path(&target))
                .map_err(|e| map_io_err(e, "Failed to create extracted file"))?;
            let mut entry_written: u64 = 0;
            loop {
                check_cancelled(cancel)?;
                let n = xz_reader.read(&mut copy_buf).map_err(|e| {
                    if is_enospc(&e) {
                        return ArchiveError::InsufficientDiskSpace(
                            "Disk became full while extracting ZIP".into(),
                        );
                    }
                    if is_decompressor_oom_or_mem_limit_io(&e) {
                        return ArchiveError::ArchiveBomb(format!(
                            "ZIP XZ entry exceeded safe decompressor memory limit: {e}"
                        ));
                    }
                    map_io_err(e, "ZIP XZ read error")
                })?;
                if n == 0 {
                    break;
                }
                entry_written = entry_written.saturating_add(n as u64);
                if entry_written > declared_size {
                    return Err(ArchiveError::ArchiveBomb(format!(
                        "ZIP entry exceeded declared uncompressed size ({entry_written} > {declared_size} bytes; possible lying-header ZIP bomb)"
                    )));
                }
                total_written = total_written.saturating_add(n as u64);
                if eff_budget.exceeds_limit(total_written, Some(archive_disk_size)) {
                    return Err(ArchiveError::ArchiveBomb(format!(
                        "ZIP extraction exceeded safe expansion limit ({} cumulative bytes written from {}-byte root archive, max {MAX_ARCHIVE_EXPANSION_RATIO}x)",
                        eff_budget
                            .prior_extracted_bytes
                            .saturating_add(total_written),
                        eff_budget.root_archive_disk_size
                    )));
                }
                crc.update(&copy_buf[..n]);
                out.write_all(&copy_buf[..n])
                    .map_err(|e| map_io_err(e, "ZIP write error"))?;
            }
            if crc.sum() != expected_crc {
                return Err(ArchiveError::Failed(format!(
                    "ZIP XZ entry CRC32 mismatch (expected {expected_crc:#010x}, got {:#010x})",
                    crc.sum()
                )));
            }
            continue;
        }
        if entry_compression == zip::CompressionMethod::Lzma && !raw_entry.encrypted() {
            validate_unencrypted_zip_lzma_header(raw_entry)?;
        } else {
            drop(raw_entry);
        }

        let mut zf = match pwd_bytes {
            Some(pw) => archive.by_index_decrypt(idx, pw),
            None => archive.by_index(idx),
        }
        .map_err(map_zip_open_err)?;

        let entry_encrypted = zf.encrypted();
        if entry_encrypted
            && entry_compression == zip::CompressionMethod::Lzma
            && !zip_encrypted_lzma_within_mem_limit(declared_size)
        {
            return Err(ArchiveError::ArchiveBomb(format!(
                "Encrypted ZIP LZMA entry ({declared_size} bytes declared) exceeds safe decompressor memory limit ({SEVENZ_EXTRACT_MEM_LIMIT_KB} KiB)"
            )));
        }

        let mut out = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(win_long_fs_path(&target))
            .map_err(|e| map_io_err(e, "Failed to create extracted file"))?;
        let mut entry_written: u64 = 0;
        loop {
            check_cancelled(cancel)?;
            let n = zf.read(&mut copy_buf).map_err(|e| {
                if is_enospc(&e) {
                    return ArchiveError::InsufficientDiskSpace(
                        "Disk became full while extracting ZIP".into(),
                    );
                }
                if is_decompressor_oom_or_mem_limit_io(&e) {
                    return ArchiveError::ArchiveBomb(format!(
                        "ZIP entry exceeded safe decompressor memory limit: {e}"
                    ));
                }
                let low = e.to_string().to_ascii_lowercase();
                if low.contains("larger than its declared")
                    || low.contains("declared uncompressed size")
                {
                    return ArchiveError::ArchiveBomb(format!(
                        "ZIP entry exceeded declared uncompressed size (lying-header ZIP bomb): {e}"
                    ));
                }
                if entry_encrypted
                    && (low.contains("password")
                        || low.contains("crc")
                        || low.contains("authentication code")
                        || low.contains("hmac"))
                {
                    return ArchiveError::WrongPassword(format!("ZIP decryption error: {e}"));
                }
                map_io_err(e, "ZIP read error")
            })?;
            if n == 0 {
                break;
            }
            entry_written = entry_written.saturating_add(n as u64);
            if entry_written > declared_size {
                return Err(ArchiveError::ArchiveBomb(format!(
                    "ZIP entry exceeded declared uncompressed size ({entry_written} > {declared_size} bytes; possible lying-header ZIP bomb)"
                )));
            }
            total_written = total_written.saturating_add(n as u64);
            if eff_budget.exceeds_limit(total_written, Some(archive_disk_size)) {
                return Err(ArchiveError::ArchiveBomb(format!(
                    "ZIP extraction exceeded safe expansion limit ({} cumulative bytes written from {}-byte root archive, max {MAX_ARCHIVE_EXPANSION_RATIO}x)",
                    eff_budget
                        .prior_extracted_bytes
                        .saturating_add(total_written),
                    eff_budget.root_archive_disk_size
                )));
            }
            out.write_all(&copy_buf[..n])
                .map_err(|e| map_io_err(e, "ZIP write error"))?;
        }
    }
    Ok(())
}
