// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

use super::*;

#[derive(Debug)]
pub(super) struct TarBombError(String);

impl std::fmt::Display for TarBombError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TarBombError {}

/// Bounds total decompressed bytes read from a TAR stream (including headers, PAX/LongName
/// metadata, padding, and skipped entries) so pre-entry TAR decompression bombs fail closed
/// before unbounded memory or CPU consumption.
pub(super) struct BoundedDecompressReader<R> {
    inner: R,
    bytes_read: u64,
    max_bytes: u64,
    root_disk_size: u64,
    bomb_tripped: Rc<RefCell<Option<String>>>,
    cancel: Option<CancelToken>,
    cancel_tripped: Rc<Cell<bool>>,
}

impl<R: Read> BoundedDecompressReader<R> {
    fn new(
        inner: R,
        max_bytes: u64,
        root_disk_size: u64,
        bomb_tripped: Rc<RefCell<Option<String>>>,
        cancel: Option<CancelToken>,
        cancel_tripped: Rc<Cell<bool>>,
    ) -> Self {
        Self {
            inner,
            bytes_read: 0,
            max_bytes,
            root_disk_size,
            bomb_tripped,
            cancel,
            cancel_tripped,
        }
    }
}

impl<R: Read> Read for BoundedDecompressReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self
            .cancel
            .as_ref()
            .map(|c| c.load(Ordering::Relaxed))
            .unwrap_or(false)
        {
            self.cancel_tripped.set(true);
            return Err(io::Error::other("Archive extraction cancelled"));
        }
        let remain = self.max_bytes.saturating_sub(self.bytes_read);
        let probe_cap = usize::try_from(remain.saturating_add(1)).unwrap_or(usize::MAX);
        let cap = buf.len().min(probe_cap);
        let n = self.inner.read(&mut buf[..cap])?;
        self.bytes_read = self.bytes_read.saturating_add(n as u64);
        if self.bytes_read > self.max_bytes {
            let msg = format!(
                "TAR stream exceeded safe decompressed byte limit ({} > {} bytes, max {MAX_ARCHIVE_EXPANSION_RATIO}x of {}-byte archive)",
                self.bytes_read, self.max_bytes, self.root_disk_size
            );
            *self.bomb_tripped.borrow_mut() = Some(msg.clone());
            return Err(io::Error::other(TarBombError(msg)));
        }
        Ok(n)
    }
}

pub(super) fn map_tar_reader_io_err(
    e: io::Error,
    ctx: &str,
    bomb_tripped: &Rc<RefCell<Option<String>>>,
    cancel_tripped: &Rc<Cell<bool>>,
) -> ArchiveError {
    if cancel_tripped.get() {
        return ArchiveError::Cancelled;
    }
    if let Some(msg) = bomb_tripped.borrow().clone() {
        return ArchiveError::ArchiveBomb(msg);
    }
    if let Some(inner) = e.get_ref() {
        if let Some(bomb) = inner.downcast_ref::<TarBombError>() {
            return ArchiveError::ArchiveBomb(bomb.0.clone());
        }
        let mut src = inner.source();
        while let Some(s) = src {
            if let Some(bomb) = s.downcast_ref::<TarBombError>() {
                return ArchiveError::ArchiveBomb(bomb.0.clone());
            }
            src = s.source();
        }
    }
    if is_decompressor_oom_or_mem_limit_io(&e) {
        return ArchiveError::ArchiveBomb(format!(
            "{ctx}: decompressor exceeded safe memory limit ({e})"
        ));
    }
    map_io_err(e, ctx)
}

pub(super) fn safe_extract_tar_reader<R: Read>(
    reader: R,
    archive_disk_size: u64,
    dest_dir: &Path,
    cancel: &Option<CancelToken>,
    budget: ArchiveBudget,
    bomb_tripped: Rc<RefCell<Option<String>>>,
    cancel_tripped: Rc<Cell<bool>>,
) -> Result<(), ArchiveError> {
    let mut archive = tar::Archive::new(reader);
    let entries = archive.entries().map_err(|e| {
        map_tar_reader_io_err(
            e,
            "Failed to read TAR entries",
            &bomb_tripped,
            &cancel_tripped,
        )
    })?;
    let mut copy_buf = vec![0u8; 256 * 1024];
    let mut entry_count: usize = 0;
    let mut total_written: u64 = 0;
    let mut bytes_since_space_check: u64 = 0;

    for entry_res in entries {
        check_cancelled(cancel)?;
        entry_count = entry_count.saturating_add(1);
        if entry_count > MAX_ARCHIVE_ENTRIES {
            return Err(ArchiveError::ArchiveBomb(format!(
                "TAR archive exceeds maximum entry limit ({MAX_ARCHIVE_ENTRIES})"
            )));
        }
        let mut entry = entry_res.map_err(|e| {
            map_tar_reader_io_err(e, "Corrupt TAR entry", &bomb_tripped, &cancel_tripped)
        })?;
        let etype = entry.header().entry_type();
        let raw_path = entry
            .path()
            .map_err(|e| ArchiveError::Failed(format!("Invalid TAR path: {e}")))?
            .to_string_lossy()
            .into_owned();

        // Reject device nodes, FIFOs, symlinks, and hardlinks for strict cross-platform safety
        if etype.is_block_special()
            || etype.is_character_special()
            || etype.is_fifo()
            || etype.is_symlink()
            || etype.is_hard_link()
        {
            return Err(ArchiveError::UnsafePath(format!(
                "TAR special/link entry rejected: {raw_path}"
            )));
        }

        let rel = validate_archive_member_path(&raw_path, dest_dir)?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let target = dest_dir.join(rel);
        if etype.is_dir() {
            fs::create_dir_all(win_long_fs_path(&target))
                .map_err(|e| map_io_err(e, "Failed to create TAR directory"))?;
            continue;
        }
        if !etype.is_file() {
            continue;
        }
        let size = entry.size();
        if (archive_disk_size > 0 || budget.root_archive_disk_size > 0)
            && budget.exceeds_limit(total_written.saturating_add(size), Some(archive_disk_size))
        {
            return Err(ArchiveError::ArchiveBomb(format!(
                "TAR archive exceeded safe expansion limit ({} cumulative bytes from {}-byte root archive, max {MAX_ARCHIVE_EXPANSION_RATIO}x)",
                budget
                    .prior_extracted_bytes
                    .saturating_add(total_written)
                    .saturating_add(size),
                budget.root_archive_disk_size
            )));
        }
        if bytes_since_space_check == 0
            || size >= 4 * 1024 * 1024
            || bytes_since_space_check.saturating_add(size) >= 16 * 1024 * 1024
        {
            ensure_disk_space(dest_dir, size, None).map_err(ArchiveError::InsufficientDiskSpace)?;
            bytes_since_space_check = 0;
        }
        bytes_since_space_check = bytes_since_space_check.saturating_add(size.max(4096));
        if let Some(parent) = target.parent() {
            fs::create_dir_all(win_long_fs_path(parent))
                .map_err(|e| map_io_err(e, "Failed to create TAR parent dir"))?;
        }
        let mut out = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(win_long_fs_path(&target))
            .map_err(|e| map_io_err(e, "Failed to create TAR output file"))?;
        loop {
            check_cancelled(cancel)?;
            let n = entry.read(&mut copy_buf).map_err(|e| {
                map_tar_reader_io_err(e, "TAR read error", &bomb_tripped, &cancel_tripped)
            })?;
            if n == 0 {
                break;
            }
            total_written = total_written.saturating_add(n as u64);
            if (archive_disk_size > 0 || budget.root_archive_disk_size > 0)
                && budget.exceeds_limit(total_written, Some(archive_disk_size))
            {
                return Err(ArchiveError::ArchiveBomb(format!(
                    "TAR extraction exceeded safe expansion limit ({} cumulative bytes written from {}-byte root archive, max {MAX_ARCHIVE_EXPANSION_RATIO}x)",
                    budget.prior_extracted_bytes.saturating_add(total_written),
                    budget.root_archive_disk_size
                )));
            }
            out.write_all(&copy_buf[..n])
                .map_err(|e| map_io_err(e, "TAR write error"))?;
        }
    }
    if cancel_tripped.get() {
        return Err(ArchiveError::Cancelled);
    }
    if let Some(msg) = bomb_tripped.borrow().clone() {
        return Err(ArchiveError::ArchiveBomb(msg));
    }
    Ok(())
}

pub(super) fn is_compressed_tar_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let base = match lower.rsplit_once('.') {
        Some((prefix, ext)) if ext.len() >= 3 && ext.bytes().all(|b| b.is_ascii_digit()) => prefix,
        _ => lower.as_str(),
    };
    base.ends_with(".tar.gz")
        || base.ends_with(".tgz")
        || base.ends_with(".tar.xz")
        || base.ends_with(".txz")
        || base.ends_with(".tar.bz2")
        || base.ends_with(".tbz2")
        || base.ends_with(".tar.zst")
        || base.ends_with(".tzst")
}

pub(super) fn is_tar_archive_name(lower_name: &str) -> bool {
    lower_name.ends_with(".tar") || is_compressed_tar_name(lower_name)
}

pub(super) fn safe_extract_tar_from_reader<R: Read>(
    reader: R,
    archive_name: &str,
    archive_disk_size: u64,
    dest_dir: &Path,
    cancel: &Option<CancelToken>,
    budget: Option<ArchiveBudget>,
) -> Result<(), ArchiveError> {
    let eff_budget = budget.unwrap_or_else(|| ArchiveBudget::for_archive(archive_disk_size));
    let max_stream_bytes = eff_budget.remaining_layer_bytes(Some(archive_disk_size));
    let bomb_tripped = Rc::new(RefCell::new(None));
    let cancel_tripped = Rc::new(Cell::new(false));
    let low = archive_name.to_ascii_lowercase();
    if low.ends_with(".tar.gz") || low.ends_with(".tgz") {
        // MultiGzDecoder handles concatenated multi-stream pigz/bgzip archives without truncating!
        let dec = BoundedDecompressReader::new(
            flate2::read::MultiGzDecoder::new(reader),
            max_stream_bytes,
            eff_budget.root_archive_disk_size,
            Rc::clone(&bomb_tripped),
            cancel.clone(),
            Rc::clone(&cancel_tripped),
        );
        safe_extract_tar_reader(
            dec,
            archive_disk_size,
            dest_dir,
            cancel,
            eff_budget,
            bomb_tripped,
            cancel_tripped,
        )
    } else if low.ends_with(".tar.zst") || low.ends_with(".tzst") {
        let dec = zstd::stream::read::Decoder::new(reader)
            .map_err(|e| ArchiveError::Failed(format!("Zstd init failed: {e}")))?;
        let bounded = BoundedDecompressReader::new(
            dec,
            max_stream_bytes,
            eff_budget.root_archive_disk_size,
            Rc::clone(&bomb_tripped),
            cancel.clone(),
            Rc::clone(&cancel_tripped),
        );
        safe_extract_tar_reader(
            bounded,
            archive_disk_size,
            dest_dir,
            cancel,
            eff_budget,
            bomb_tripped,
            cancel_tripped,
        )
    } else if low.ends_with(".tar.xz") || low.ends_with(".txz") {
        let dec = BoundedDecompressReader::new(
            lzma_rust2::XzReader::new_mem_limit(reader, true, SEVENZ_EXTRACT_MEM_LIMIT_KB as u32),
            max_stream_bytes,
            eff_budget.root_archive_disk_size,
            Rc::clone(&bomb_tripped),
            cancel.clone(),
            Rc::clone(&cancel_tripped),
        );
        safe_extract_tar_reader(
            dec,
            archive_disk_size,
            dest_dir,
            cancel,
            eff_budget,
            bomb_tripped,
            cancel_tripped,
        )
    } else if low.ends_with(".tar.bz2") || low.ends_with(".tbz2") {
        // MultiBzDecoder handles concatenated multi-stream pbzip2/lbzip2 archives!
        let dec = BoundedDecompressReader::new(
            bzip2::read::MultiBzDecoder::new(reader),
            max_stream_bytes,
            eff_budget.root_archive_disk_size,
            Rc::clone(&bomb_tripped),
            cancel.clone(),
            Rc::clone(&cancel_tripped),
        );
        safe_extract_tar_reader(
            dec,
            archive_disk_size,
            dest_dir,
            cancel,
            eff_budget,
            bomb_tripped,
            cancel_tripped,
        )
    } else {
        let bounded = BoundedDecompressReader::new(
            reader,
            max_stream_bytes,
            eff_budget.root_archive_disk_size,
            Rc::clone(&bomb_tripped),
            cancel.clone(),
            Rc::clone(&cancel_tripped),
        );
        safe_extract_tar_reader(
            bounded,
            archive_disk_size,
            dest_dir,
            cancel,
            eff_budget,
            bomb_tripped,
            cancel_tripped,
        )
    }
}

pub(super) fn safe_extract_tar(
    archive_path: &Path,
    dest_dir: &Path,
    cancel: &Option<CancelToken>,
    budget: Option<ArchiveBudget>,
) -> Result<(), ArchiveError> {
    let name = archive_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let file = open_regular_file_nofollow(archive_path)
        .map_err(|e| map_io_err(e, "Failed to open TAR"))?;
    let archive_disk_size = file.metadata().map(|m| m.len()).unwrap_or(0);
    safe_extract_tar_from_reader(file, &name, archive_disk_size, dest_dir, cancel, budget)
}
