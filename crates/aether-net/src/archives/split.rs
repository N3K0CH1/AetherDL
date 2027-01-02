// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

use super::*;

// ── Zero-Copy `.001/.002/...` Multi-Volume Reader (`Read + Seek`) & Legacy Joiner ──────────

pub(super) struct VolumeSlice {
    path: PathBuf,
    start: u64,
    len: u64,
}

/// Open a regular (non-symlink) file with `O_NOFOLLOW` on Unix to prevent symlink TOCTOU.
fn open_regular_file_nofollow(path: &Path) -> io::Result<File> {
    aether_core::fs_io::open_regular_file_nofollow(path)
}

fn format_split_volume_name(base_inner: &str, vol_idx: u32, num_width: usize) -> String {
    let w = num_width.max(3);
    format!("{base_inner}.{vol_idx:0>w$}")
}

/// Zero-copy virtual `Read + Seek` stream spanning sorted contiguous `.001`, `.002`, ... split
/// volume files without copying multi-GB archives into a temporary joined file.
///
/// Keeps at most ONE underlying OS file descriptor open at a time so archives with hundreds
/// of volumes never exhaust process FD limits.
pub struct MultiVolumeReader {
    volumes: Vec<VolumeSlice>,
    total_len: u64,
    pos: u64,
    /// `(volume_idx, file, current_local_offset)` — avoids redundant `lseek` on sequential reads.
    current: Option<(usize, File, u64)>,
}

impl MultiVolumeReader {
    /// Open a zero-copy reader over an ordered list of split volume paths.
    pub fn open(volume_paths: Vec<PathBuf>) -> io::Result<Self> {
        let mut volumes = Vec::with_capacity(volume_paths.len());
        let mut offset = 0u64;
        for path in volume_paths {
            let meta = fs::symlink_metadata(win_long_fs_path(&path))?;
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    aether_core::fs_io::UnsafeFileError(
                        "Refusing to follow symlinked split archive volume".into(),
                    ),
                ));
            }
            if !meta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    aether_core::fs_io::UnsafeFileError(
                        "Split archive volume is not a regular file".into(),
                    ),
                ));
            }
            let len = meta.len();
            if len == 0 {
                continue;
            }
            let next_offset = offset.checked_add(len).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Multi-volume archive size overflow",
                )
            })?;
            volumes.push(VolumeSlice {
                path,
                start: offset,
                len,
            });
            offset = next_offset;
        }
        Ok(Self {
            volumes,
            total_len: offset,
            pos: 0,
            current: None,
        })
    }

    pub fn total_len(&self) -> u64 {
        self.total_len
    }

    fn volume_index_for(&self, pos: u64) -> Option<usize> {
        if pos >= self.total_len || self.volumes.is_empty() {
            return None;
        }
        let idx = self.volumes.partition_point(|v| v.start <= pos);
        idx.checked_sub(1)
    }

    fn ensure_open(&mut self, idx: usize, local_offset: u64) -> io::Result<(&mut File, &mut u64)> {
        let need_open = match self.current {
            Some((cur_idx, _, _)) => cur_idx != idx,
            None => true,
        };
        if need_open {
            let file = open_regular_file_nofollow(&self.volumes[idx].path)?;
            self.current = Some((idx, file, 0));
        }
        let (_, f, cur_local_pos) = self.current.as_mut().unwrap();
        if *cur_local_pos != local_offset {
            f.seek(SeekFrom::Start(local_offset))?;
            *cur_local_pos = local_offset;
        }
        Ok((f, cur_local_pos))
    }
}

impl Read for MultiVolumeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.pos >= self.total_len {
            return Ok(0);
        }
        let Some(idx) = self.volume_index_for(self.pos) else {
            return Ok(0);
        };
        let vol_start = self.volumes[idx].start;
        let vol_len = self.volumes[idx].len;
        let local_off = self.pos - vol_start;
        let avail = (vol_len - local_off).min(buf.len() as u64) as usize;
        if avail == 0 {
            return Ok(0);
        }
        let (file, cur_local_pos) = self.ensure_open(idx, local_off)?;
        let n = file.read(&mut buf[..avail])?;
        if n == 0 && avail > 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Split archive volume truncated during read",
            ));
        }
        *cur_local_pos = cur_local_pos.saturating_add(n as u64);
        self.pos = self.pos.saturating_add(n as u64);
        Ok(n)
    }
}

impl Seek for MultiVolumeReader {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let target: i128 = match style {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::End(delta) => (self.total_len as i128)
                .checked_add(delta as i128)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Seek overflow"))?,
            SeekFrom::Current(delta) => (self.pos as i128)
                .checked_add(delta as i128)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Seek overflow"))?,
        };
        if target < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Cannot seek before start of multi-volume archive",
            ));
        }
        let new_pos = u64::try_from(target).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "Seek position exceeds u64")
        })?;
        self.pos = new_pos;
        Ok(self.pos)
    }
}

pub(super) fn collect_byte_split_volumes_with_width(
    parent_dir: &Path,
    base_inner: &str,
    num_width: usize,
) -> Result<Vec<PathBuf>, ArchiveError> {
    let mut vols = Vec::new();
    let mut vol_idx = 1u32;
    loop {
        let cand = parent_dir.join(format_split_volume_name(base_inner, vol_idx, num_width));
        let long_cand = win_long_fs_path(&cand);
        let is_regular_vol = match fs::symlink_metadata(&long_cand) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Refusing to read symlinked or non-regular split archive volume: {}",
                        cand.file_name().unwrap_or_default().to_string_lossy()
                    )));
                }
                true
            }
            Err(_) => false,
        };
        if !is_regular_vol {
            let part_cand = aether_core::fs_io::part_path(&cand);
            let prefix_dot = format!("{base_inner}.");
            let has_later = fs::read_dir(win_long_fs_path(parent_dir))
                .ok()
                .into_iter()
                .flatten()
                .flatten()
                .any(|entry| {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let stripped = name.strip_suffix(".aetherpart").unwrap_or(&name);
                    let Some(ext) = stripped.strip_prefix(&prefix_dot) else {
                        return false;
                    };
                    ext.len() >= num_width
                        && ext.bytes().all(|b| b.is_ascii_digit())
                        && ext.parse::<u32>().is_ok_and(|n| n > vol_idx)
                });
            if fs::symlink_metadata(win_long_fs_path(&part_cand)).is_ok() || has_later {
                return Err(ArchiveError::Failed(format!(
                    "Missing split archive volume: {}",
                    cand.file_name().unwrap_or_default().to_string_lossy()
                )));
            }
            break;
        }
        vols.push(cand);
        vol_idx += 1;
    }
    Ok(vols)
}

pub(super) fn detect_multivolume_encryption(vols: &[PathBuf]) -> Option<bool> {
    let mut reader = MultiVolumeReader::open(vols.to_vec()).ok()?;
    let size = reader.total_len();
    if size < 8 {
        return None;
    }
    let head_len = size.min(8192) as usize;
    let mut head = vec![0u8; head_len];
    reader.read_exact(&mut head).ok()?;

    if head.starts_with(b"PK\x03\x04") {
        reader.seek(SeekFrom::Start(0)).ok()?;
        if let Ok(archive) = zip::ZipArchive::new(reader)
            && !archive.is_empty()
        {
            for idx in 0..archive.len() {
                if let Ok(entry) = archive.by_index_data(idx)
                    && entry.encrypted()
                {
                    return Some(true);
                }
            }
            return Some(false);
        }
        return detect_archive_encryption(&head, &[], size);
    }

    // 7z: seek directly to `32 + next_offset` across volumes (matching single-file 7z detection!)
    if head.starts_with(b"7z\xbc\xaf\x27\x1c") && head.len() >= 32 {
        let next_offset = read_u64_le(&head, 12)?;
        let next_size = read_u64_le(&head, 20)?;
        if let Some(hdr_start) = 32u64.checked_add(next_offset)
            && let Some(hdr_end) = hdr_start.checked_add(next_size)
            && next_size > 0
            && next_size <= 16 * 1024 * 1024
            && hdr_end <= size
            && reader.seek(SeekFrom::Start(hdr_start)).is_ok()
        {
            let mut nh = vec![0u8; next_size as usize];
            if reader.read_exact(&mut nh).is_ok() {
                if nh.first() == Some(&0x01) {
                    return Some(has_7z_aes_coder(&nh));
                }
                if nh.first() == Some(&0x17) {
                    if has_7z_aes_coder(&nh) {
                        return Some(true);
                    }
                    if reader.seek(SeekFrom::Start(0)).is_ok() {
                        match SevenZArchive::read_with_memory_limit(
                            &mut reader,
                            &Password::empty(),
                            SEVENZ_PROBE_MEM_LIMIT_KB,
                        ) {
                            Ok(arc) => {
                                let enc = (0..arc.files.len()).any(|i| arc.is_file_encrypted(i));
                                return Some(enc);
                            }
                            Err(SevenZError::PasswordRequired)
                            | Err(SevenZError::MaybeBadPassword(_)) => {
                                return Some(true);
                            }
                            Err(_) => return None,
                        }
                    }
                }
            }
        }
    }

    let tail = if size > 8192 {
        let tlen = size.min(65536) as usize;
        let mut buf = vec![0u8; tlen];
        if reader.seek(SeekFrom::Start(size - tlen as u64)).is_ok()
            && reader.read_exact(&mut buf).is_ok()
        {
            buf
        } else {
            Vec::new()
        }
    } else {
        head.clone()
    };
    detect_archive_encryption(&head, &tail, size)
}

/// Reassemble contiguous `.001`, `.002`, ... byte-split volumes into a hidden temp file
/// (used only as a fallback when a non-7z external CLI requires a single contiguous file).
pub fn join_byte_split_volumes(
    parent_dir: &Path,
    base_inner: &str,
    cancel: &Option<CancelToken>,
) -> Result<Option<PathBuf>, ArchiveError> {
    join_byte_split_volumes_with_width(parent_dir, base_inner, 3, cancel)
}

pub(super) fn join_byte_split_volumes_with_width(
    parent_dir: &Path,
    base_inner: &str,
    num_width: usize,
    cancel: &Option<CancelToken>,
) -> Result<Option<PathBuf>, ArchiveError> {
    let vols = collect_byte_split_volumes_with_width(parent_dir, base_inner, num_width)?;
    if vols.is_empty() {
        return Ok(None);
    }
    let mut total_bytes = 0u64;
    for vp in &vols {
        let meta = fs::symlink_metadata(win_long_fs_path(vp)).map_err(|e| {
            ArchiveError::Failed(format!("Failed reading split volume metadata: {e}"))
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(ArchiveError::UnsafePath(format!(
                "Refusing to read symlinked or non-regular split archive volume: {}",
                vp.file_name().unwrap_or_default().to_string_lossy()
            )));
        }
        total_bytes = total_bytes.saturating_add(meta.len());
    }

    ensure_disk_space(parent_dir, total_bytes, None)
        .map_err(ArchiveError::InsufficientDiskSpace)?;
    let safe_inner = sanitize_filename(base_inner);
    let tag = &Uuid::new_v4().simple().to_string()[..8];
    let joined = parent_dir.join(format!(".__aether_joined_{tag}_{safe_inner}"));

    let res = (|| -> Result<(), ArchiveError> {
        let mut out = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(win_long_fs_path(&joined))
            .map_err(|e| map_io_err(e, "Failed to create joined split archive"))?;
        let mut buf = vec![0u8; 512 * 1024];
        for vp in &vols {
            check_cancelled(cancel)?;
            let mut inp = open_regular_file_nofollow(vp).map_err(|e| {
                if is_unsafe_file_io_err(&e) {
                    ArchiveError::UnsafePath(format!(
                        "Refusing to read symlinked or non-regular split volume: {}",
                        vp.file_name().unwrap_or_default().to_string_lossy()
                    ))
                } else {
                    ArchiveError::Failed(format!("Failed to open split volume: {e}"))
                }
            })?;
            loop {
                check_cancelled(cancel)?;
                let n = inp
                    .read(&mut buf)
                    .map_err(|e| map_io_err(e, "Read error on split volume"))?;
                if n == 0 {
                    break;
                }
                out.write_all(&buf[..n])
                    .map_err(|e| map_io_err(e, "Write error joining split volume"))?;
            }
        }
        Ok(())
    })();

    if let Err(e) = res {
        let _ = safe_unlink(&joined);
        return Err(e);
    }
    Ok(Some(joined))
}
