// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

use super::*;

// ── Native Rust Extractors (ZIP, 7z, TAR + gz/zst/xz/bz2) ──────────────────────────────────

pub(super) const MAX_ARCHIVE_ENTRIES: usize = 200_000;
pub(super) const ARCHIVE_BOMB_RATIO_FLOOR_BYTES: u64 = 16 * 1024 * 1024;
pub(super) const MAX_ARCHIVE_EXPANSION_RATIO: u64 = 200;
pub(super) const SEVENZ_EXTRACT_MEM_LIMIT_KB: usize = 256 * 1024;
pub(super) const SEVENZ_PROBE_MEM_LIMIT_KB: usize = 64 * 1024;

/// Tracks cumulative expansion budget across nested archive unwrapping (`depth = 0..=2`)
/// against the original outer archive's on-disk size.
#[derive(Debug, Clone, Copy)]
pub(super) struct ArchiveBudget {
    pub(super) root_archive_disk_size: u64,
    pub(super) prior_extracted_bytes: u64,
}

impl ArchiveBudget {
    pub(super) fn for_archive(disk_size: u64) -> Self {
        Self {
            root_archive_disk_size: disk_size,
            prior_extracted_bytes: 0,
        }
    }

    pub(super) fn bomb_budget_bytes(&self, current_disk_size: Option<u64>) -> u64 {
        let effective_disk = match current_disk_size.filter(|&s| s > 0) {
            Some(cur) if self.root_archive_disk_size > 0 => self.root_archive_disk_size.min(cur),
            Some(cur) => cur,
            None => self.root_archive_disk_size,
        };
        effective_disk
            .max(1)
            .saturating_mul(MAX_ARCHIVE_EXPANSION_RATIO)
    }

    pub(super) fn exceeds_limit(&self, layer_bytes: u64, current_disk_size: Option<u64>) -> bool {
        let cumulative = self.prior_extracted_bytes.saturating_add(layer_bytes);
        cumulative >= ARCHIVE_BOMB_RATIO_FLOOR_BYTES
            && cumulative > self.bomb_budget_bytes(current_disk_size)
    }

    pub(super) fn remaining_layer_bytes(&self, current_disk_size: Option<u64>) -> u64 {
        let cap = self
            .bomb_budget_bytes(current_disk_size)
            .max(ARCHIVE_BOMB_RATIO_FLOOR_BYTES);
        cap.saturating_sub(self.prior_extracted_bytes)
    }

    pub(super) fn advance(&self, layer_bytes: u64) -> Self {
        Self {
            root_archive_disk_size: self.root_archive_disk_size,
            prior_extracted_bytes: self.prior_extracted_bytes.saturating_add(layer_bytes),
        }
    }
}

pub(super) fn measure_archive_set_disk_size(archive_path: &Path) -> u64 {
    let regular_len = |p: &Path| -> u64 {
        fs::symlink_metadata(win_long_fs_path(p))
            .ok()
            .filter(|m| !m.file_type().is_symlink() && m.is_file())
            .map(|m| m.len())
            .unwrap_or(0)
    };
    let group = find_multipart_group(archive_path);
    if group.is_empty() {
        return regular_len(archive_path);
    }
    group
        .iter()
        .map(|p| regular_len(p))
        .fold(0u64, u64::saturating_add)
}

pub(super) fn sum_regular_file_bytes(root: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(win_long_fs_path(&dir)) else {
            continue;
        };
        for entry in entries.flatten() {
            let ep = entry.path();
            let Ok(meta) = fs::symlink_metadata(win_long_fs_path(&ep)) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(ep);
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

/// Maximum valid LZMA properties byte: `lc` in `0..=8`, `lp` in `0..=4`, `pb` in `0..=4`,
/// encoded as `(pb * 5 + lp) * 9 + lc <= (4 * 5 + 4) * 9 + 8 == 224`.
pub(super) const LZMA_MAX_PROPS_BYTE: u8 = (4 * 5 + 4) * 9 + 8;

/// Returns `true` when an error message from a native decompressor indicates an out-of-memory,
/// memory-limit, or excessive dictionary-size condition that must be treated as `ArchiveBomb`
/// (failing closed without falling back to external CLI extractors).
pub(super) fn is_decompressor_oom_or_mem_limit_msg(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("mem_limit")
        || low.contains("memory limit")
        || low.contains("out of memory")
        || low.contains("too much memory")
        || low.contains("memory allocation")
        || low.contains("allocation too large")
        || low.contains("dict size too large")
        || low.contains("dictionary size")
        || low.contains("dictionary allocation")
        || low.contains("dictionary too large")
}

pub(super) fn is_decompressor_oom_or_mem_limit_io(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::OutOfMemory || is_decompressor_oom_or_mem_limit_msg(&e.to_string())
}

