// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Portions contributed by flychscake under the MIT License — see LICENSE and NOTICE.
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply to N3K0CH1's work — see NOTICE.

//! Real-time and on-disk archive encryption detection (ZIP, RAR4, RAR5, 7z), multi-part
//! volume detection/grouping, zip-slip/ADS/symlink-hardened extraction with isolated
//! staging directories, native Rust ZIP/7z/TAR(+gz/zst/xz/bz2) extractors, pure-Rust
//! `.001` byte-split joiner, external CLI fallbacks, password priority loops, and
//! bounded nested unwrapping.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use aether_core::fs_io::{
    ensure_disk_space, is_enospc, is_unsafe_file_io_err, open_regular_file_nofollow, safe_replace,
    safe_rmtree, safe_unlink, win_long_fs_path,
};
use aether_core::platform::{
    ChildProcessTreeGuard, configure_background_command, find_binary, spawn_command_retry_busy,
};
use aether_core::security::{
    is_win32_reserved_device_name, redact_proxy_secrets, sanitize_filename,
};
use regex::Regex;
use sevenz_rust2::{
    Archive as SevenZArchive, ArchiveEntry, EntryDecision, Error as SevenZError, Password,
};
use thiserror::Error;
use uuid::Uuid;

use crate::CancelToken;

pub const ARCHIVE_SUFFIXES: &[&str] = &[
    ".zip", ".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2", ".tbz2", ".tar.zst", ".tzst", ".tar",
    ".7z", ".rar",
];

/// Typed error returned by archive inspection and extraction routines.
#[derive(Debug, Error)]
pub enum ArchiveError {
    #[error("{0}")]
    PasswordRequired(String),
    #[error("{0}")]
    WrongPassword(String),
    #[error("Unsafe archive path: {0}")]
    UnsafePath(String),
    #[error("Archive bomb rejected: {0}")]
    ArchiveBomb(String),
    #[error("Insufficient disk space: {0}")]
    InsufficientDiskSpace(String),
    #[error("Archive extraction cancelled")]
    Cancelled,
    #[error("Missing extractor tool: {0}")]
    ToolMissing(String),
    #[error("{0}")]
    Failed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitArchiveKind {
    PartRar,
    NumericSplit,
    OldRar,
    WinZip,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitArchiveInfo {
    pub base_key: String,
    pub volume_number: u32,
    pub kind: SplitArchiveKind,
}

/// Options controlling archive extraction behavior.
#[derive(Clone, Default)]
pub struct ExtractOptions {
    pub passwords: Vec<String>,
    pub cancel_token: Option<CancelToken>,
    /// Override search path for external tools (empty = auto-discover via `find_binary`).
    pub disable_external_tools: bool,
}

fn part_rar_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^(?P<base>.+?)\.part(?P<num>\d+)\.rar$").unwrap())
}

fn split_num_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)^(?P<base>.+?\.(?:7z|zip|rar|tgz|txz|tbz2|tzst|tar(?:\.(?:gz|xz|bz2|zst))?))\.(?P<num>\d{3,})$",
        )
        .unwrap()
    })
}

fn old_rar_vol_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // Old RAR volume series `.r00`..`.y99` (explicitly excluding `.zNN`, which belongs to WinZip!)
    RE.get_or_init(|| Regex::new(r"(?i)^(?P<base>.+?)\.(?P<letter>[r-y])(?P<num>\d{2})$").unwrap())
}

fn winzip_vol_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^(?P<base>.+?)\.z(?P<num>\d{2,})$").unwrap())
}

/// Return multi-part volume metadata if `name` is part of a split archive set.
pub fn split_archive_info(name: &str) -> Option<SplitArchiveInfo> {
    if let Some(c) = part_rar_re().captures(name) {
        return Some(SplitArchiveInfo {
            base_key: c["base"].to_ascii_lowercase(),
            volume_number: c["num"].parse().ok()?,
            kind: SplitArchiveKind::PartRar,
        });
    }
    if let Some(c) = split_num_re().captures(name) {
        return Some(SplitArchiveInfo {
            base_key: c["base"].to_ascii_lowercase(),
            volume_number: c["num"].parse().ok()?,
            kind: SplitArchiveKind::NumericSplit,
        });
    }
    if let Some(c) = old_rar_vol_re().captures(name) {
        let letter_byte = c["letter"].as_bytes().first()?.to_ascii_lowercase();
        let letter_idx = u32::from(letter_byte.saturating_sub(b'r'));
        let num = c["num"].parse::<u32>().ok()?;
        return Some(SplitArchiveInfo {
            base_key: c["base"].to_ascii_lowercase(),
            volume_number: letter_idx
                .saturating_mul(100)
                .saturating_add(num)
                .saturating_add(2),
            kind: SplitArchiveKind::OldRar,
        });
    }
    if let Some(c) = winzip_vol_re().captures(name) {
        let num = c["num"].parse::<u32>().ok()?;
        let volume_number = if num == 0 { 0 } else { num.saturating_add(1) };
        return Some(SplitArchiveInfo {
            base_key: c["base"].to_ascii_lowercase(),
            volume_number,
            kind: SplitArchiveKind::WinZip,
        });
    }
    None
}

/// Return true if `name` matches any supported single or multi-part archive filename.
pub fn is_extractable_archive_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    if ARCHIVE_SUFFIXES.iter().any(|suf| low.ends_with(suf)) {
        return true;
    }
    split_num_re().is_match(name)
        || old_rar_vol_re().is_match(name)
        || winzip_vol_re().is_match(name)
}

/// Compute a safe destination folder stem name for an archive path.
pub fn archive_stem(path: &Path) -> String {
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "extracted".into());
    let raw_stem = if let Some(c) = part_rar_re().captures(&name) {
        c["base"].to_string()
    } else if let Some(c) = split_num_re().captures(&name) {
        let inner = &c["base"];
        strip_archive_ext(inner).to_string()
    } else {
        strip_archive_ext(&name).to_string()
    };
    let clean = sanitize_filename(&raw_stem);
    if clean.is_empty() || clean == "download" {
        "extracted".into()
    } else {
        clean
    }
}

fn strip_archive_ext(name: &str) -> &str {
    let low = name.to_ascii_lowercase();
    for compound in [".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst"] {
        if low.ends_with(compound) && name.len() > compound.len() {
            return &name[..name.len() - compound.len()];
        }
    }
    match name.rfind('.') {
        Some(idx) if idx > 0 => &name[..idx],
        _ => name,
    }
}

fn parent_dir_or_dot(path: &Path) -> Option<&Path> {
    match path.parent() {
        Some(p) if p.as_os_str().is_empty() => Some(Path::new(".")),
        other => other,
    }
}

fn multipart_entry_key(name: &str) -> Option<(String, SplitArchiveKind, u32)> {
    if let Some(info) = split_archive_info(name) {
        return Some((info.base_key, info.kind, info.volume_number));
    }
    let low = name.to_ascii_lowercase();
    if low.ends_with(".rar") && name.len() > 4 {
        Some((
            name[..name.len() - 4].to_ascii_lowercase(),
            SplitArchiveKind::OldRar,
            1,
        ))
    } else if low.ends_with(".zip") && name.len() > 4 {
        Some((
            name[..name.len() - 4].to_ascii_lowercase(),
            SplitArchiveKind::WinZip,
            1,
        ))
    } else {
        None
    }
}

/// Group all sibling volume files belonging to the same split archive set in `path.parent()`.
pub fn find_multipart_group(path: &Path) -> Vec<PathBuf> {
    let Some(dir) = parent_dir_or_dot(path) else {
        return Vec::new();
    };
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let Some((base_key, target_kind, _)) = multipart_entry_key(&name) else {
        return vec![path.to_path_buf()];
    };

    let Ok(entries) = fs::read_dir(win_long_fs_path(dir)) else {
        return vec![path.to_path_buf()];
    };
    let mut matched: Vec<(u32, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let ep = entry.path();
        if !fs::symlink_metadata(win_long_fs_path(&ep))
            .map(|m| !m.file_type().is_symlink() && m.is_file())
            .unwrap_or(false)
        {
            continue;
        }
        let en = entry.file_name().to_string_lossy().into_owned();
        if let Some((ek, kind, vol)) = multipart_entry_key(&en)
            && kind == target_kind
            && ek == base_key
        {
            matched.push((vol, ep));
        }
    }
    matched.sort();
    matched.into_iter().map(|(_, p)| p).collect()
}

// ── Real-Time & On-Disk Encryption Detection (ZIP / RAR4 / RAR5 / 7z) ──────────────────────

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let slice: [u8; 2] = buf.get(off..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(slice))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let slice: [u8; 4] = buf.get(off..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
}

fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    let slice: [u8; 8] = buf.get(off..end)?.try_into().ok()?;
    Some(u64::from_le_bytes(slice))
}

fn read_rar5_vint(buf: &[u8], offset: usize) -> Option<(u64, usize)> {
    let mut val: u64 = 0;
    let mut shift: u32 = 0;
    let mut pos = offset;
    let limit = buf.len().min(offset.saturating_add(10));
    while pos < limit {
        let b = buf[pos];
        pos += 1;
        val |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some((val, pos));
        }
        shift = shift.saturating_add(7);
        if shift >= 64 {
            return None;
        }
    }
    None
}

fn has_7z_aes_coder(header_bytes: &[u8]) -> bool {
    const AES_ID: &[u8] = &[0x06, 0xF1, 0x07, 0x01];
    let mut idx = 0;
    while idx + AES_ID.len() <= header_bytes.len() {
        if let Some(rel) = find_subslice(&header_bytes[idx..], AES_ID) {
            let pos = idx + rel;
            if pos > 0 && (header_bytes[pos - 1] & 0x0F) == 4 {
                return true;
            }
            idx = pos + 1;
        } else {
            break;
        }
    }
    false
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn rfind_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

/// Inspect archive header/tail bytes for password protection (ZIP, RAR4, RAR5, 7z).
///
/// Returns:
/// - `Some(true)` if encryption is confirmed
/// - `Some(false)` if headers were parsed and no encryption flag/coder is set
/// - `None` if unrecognized or more bytes (e.g. tail metadata) are needed
pub fn detect_archive_encryption(
    head_bytes: &[u8],
    tail_bytes: &[u8],
    total_bytes: u64,
) -> Option<bool> {
    if head_bytes.len() < 8 {
        return None;
    }

    // 1. ZIP (Local File Headers + bit-3 streaming scan + Central Directory + EOCD)
    if head_bytes.starts_with(b"PK\x03\x04") {
        let mut lfh_pos: usize = 0;
        let mut seen_non_dir_lfh = false;
        while head_bytes.len().saturating_sub(lfh_pos) >= 30 {
            let flags = read_u16_le(head_bytes, lfh_pos + 6)?;
            if (flags & 0x0001) != 0 {
                return Some(true);
            }
            let comp_sz_u32 = read_u32_le(head_bytes, lfh_pos + 18)?;
            let comp_sz = usize::try_from(comp_sz_u32).ok();
            let fn_len = read_u16_le(head_bytes, lfh_pos + 26)? as usize;
            let ex_len = read_u16_le(head_bytes, lfh_pos + 28)? as usize;
            let fn_end = lfh_pos.checked_add(30).and_then(|v| v.checked_add(fn_len));
            let is_dir_entry = fn_len > 0
                && fn_end.is_some_and(|end| {
                    end <= head_bytes.len() && matches!(head_bytes[end - 1], b'/' | b'\\')
                });
            if !is_dir_entry {
                seen_non_dir_lfh = true;
            }
            let next_lfh = fn_end
                .and_then(|v| v.checked_add(ex_len))
                .and_then(|v| comp_sz.and_then(|c| v.checked_add(c)));
            if let Some(next_lfh) = next_lfh
                && next_lfh > lfh_pos
                && head_bytes.len().saturating_sub(next_lfh) >= 30
                && &head_bytes[next_lfh..next_lfh + 4] == b"PK\x03\x04"
            {
                lfh_pos = next_lfh;
            } else if (flags & 0x0008) != 0 && comp_sz_u32 == 0 {
                // Bit-3 streaming ZIP with data descriptor: scan forward validating plausible LFH
                let mut search_pos = fn_end
                    .and_then(|v| v.checked_add(ex_len))
                    .map(|v| head_bytes.len().min(v))
                    .unwrap_or(head_bytes.len());
                let mut found_next = None;
                while head_bytes.len().saturating_sub(search_pos) >= 30 {
                    let Some(rel) = find_subslice(&head_bytes[search_pos..], b"PK\x03\x04") else {
                        break;
                    };
                    let cand = search_pos + rel;
                    if head_bytes.len().saturating_sub(cand) < 30 {
                        break;
                    }
                    let ver_needed = read_u16_le(head_bytes, cand + 4).unwrap_or(0xFF);
                    let method = read_u16_le(head_bytes, cand + 8).unwrap_or(0xFF);
                    let c_fn_len = read_u16_le(head_bytes, cand + 26).unwrap_or(0) as usize;
                    if (ver_needed & 0xFF) <= 63
                        && matches!(method, 0 | 8 | 9 | 12 | 14 | 93 | 99)
                        && c_fn_len > 0
                        && cand
                            .checked_add(30)
                            .and_then(|v| v.checked_add(c_fn_len))
                            .is_some_and(|end| end <= head_bytes.len())
                    {
                        found_next = Some(cand);
                        break;
                    }
                    search_pos = cand + 4;
                }
                match found_next {
                    Some(pos) => lfh_pos = pos,
                    None => break,
                }
            } else {
                break;
            }
        }

        let scan_buf = if !tail_bytes.is_empty() {
            tail_bytes
        } else {
            head_bytes
        };
        let mut cd_pos = 0usize;
        let mut saw_cd = false;
        while scan_buf.len().saturating_sub(cd_pos) >= 46 {
            let Some(rel) = find_subslice(&scan_buf[cd_pos..], b"PK\x01\x02") else {
                break;
            };
            let idx = cd_pos + rel;
            if scan_buf.len().saturating_sub(idx) < 46 {
                break;
            }
            saw_cd = true;
            if let Some(cd_flags) = read_u16_le(scan_buf, idx + 8)
                && (cd_flags & 0x0001) != 0
            {
                return Some(true);
            }
            cd_pos = idx + 46;
        }

        if !tail_bytes.is_empty() {
            if let Some(eocd_idx) = rfind_subslice(tail_bytes, b"PK\x05\x06") {
                if tail_bytes.len().saturating_sub(eocd_idx) >= 22 {
                    let cd_size = read_u32_le(tail_bytes, eocd_idx + 12).unwrap_or(0) as u64;
                    let cd_offset = read_u32_le(tail_bytes, eocd_idx + 16).unwrap_or(0) as u64;
                    if total_bytes > 0
                        && cd_offset != 0xFFFF_FFFF
                        && cd_offset < total_bytes.saturating_sub(tail_bytes.len() as u64)
                    {
                        return None;
                    }
                    if cd_size > tail_bytes.len() as u64 {
                        return None;
                    }
                }
                return Some(false);
            }
            if saw_cd {
                return Some(false);
            }
        }
        return if head_bytes.len() >= 30 && seen_non_dir_lfh {
            Some(false)
        } else {
            None
        };
    }

    // 2. RAR5 (`Rar!\x1a\x07\x01\x00`)
    if head_bytes.starts_with(b"Rar!\x1a\x07\x01\x00") {
        let mut pos = 8usize;
        let mut saw_plain_file = false;
        while head_bytes.len().saturating_sub(pos) >= 7 {
            let p = pos + 4; // skip 4-byte HEAD_CRC
            let (head_size, p) = read_rar5_vint(head_bytes, p)?;
            let block_start = p;
            let block_end = usize::try_from(head_size)
                .ok()
                .and_then(|hs| block_start.checked_add(hs));
            let (head_type, p) = read_rar5_vint(head_bytes, p)?;
            let (head_flags, mut p) = read_rar5_vint(head_bytes, p)?;
            if head_type == 4 {
                return Some(true);
            }
            let mut extra_size = 0u64;
            let mut data_size = 0u64;
            if (head_flags & 0x0001) != 0 {
                let (v, np) = read_rar5_vint(head_bytes, p)?;
                extra_size = v;
                p = np;
            }
            if (head_flags & 0x0002) != 0 {
                let (v, np) = read_rar5_vint(head_bytes, p)?;
                data_size = v;
                p = np;
            }
            if head_type == 2 {
                let block_end = block_end?;
                if block_end > head_bytes.len() {
                    return None;
                }
                let is_dir = read_rar5_vint(head_bytes, p)
                    .map(|(ff, _)| (ff & 0x01) != 0)
                    .unwrap_or(false);
                if extra_size > 0 && extra_size <= head_size {
                    let extra_usize = usize::try_from(extra_size).ok()?;
                    let mut ep = block_end.checked_sub(extra_usize)?;
                    while ep < block_end {
                        let Some((rec_size, np)) = read_rar5_vint(head_bytes, ep) else {
                            break;
                        };
                        let rec_body_start = np;
                        let Some((rec_type, _)) = read_rar5_vint(head_bytes, np) else {
                            break;
                        };
                        if rec_type == 0x01 {
                            return Some(true);
                        }
                        if rec_size == 0 {
                            break;
                        }
                        let Some(next_ep) = usize::try_from(rec_size)
                            .ok()
                            .and_then(|rs| rec_body_start.checked_add(rs))
                        else {
                            break;
                        };
                        if next_ep <= ep {
                            break;
                        }
                        ep = next_ep;
                    }
                }
                if !is_dir {
                    saw_plain_file = true;
                }
            }
            let Some(block_end) = block_end else {
                break;
            };
            let Some(next_pos) = usize::try_from(data_size)
                .ok()
                .and_then(|ds| block_end.checked_add(ds))
            else {
                break;
            };
            if next_pos <= pos {
                break;
            }
            pos = next_pos;
        }
        return if saw_plain_file { Some(false) } else { None };
    }

    // 3. RAR4 (`Rar!\x1a\x07\x00`)
    if head_bytes.starts_with(b"Rar!\x1a\x07\x00") {
        let mut pos = 7usize;
        let mut saw_plain_file = false;
        while head_bytes.len().saturating_sub(pos) >= 7 {
            let head_type = head_bytes[pos + 2];
            let head_flags = read_u16_le(head_bytes, pos + 3)?;
            let head_size = read_u16_le(head_bytes, pos + 5)? as usize;
            if head_size < 7 {
                break;
            }
            if head_type == 0x73 {
                if (head_flags & 0x0080) != 0 {
                    return Some(true);
                }
                let Some(next_pos) = pos.checked_add(head_size) else {
                    break;
                };
                pos = next_pos;
            } else if head_type == 0x74 {
                if (head_flags & 0x0004) != 0 {
                    return Some(true);
                }
                let is_dir = (head_flags & 0x00E0) == 0x00E0;
                if !is_dir {
                    saw_plain_file = true;
                }
                let Some(pack_size) =
                    read_u32_le(head_bytes, pos + 7).and_then(|v| usize::try_from(v).ok())
                else {
                    break;
                };
                let Some(next_pos) = pos
                    .checked_add(head_size)
                    .and_then(|v| v.checked_add(pack_size))
                else {
                    break;
                };
                if next_pos <= pos {
                    break;
                }
                pos = next_pos;
            } else {
                let add_size = if (head_flags & 0x8000) != 0 {
                    let Some(sz) =
                        read_u32_le(head_bytes, pos + 7).and_then(|v| usize::try_from(v).ok())
                    else {
                        break;
                    };
                    sz
                } else {
                    0
                };
                let Some(next_pos) = pos
                    .checked_add(head_size)
                    .and_then(|v| v.checked_add(add_size))
                else {
                    break;
                };
                if next_pos <= pos {
                    break;
                }
                pos = next_pos;
            }
        }
        return if saw_plain_file { Some(false) } else { None };
    }

    // 4. 7z (`7z\xbc\xaf\x27\x1c`)
    if head_bytes.starts_with(b"7z\xbc\xaf\x27\x1c") {
        if head_bytes.len() < 32 {
            return None;
        }
        let next_offset = read_u64_le(head_bytes, 12)?;
        let next_size = read_u64_le(head_bytes, 20)?;
        if next_size == 0 || next_size > 16 * 1024 * 1024 {
            return None;
        }
        let hdr_start = 32u64.checked_add(next_offset)?;
        let hdr_end = hdr_start.checked_add(next_size)?;
        let nh: &[u8] = if hdr_end <= head_bytes.len() as u64 {
            &head_bytes[hdr_start as usize..hdr_end as usize]
        } else if !tail_bytes.is_empty() && total_bytes >= hdr_end {
            let tail_start = total_bytes.saturating_sub(tail_bytes.len() as u64);
            if hdr_start >= tail_start {
                let s = usize::try_from(hdr_start - tail_start).ok()?;
                let e = usize::try_from(hdr_end - tail_start).ok()?;
                if e <= tail_bytes.len() {
                    &tail_bytes[s..e]
                } else {
                    return None;
                }
            } else {
                return None;
            }
        } else {
            return None;
        };
        if nh.is_empty() {
            return None;
        }
        return match nh[0] {
            0x01 => Some(has_7z_aes_coder(nh)),
            0x17 => {
                if has_7z_aes_coder(nh) {
                    Some(true)
                } else {
                    None
                }
            }
            _ => None,
        };
    }

    None
}

/// Inspect an archive file on disk for password protection (without following symlinks).
pub fn detect_archive_file_encryption(archive_path: &Path) -> Option<bool> {
    let mut file = open_regular_file_nofollow(archive_path).ok()?;
    let size = file.metadata().ok()?.len();
    if size < 8 {
        return None;
    }
    let head_len = size.min(8192) as usize;
    let mut head = vec![0u8; head_len];
    file.read_exact(&mut head).ok()?;

    // ZIP: prefer full ZipArchive central directory inspection using the already-opened descriptor
    if head.starts_with(b"PK\x03\x04") && file.seek(SeekFrom::Start(0)).is_ok() {
        match zip::ZipArchive::new(file) {
            Ok(archive) if !archive.is_empty() => {
                for idx in 0..archive.len() {
                    if let Ok(entry) = archive.by_index_data(idx)
                        && entry.encrypted()
                    {
                        return Some(true);
                    }
                }
                return Some(false);
            }
            Ok(archive) => {
                file = archive.into_inner();
            }
            Err(_) => {
                // Re-open nofollow to inspect tail if ZipArchive consumed `file` on parse error.
                file = open_regular_file_nofollow(archive_path).ok()?;
            }
        }
    }

    // 7z: inspect next header at offset 32 + next_offset, falling back to sevenz-rust2 parser
    if head.starts_with(b"7z\xbc\xaf\x27\x1c") && head.len() >= 32 {
        let next_offset = read_u64_le(&head, 12)?;
        let next_size = read_u64_le(&head, 20)?;
        if let Some(hdr_start) = 32u64.checked_add(next_offset)
            && let Some(hdr_end) = hdr_start.checked_add(next_size)
            && next_size > 0
            && next_size <= 16 * 1024 * 1024
            && hdr_end <= size
        {
            use std::io::Seek;
            if file.seek(io::SeekFrom::Start(hdr_start)).is_ok() {
                let mut nh = vec![0u8; next_size as usize];
                if file.read_exact(&mut nh).is_ok() {
                    if nh.first() == Some(&0x01) {
                        return Some(has_7z_aes_coder(&nh));
                    }
                    if nh.first() == Some(&0x17) {
                        if has_7z_aes_coder(&nh) {
                            return Some(true);
                        }
                        if file.seek(io::SeekFrom::Start(0)).is_ok() {
                            match SevenZArchive::read_with_memory_limit(
                                &mut file,
                                &Password::empty(),
                                SEVENZ_PROBE_MEM_LIMIT_KB,
                            ) {
                                Ok(arc) => {
                                    let enc =
                                        (0..arc.files.len()).any(|i| arc.is_file_encrypted(i));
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
    }

    let tail = if size > 8192 {
        use std::io::Seek;
        let tlen = size.min(65536) as usize;
        let mut buf = vec![0u8; tlen];
        if file.seek(io::SeekFrom::Start(size - tlen as u64)).is_ok()
            && file.read_exact(&mut buf).is_ok()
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

// ── Path Validation, Zip-Slip Guard & Symlink Stripping ────────────────────────────────────

/// Validate and sanitize an archive member path against zip-slip (`..`), absolute paths,
/// NUL bytes, and NTFS Alternate Data Streams / drive letters (`:`).
///
/// When `sanitize_windows` is `true`, Windows-illegal characters (`< > " | ? *` and ASCII
/// control characters), trailing dots/spaces, and Windows reserved device stems (`CON`, `PRN`,
/// `AUX`, `NUL`, `COM1..9`, `LPT1..9`, `CONIN$`, `CONOUT$`) are cleanly sanitized (rather than
/// hard-failing benign Linux-authored archives with `UnsafePath`).
///
/// Returns the safe relative `PathBuf` under `dest_dir` (empty `PathBuf` for bare `.`).
pub fn sanitize_archive_member_path(
    raw_name: &str,
    dest_dir: &Path,
    sanitize_windows: bool,
) -> Result<PathBuf, ArchiveError> {
    if raw_name.contains('\0') {
        return Err(ArchiveError::UnsafePath(raw_name.into()));
    }
    let norm = raw_name.replace('\\', "/");
    if norm.starts_with('/') {
        return Err(ArchiveError::UnsafePath(raw_name.into()));
    }
    let mut rel = PathBuf::new();
    for seg in norm.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains(':') {
            return Err(ArchiveError::UnsafePath(raw_name.into()));
        }
        let trimmed_check = seg.trim_end_matches(['.', ' ']);
        if trimmed_check.is_empty() || trimmed_check == "." || trimmed_check == ".." {
            return Err(ArchiveError::UnsafePath(raw_name.into()));
        }
        let clean_seg: String = if sanitize_windows {
            let replaced: String = seg
                .chars()
                .map(|c| {
                    if c.is_control() || matches!(c, '<' | '>' | '"' | '|' | '?' | '*') {
                        '_'
                    } else {
                        c
                    }
                })
                .collect();
            let stripped = replaced.trim_end_matches(['.', ' ']);
            if stripped.is_empty() || stripped == "." || stripped == ".." {
                return Err(ArchiveError::UnsafePath(raw_name.into()));
            }
            if is_win32_reserved_device_name(stripped) {
                format!("_{stripped}")
            } else {
                stripped.to_string()
            }
        } else {
            seg.to_string()
        };
        rel.push(&clean_seg);
    }

    // Verify no Component::ParentDir / RootDir / Prefix snuck in
    for comp in rel.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(ArchiveError::UnsafePath(raw_name.into()));
        }
    }
    let candidate = dest_dir.join(&rel);
    if !candidate.starts_with(dest_dir) {
        return Err(ArchiveError::UnsafePath(raw_name.into()));
    }
    Ok(rel)
}

/// Validate an archive member path for native Rust extraction, sanitizing Windows-illegal
/// characters, trailing dots/spaces, and reserved device stems on Windows while keeping
/// `..`, absolute paths, NUL bytes, and drive letters / NTFS ADS strictly rejected.
pub fn validate_archive_member_path(
    raw_name: &str,
    dest_dir: &Path,
) -> Result<PathBuf, ArchiveError> {
    sanitize_archive_member_path(raw_name, dest_dir, cfg!(windows))
}

/// Strict archive member validation used before invoking external CLI extractors (`7z`, `unrar`,
/// `bsdtar`, `unzip`) whose output filenames cannot be rewritten in-flight.
fn validate_cli_archive_member_path(
    raw_name: &str,
    dest_dir: &Path,
) -> Result<PathBuf, ArchiveError> {
    let rel = sanitize_archive_member_path(raw_name, dest_dir, false)?;
    for comp in rel.components() {
        let seg = comp.as_os_str().to_string_lossy();
        let trimmed = seg.trim_end_matches(['.', ' ']);
        if is_win32_reserved_device_name(trimmed) {
            return Err(ArchiveError::UnsafePath(format!(
                "{raw_name} (reserved device stem)"
            )));
        }
        if cfg!(windows)
            && seg
                .chars()
                .any(|c| c.is_control() || matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return Err(ArchiveError::UnsafePath(raw_name.into()));
        }
    }
    Ok(rel)
}

/// Recursively strip any symlinks inside `root` without ever following symlinks.
pub fn strip_symlinks_in_tree(root: &Path) {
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
                let _ = safe_unlink(&ep);
            } else if meta.is_dir() {
                stack.push(ep);
            }
        }
    }
}

fn merge_staged_tree(
    stage_dir: &Path,
    dest_dir: &Path,
    dest_root: &Path,
) -> Result<(), ArchiveError> {
    fs::create_dir_all(win_long_fs_path(dest_dir))
        .map_err(|e| ArchiveError::Failed(format!("Failed to create target dir: {e}")))?;
    let canon_root =
        fs::canonicalize(win_long_fs_path(dest_root)).unwrap_or_else(|_| dest_root.to_path_buf());
    let canon_dest =
        fs::canonicalize(win_long_fs_path(dest_dir)).unwrap_or_else(|_| dest_dir.to_path_buf());
    if !canon_dest.starts_with(&canon_root) {
        return Err(ArchiveError::UnsafePath(
            "Refusing to merge staged extraction outside destination directory".into(),
        ));
    }
    let entries = fs::read_dir(win_long_fs_path(stage_dir))
        .map_err(|e| ArchiveError::Failed(format!("Failed to read staged dir: {e}")))?;
    for entry in entries.flatten() {
        let child = entry.path();
        let Ok(meta) = fs::symlink_metadata(win_long_fs_path(&child)) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            let _ = safe_unlink(&child);
            continue;
        }
        let target = dest_dir.join(entry.file_name());
        let long_target = win_long_fs_path(&target);
        if let Ok(tmeta) = fs::symlink_metadata(&long_target)
            && tmeta.file_type().is_symlink()
        {
            safe_unlink(&target).map_err(|e| {
                ArchiveError::UnsafePath(format!(
                    "Failed to remove existing symlink at destination: {e}"
                ))
            })?;
        }
        if meta.is_dir() {
            if long_target.exists() && !long_target.is_dir() {
                let _ = safe_unlink(&target);
            }
            merge_staged_tree(&child, &target, dest_root)?;
            let _ = safe_rmtree(&child);
        } else {
            if long_target.exists() {
                if long_target.is_dir() {
                    let _ = safe_rmtree(&target);
                } else {
                    let _ = safe_unlink(&target);
                }
            }
            if safe_replace(&child, &target).is_err() {
                fs::copy(win_long_fs_path(&child), &long_target)
                    .map_err(|e| map_io_err(e, "Failed to move extracted file"))?;
                let _ = safe_unlink(&child);
            }
        }
    }
    Ok(())
}

fn map_io_err(e: io::Error, ctx: &str) -> ArchiveError {
    if is_unsafe_file_io_err(&e) {
        ArchiveError::UnsafePath(format!("{ctx}: {e}"))
    } else if is_enospc(&e) {
        ArchiveError::InsufficientDiskSpace("Disk became full while extracting archive".into())
    } else {
        ArchiveError::Failed(format!("{ctx}: {e}"))
    }
}

fn check_cancelled(cancel: &Option<CancelToken>) -> Result<(), ArchiveError> {
    if cancel
        .as_ref()
        .map(|c| c.load(Ordering::Relaxed))
        .unwrap_or(false)
    {
        Err(ArchiveError::Cancelled)
    } else {
        Ok(())
    }
}

mod budget;
mod cli;
mod sevenz_ext;
mod split;
mod tar_ext;
mod zip_ext;

use budget::*;
use cli::*;
use sevenz_ext::*;
use split::*;
use tar_ext::*;
use zip_ext::*;

pub use split::{MultiVolumeReader, join_byte_split_volumes};

// ── Public Safe Extraction Orchestrator ────────────────────────────────────────────────────

/// Safely extract a supported single or multi-part archive into a sibling subfolder.
///
/// Always unpacks into an isolated sibling staging dir `.__aether_extract_<hex8>`,
/// strips any symlinks, atomically promotes or merges into the destination folder,
/// and performs bounded nested unwrapping (`depth < 2`).
pub fn extract_archive(
    archive_path: &Path,
    opts: &ExtractOptions,
) -> Result<Option<PathBuf>, ArchiveError> {
    let root_disk_size = measure_archive_set_disk_size(archive_path);
    extract_archive_depth(
        archive_path,
        opts,
        0,
        ArchiveBudget::for_archive(root_disk_size),
    )
}

fn extract_archive_depth(
    archive_path: &Path,
    opts: &ExtractOptions,
    depth: u8,
    budget: ArchiveBudget,
) -> Result<Option<PathBuf>, ArchiveError> {
    let meta = match fs::symlink_metadata(win_long_fs_path(archive_path)) {
        Ok(m) => m,
        Err(_) => return Ok(None),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Ok(None);
    }
    let name = archive_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    if !is_extractable_archive_name(&name) {
        return Ok(None);
    }
    if let Some(split) = split_archive_info(&name)
        && split.volume_number != 1
    {
        // Non-primary volume (.part0/.part2.rar, .000/.002, .r00/.s00, .z01/.z100) — extracted via volume 1
        return Ok(None);
    }

    let parent = parent_dir_or_dot(archive_path)
        .ok_or_else(|| ArchiveError::Failed("Archive path has no parent directory".into()))?;
    let stem = archive_stem(archive_path);
    let mut final_dest = parent.join(&stem);
    if fs::symlink_metadata(win_long_fs_path(&final_dest))
        .map(|m| m.file_type().is_symlink() || !m.is_dir())
        .unwrap_or(false)
    {
        let mut idx = 1u32;
        loop {
            let alt = parent.join(if idx == 1 {
                format!("{stem}_extracted")
            } else {
                format!("{stem}_extracted_{idx}")
            });
            let blocked = fs::symlink_metadata(win_long_fs_path(&alt))
                .map(|m| m.file_type().is_symlink() || !m.is_dir())
                .unwrap_or(false);
            if !blocked {
                final_dest = alt;
                break;
            }
            idx += 1;
        }
    }

    let tag = &Uuid::new_v4().simple().to_string()[..8];
    let stage_dir = parent.join(format!(".__aether_extract_{tag}"));
    let res = extract_into_staging(archive_path, &stage_dir, opts, budget);
    if let Err(e) = res {
        let _ = safe_rmtree(&stage_dir);
        return Err(e);
    }

    // Strip any symlinks created by external CLIs before moving into final_dest
    strip_symlinks_in_tree(&stage_dir);

    // Measure actual extracted payload bytes in staging so cumulative nested budget
    // reflects both native and external-CLI layers before promoting.
    let layer_extracted_bytes = sum_regular_file_bytes(&stage_dir);
    if budget.exceeds_limit(layer_extracted_bytes, None) {
        let _ = safe_rmtree(&stage_dir);
        return Err(ArchiveError::ArchiveBomb(format!(
            "Archive extraction exceeded safe cumulative expansion limit ({} bytes from {}-byte root archive, max {MAX_ARCHIVE_EXPANSION_RATIO}x)",
            budget
                .prior_extracted_bytes
                .saturating_add(layer_extracted_bytes),
            budget.root_archive_disk_size
        )));
    }
    let next_budget = budget.advance(layer_extracted_bytes);

    let long_final_dest = win_long_fs_path(&final_dest);
    let promote_res = if !long_final_dest.exists() {
        if fs::rename(win_long_fs_path(&stage_dir), &long_final_dest).is_err() {
            merge_staged_tree(&stage_dir, &final_dest, &final_dest)
        } else {
            Ok(())
        }
    } else {
        merge_staged_tree(&stage_dir, &final_dest, &final_dest)
    };
    let _ = safe_rmtree(&stage_dir);
    promote_res?;

    // Bounded nested archive unwrap (depth < 2): e.g. outer.zip containing a single inner.tar.gz
    if depth < 2
        && long_final_dest.is_dir()
        && let Ok(rd) = fs::read_dir(&long_final_dest)
    {
        let entries: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                !p.file_name()
                    .map(|n| n.to_string_lossy().starts_with(".__aether_"))
                    .unwrap_or(false)
            })
            .collect();
        if entries.len() == 1 {
            let only = &entries[0];
            let ok_inner = fs::symlink_metadata(win_long_fs_path(only))
                .map(|m| !m.file_type().is_symlink() && m.is_file())
                .unwrap_or(false);
            if ok_inner {
                let in_name = only
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if is_extractable_archive_name(&in_name) && split_archive_info(&in_name).is_none() {
                    match extract_archive_depth(only, opts, depth + 1, next_budget) {
                        Ok(_) => {}
                        Err(e @ ArchiveError::Cancelled)
                        | Err(e @ ArchiveError::InsufficientDiskSpace(_))
                        | Err(e @ ArchiveError::UnsafePath(_))
                        | Err(e @ ArchiveError::ArchiveBomb(_)) => return Err(e),
                        Err(_) => {}
                    }
                }
            }
        }
    }

    Ok(Some(final_dest))
}

fn reset_staging_dir(stage_dir: &Path) -> Result<(), ArchiveError> {
    let long_stage = win_long_fs_path(stage_dir);
    if long_stage.exists() {
        let _ = safe_rmtree(stage_dir);
    }
    fs::create_dir_all(&long_stage).map_err(|e| map_io_err(e, "Failed to create staging directory"))
}

fn clean_passwords(raw: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for p in raw {
        let clean = p.trim_end_matches(['\r', '\n']);
        if !clean.trim().is_empty() && seen.insert(clean.to_string()) {
            out.push(clean.to_string());
        }
    }
    out
}

/// After `7z` unpacks a compressed TAR (`.tar.gz`, `.tgz`, `.tar.xz`, `.tar.bz2`, `.tar.zst`,
/// or `.tar.*.001`), `7z` only strips the outer compression layer leaving a single `.tar` file
/// in `stage_dir`. Move that intermediate `.tar` to a sibling temp path, reset `stage_dir`, and
/// run the second-stage TAR unpack (`safe_extract_tar` -> `bsdtar` -> `7z`).
fn maybe_unpack_7z_staged_tar(
    stage_dir: &Path,
    archive_name: &str,
    opts: &ExtractOptions,
    budget: ArchiveBudget,
) -> Result<(), ArchiveError> {
    if !is_compressed_tar_name(&archive_name.to_ascii_lowercase()) {
        return Ok(());
    }
    let Ok(rd) = fs::read_dir(win_long_fs_path(stage_dir)) else {
        return Ok(());
    };
    let entries: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            !p.file_name()
                .map(|n| n.to_string_lossy().starts_with(".__aether_"))
                .unwrap_or(false)
        })
        .collect();
    if entries.len() != 1 {
        return Ok(());
    }
    let only = &entries[0];
    let is_regular = fs::symlink_metadata(win_long_fs_path(only))
        .map(|m| !m.file_type().is_symlink() && m.is_file())
        .unwrap_or(false);
    if !is_regular {
        return Ok(());
    }
    let only_name = only
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if !only_name.ends_with(".tar") {
        return Ok(());
    }

    let parent = parent_dir_or_dot(stage_dir).unwrap_or_else(|| Path::new("."));
    let tag = &Uuid::new_v4().simple().to_string()[..8];
    let temp_tar = parent.join(format!(".__aether_stage_tar_{tag}.tar"));

    struct TempTarGuard(PathBuf);
    impl Drop for TempTarGuard {
        fn drop(&mut self) {
            let _ = safe_unlink(&self.0);
        }
    }

    if safe_replace(only, &temp_tar).is_err() {
        fs::copy(win_long_fs_path(only), win_long_fs_path(&temp_tar))
            .map_err(|e| map_io_err(e, "Failed staging intermediate TAR"))?;
        let _ = safe_unlink(only);
    }
    let _temp_guard = TempTarGuard(temp_tar.clone());

    reset_staging_dir(stage_dir)?;
    let first_err = match safe_extract_tar(&temp_tar, stage_dir, &opts.cancel_token, Some(budget)) {
        Ok(()) => return Ok(()),
        Err(e @ ArchiveError::Cancelled)
        | Err(e @ ArchiveError::InsufficientDiskSpace(_))
        | Err(e @ ArchiveError::UnsafePath(_))
        | Err(e @ ArchiveError::ArchiveBomb(_)) => return Err(e),
        Err(e) => e,
    };
    if !opts.disable_external_tools {
        if let Some(bin) = find_bsdtar_bin() {
            check_cancelled(&opts.cancel_token)?;
            reset_staging_dir(stage_dir)?;
            match run_bsdtar_cli(&bin, &temp_tar, stage_dir, "", &opts.cancel_token, budget) {
                Ok(()) => return Ok(()),
                Err(e @ ArchiveError::Cancelled)
                | Err(e @ ArchiveError::InsufficientDiskSpace(_))
                | Err(e @ ArchiveError::UnsafePath(_))
                | Err(e @ ArchiveError::ArchiveBomb(_)) => return Err(e),
                Err(_) => {}
            }
        }
        if let Some(bin) = find_7z_bin() {
            check_cancelled(&opts.cancel_token)?;
            reset_staging_dir(stage_dir)?;
            match run_7z_cli(&bin, &temp_tar, stage_dir, "", &opts.cancel_token, budget) {
                Ok(()) => return Ok(()),
                Err(e @ ArchiveError::Cancelled)
                | Err(e @ ArchiveError::InsufficientDiskSpace(_))
                | Err(e @ ArchiveError::UnsafePath(_))
                | Err(e @ ArchiveError::ArchiveBomb(_)) => return Err(e),
                Err(_) => {}
            }
        }
    }
    Err(first_err)
}

fn extract_tar_with_fallbacks(
    archive_path: &Path,
    stage_dir: &Path,
    opts: &ExtractOptions,
    budget: ArchiveBudget,
) -> Result<(), ArchiveError> {
    reset_staging_dir(stage_dir)?;
    let first_err =
        match safe_extract_tar(archive_path, stage_dir, &opts.cancel_token, Some(budget)) {
            Ok(()) => return Ok(()),
            Err(e @ ArchiveError::Cancelled)
            | Err(e @ ArchiveError::InsufficientDiskSpace(_))
            | Err(e @ ArchiveError::UnsafePath(_))
            | Err(e @ ArchiveError::ArchiveBomb(_)) => return Err(e),
            Err(e) => e,
        };

    if opts.disable_external_tools {
        return Err(first_err);
    }
    if let Some(bin) = find_bsdtar_bin() {
        check_cancelled(&opts.cancel_token)?;
        reset_staging_dir(stage_dir)?;
        match run_bsdtar_cli(
            &bin,
            archive_path,
            stage_dir,
            "",
            &opts.cancel_token,
            budget,
        ) {
            Ok(()) => return Ok(()),
            Err(e @ ArchiveError::Cancelled)
            | Err(e @ ArchiveError::InsufficientDiskSpace(_))
            | Err(e @ ArchiveError::UnsafePath(_))
            | Err(e @ ArchiveError::ArchiveBomb(_)) => return Err(e),
            Err(_) => {}
        }
    }
    if let Some(bin) = find_7z_bin() {
        check_cancelled(&opts.cancel_token)?;
        reset_staging_dir(stage_dir)?;
        let archive_name = archive_path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        match run_7z_cli(
            &bin,
            archive_path,
            stage_dir,
            "",
            &opts.cancel_token,
            budget,
        ) {
            Ok(()) => {
                maybe_unpack_7z_staged_tar(stage_dir, &archive_name, opts, budget)?;
                return Ok(());
            }
            Err(e @ ArchiveError::Cancelled)
            | Err(e @ ArchiveError::InsufficientDiskSpace(_))
            | Err(e @ ArchiveError::UnsafePath(_))
            | Err(e @ ArchiveError::ArchiveBomb(_)) => return Err(e),
            Err(_) => {}
        }
    }
    Err(first_err)
}

fn extract_byte_split_zero_copy(
    archive_path: &Path,
    base_inner: &str,
    num_width: usize,
    stage_dir: &Path,
    opts: &ExtractOptions,
    budget: ArchiveBudget,
) -> Result<(), ArchiveError> {
    let parent = parent_dir_or_dot(archive_path).unwrap_or_else(|| Path::new("."));
    let vols = collect_byte_split_volumes_with_width(parent, base_inner, num_width)?;
    if vols.is_empty() {
        return Err(ArchiveError::Failed(
            "No split volumes found to extract".into(),
        ));
    }

    let inner_low = base_inner.to_ascii_lowercase();
    let sevenz = if opts.disable_external_tools {
        None
    } else {
        find_7z_bin()
    };

    // 1. Multi-volume TAR / compressed TAR (.tar.001, .tar.gz.001, .tar.zst.001, ...)
    if is_tar_archive_name(&inner_low) {
        reset_staging_dir(stage_dir)?;
        let mv = MultiVolumeReader::open(vols)
            .map_err(|e| map_io_err(e, "Failed opening split TAR volumes"))?;
        let mv_len = mv.total_len();
        match safe_extract_tar_from_reader(
            mv,
            base_inner,
            mv_len,
            stage_dir,
            &opts.cancel_token,
            Some(budget),
        ) {
            Ok(()) => return Ok(()),
            Err(e @ ArchiveError::Cancelled)
            | Err(e @ ArchiveError::InsufficientDiskSpace(_))
            | Err(e @ ArchiveError::UnsafePath(_))
            | Err(e @ ArchiveError::ArchiveBomb(_)) => return Err(e),
            Err(first_err) => {
                if opts.disable_external_tools {
                    return Err(first_err);
                }
                // For compressed TAR splits (`.tar.gz.001`, `.tar.xz.001`, ...), prefer single-pass
                // `bsdtar` before two-pass `7z` (which extracts a `.tar` intermediate first).
                if is_compressed_tar_name(&inner_low)
                    && let Some(bsdtar_bin) = find_bsdtar_bin()
                    && let Some(joined) = join_byte_split_volumes_with_width(
                        parent,
                        base_inner,
                        num_width,
                        &opts.cancel_token,
                    )?
                {
                    let _joined_guard = TempFileGuard(joined.clone());
                    check_cancelled(&opts.cancel_token)?;
                    reset_staging_dir(stage_dir)?;
                    let bsd_res = run_bsdtar_cli(
                        &bsdtar_bin,
                        &joined,
                        stage_dir,
                        "",
                        &opts.cancel_token,
                        budget,
                    );
                    drop(_joined_guard);
                    match bsd_res {
                        Ok(()) => return Ok(()),
                        Err(e @ ArchiveError::Cancelled)
                        | Err(e @ ArchiveError::InsufficientDiskSpace(_))
                        | Err(e @ ArchiveError::UnsafePath(_))
                        | Err(e @ ArchiveError::ArchiveBomb(_)) => return Err(e),
                        Err(_) => {}
                    }
                }
                // Fallback to 7z directly on `.001` (zero-copy!) with second-stage TAR unpack if needed
                if let Some(ref bin) = sevenz {
                    check_cancelled(&opts.cancel_token)?;
                    reset_staging_dir(stage_dir)?;
                    match run_7z_cli(bin, archive_path, stage_dir, "", &opts.cancel_token, budget) {
                        Ok(()) => {
                            maybe_unpack_7z_staged_tar(stage_dir, base_inner, opts, budget)?;
                            return Ok(());
                        }
                        Err(e @ ArchiveError::Cancelled)
                        | Err(e @ ArchiveError::InsufficientDiskSpace(_))
                        | Err(e @ ArchiveError::UnsafePath(_))
                        | Err(e @ ArchiveError::ArchiveBomb(_)) => return Err(e),
                        Err(_) => {}
                    }
                }
                if !is_compressed_tar_name(&inner_low)
                    && let Some(joined) = join_byte_split_volumes_with_width(
                        parent,
                        base_inner,
                        num_width,
                        &opts.cancel_token,
                    )?
                {
                    let _joined_guard = TempFileGuard(joined.clone());
                    return extract_tar_with_fallbacks(&joined, stage_dir, opts, budget);
                }
                return Err(first_err);
            }
        }
    }

    let pwds = clean_passwords(&opts.passwords);
    let is_encrypted = detect_multivolume_encryption(&vols) == Some(true);
    if is_encrypted && pwds.is_empty() {
        return Err(ArchiveError::PasswordRequired(
            "Archive is password-protected (add passwords in Settings -> Archive Passwords)".into(),
        ));
    }
    let mut candidates: Vec<String> = Vec::with_capacity(pwds.len() + 1);
    if is_encrypted {
        candidates.extend(pwds.iter().cloned());
        candidates.push(String::new());
    } else {
        candidates.push(String::new());
        candidates.extend(pwds.iter().cloned());
    }

    // 2. Multi-volume ZIP (.zip.001) — zero-copy native `MultiVolumeReader` -> `7z` direct on `.001`!
    if inner_low.ends_with(".zip") {
        let mut last_err: Option<ArchiveError> = None;
        let mut native_failed_non_pw = false;
        for pw in &candidates {
            check_cancelled(&opts.cancel_token)?;
            reset_staging_dir(stage_dir)?;
            let mv = MultiVolumeReader::open(vols.clone())
                .map_err(|e| map_io_err(e, "Failed opening split ZIP volumes"))?;
            match safe_extract_zip_reader(mv, stage_dir, pw, &opts.cancel_token, Some(budget)) {
                Ok(()) => return Ok(()),
                Err(e @ ArchiveError::Cancelled)
                | Err(e @ ArchiveError::InsufficientDiskSpace(_))
                | Err(e @ ArchiveError::UnsafePath(_))
                | Err(e @ ArchiveError::ArchiveBomb(_)) => return Err(e),
                Err(e @ ArchiveError::WrongPassword(_))
                | Err(e @ ArchiveError::PasswordRequired(_)) => {
                    last_err = Some(e);
                    continue;
                }
                Err(e) => {
                    last_err = Some(e);
                    native_failed_non_pw = true;
                }
            }
            if let Some(ref bin) = sevenz {
                check_cancelled(&opts.cancel_token)?;
                reset_staging_dir(stage_dir)?;
                match run_7z_cli(bin, archive_path, stage_dir, pw, &opts.cancel_token, budget) {
                    Ok(()) => return Ok(()),
                    Err(e @ ArchiveError::Cancelled)
                    | Err(e @ ArchiveError::InsufficientDiskSpace(_))
                    | Err(e @ ArchiveError::UnsafePath(_))
                    | Err(e @ ArchiveError::ArchiveBomb(_)) => return Err(e),
                    Err(e @ ArchiveError::WrongPassword(_))
                    | Err(e @ ArchiveError::PasswordRequired(_)) => {
                        last_err = Some(e);
                        continue;
                    }
                    Err(e) => last_err = Some(e),
                }
            }
        }
        if native_failed_non_pw
            && !opts.disable_external_tools
            && let Some(joined) = join_byte_split_volumes_with_width(
                parent,
                base_inner,
                num_width,
                &opts.cancel_token,
            )?
        {
            let _joined_guard = TempFileGuard(joined.clone());
            return extract_into_staging(&joined, stage_dir, opts, budget);
        }
        return Err(finalize_password_error(is_encrypted, &pwds, last_err));
    }

    // 3. Multi-volume 7z (.7z.001) — zero-copy native `MultiVolumeReader` -> `7z` direct on `.001`!
    if inner_low.ends_with(".7z") {
        let mut last_err: Option<ArchiveError> = None;
        for pw in &candidates {
            check_cancelled(&opts.cancel_token)?;
            reset_staging_dir(stage_dir)?;
            let mv = MultiVolumeReader::open(vols.clone())
                .map_err(|e| map_io_err(e, "Failed opening split 7z volumes"))?;
            match safe_extract_7z_reader(mv, stage_dir, pw, &opts.cancel_token, Some(budget)) {
                Ok(()) => return Ok(()),
                Err(e @ ArchiveError::Cancelled)
                | Err(e @ ArchiveError::InsufficientDiskSpace(_))
                | Err(e @ ArchiveError::UnsafePath(_))
                | Err(e @ ArchiveError::ArchiveBomb(_)) => return Err(e),
                Err(e @ ArchiveError::WrongPassword(_))
                | Err(e @ ArchiveError::PasswordRequired(_)) => {
                    last_err = Some(e);
                    continue;
                }
                Err(e) => last_err = Some(e),
            }
            if let Some(ref bin) = sevenz {
                check_cancelled(&opts.cancel_token)?;
                reset_staging_dir(stage_dir)?;
                match run_7z_cli(bin, archive_path, stage_dir, pw, &opts.cancel_token, budget) {
                    Ok(()) => return Ok(()),
                    Err(e @ ArchiveError::Cancelled)
                    | Err(e @ ArchiveError::InsufficientDiskSpace(_))
                    | Err(e @ ArchiveError::UnsafePath(_))
                    | Err(e @ ArchiveError::ArchiveBomb(_)) => return Err(e),
                    Err(e @ ArchiveError::WrongPassword(_))
                    | Err(e @ ArchiveError::PasswordRequired(_)) => {
                        last_err = Some(e);
                        continue;
                    }
                    Err(e) => last_err = Some(e),
                }
            }
        }
        return Err(finalize_password_error(is_encrypted, &pwds, last_err));
    }

    // 4. Multi-volume RAR (.rar.001): `7z` handles `.001` natively without joining;
    //    only join into a temp file if `7z` is unavailable or fails for `unrar`/`bsdtar`.
    if inner_low.ends_with(".rar")
        && let Some(ref bin) = sevenz
    {
        let mut last_err: Option<ArchiveError> = None;
        let mut non_pw_fail = false;
        for pw in &candidates {
            check_cancelled(&opts.cancel_token)?;
            reset_staging_dir(stage_dir)?;
            match run_7z_cli(bin, archive_path, stage_dir, pw, &opts.cancel_token, budget) {
                Ok(()) => return Ok(()),
                Err(e @ ArchiveError::Cancelled)
                | Err(e @ ArchiveError::InsufficientDiskSpace(_))
                | Err(e @ ArchiveError::UnsafePath(_))
                | Err(e @ ArchiveError::ArchiveBomb(_)) => return Err(e),
                Err(e @ ArchiveError::WrongPassword(_))
                | Err(e @ ArchiveError::PasswordRequired(_)) => {
                    last_err = Some(e);
                    continue;
                }
                Err(e) => {
                    last_err = Some(e);
                    non_pw_fail = true;
                }
            }
        }
        if !non_pw_fail {
            return Err(finalize_password_error(is_encrypted, &pwds, last_err));
        }
    }

    // Avoid materializing a multi-GB joined `.rar` temp file if no external RAR extractor exists.
    if inner_low.ends_with(".rar")
        && (opts.disable_external_tools
            || (sevenz.is_none() && find_unrar_bin().is_none() && find_bsdtar_bin().is_none()))
    {
        return Err(ArchiveError::ToolMissing(
            "RAR extraction requires 7z, unrar, or bsdtar (libarchive) on PATH".into(),
        ));
    }

    // Fallback: join into temporary contiguous file for non-7z CLIs (e.g. `unrar`)
    let Some(joined) =
        join_byte_split_volumes_with_width(parent, base_inner, num_width, &opts.cancel_token)?
    else {
        return Err(ArchiveError::Failed(
            "No split volumes found to join".into(),
        ));
    };
    let _joined_guard = TempFileGuard(joined.clone());
    extract_into_staging(&joined, stage_dir, opts, budget)
}

/// RAII cleanup guard ensuring temporary joined split archives are always unlinked on early return/cancel.
struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = safe_unlink(&self.0);
    }
}

/// Verify that no sibling multi-volume continuation files (`.partN.rar`, `.r00`, `.z01`, etc.)
/// belonging to `archive_path` are symlinks or non-regular files before invoking external CLIs.
fn verify_multipart_siblings_no_symlinks(archive_path: &Path) -> Result<(), ArchiveError> {
    let Some(parent) = parent_dir_or_dot(archive_path) else {
        return Ok(());
    };
    let name = archive_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let lower = name.to_ascii_lowercase();
    let stem = archive_path
        .file_stem()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let base_key_opt = split_archive_info(&name).map(|i| i.base_key);

    let Ok(rd) = fs::read_dir(win_long_fs_path(parent)) else {
        return Ok(());
    };
    for entry in rd.flatten() {
        let en = entry.file_name().to_string_lossy().into_owned();
        if en.eq_ignore_ascii_case(&name) {
            continue;
        }
        let is_sibling = if let Some(ref bk) = base_key_opt {
            split_archive_info(&en)
                .map(|i| i.base_key.eq_ignore_ascii_case(bk))
                .unwrap_or(false)
        } else if lower.ends_with(".rar") {
            old_rar_vol_re()
                .captures(&en)
                .map(|c| c["base"].eq_ignore_ascii_case(&stem))
                .unwrap_or(false)
                || part_rar_re()
                    .captures(&en)
                    .map(|c| c["base"].eq_ignore_ascii_case(&stem))
                    .unwrap_or(false)
        } else if lower.ends_with(".zip") {
            winzip_vol_re()
                .captures(&en)
                .map(|c| c["base"].eq_ignore_ascii_case(&stem))
                .unwrap_or(false)
        } else {
            false
        };
        if !is_sibling {
            continue;
        }
        let meta = fs::symlink_metadata(win_long_fs_path(&entry.path())).map_err(|e| {
            ArchiveError::Failed(format!("Failed checking sibling archive volume {en}: {e}"))
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(ArchiveError::UnsafePath(format!(
                "Refusing to extract archive with symlinked or non-regular continuation volume: {en}"
            )));
        }
    }
    Ok(())
}

fn extract_into_staging(
    archive_path: &Path,
    stage_dir: &Path,
    opts: &ExtractOptions,
    budget: ArchiveBudget,
) -> Result<(), ArchiveError> {
    check_cancelled(&opts.cancel_token)?;
    let name = archive_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let lower = name.to_ascii_lowercase();

    // 1. Byte-split numeric volumes (.7z.001, .7z.0001, .zip.001, .rar.001, .tar.gz.001, ...) via zero-copy MultiVolumeReader
    if let Some(caps) = split_num_re().captures(&name) {
        let base_inner = &caps["base"];
        let num_width = caps["num"].len().max(3);
        return extract_byte_split_zero_copy(
            archive_path,
            base_inner,
            num_width,
            stage_dir,
            opts,
            budget,
        );
    }

    // 2. Native Rust TAR + compressed TAR (.tar, .tar.gz, .tgz, .tar.zst, .tzst, .tar.xz, .txz, .tar.bz2, .tbz2)
    //    with bsdtar / 7z fallback on non-security extraction errors!
    if is_tar_archive_name(&lower) {
        return extract_tar_with_fallbacks(archive_path, stage_dir, opts, budget);
    }

    let pwds = clean_passwords(&opts.passwords);
    let is_encrypted = detect_archive_file_encryption(archive_path) == Some(true);
    if is_encrypted && pwds.is_empty() {
        return Err(ArchiveError::PasswordRequired(
            "Archive is password-protected (add passwords in Settings -> Archive Passwords)".into(),
        ));
    }

    let mut candidates: Vec<String> = Vec::with_capacity(pwds.len() + 1);
    if is_encrypted {
        candidates.extend(pwds.iter().cloned());
        candidates.push(String::new());
    } else {
        candidates.push(String::new());
        candidates.extend(pwds.iter().cloned());
    }

    let sevenz = if opts.disable_external_tools {
        None
    } else {
        find_7z_bin()
    };
    let unrar = if opts.disable_external_tools {
        None
    } else {
        find_unrar_bin()
    };
    let bsdtar = if opts.disable_external_tools {
        None
    } else {
        find_bsdtar_bin()
    };
    let unzip = if opts.disable_external_tools {
        None
    } else {
        find_binary("unzip")
    };

    let mut last_err: Option<ArchiveError> = None;

    // 3. ZIP (native Rust `zip` crate with AES support, plus 7z / bsdtar / unzip fallbacks;
    //    short-circuits straight to next password on definitive WrongPassword / PasswordRequired!)
    if lower.ends_with(".zip") {
        verify_multipart_siblings_no_symlinks(archive_path)?;
        let has_winzip_vols = parent_dir_or_dot(archive_path)
            .and_then(|d| fs::read_dir(win_long_fs_path(d)).ok())
            .map(|rd| {
                let stem = archive_path
                    .file_stem()
                    .map(|s| s.to_string_lossy().to_ascii_lowercase())
                    .unwrap_or_default();
                rd.flatten().any(|e| {
                    let en = e.file_name().to_string_lossy().into_owned();
                    winzip_vol_re()
                        .captures(&en)
                        .map(|c| c["base"].eq_ignore_ascii_case(&stem))
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false);

        if has_winzip_vols && sevenz.is_none() && bsdtar.is_none() {
            return Err(ArchiveError::ToolMissing(
                "Split .zip/.z01 archives require 7-Zip (7z) or bsdtar".into(),
            ));
        }

        for pw in &candidates {
            if !has_winzip_vols {
                check_cancelled(&opts.cancel_token)?;
                reset_staging_dir(stage_dir)?;
                match safe_extract_zip(
                    archive_path,
                    stage_dir,
                    pw,
                    &opts.cancel_token,
                    Some(budget),
                ) {
                    Ok(()) => return Ok(()),
                    Err(e @ ArchiveError::Cancelled)
                    | Err(e @ ArchiveError::InsufficientDiskSpace(_))
                    | Err(e @ ArchiveError::UnsafePath(_))
                    | Err(e @ ArchiveError::ArchiveBomb(_)) => return Err(e),
                    Err(e @ ArchiveError::WrongPassword(_))
                    | Err(e @ ArchiveError::PasswordRequired(_)) => {
                        last_err = Some(e);
                        continue;
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            if let Some(ref bin) = sevenz {
                check_cancelled(&opts.cancel_token)?;
                reset_staging_dir(stage_dir)?;
                match run_7z_cli(bin, archive_path, stage_dir, pw, &opts.cancel_token, budget) {
                    Ok(()) => return Ok(()),
                    Err(e @ ArchiveError::Cancelled)
                    | Err(e @ ArchiveError::InsufficientDiskSpace(_))
                    | Err(e @ ArchiveError::UnsafePath(_))
                    | Err(e @ ArchiveError::ArchiveBomb(_)) => return Err(e),
                    Err(e @ ArchiveError::WrongPassword(_))
                    | Err(e @ ArchiveError::PasswordRequired(_)) => {
                        last_err = Some(e);
                        continue;
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            if let Some(ref bin) = bsdtar
                && (!pw.is_empty() || !is_encrypted)
            {
                check_cancelled(&opts.cancel_token)?;
                reset_staging_dir(stage_dir)?;
                match run_bsdtar_cli(bin, archive_path, stage_dir, pw, &opts.cancel_token, budget) {
                    Ok(()) => return Ok(()),
                    Err(e @ ArchiveError::Cancelled)
                    | Err(e @ ArchiveError::InsufficientDiskSpace(_))
                    | Err(e @ ArchiveError::UnsafePath(_))
                    | Err(e @ ArchiveError::ArchiveBomb(_)) => return Err(e),
                    Err(e @ ArchiveError::WrongPassword(_))
                    | Err(e @ ArchiveError::PasswordRequired(_)) => {
                        last_err = Some(e);
                        continue;
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            if let Some(ref bin) = unzip
                && !has_winzip_vols
                && (!pw.is_empty() || !is_encrypted)
            {
                check_cancelled(&opts.cancel_token)?;
                reset_staging_dir(stage_dir)?;
                match run_unzip_cli(bin, archive_path, stage_dir, pw, &opts.cancel_token, budget) {
                    Ok(()) => return Ok(()),
                    Err(e @ ArchiveError::Cancelled)
                    | Err(e @ ArchiveError::InsufficientDiskSpace(_))
                    | Err(e @ ArchiveError::UnsafePath(_))
                    | Err(e @ ArchiveError::ArchiveBomb(_)) => return Err(e),
                    Err(e) => last_err = Some(e),
                }
            }
        }
        return Err(finalize_password_error(is_encrypted, &pwds, last_err));
    }

    // 4. 7z (native Rust `sevenz-rust2` with AES256, plus 7z / bsdtar fallbacks;
    //    short-circuits on definitive WrongPassword / PasswordRequired!)
    if lower.ends_with(".7z") {
        for pw in &candidates {
            check_cancelled(&opts.cancel_token)?;
            reset_staging_dir(stage_dir)?;
            match safe_extract_7z(
                archive_path,
                stage_dir,
                pw,
                &opts.cancel_token,
                Some(budget),
            ) {
                Ok(()) => return Ok(()),
                Err(e @ ArchiveError::Cancelled)
                | Err(e @ ArchiveError::InsufficientDiskSpace(_))
                | Err(e @ ArchiveError::UnsafePath(_))
                | Err(e @ ArchiveError::ArchiveBomb(_)) => return Err(e),
                Err(e @ ArchiveError::WrongPassword(_))
                | Err(e @ ArchiveError::PasswordRequired(_)) => {
                    last_err = Some(e);
                    continue;
                }
                Err(e) => last_err = Some(e),
            }
            if let Some(ref bin) = sevenz {
                check_cancelled(&opts.cancel_token)?;
                reset_staging_dir(stage_dir)?;
                match run_7z_cli(bin, archive_path, stage_dir, pw, &opts.cancel_token, budget) {
                    Ok(()) => return Ok(()),
                    Err(e @ ArchiveError::Cancelled)
                    | Err(e @ ArchiveError::InsufficientDiskSpace(_))
                    | Err(e @ ArchiveError::UnsafePath(_))
                    | Err(e @ ArchiveError::ArchiveBomb(_)) => return Err(e),
                    Err(e @ ArchiveError::WrongPassword(_))
                    | Err(e @ ArchiveError::PasswordRequired(_)) => {
                        last_err = Some(e);
                        continue;
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            if let Some(ref bin) = bsdtar
                && !is_encrypted
                && pw.is_empty()
            {
                check_cancelled(&opts.cancel_token)?;
                reset_staging_dir(stage_dir)?;
                match run_bsdtar_cli(bin, archive_path, stage_dir, "", &opts.cancel_token, budget) {
                    Ok(()) => return Ok(()),
                    Err(e @ ArchiveError::Cancelled)
                    | Err(e @ ArchiveError::InsufficientDiskSpace(_))
                    | Err(e @ ArchiveError::UnsafePath(_))
                    | Err(e @ ArchiveError::ArchiveBomb(_)) => return Err(e),
                    Err(e) => last_err = Some(e),
                }
            }
        }
        return Err(finalize_password_error(is_encrypted, &pwds, last_err));
    }

    // 5. RAR (unrar -ol- -> 7z -> bsdtar; short-circuits on definitive WrongPassword / PasswordRequired!)
    if lower.ends_with(".rar") {
        verify_multipart_siblings_no_symlinks(archive_path)?;
        if is_encrypted && unrar.is_none() && sevenz.is_none() {
            return Err(ArchiveError::ToolMissing(
                "Encrypted RAR archives require unrar or 7-Zip".into(),
            ));
        }
        if unrar.is_none() && sevenz.is_none() && bsdtar.is_none() {
            return Err(ArchiveError::ToolMissing(
                "No RAR extractor found (install unrar, 7z, or bsdtar)".into(),
            ));
        }
        for pw in &candidates {
            if let Some(ref bin) = unrar
                && pw != "-"
            {
                check_cancelled(&opts.cancel_token)?;
                reset_staging_dir(stage_dir)?;
                match run_unrar_cli(bin, archive_path, stage_dir, pw, &opts.cancel_token, budget) {
                    Ok(()) => return Ok(()),
                    Err(e @ ArchiveError::Cancelled)
                    | Err(e @ ArchiveError::InsufficientDiskSpace(_))
                    | Err(e @ ArchiveError::UnsafePath(_))
                    | Err(e @ ArchiveError::ArchiveBomb(_)) => return Err(e),
                    Err(e @ ArchiveError::WrongPassword(_))
                    | Err(e @ ArchiveError::PasswordRequired(_)) => {
                        last_err = Some(e);
                        continue;
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            if let Some(ref bin) = sevenz {
                check_cancelled(&opts.cancel_token)?;
                reset_staging_dir(stage_dir)?;
                match run_7z_cli(bin, archive_path, stage_dir, pw, &opts.cancel_token, budget) {
                    Ok(()) => return Ok(()),
                    Err(e @ ArchiveError::Cancelled)
                    | Err(e @ ArchiveError::InsufficientDiskSpace(_))
                    | Err(e @ ArchiveError::UnsafePath(_))
                    | Err(e @ ArchiveError::ArchiveBomb(_)) => return Err(e),
                    Err(e @ ArchiveError::WrongPassword(_))
                    | Err(e @ ArchiveError::PasswordRequired(_)) => {
                        last_err = Some(e);
                        continue;
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            if let Some(ref bin) = bsdtar
                && !is_encrypted
                && pw.is_empty()
            {
                check_cancelled(&opts.cancel_token)?;
                reset_staging_dir(stage_dir)?;
                match run_bsdtar_cli(bin, archive_path, stage_dir, "", &opts.cancel_token, budget) {
                    Ok(()) => return Ok(()),
                    Err(e @ ArchiveError::Cancelled)
                    | Err(e @ ArchiveError::InsufficientDiskSpace(_))
                    | Err(e @ ArchiveError::UnsafePath(_))
                    | Err(e @ ArchiveError::ArchiveBomb(_)) => return Err(e),
                    Err(e) => last_err = Some(e),
                }
            }
        }
        return Err(finalize_password_error(is_encrypted, &pwds, last_err));
    }

    Err(ArchiveError::Failed(format!(
        "Unsupported archive format: {name}"
    )))
}

fn finalize_password_error(
    is_encrypted: bool,
    pwds: &[String],
    last_err: Option<ArchiveError>,
) -> ArchiveError {
    let looks_pw = is_encrypted
        || matches!(
            &last_err,
            Some(ArchiveError::PasswordRequired(_)) | Some(ArchiveError::WrongPassword(_))
        )
        || last_err
            .as_ref()
            .map(|e| is_password_error_text(&e.to_string().to_ascii_lowercase()))
            .unwrap_or(false);
    if looks_pw {
        if pwds.is_empty() {
            ArchiveError::PasswordRequired(
                "Archive is password-protected (add passwords in Settings -> Archive Passwords)"
                    .into(),
            )
        } else {
            let noun = if pwds.len() == 1 {
                "password"
            } else {
                "passwords"
            };
            ArchiveError::WrongPassword(format!(
                "Archive is password-protected (none of {} saved {noun} matched)",
                pwds.len()
            ))
        }
    } else {
        last_err.unwrap_or_else(|| ArchiveError::Failed("Archive extraction failed".into()))
    }
}

#[cfg(test)]
mod tests;
