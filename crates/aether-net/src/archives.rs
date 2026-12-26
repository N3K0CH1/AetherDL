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
    ensure_disk_space, is_enospc, safe_replace, safe_rmtree, safe_unlink, win_long_fs_path,
};
use aether_core::platform::{
    configure_background_command, find_binary, kill_process_tree, spawn_command_retry_busy,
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
            r"(?i)^(?P<base>.+?\.(?:7z|zip|rar|tgz|txz|tbz2|tzst|tar(?:\.(?:gz|xz|bz2|zst))?))\.(?P<num>\d{3})$",
        )
        .unwrap()
    })
}

fn old_rar_vol_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^(?P<base>.+?)\.r(?P<num>\d{2})$").unwrap())
}

fn winzip_vol_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^(?P<base>.+?)\.z(?P<num>\d{2})$").unwrap())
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
        return Some(SplitArchiveInfo {
            base_key: c["base"].to_ascii_lowercase(),
            volume_number: c["num"].parse::<u32>().ok()?.saturating_add(2),
            kind: SplitArchiveKind::OldRar,
        });
    }
    if let Some(c) = winzip_vol_re().captures(name) {
        return Some(SplitArchiveInfo {
            base_key: c["base"].to_ascii_lowercase(),
            volume_number: c["num"].parse::<u32>().ok()?.saturating_add(1),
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
                && fn_end
                    .is_some_and(|end| end <= head_bytes.len() && matches!(head_bytes[end - 1], b'/' | b'\\'));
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
                && (cd_flags & 0x0001) != 0 {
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
                let Some(pack_size) = read_u32_le(head_bytes, pos + 7)
                    .and_then(|v| usize::try_from(v).ok())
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
                    let Some(sz) = read_u32_le(head_bytes, pos + 7)
                        .and_then(|v| usize::try_from(v).ok())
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

/// Inspect an archive file on disk for password protection.
pub fn detect_archive_file_encryption(archive_path: &Path) -> Option<bool> {
    let long_p = win_long_fs_path(archive_path);
    let meta = fs::metadata(&long_p).ok()?;
    let size = meta.len();
    if size < 8 {
        return None;
    }
    let mut file = File::open(&long_p).ok()?;
    let head_len = size.min(8192) as usize;
    let mut head = vec![0u8; head_len];
    file.read_exact(&mut head).ok()?;

    // ZIP: prefer full ZipArchive central directory inspection when readable
    if head.starts_with(b"PK\x03\x04")
        && let Ok(zf_file) = File::open(&long_p)
        && let Ok(archive) = zip::ZipArchive::new(zf_file)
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

fn merge_staged_tree(stage_dir: &Path, dest_dir: &Path, dest_root: &Path) -> Result<(), ArchiveError> {
    fs::create_dir_all(win_long_fs_path(dest_dir))
        .map_err(|e| ArchiveError::Failed(format!("Failed to create target dir: {e}")))?;
    let canon_root = fs::canonicalize(win_long_fs_path(dest_root)).unwrap_or_else(|_| dest_root.to_path_buf());
    let canon_dest = fs::canonicalize(win_long_fs_path(dest_dir)).unwrap_or_else(|_| dest_dir.to_path_buf());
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
    if is_enospc(&e) {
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

// ── Native Rust Extractors (ZIP, 7z, TAR + gz/zst/xz/bz2) ──────────────────────────────────

const MAX_ARCHIVE_ENTRIES: usize = 200_000;
const ARCHIVE_BOMB_RATIO_FLOOR_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ARCHIVE_EXPANSION_RATIO: u64 = 200;
const SEVENZ_EXTRACT_MEM_LIMIT_KB: usize = 256 * 1024;
const SEVENZ_PROBE_MEM_LIMIT_KB: usize = 64 * 1024;

/// Tracks cumulative expansion budget across nested archive unwrapping (`depth = 0..=2`)
/// against the original outer archive's on-disk size.
#[derive(Debug, Clone, Copy)]
struct ArchiveBudget {
    root_archive_disk_size: u64,
    prior_extracted_bytes: u64,
}

impl ArchiveBudget {
    fn for_archive(disk_size: u64) -> Self {
        Self {
            root_archive_disk_size: disk_size,
            prior_extracted_bytes: 0,
        }
    }

    fn bomb_budget_bytes(&self, current_disk_size: Option<u64>) -> u64 {
        let effective_disk = match current_disk_size.filter(|&s| s > 0) {
            Some(cur) if self.root_archive_disk_size > 0 => self.root_archive_disk_size.min(cur),
            Some(cur) => cur,
            None => self.root_archive_disk_size,
        };
        effective_disk
            .max(1)
            .saturating_mul(MAX_ARCHIVE_EXPANSION_RATIO)
    }

    fn exceeds_limit(&self, layer_bytes: u64, current_disk_size: Option<u64>) -> bool {
        let cumulative = self.prior_extracted_bytes.saturating_add(layer_bytes);
        cumulative >= ARCHIVE_BOMB_RATIO_FLOOR_BYTES
            && cumulative > self.bomb_budget_bytes(current_disk_size)
    }

    fn remaining_layer_bytes(&self, current_disk_size: Option<u64>) -> u64 {
        let cap = self
            .bomb_budget_bytes(current_disk_size)
            .max(ARCHIVE_BOMB_RATIO_FLOOR_BYTES);
        cap.saturating_sub(self.prior_extracted_bytes)
    }

    fn advance(&self, layer_bytes: u64) -> Self {
        Self {
            root_archive_disk_size: self.root_archive_disk_size,
            prior_extracted_bytes: self.prior_extracted_bytes.saturating_add(layer_bytes),
        }
    }
}

fn measure_archive_set_disk_size(archive_path: &Path) -> u64 {
    let group = find_multipart_group(archive_path);
    if group.is_empty() {
        return fs::metadata(win_long_fs_path(archive_path))
            .map(|m| m.len())
            .unwrap_or(0);
    }
    group
        .iter()
        .map(|p| fs::metadata(win_long_fs_path(p)).map(|m| m.len()).unwrap_or(0))
        .fold(0u64, u64::saturating_add)
}

fn sum_regular_file_bytes(root: &Path) -> u64 {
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
const LZMA_MAX_PROPS_BYTE: u8 = (4 * 5 + 4) * 9 + 8;

/// Returns `true` when an error message from a native decompressor indicates an out-of-memory,
/// memory-limit, or excessive dictionary-size condition that must be treated as `ArchiveBomb`
/// (failing closed without falling back to external CLI extractors).
fn is_decompressor_oom_or_mem_limit_msg(msg: &str) -> bool {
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

fn is_decompressor_oom_or_mem_limit_io(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::OutOfMemory || is_decompressor_oom_or_mem_limit_msg(&e.to_string())
}

fn map_zip_open_err(e: zip::result::ZipError) -> ArchiveError {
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
fn validate_unencrypted_zip_lzma_header<R: Read>(mut raw_entry: R) -> Result<(), ArchiveError> {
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
fn zip_encrypted_lzma_within_mem_limit(declared_size: u64) -> bool {
    if declared_size > u64::from(lzma_rust2::DICT_SIZE_MAX) {
        return false;
    }
    match lzma_rust2::lzma_get_memory_usage(declared_size as u32, 8, 4) {
        Ok(needed_kb) => needed_kb <= SEVENZ_EXTRACT_MEM_LIMIT_KB as u32,
        Err(_) => false,
    }
}

fn safe_extract_zip(
    archive_path: &Path,
    dest_dir: &Path,
    password: &str,
    cancel: &Option<CancelToken>,
    budget: Option<ArchiveBudget>,
) -> Result<(), ArchiveError> {
    let file = File::open(win_long_fs_path(archive_path))
        .map_err(|e| ArchiveError::Failed(format!("Failed to open ZIP: {e}")))?;
    safe_extract_zip_reader(file, dest_dir, password, cancel, budget)
}

fn safe_extract_zip_reader<R: Read + Seek>(
    mut reader: R,
    dest_dir: &Path,
    password: &str,
    cancel: &Option<CancelToken>,
    budget: Option<ArchiveBudget>,
) -> Result<(), ArchiveError> {
    let archive_disk_size = reader
        .seek(SeekFrom::End(0))
        .map_err(|e| ArchiveError::Failed(format!("Failed to measure ZIP size: {e}")))?;
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|e| ArchiveError::Failed(format!("Failed to rewind ZIP reader: {e}")))?;
    let eff_budget = budget.unwrap_or_else(|| ArchiveBudget::for_archive(archive_disk_size));

    let mut archive = zip::ZipArchive::new(reader)
        .map_err(|e| ArchiveError::Failed(format!("Invalid ZIP archive: {e}")))?;

    if archive.len() > MAX_ARCHIVE_ENTRIES {
        return Err(ArchiveError::ArchiveBomb(format!(
            "ZIP archive exceeds maximum entry limit ({MAX_ARCHIVE_ENTRIES})"
        )));
    }

    let mut total_uncompressed = 0u64;
    let mut total_compressed = 0u64;
    let mut validated: Vec<(usize, PathBuf, bool, u64)> = Vec::with_capacity(archive.len());
    for idx in 0..archive.len() {
        let entry = archive
            .by_index_data(idx)
            .map_err(|e| ArchiveError::Failed(format!("Failed to inspect ZIP entry: {e}")))?;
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
            eff_budget.prior_extracted_bytes.saturating_add(total_uncompressed),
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
                        eff_budget.prior_extracted_bytes.saturating_add(total_written),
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
                    eff_budget.prior_extracted_bytes.saturating_add(total_written),
                    eff_budget.root_archive_disk_size
                )));
            }
            out.write_all(&copy_buf[..n])
                .map_err(|e| map_io_err(e, "ZIP write error"))?;
        }
    }
    Ok(())
}

/// Inspect a 7z `ArchiveEntry`'s Win32 + Unix attributes for symlinks, reparse points, or
/// special device/FIFO/socket nodes (matching ZIP/TAR/CLI symlink rejection).
fn is_7z_entry_unsafe_link_or_special(entry: &ArchiveEntry) -> bool {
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

fn safe_extract_7z(
    archive_path: &Path,
    dest_dir: &Path,
    password: &str,
    cancel: &Option<CancelToken>,
    budget: Option<ArchiveBudget>,
) -> Result<(), ArchiveError> {
    let long_p = win_long_fs_path(archive_path);
    let file = File::open(&long_p)
        .map_err(|e| ArchiveError::Failed(format!("Failed to open 7z: {e}")))?;
    safe_extract_7z_reader(file, dest_dir, password, cancel, budget)
}

fn map_7z_extract_error(e: SevenZError, is_encrypted: bool) -> ArchiveError {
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

fn safe_extract_7z_reader<R: Read + Seek>(
    mut source: R,
    dest_dir: &Path,
    password: &str,
    cancel: &Option<CancelToken>,
    budget: Option<ArchiveBudget>,
) -> Result<(), ArchiveError> {
    let archive_disk_size = source
        .seek(SeekFrom::End(0))
        .map_err(|e| ArchiveError::Failed(format!("Failed to measure 7z size: {e}")))?;
    source
        .seek(SeekFrom::Start(0))
        .map_err(|e| ArchiveError::Failed(format!("Failed to rewind 7z reader: {e}")))?;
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
        SevenZError::MaybeBadPassword(ref io_e) if is_enospc(io_e) => {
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
            eff_budget.prior_extracted_bytes.saturating_add(total_uncompressed),
            eff_budget.root_archive_disk_size
        )));
    }
    ensure_disk_space(dest_dir, total_uncompressed, None)
        .map_err(ArchiveError::InsufficientDiskSpace)?;

    let cancel_err = Arc::new(AtomicBool::new(false));
    let cancel_err_cb = cancel_err.clone();
    let unsafe_err: Arc<parking_lot::Mutex<Option<String>>> = Arc::new(parking_lot::Mutex::new(None));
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

#[derive(Debug)]
struct TarBombError(String);

impl std::fmt::Display for TarBombError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TarBombError {}

/// Bounds total decompressed bytes read from a TAR stream (including headers, PAX/LongName
/// metadata, padding, and skipped entries) so pre-entry TAR decompression bombs fail closed
/// before unbounded memory or CPU consumption.
struct BoundedDecompressReader<R> {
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

fn map_tar_reader_io_err(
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

fn safe_extract_tar_reader<R: Read>(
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
        map_tar_reader_io_err(e, "Failed to read TAR entries", &bomb_tripped, &cancel_tripped)
    })?;
    let mut copy_buf = vec![0u8; 256 * 1024];
    let mut entry_count: usize = 0;
    let mut total_written: u64 = 0;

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
        let size = entry.header().size().unwrap_or(0);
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
        ensure_disk_space(dest_dir, size, None).map_err(ArchiveError::InsufficientDiskSpace)?;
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

fn is_compressed_tar_name(name: &str) -> bool {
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

fn is_tar_archive_name(lower_name: &str) -> bool {
    lower_name.ends_with(".tar") || is_compressed_tar_name(lower_name)
}

fn safe_extract_tar_from_reader<R: Read>(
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

fn safe_extract_tar(
    archive_path: &Path,
    dest_dir: &Path,
    cancel: &Option<CancelToken>,
    budget: Option<ArchiveBudget>,
) -> Result<(), ArchiveError> {
    let name = archive_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let long_p = win_long_fs_path(archive_path);
    let archive_disk_size = fs::metadata(&long_p).map(|m| m.len()).unwrap_or(0);
    let file = File::open(&long_p)
        .map_err(|e| ArchiveError::Failed(format!("Failed to open TAR: {e}")))?;
    safe_extract_tar_from_reader(file, &name, archive_disk_size, dest_dir, cancel, budget)
}

// ── Zero-Copy `.001/.002/...` Multi-Volume Reader (`Read + Seek`) & Legacy Joiner ──────────

struct VolumeSlice {
    path: PathBuf,
    start: u64,
    len: u64,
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
            let meta = fs::metadata(win_long_fs_path(&path))?;
            let len = meta.len();
            if len == 0 {
                continue;
            }
            let next_offset = offset.checked_add(len).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "Multi-volume archive size overflow")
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
            let file = File::open(win_long_fs_path(&self.volumes[idx].path))?;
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
        *cur_local_pos = cur_local_pos.saturating_add(n as u64);
        self.pos = self.pos.saturating_add(n as u64);
        Ok(n)
    }
}

impl Seek for MultiVolumeReader {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let target: i128 = match style {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::End(delta) => (self.total_len as i128).checked_add(delta as i128).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "Seek overflow")
            })?,
            SeekFrom::Current(delta) => (self.pos as i128).checked_add(delta as i128).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "Seek overflow")
            })?,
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

fn collect_byte_split_volumes(
    parent_dir: &Path,
    base_inner: &str,
) -> Result<Vec<PathBuf>, ArchiveError> {
    let mut vols = Vec::new();
    let mut vol_idx = 1u32;
    loop {
        let cand = parent_dir.join(format!("{base_inner}.{vol_idx:03}"));
        let long_cand = win_long_fs_path(&cand);
        if !long_cand.is_file() {
            let part_cand = aether_core::fs_io::part_path(&cand);
            let has_later = (vol_idx + 1..vol_idx + 16).any(|later| {
                win_long_fs_path(&parent_dir.join(format!("{base_inner}.{later:03}"))).exists()
            });
            if win_long_fs_path(&part_cand).exists() || has_later {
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

fn detect_multivolume_encryption(vols: &[PathBuf]) -> Option<bool> {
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
    let vols = collect_byte_split_volumes(parent_dir, base_inner)?;
    if vols.is_empty() {
        return Ok(None);
    }
    let total_bytes: u64 = vols
        .iter()
        .map(|p| fs::metadata(win_long_fs_path(p)).map(|m| m.len()).unwrap_or(0))
        .fold(0u64, u64::saturating_add);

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
            let mut inp = File::open(win_long_fs_path(vp))
                .map_err(|e| ArchiveError::Failed(format!("Failed to open split volume: {e}")))?;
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

// ── External CLI Fallbacks (7z, unrar -ol-, bsdtar/tar, unzip) ─────────────────────────────

const CLI_STDERR_CAP_BYTES: usize = 64 * 1024;
const CLI_LISTING_CAP_BYTES: usize = 16 * 1024 * 1024;

fn find_7z_bin() -> Option<PathBuf> {
    find_binary("7z")
        .or_else(|| find_binary("7zz"))
        .or_else(|| find_binary("7za"))
}

fn find_unrar_bin() -> Option<PathBuf> {
    // Disallow `unrar-free`: it lacks reliable `-ol-` symlink skipping and RAR5 support.
    find_binary("unrar")
}

fn find_bsdtar_bin() -> Option<PathBuf> {
    find_binary("bsdtar").or_else(|| {
        if cfg!(windows) {
            find_binary("tar")
        } else {
            None
        }
    })
}

/// Normalize an archive path passed to external CLI tools so leading `-` (flags) or `@`
/// (`7z`/`unrar` listfiles) can never be misinterpreted as CLI syntax.
fn safe_cli_archive_path(src: &Path) -> Result<String, ArchiveError> {
    let raw = src.to_string_lossy().into_owned();
    if raw.is_empty() || raw.contains('\0') {
        return Err(ArchiveError::UnsafePath("Invalid archive path".into()));
    }
    if src.is_absolute() || raw.starts_with("./") || raw.starts_with(".\\") {
        Ok(raw)
    } else if cfg!(windows) {
        Ok(format!(".\\{raw}"))
    } else {
        Ok(format!("./{raw}"))
    }
}

fn drain_pipe_bounded<R: Read + Send + 'static>(
    mut pipe: R,
    max_bytes: usize,
) -> std::sync::mpsc::Receiver<(Vec<u8>, bool)> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut truncated = false;
        let mut buf = [0u8; 4096];
        loop {
            match pipe.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if out.len() < max_bytes {
                        let take = n.min(max_bytes - out.len());
                        out.extend_from_slice(&buf[..take]);
                        if take < n {
                            truncated = true;
                        }
                    } else {
                        truncated = true;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = tx.send((out, truncated));
    });
    rx
}

fn recv_drain_bounded(
    rx: Option<std::sync::mpsc::Receiver<(Vec<u8>, bool)>>,
    pid: u32,
) -> (Vec<u8>, bool) {
    let Some(rx) = rx else {
        return (Vec::new(), false);
    };
    match rx.recv_timeout(Duration::from_secs(2)) {
        Ok(res) => res,
        Err(_) => {
            // A leaked grandchild kept the pipe FD open past child exit — terminate its tree!
            kill_process_tree(pid);
            rx.recv_timeout(Duration::from_millis(500)).unwrap_or_default()
        }
    }
}

fn run_cli_with_pipes(
    program: &Path,
    args: &[String],
    capture_stdout: bool,
    timeout: Duration,
    redact_password: &str,
    cancel: &Option<CancelToken>,
) -> Result<(String, bool), ArchiveError> {
    check_cancelled(cancel)?;
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdout(if capture_stdout {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(Stdio::piped());
    configure_background_command(&mut cmd);

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = spawn_command_retry_busy(&mut cmd)
        .map_err(|e| ArchiveError::Failed(format!("Failed to spawn {}: {e}", program.display())))?;
    let pid = child.id();

    // Drain stdout & stderr concurrently on bounded threads so verbose tools NEVER deadlock on pipe buffers!
    let stdout_handle = if capture_stdout {
        child
            .stdout
            .take()
            .map(|so| drain_pipe_bounded(so, CLI_LISTING_CAP_BYTES))
    } else {
        None
    };
    let stderr_handle = child
        .stderr
        .take()
        .map(|se| drain_pipe_bounded(se, CLI_STDERR_CAP_BYTES));

    let deadline = Instant::now() + timeout;
    let extra_secrets: Vec<String> = if redact_password.is_empty() {
        Vec::new()
    } else {
        vec![redact_password.to_string()]
    };
    let scrub_error = |raw: &str| -> String {
        let mut s = redact_proxy_secrets(raw, &extra_secrets);
        if redact_password.len() >= 3 && redact_password != redact_password.trim() {
            s = s.replace(redact_password, "***");
        }
        s
    };

    loop {
        if cancel
            .as_ref()
            .map(|c| c.load(Ordering::Relaxed))
            .unwrap_or(false)
        {
            kill_process_tree(pid);
            let _ = child.wait();
            return Err(ArchiveError::Cancelled);
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let (so_bytes, so_trunc) = recv_drain_bounded(stdout_handle, pid);
                let (se_bytes, _) = recv_drain_bounded(stderr_handle, pid);
                let stdout_s = String::from_utf8_lossy(&so_bytes).into_owned();
                let stderr_s = String::from_utf8_lossy(&se_bytes).into_owned();

                if status.success() {
                    return Ok((stdout_s, so_trunc));
                }
                let combined_low = format!("{stderr_s}\n{stdout_s}").to_ascii_lowercase();
                if combined_low.contains("no space left") || combined_low.contains("disk full") {
                    return Err(ArchiveError::InsufficientDiskSpace(
                        "Disk became full while extracting archive".into(),
                    ));
                }
                if is_password_error_text(&combined_low) {
                    let msg = if !stderr_s.trim().is_empty() {
                        stderr_s.trim()
                    } else {
                        stdout_s.trim()
                    };
                    let safe_msg = scrub_error(msg);
                    return Err(ArchiveError::WrongPassword(
                        safe_msg.chars().take(300).collect(),
                    ));
                }
                let raw_err = if !stderr_s.trim().is_empty() {
                    stderr_s.trim()
                } else {
                    stdout_s.trim()
                };
                let safe_err = scrub_error(raw_err);
                let snippet: String = safe_err.chars().take(350).collect();
                let tool = program
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy();
                return Err(ArchiveError::Failed(format!(
                    "{tool} failed (exit {:?}): {snippet}",
                    status.code()
                )));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_process_tree(pid);
                    let _ = child.wait();
                    return Err(ArchiveError::Failed(format!(
                        "Extractor timed out after {} seconds",
                        timeout.as_secs()
                    )));
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => {
                kill_process_tree(pid);
                let _ = child.wait();
                return Err(ArchiveError::Failed(format!("Wait failed: {e}")));
            }
        }
    }
}

fn run_extractor_cli(
    program: &Path,
    args: &[String],
    redact_password: &str,
    cancel: &Option<CancelToken>,
) -> Result<(), ArchiveError> {
    let _ = run_cli_with_pipes(
        program,
        args,
        false,
        Duration::from_secs(1800),
        redact_password,
        cancel,
    )?;
    Ok(())
}

fn run_listing_cli(
    program: &Path,
    args: &[String],
    redact_password: &str,
    cancel: &Option<CancelToken>,
) -> Result<String, ArchiveError> {
    let (stdout, truncated) = run_cli_with_pipes(
        program,
        args,
        true,
        Duration::from_secs(120),
        redact_password,
        cancel,
    )?;
    if truncated {
        return Err(ArchiveError::UnsafePath(
            "Archive listing exceeded maximum inspectable size; refusing unvalidated extraction"
                .into(),
        ));
    }
    Ok(stdout)
}

fn is_password_error_text(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    if low.contains("unsupported") || low.contains("unknown method") {
        return false;
    }
    const MARKERS: &[&str] = &[
        "wrong password",
        "incorrect password",
        "bad password",
        "invalid password",
        "password required",
        "enter password",
        "missing password",
        "password is incorrect",
        "passphrase required",
        "incorrect passphrase",
        "wrong passphrase",
        "cannot open encrypted",
        "can not open encrypted",
        "data error in encrypted file",
        "checksum error in the encrypted file",
        "crc failed in encrypted file",
    ];
    MARKERS.iter().any(|m| low.contains(m))
}

fn is_strict_posix_mode_chars(bytes: &[u8]) -> bool {
    bytes.len() == 9
        && bytes
            .iter()
            .all(|b| matches!(b, b'r' | b'w' | b'x' | b'-' | b's' | b'S' | b't' | b'T'))
}

fn strip_posix_acl_suffix(tok: &str) -> &str {
    if tok.len() == 11 && matches!(tok.as_bytes()[10], b'+' | b'@' | b'.') {
        &tok[..10]
    } else {
        tok
    }
}

fn is_strict_posix_mode(tok: &str) -> bool {
    let b = strip_posix_acl_suffix(tok).as_bytes();
    b.len() == 10
        && matches!(b[0], b'-' | b'd' | b'l' | b'b' | b'c' | b'p' | b's' | b'h' | b'?')
        && is_strict_posix_mode_chars(&b[1..10])
}

fn is_unsafe_posix_mode(tok: &str) -> bool {
    let b = strip_posix_acl_suffix(tok).as_bytes();
    b.len() == 10
        && matches!(b[0], b'l' | b'b' | b'c' | b'p' | b's' | b'h' | b'?')
        && is_strict_posix_mode_chars(&b[1..10])
}

fn is_strict_win32_flags(tok: &str) -> bool {
    !tok.is_empty()
        && tok.bytes().all(|b| {
            matches!(
                b,
                b'D' | b'R' | b'S' | b'H' | b'A' | b'L' | b'N' | b'C' | b'I' | b'E' | b'O'
                    | b'T' | b'X' | b'.'
            )
        })
}

fn is_zipinfo_dos_mode(tok: &str) -> bool {
    let b = tok.as_bytes();
    b.len() == 7
        && matches!(b[0], b'-' | b'd' | b'l' | b'b' | b'c' | b'p' | b'?')
        && matches!(b[1], b'r' | b'-')
        && matches!(b[2], b'w' | b'-')
        && matches!(b[3], b'x' | b'-')
        && matches!(b[4], b'a' | b'-')
        && matches!(b[5], b'h' | b'-')
        && matches!(b[6], b's' | b'-')
}

fn is_zipinfo_version_token(tok: &str) -> bool {
    let Some((maj, min)) = tok.split_once('.') else {
        return false;
    };
    !maj.is_empty()
        && !min.is_empty()
        && maj.bytes().all(|b| b.is_ascii_digit())
        && min.bytes().all(|b| b.is_ascii_digit())
}

fn is_known_7z_slt_key(key: &str) -> bool {
    matches!(
        key,
        "Path"
            | "Folder"
            | "Size"
            | "Packed Size"
            | "Modified"
            | "Created"
            | "Accessed"
            | "Metadata Changed"
            | "Attributes"
            | "Encrypted"
            | "Comment"
            | "Short Comment"
            | "Commented"
            | "Method"
            | "Block"
            | "CRC"
            | "Checksum"
            | "SHA-1"
            | "SHA-256"
            | "Host OS"
            | "File System"
            | "Characteristics"
            | "Symbolic Link"
            | "Hard Link"
            | "Link"
            | "Copy Link"
            | "Device Major"
            | "Device Minor"
            | "Dev Major"
            | "Dev Minor"
            | "Offset"
            | "Position"
            | "Volume Index"
            | "Volume"
            | "Physical Size"
            | "Headers Size"
            | "Solid"
            | "Blocks"
            | "Multivolume"
            | "Volumes"
            | "Mode"
            | "User"
            | "Group"
            | "User ID"
            | "Group ID"
            | "NT Security"
            | "Time Type"
            | "Read-only"
            | "Split Before"
            | "Split After"
            | "Anti"
            | "Tail Size"
            | "Embedded Stub Size"
            | "Alternate Stream"
            | "Alternate Streams"
            | "Alternate Streams Size"
            | "Dictionary Size"
            | "Path Prefix"
            | "Creator Application"
            | "Error"
            | "Warning"
            | "Error Type"
            | "Deleted"
            | "Tree"
            | "Total Size"
            | "Free Space"
            | "Label"
            | "Local Name"
            | "Unpack Size"
            | "Stream ID"
            | "Out Name"
            | "ArcFileName"
            | "IsHash"
            | "Virtual Address"
            | "ID"
            | "Name"
            | "Type"
            | "Version"
            | "Code Page"
            | "Errors"
            | "Warnings"
            | "Virtual Size"
            | "SubType"
            | "Provider"
            | "Cluster Size"
            | "Sector Size"
            | "CPU"
            | "64-bit"
            | "Flags"
            | "Big-endian"
            | "Short Name"
            | "Links"
            | "iNode"
            | "Num Blocks"
            | "Streams"
            | "Total Physical Size"
    )
}

fn is_known_unrar_vt_key(key_low: &str) -> bool {
    matches!(
        key_low,
        "name"
            | "type"
            | "target"
            | "size"
            | "packed size"
            | "ratio"
            | "mtime"
            | "ctime"
            | "atime"
            | "attributes"
            | "crc32"
            | "crc32 mac"
            | "pack-crc32"
            | "blake2"
            | "blake2sp"
            | "blake2 mac"
            | "pack-blake2"
            | "host os"
            | "original os"
            | "compression"
            | "flags"
            | "service"
            | "version"
            | "file version"
            | "encrypted"
            | "unix owner"
            | "acl"
            | "hard link"
            | "symbolic link"
            | "ntfs stream"
            | "redirection"
            | "hash"
            | "sha256"
            | "volume"
    )
}

fn has_path_traversal_dotdot(val: &str) -> bool {
    let v = val.trim();
    v.split(['/', '\\']).any(|seg| {
        let t = seg.trim();
        t == ".."
            || t.split_whitespace().any(|w| w == "..")
            || t.rsplit_once(':')
                .is_some_and(|(_, after)| after.trim() == "..")
    })
}

fn is_valid_archive_timestamp(val: &str, allow_empty: bool) -> bool {
    let v = val.trim();
    if v.is_empty() {
        return allow_empty;
    }
    if v == "????-??-?? ??:??" || v == "????-??-?? ??:??:??" {
        return true;
    }
    if v.contains("..") || v.contains('/') || v.contains('\\') {
        return false;
    }
    v.as_bytes().first().is_some_and(|b| b.is_ascii_digit())
        && v.bytes().all(|b| {
            b.is_ascii_digit()
                || matches!(b, b'-' | b':' | b'.' | b',' | b' ' | b'T' | b'Z' | b'+')
        })
}

fn is_valid_7z_size_token(val: &str) -> bool {
    let v = val.trim();
    if v.is_empty() {
        return true;
    }
    let bytes = v.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() && bytes[idx].is_ascii_digit() {
        idx += 1;
    }
    if idx == 0 {
        return false;
    }
    while idx < bytes.len() && bytes[idx] == b' ' {
        idx += 1;
    }
    let unit = &bytes[idx..];
    unit.len() <= 4 && unit.iter().all(|b| b.is_ascii_alphabetic())
}

fn is_valid_7z_hex_or_addr(val: &str) -> bool {
    let v = val.trim();
    if v.is_empty() {
        return true;
    }
    let hex = v
        .strip_prefix("0x")
        .or_else(|| v.strip_prefix("0X"))
        .unwrap_or(v);
    !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_unrar_header_line(trimmed: &str, allow_banner: bool) -> Result<bool, ArchiveError> {
    if allow_banner && trimmed.starts_with("UNRAR ") {
        if trimmed.bytes().any(|b| b < 0x20 && b != b'\t')
            || has_path_traversal_dotdot(trimmed)
            || trimmed.contains('\\')
        {
            return Err(ArchiveError::UnsafePath(format!(
                "Malformed RAR banner line rejected: {trimmed}"
            )));
        }
        return Ok(true);
    }
    if let Some(rest) = trimmed.strip_prefix("Archive:") {
        if rest.bytes().any(|b| b < 0x20 && b != b'\t') || has_path_traversal_dotdot(rest) {
            return Err(ArchiveError::UnsafePath(format!(
                "Suspicious RAR Archive header rejected: {trimmed}"
            )));
        }
        return Ok(true);
    }
    if let Some(rest) = trimmed.strip_prefix("Original name:") {
        if rest.bytes().any(|b| b < 0x20 && b != b'\t') || has_path_traversal_dotdot(rest) {
            return Err(ArchiveError::UnsafePath(format!(
                "Suspicious RAR Original name header rejected: {trimmed}"
            )));
        }
        return Ok(true);
    }
    if let Some(rest) = trimmed.strip_prefix("Original time:") {
        if !is_valid_archive_timestamp(rest, false) {
            return Err(ArchiveError::UnsafePath(format!(
                "Malformed RAR Original time header rejected: {trimmed}"
            )));
        }
        return Ok(true);
    }
    if trimmed.starts_with("Details:") {
        let valid = trimmed.starts_with("Details: RAR ")
            && !trimmed.bytes().any(|b| b < 0x20 && b != b'\t')
            && !trimmed.contains("..")
            && !trimmed.contains('/')
            && !trimmed.contains('\\');
        if !valid {
            return Err(ArchiveError::UnsafePath(format!(
                "Malformed RAR Details header rejected: {trimmed}"
            )));
        }
        return Ok(true);
    }
    if let Some(rest) = trimmed.strip_prefix("Volume ") {
        if rest.bytes().any(|b| b < 0x20 && b != b'\t')
            || rest.contains("..")
            || rest.contains('/')
            || rest.contains('\\')
        {
            return Err(ArchiveError::UnsafePath(format!(
                "Malformed RAR Volume header rejected: {trimmed}"
            )));
        }
        return Ok(true);
    }
    if trimmed.starts_with("----") {
        if !trimmed.bytes().all(|b| b == b'-') {
            return Err(ArchiveError::UnsafePath(format!(
                "Malformed RAR separator line rejected: {trimmed}"
            )));
        }
        return Ok(true);
    }
    Ok(false)
}

fn is_valid_unrar_attributes_syntax(attrs: &str) -> bool {
    let trimmed = attrs.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed == "?" {
        return true;
    }
    trimmed.split_whitespace().all(|tok| {
        if let Some((win_prefix, posix_suffix)) = tok.split_once('_') {
            (win_prefix.is_empty() || is_strict_win32_flags(win_prefix))
                && is_strict_posix_mode(posix_suffix)
        } else {
            is_strict_posix_mode(tok)
                || is_strict_win32_flags(tok)
                || (tok.len() <= 16 && tok.bytes().all(|b| b.is_ascii_hexdigit()))
        }
    })
}

/// Detect symlink, reparse point, or special device node in `7z`/`unrar` attribute strings.
/// Handles combined Win32+POSIX tokens (`A_lrwxrwxrwx`, `_lrwxrwxrwx`, `A_crw-rw----+`, etc.),
/// standalone 10-char (or 11-char ACL/xattr-suffixed) POSIX modes (`[lbcpsh?][rwx\-sStT]{9}[+@.]?`),
/// and strict Win32 flag tokens (`[DRSHALNCIEOTX.]+` containing `'L'`), never false-matching prose
/// words like `License`/`Linux`/`AetherDL`.
fn is_unsafe_archive_attrs(attrs: &str) -> bool {
    let trimmed = attrs.trim();
    if trimmed.is_empty() {
        return false;
    }
    for tok in trimmed.split_whitespace() {
        if let Some((win_prefix, posix_suffix)) = tok.split_once('_') {
            if !win_prefix.is_empty()
                && is_strict_win32_flags(win_prefix)
                && win_prefix.contains('L')
            {
                return true;
            }
            if is_unsafe_posix_mode(posix_suffix) {
                return true;
            }
            continue;
        }
        if is_unsafe_posix_mode(tok) {
            return true;
        }
        if is_strict_win32_flags(tok) && tok.contains('L') {
            return true;
        }
    }
    false
}

fn is_7z_dir_attrs(raw: &str) -> bool {
    for tok in raw.split_whitespace() {
        if let Some((win_prefix, posix_suffix)) = tok.split_once('_') {
            if !win_prefix.is_empty()
                && is_strict_win32_flags(win_prefix)
                && win_prefix.contains('D')
            {
                return true;
            }
            if is_strict_posix_mode(posix_suffix) && posix_suffix.starts_with('d') {
                return true;
            }
            continue;
        }
        if is_strict_posix_mode(tok) && tok.starts_with('d') {
            return true;
        }
        if is_strict_win32_flags(tok) && tok.contains('D') {
            return true;
        }
    }
    false
}

fn validate_7z_slt_listing(
    stdout: &str,
    dest_dir: &Path,
    budget: ArchiveBudget,
) -> Result<u64, ArchiveError> {
    let mut in_entries = false;
    let mut archive_type: Option<String> = None;
    let mut cur_path: Option<String> = None;
    let mut cur_is_dir = false;
    let mut seen_keys: HashSet<&str> = HashSet::new();
    let mut entry_count: usize = 0;
    let mut total_size: u64 = 0;
    let mut cur_size: Option<u64> = None;
    let mut cur_unpack_size: Option<u64> = None;

    let flush_entry_size = |total: &mut u64,
                            sz: &mut Option<u64>,
                            usz: &mut Option<u64>,
                            is_dir: &mut bool,
                            path: &Option<String>|
     -> Result<(), ArchiveError> {
        let dir = std::mem::take(is_dir);
        let parsed_sz = sz.take();
        let parsed_usz = usz.take();
        if !dir && parsed_sz.is_none() && parsed_usz.is_none() {
            return Err(ArchiveError::Failed(format!(
                "7z listing missing uncompressed size for non-directory entry: {}",
                path.as_deref().unwrap_or("<unknown>")
            )));
        }
        let entry_sz = parsed_sz.unwrap_or(0).max(parsed_usz.unwrap_or(0));
        *total = total.saturating_add(entry_sz);
        if budget.exceeds_limit(*total, None) {
            return Err(ArchiveError::ArchiveBomb(format!(
                "7z listing exceeded safe expansion limit ({} cumulative bytes declared from {}-byte root archive, max {MAX_ARCHIVE_EXPANSION_RATIO}x)",
                budget.prior_extracted_bytes.saturating_add(*total),
                budget.root_archive_disk_size
            )));
        }
        Ok(())
    };

    for raw_line in stdout.lines() {
        let line = raw_line.trim_end_matches('\r');
        if !in_entries {
            if line.starts_with("----------") {
                in_entries = true;
            } else if let Some(rest) = line.strip_prefix("Type = ") {
                archive_type = Some(rest.trim().to_ascii_lowercase());
            }
            continue;
        }
        if line.is_empty() {
            if cur_path.is_some() {
                flush_entry_size(
                    &mut total_size,
                    &mut cur_size,
                    &mut cur_unpack_size,
                    &mut cur_is_dir,
                    &cur_path,
                )?;
            }
            cur_path = None;
            cur_is_dir = false;
            seen_keys.clear();
            continue;
        }
        let Some((key, val)) = line.split_once(" = ") else {
            return Err(ArchiveError::UnsafePath(format!(
                "Malformed 7z listing line rejected (possible embedded newline): {line}"
            )));
        };
        if key != key.trim() || !is_known_7z_slt_key(key) {
            return Err(ArchiveError::UnsafePath(format!(
                "Unknown 7z listing metadata key rejected (possible embedded newline): {key}"
            )));
        }
        if cur_path.is_none() && key != "Path" {
            let is_single_stream = matches!(
                archive_type.as_deref(),
                Some("xz" | "bzip2" | "gzip" | "zstd")
            );
            if is_single_stream && entry_count == 0 {
                cur_path = Some("<stream>".to_string());
                cur_is_dir = false;
                entry_count = 1;
            } else {
                return Err(ArchiveError::UnsafePath(format!(
                    "7z entry block must begin with Path, got: {key}"
                )));
            }
        }
        if !seen_keys.insert(key) {
            return Err(ArchiveError::UnsafePath(format!(
                "Duplicate 7z listing key '{key}' in entry (possible embedded newline): {}",
                cur_path.as_deref().unwrap_or(val.trim())
            )));
        }
        if val.bytes().any(|b| b < 0x20 && b != b'\t') {
            return Err(ArchiveError::UnsafePath(format!(
                "Control character rejected in 7z listing field '{key}'"
            )));
        }
        if key != "Path" {
            if has_path_traversal_dotdot(val) || val.contains('\\') {
                return Err(ArchiveError::UnsafePath(format!(
                    "Suspicious path/traversal content rejected in 7z field '{key}': {val}"
                )));
            }
            let slash_allowed = matches!(
                key,
                "Comment"
                    | "Short Comment"
                    | "Host OS"
                    | "File System"
                    | "Creator Application"
                    | "Method"
            );
            if !slash_allowed && val.contains('/') {
                return Err(ArchiveError::UnsafePath(format!(
                    "Unexpected path separator rejected in 7z field '{key}': {val}"
                )));
            }
        }
        match key {
            "Path" => {
                if val.is_empty() {
                    return Err(ArchiveError::UnsafePath("Empty 7z entry path rejected".into()));
                }
                entry_count = entry_count.saturating_add(1);
                if entry_count > MAX_ARCHIVE_ENTRIES {
                    return Err(ArchiveError::ArchiveBomb(format!(
                        "7z listing exceeds maximum entry limit ({MAX_ARCHIVE_ENTRIES})"
                    )));
                }
                // Preserve exact leading/trailing spaces in `Path = ...` value.
                let _ = validate_cli_archive_member_path(val, dest_dir)?;
                cur_path = Some(val.to_string());
                cur_is_dir = val.ends_with('/') || val.ends_with('\\');
            }
            "Symbolic Link" | "Hard Link" | "Link" | "Copy Link" | "Device Major"
            | "Device Minor" | "Dev Major" | "Dev Minor" => {
                if !val.trim().is_empty() || val.chars().any(|c| c.is_control()) {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Archive link/device entry rejected ({key}): {}",
                        cur_path.as_deref().unwrap_or(val.trim())
                    )));
                }
            }
            "Alternate Stream" => {
                let v = val.trim();
                if !v.is_empty() && v != "-" {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Archive alternate data stream rejected: {}",
                        cur_path.as_deref().unwrap_or(v)
                    )));
                }
            }
            "Attributes" | "Mode" => {
                if is_unsafe_archive_attrs(val) || val.contains('/') || val.contains('\\') {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Archive symlink/reparse or malformed attributes rejected: {}",
                        cur_path.as_deref().unwrap_or(val.trim())
                    )));
                }
                if is_7z_dir_attrs(val) {
                    cur_is_dir = true;
                }
            }
            "Folder" | "Encrypted" | "Solid" | "Multivolume" | "Anti" | "Split Before"
            | "Split After" | "64-bit" | "Big-endian" | "Commented" | "Read-only" | "Deleted"
            | "IsHash" | "Tree" => {
                let v = val.trim();
                if !v.is_empty() && v != "+" && v != "-" {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Malformed 7z boolean field '{key}' rejected (possible embedded newline): {val}"
                    )));
                }
                if key == "Folder" && v == "+" {
                    cur_is_dir = true;
                }
            }
            "Modified" | "Created" | "Accessed" | "Metadata Changed" => {
                if !is_valid_archive_timestamp(val, true) {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Malformed 7z timestamp field '{key}' rejected (possible embedded newline): {val}"
                    )));
                }
            }
            "Size" | "Unpack Size" => {
                let v = val.trim();
                if !v.is_empty() {
                    if !v.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(ArchiveError::UnsafePath(format!(
                            "Malformed 7z numeric field '{key}' rejected (possible embedded newline): {val}"
                        )));
                    }
                    let parsed = v.parse::<u64>().unwrap_or(u64::MAX);
                    if key == "Size" {
                        cur_size = Some(parsed);
                    } else {
                        cur_unpack_size = Some(parsed);
                    }
                    let projected = total_size.saturating_add(
                        cur_size.unwrap_or(0).max(cur_unpack_size.unwrap_or(0)),
                    );
                    if budget.exceeds_limit(projected, None) {
                        return Err(ArchiveError::ArchiveBomb(format!(
                            "7z listing exceeded safe expansion limit ({} cumulative bytes declared from {}-byte root archive, max {MAX_ARCHIVE_EXPANSION_RATIO}x)",
                            budget.prior_extracted_bytes.saturating_add(projected),
                            budget.root_archive_disk_size
                        )));
                    }
                }
            }
            "Packed Size" | "Offset" | "Volume Index" | "Physical Size"
            | "Headers Size" | "Block" | "Blocks" | "Volumes" | "Links" | "iNode"
            | "Num Blocks" | "Streams" | "Total Physical Size" | "Tail Size"
            | "Embedded Stub Size" | "Virtual Size" | "Cluster Size" | "Sector Size"
            | "User ID" | "Group ID" | "Position" | "Alternate Streams"
            | "Alternate Streams Size" | "Stream ID" | "Total Size"
            | "Free Space" => {
                let v = val.trim();
                if !v.is_empty() && !v.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Malformed 7z numeric field '{key}' rejected (possible embedded newline): {val}"
                    )));
                }
            }
            "Dictionary Size" => {
                if !is_valid_7z_size_token(val) {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Malformed 7z Dictionary Size field rejected (possible embedded newline): {val}"
                    )));
                }
            }
            "CRC" | "SHA-1" | "SHA-256" | "Checksum" => {
                let v = val.trim();
                if !v.is_empty() && !v.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Malformed 7z checksum field '{key}' rejected (possible embedded newline): {val}"
                    )));
                }
            }
            "Virtual Address" if !is_valid_7z_hex_or_addr(val) => {
                return Err(ArchiveError::UnsafePath(format!(
                    "Malformed 7z Virtual Address field rejected (possible embedded newline): {val}"
                )));
            }
            _ => {}
        }
    }
    if cur_path.is_some() {
        flush_entry_size(
            &mut total_size,
            &mut cur_size,
            &mut cur_unpack_size,
            &mut cur_is_dir,
            &cur_path,
        )?;
    }
    if !in_entries {
        return Err(ArchiveError::UnsafePath(
            "7z listing missing '----------' entry separator (fail-closed)".into(),
        ));
    }
    ensure_disk_space(dest_dir, total_size, None).map_err(ArchiveError::InsufficientDiskSpace)?;
    Ok(total_size)
}

/// Validate `unrar vt` output; returns `Ok(Some(total_size))` if technical `Name:` entries were
/// parsed and passed path/symlink/entry-count/bomb/disk-space checks, or `Ok(None)` if no
/// technical `Name:` entries were found.
fn validate_unrar_vt_listing(
    stdout: &str,
    dest_dir: &Path,
    budget: ArchiveBudget,
) -> Result<Option<u64>, ArchiveError> {
    let mut saw_named = false;
    let mut cur_name: Option<String> = None;
    let mut cur_is_file = false;
    let mut expect_type_next = false;
    let mut seen_fields: HashSet<String> = HashSet::new();
    let mut seen_split_names: HashSet<String> = HashSet::new();
    let mut entry_count: usize = 0;
    let mut total_size: u64 = 0;
    let mut cur_size: Option<u64> = None;
    let mut cur_is_split_continuation = false;
    let mut missing_size_err: Option<String> = None;

    let flush_unrar_entry = |total: &mut u64,
                             sz: &mut Option<u64>,
                             is_cont: &mut bool,
                             is_file: &mut bool,
                             name: &Option<String>,
                             missing_err: &mut Option<String>|
     -> Result<(), ArchiveError> {
        let entry_sz_opt = sz.take();
        let cont = std::mem::take(is_cont);
        let file_entry = std::mem::take(is_file);
        if !cont {
            let entry_sz = match entry_sz_opt {
                Some(v) => v,
                None if file_entry => {
                    if missing_err.is_none() {
                        *missing_err = Some(format!(
                            "RAR file entry has unknown or missing uncompressed Size (cannot enforce bomb/disk-space limits): {}",
                            name.as_deref().unwrap_or("")
                        ));
                    }
                    0
                }
                None => 0,
            };
            *total = total.saturating_add(entry_sz);
            if budget.exceeds_limit(*total, None) {
                return Err(ArchiveError::ArchiveBomb(format!(
                    "RAR listing exceeded safe expansion limit ({} cumulative bytes declared from {}-byte root archive, max {MAX_ARCHIVE_EXPANSION_RATIO}x)",
                    budget.prior_extracted_bytes.saturating_add(*total),
                    budget.root_archive_disk_size
                )));
            }
        }
        Ok(())
    };

    for raw_line in stdout.lines() {
        let line_no_cr = raw_line.trim_end_matches('\r');
        if line_no_cr.is_empty() {
            if cur_name.is_some() && expect_type_next {
                return Err(ArchiveError::UnsafePath(format!(
                    "Unexpected blank continuation after RAR Name entry: {}",
                    cur_name.as_deref().unwrap_or("")
                )));
            }
            if cur_name.is_some() {
                flush_unrar_entry(
                    &mut total_size,
                    &mut cur_size,
                    &mut cur_is_split_continuation,
                    &mut cur_is_file,
                    &cur_name,
                    &mut missing_size_err,
                )?;
            }
            cur_name = None;
            cur_is_file = false;
            expect_type_next = false;
            seen_fields.clear();
            continue;
        }
        let trimmed = line_no_cr.trim_start();
        if cur_name.is_none() {
            if let Some(rest) = trimmed.strip_prefix("Name:") {
                let name = rest.strip_prefix(' ').unwrap_or(rest);
                if name.is_empty() {
                    return Err(ArchiveError::UnsafePath("Empty RAR entry name rejected".into()));
                }
                entry_count = entry_count.saturating_add(1);
                if entry_count > MAX_ARCHIVE_ENTRIES {
                    return Err(ArchiveError::ArchiveBomb(format!(
                        "RAR listing exceeds maximum entry limit ({MAX_ARCHIVE_ENTRIES})"
                    )));
                }
                let _ = validate_cli_archive_member_path(name, dest_dir)?;
                cur_name = Some(name.to_string());
                cur_is_file = false;
                saw_named = true;
                expect_type_next = true;
                cur_size = None;
                cur_is_split_continuation = false;
                seen_fields.clear();
                seen_fields.insert("name".to_string());
            } else if saw_named {
                // Between technical entries, allow ONLY blank lines (above) or validated multi-volume header lines.
                if validate_unrar_header_line(trimmed, false)? {
                    continue;
                }
                return Err(ArchiveError::UnsafePath(format!(
                    "Unexpected line between RAR entries (possible embedded newline): {line_no_cr}"
                )));
            } else {
                // Validate known unrar banner/header lines before entries so prose/paths never false-trigger
                // while rejecting traversal payloads injected into header lines.
                if validate_unrar_header_line(trimmed, true)? {
                    continue;
                }
                // Older tabular unrar output check: inspect tabular entry lines (strict POSIX mode or
                // Win32 attrs followed by numeric size column), rejecting symlinks/reparse points.
                let mut toks = trimmed.split_whitespace();
                let Some(first_tok) = toks.next() else {
                    continue;
                };
                let second_is_size = toks
                    .next()
                    .is_some_and(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()));
                let is_tabular_entry = is_strict_posix_mode(first_tok)
                    || (first_tok.contains('_') && second_is_size)
                    || (is_strict_win32_flags(first_tok) && second_is_size);
                if is_tabular_entry
                    && (is_unsafe_archive_attrs(first_tok) || trimmed.contains(" -> "))
                {
                    return Err(ArchiveError::UnsafePath(format!(
                        "RAR symlink entry rejected: {trimmed}"
                    )));
                }
            }
            continue;
        }

        // Inside an active `Name:` entry block: strictly parse `Key: Value`, require `Type:` first,
        // reject duplicate keys, and validate numeric/syntax constraints.
        let Some((raw_key, raw_val)) = trimmed.split_once(':') else {
            return Err(ArchiveError::UnsafePath(format!(
                "Unexpected continuation line in RAR listing (possible embedded newline): {line_no_cr}"
            )));
        };
        if !raw_val.is_empty() && !raw_val.starts_with(' ') {
            return Err(ArchiveError::UnsafePath(format!(
                "Unexpected continuation line in RAR listing (possible embedded newline): {line_no_cr}"
            )));
        }
        let key_low = raw_key.trim().to_ascii_lowercase();
        if !is_known_unrar_vt_key(&key_low) {
            return Err(ArchiveError::UnsafePath(format!(
                "Unknown RAR listing field rejected (possible embedded newline): {line_no_cr}"
            )));
        }
        if expect_type_next {
            if key_low != "type" {
                return Err(ArchiveError::UnsafePath(format!(
                    "Expected RAR Type: immediately after Name:, got: {line_no_cr}"
                )));
            }
            expect_type_next = false;
        }
        if !seen_fields.insert(key_low.clone()) {
            return Err(ArchiveError::UnsafePath(format!(
                "Duplicate RAR listing field '{key_low}' in entry (possible embedded newline): {}",
                cur_name.as_deref().unwrap_or("")
            )));
        }
        if raw_val.bytes().any(|b| b < 0x20 && b != b'\t') {
            return Err(ArchiveError::UnsafePath(format!(
                "Control character rejected in RAR listing field '{key_low}'"
            )));
        }

        match key_low.as_str() {
            "type" => {
                let ty = raw_val.trim().to_ascii_lowercase();
                if ty == "file" {
                    cur_is_file = true;
                } else if ty == "directory" {
                    cur_is_file = false;
                } else {
                    return Err(ArchiveError::UnsafePath(format!(
                        "RAR non-regular entry ({ty}) rejected: {}",
                        cur_name.as_deref().unwrap_or(ty.as_str())
                    )));
                }
            }
            "target" | "hard link" | "symbolic link" | "redirection" | "ntfs stream" => {
                if !raw_val.trim().is_empty() {
                    return Err(ArchiveError::UnsafePath(format!(
                        "RAR link/stream target rejected: {}",
                        cur_name.as_deref().unwrap_or(raw_val.trim())
                    )));
                }
            }
            "size" => {
                let v = raw_val.trim();
                if v != "?" {
                    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(ArchiveError::UnsafePath(format!(
                            "Malformed RAR numeric field '{key_low}' rejected: {line_no_cr}"
                        )));
                    }
                    cur_size = Some(v.parse::<u64>().unwrap_or(u64::MAX));
                }
            }
            "packed size" | "file version" => {
                let v = raw_val.trim();
                if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Malformed RAR numeric field '{key_low}' rejected: {line_no_cr}"
                    )));
                }
            }
            "ratio" => {
                let v = raw_val.trim();
                let valid_ratio = matches!(v, "-->" | "<--" | "<->")
                    || v.strip_suffix('%')
                        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
                if !valid_ratio {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Malformed RAR Ratio field rejected: {line_no_cr}"
                    )));
                }
                if v == "-->" {
                    if let Some(ref nm) = cur_name {
                        seen_split_names.insert(nm.clone());
                    }
                } else if matches!(v, "<--" | "<->")
                    && cur_name
                        .as_deref()
                        .is_some_and(|nm| seen_split_names.contains(nm))
                {
                    cur_is_split_continuation = true;
                }
            }
            "mtime" | "ctime" | "atime" => {
                if !is_valid_archive_timestamp(raw_val, false) {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Malformed RAR timestamp field '{key_low}' rejected: {line_no_cr}"
                    )));
                }
            }
            "crc32" | "crc32 mac" | "pack-crc32" | "blake2" | "blake2sp" | "blake2 mac"
            | "pack-blake2" | "hash" | "sha256" => {
                let v = raw_val.trim();
                if v.is_empty() || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Malformed RAR checksum field '{key_low}' rejected: {line_no_cr}"
                    )));
                }
            }
            "host os" | "original os" => {
                let v = raw_val.trim();
                let slash_ok = !v.contains('/') || v.eq_ignore_ascii_case("OS/2");
                if v.is_empty() || v.contains("..") || v.contains('\\') || !slash_ok {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Malformed RAR OS field '{key_low}' rejected: {line_no_cr}"
                    )));
                }
            }
            "compression" => {
                let v = raw_val.trim();
                if v.is_empty()
                    || v.contains("..")
                    || v.contains('/')
                    || v.contains('\\')
                    || !v.bytes().all(|b| (0x20..=0x7E).contains(&b))
                {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Malformed RAR Compression field rejected: {line_no_cr}"
                    )));
                }
            }
            "flags" => {
                let v = raw_val.trim();
                if v.contains("..")
                    || v.contains('/')
                    || v.contains('\\')
                    || !v
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-' | b'_' | b','))
                {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Malformed RAR Flags field rejected: {line_no_cr}"
                    )));
                }
            }
            "unix owner" | "service" => {
                let v = raw_val.trim();
                if v.is_empty() || v.contains("..") || v.contains('/') || v.contains('\\') {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Malformed RAR field '{key_low}' rejected: {line_no_cr}"
                    )));
                }
            }
            "attributes"
                if is_unsafe_archive_attrs(raw_val) || !is_valid_unrar_attributes_syntax(raw_val) =>
            {
                return Err(ArchiveError::UnsafePath(format!(
                    "RAR symlink/reparse or malformed attributes rejected: {}",
                    cur_name.as_deref().unwrap_or(raw_val.trim())
                )));
            }
            "attributes" => {}
            _ => {
                let v = raw_val.trim();
                if v.contains("..") || v.contains('/') || v.contains('\\') {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Malformed RAR field '{key_low}' rejected: {line_no_cr}"
                    )));
                }
            }
        }
    }
    if cur_name.is_some() {
        if expect_type_next {
            return Err(ArchiveError::UnsafePath(format!(
                "RAR entry missing required Type: field: {}",
                cur_name.as_deref().unwrap_or("")
            )));
        }
        flush_unrar_entry(
            &mut total_size,
            &mut cur_size,
            &mut cur_is_split_continuation,
            &mut cur_is_file,
            &cur_name,
            &mut missing_size_err,
        )?;
    }
    if let Some(msg) = missing_size_err {
        return Err(ArchiveError::ArchiveBomb(msg));
    }
    if !saw_named {
        return Ok(None);
    }
    ensure_disk_space(dest_dir, total_size, None).map_err(ArchiveError::InsufficientDiskSpace)?;
    Ok(Some(total_size))
}

fn validate_unzip_zipinfo_listing(
    zipinfo_verbose: &str,
    zipinfo_names: &str,
    dest_dir: &Path,
    budget: ArchiveBudget,
) -> Result<u64, ArchiveError> {
    let mut tabular_count: usize = 0;
    let mut total_size: u64 = 0;
    for raw_line in zipinfo_verbose.lines() {
        let line = raw_line.trim_start();
        let mut toks = line.split_whitespace();
        let Some(first_tok) = toks.next() else {
            continue;
        };
        let second_tok = toks.next();
        // Inspect ONLY tabular zipinfo entry lines (ignoring Archive/summary/comment prose)
        let is_tabular_entry = is_strict_posix_mode(first_tok)
            || is_zipinfo_dos_mode(first_tok)
            || ((is_strict_win32_flags(first_tok) || first_tok.contains('_'))
                && second_tok.is_some_and(is_zipinfo_version_token));
        if !is_tabular_entry {
            continue;
        }
        tabular_count = tabular_count.saturating_add(1);
        if tabular_count > MAX_ARCHIVE_ENTRIES {
            return Err(ArchiveError::ArchiveBomb(format!(
                "ZIP listing exceeds maximum entry limit ({MAX_ARCHIVE_ENTRIES})"
            )));
        }
        let unsafe_dos_type = is_zipinfo_dos_mode(first_tok)
            && !matches!(first_tok.as_bytes()[0], b'-' | b'd');
        if unsafe_dos_type || is_unsafe_archive_attrs(first_tok) {
            return Err(ArchiveError::UnsafePath(format!(
                "ZIP symlink/special entry rejected: {line}"
            )));
        }
        // zipinfo columns: `<mode> <ver> <os> <uncompressed_size> ...`
        let _os_tok = toks.next();
        let Some(size_tok) = toks.next() else {
            return Err(ArchiveError::UnsafePath(format!(
                "Malformed zipinfo entry missing uncompressed size: {line}"
            )));
        };
        if size_tok.is_empty() || !size_tok.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ArchiveError::UnsafePath(format!(
                "Malformed zipinfo uncompressed size token '{size_tok}': {line}"
            )));
        }
        let entry_sz = size_tok.parse::<u64>().unwrap_or(u64::MAX);
        total_size = total_size.saturating_add(entry_sz);
        if budget.exceeds_limit(total_size, None) {
            return Err(ArchiveError::ArchiveBomb(format!(
                "ZIP listing exceeded safe expansion limit ({} cumulative bytes declared from {}-byte root archive, max {MAX_ARCHIVE_EXPANSION_RATIO}x)",
                budget.prior_extracted_bytes.saturating_add(total_size),
                budget.root_archive_disk_size
            )));
        }
    }
    let mut name_count: usize = 0;
    for raw_line in zipinfo_names.lines() {
        let name = raw_line.trim_end_matches('\r');
        if name.is_empty() {
            continue;
        }
        name_count = name_count.saturating_add(1);
        if name_count > MAX_ARCHIVE_ENTRIES {
            return Err(ArchiveError::ArchiveBomb(format!(
                "ZIP listing exceeds maximum entry limit ({MAX_ARCHIVE_ENTRIES})"
            )));
        }
        let _ = validate_cli_archive_member_path(name, dest_dir)?;
    }
    if name_count != tabular_count {
        return Err(ArchiveError::UnsafePath(format!(
            "Archive zipinfo listing entry-count mismatch ({tabular_count} tabular vs {name_count} names; possible embedded newline or malformed output)"
        )));
    }
    ensure_disk_space(dest_dir, total_size, None).map_err(ArchiveError::InsufficientDiskSpace)?;
    Ok(total_size)
}

fn validate_bsdtar_listing(
    verbose_out: &str,
    names_out: &str,
    dest_dir: &Path,
    budget: ArchiveBudget,
) -> Result<u64, ArchiveError> {
    let verbose_lines: Vec<&str> = verbose_out
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.is_empty())
        .collect();
    let name_lines: Vec<&str> = names_out
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.is_empty())
        .collect();
    if verbose_lines.len() != name_lines.len() {
        return Err(ArchiveError::UnsafePath(format!(
            "Archive bsdtar listing line-count mismatch ({} verbose vs {} names; possible embedded newline)",
            verbose_lines.len(),
            name_lines.len()
        )));
    }
    if verbose_lines.len() > MAX_ARCHIVE_ENTRIES {
        return Err(ArchiveError::ArchiveBomb(format!(
            "bsdtar listing exceeds maximum entry limit ({MAX_ARCHIVE_ENTRIES})"
        )));
    }
    let mut total_size: u64 = 0;
    for (v_line, name) in verbose_lines.iter().zip(name_lines.iter()) {
        let line = v_line.trim_start();
        let Some(first_tok) = line.split_whitespace().next() else {
            return Err(ArchiveError::UnsafePath(format!(
                "Malformed bsdtar listing line rejected: {v_line}"
            )));
        };
        let mode = strip_posix_acl_suffix(first_tok);
        let allowed_mode = mode.len() == 10
            && matches!(mode.as_bytes()[0], b'-' | b'd')
            && is_strict_posix_mode_chars(&mode.as_bytes()[1..10]);
        if !allowed_mode {
            return Err(ArchiveError::UnsafePath(format!(
                "Archive non-regular or malformed bsdtar entry rejected: {line}"
            )));
        }
        let _ = validate_cli_archive_member_path(name, dest_dir)?;
        let parsed_size: Option<u64> = v_line.strip_suffix(name).and_then(|prefix| {
            let basic_ok = (prefix.ends_with(' ') || prefix.ends_with('\t'))
                && !prefix.contains(" link to ")
                && !prefix.contains(" -> ")
                && !prefix.ends_with(" link ");
            if !basic_ok {
                return None;
            }
            let ptoks: Vec<&str> = prefix.split_whitespace().collect();
            if ptoks.len() < 6 {
                return None;
            }
            let is_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
            let nlink_ok = is_digits(ptoks[1]);
            let size_tok = ptoks[ptoks.len() - 4];
            let size_ok = is_digits(size_tok);
            let time_or_year = ptoks[ptoks.len() - 1];
            let time_ok = if let Some((hh, mm)) = time_or_year.split_once(':') {
                (1..=2).contains(&hh.len())
                    && mm.len() == 2
                    && is_digits(hh)
                    && is_digits(mm)
            } else {
                time_or_year.len() >= 4 && is_digits(time_or_year)
            };
            if nlink_ok && size_ok && time_ok {
                Some(size_tok.parse::<u64>().unwrap_or(u64::MAX))
            } else {
                None
            }
        });
        let Some(entry_sz) = parsed_size else {
            return Err(ArchiveError::UnsafePath(format!(
                "Archive link or mismatched bsdtar entry rejected: {line}"
            )));
        };
        total_size = total_size.saturating_add(entry_sz);
        if budget.exceeds_limit(total_size, None) {
            return Err(ArchiveError::ArchiveBomb(format!(
                "bsdtar listing exceeded safe expansion limit ({} cumulative bytes declared from {}-byte root archive, max {MAX_ARCHIVE_EXPANSION_RATIO}x)",
                budget.prior_extracted_bytes.saturating_add(total_size),
                budget.root_archive_disk_size
            )));
        }
    }
    ensure_disk_space(dest_dir, total_size, None).map_err(ArchiveError::InsufficientDiskSpace)?;
    Ok(total_size)
}

fn run_7z_cli(
    bin: &Path,
    src: &Path,
    dest_dir: &Path,
    password: &str,
    cancel: &Option<CancelToken>,
    budget: ArchiveBudget,
) -> Result<(), ArchiveError> {
    let safe_src = safe_cli_archive_path(src)?;
    // Pre-list with `7z l -slt --` BEFORE extraction to block symlinks/reparse points, zip-slip, and archive bombs!
    let list_args = vec![
        "l".to_string(),
        "-slt".to_string(),
        "-y".to_string(),
        format!("-p{password}"),
        "--".to_string(),
        safe_src.clone(),
    ];
    let listing = run_listing_cli(bin, &list_args, password, cancel)?;
    let _ = validate_7z_slt_listing(&listing, dest_dir, budget)?;

    let args = vec![
        "x".to_string(),
        "-y".to_string(),
        format!("-p{password}"),
        format!("-o{}", dest_dir.to_string_lossy()),
        "--".to_string(),
        safe_src,
    ];
    run_extractor_cli(bin, &args, password, cancel)
}

fn run_unrar_cli(
    bin: &Path,
    src: &Path,
    dest_dir: &Path,
    password: &str,
    cancel: &Option<CancelToken>,
    budget: ArchiveBudget,
) -> Result<(), ArchiveError> {
    let bin_name = bin
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if bin_name == "unrar-free" || bin_name == "unrar-free.exe" {
        return Err(ArchiveError::ToolMissing(
            "unrar-free does not safely support symlink blocking; install official unrar or 7-Zip"
                .into(),
        ));
    }

    let safe_src = safe_cli_archive_path(src)?;
    let pw_arg = if password.is_empty() {
        "-p-".into()
    } else {
        format!("-p{password}")
    };

    // Pre-list with `unrar vt -c- -v -@ --` BEFORE extraction to suppress untrusted comments,
    // cover all volumes in multi-volume sets, and reject symlinks/links, zip-slip, and archive bombs!
    let vt_args = vec![
        "vt".into(),
        "-c-".into(),
        "-v".into(),
        "-y".into(),
        pw_arg.clone(),
        "-@".into(),
        "--".into(),
        safe_src.clone(),
    ];
    let vt_out = run_listing_cli(bin, &vt_args, password, cancel)?;
    if validate_unrar_vt_listing(&vt_out, dest_dir, budget)?.is_none() {
        // `unrar vt` emitted no technical `Name:` entries with sizes. Check `unrar lb` ONLY to
        // distinguish an empty archive from an uninspectable non-empty archive; fail closed rather
        // than blindly extracting unbounded archives whose sizes cannot be verified!
        let lb_args = vec![
            "lb".into(),
            "-c-".into(),
            "-v".into(),
            "-y".into(),
            pw_arg.clone(),
            "-@".into(),
            "--".into(),
            safe_src.clone(),
        ];
        let lb_out = run_listing_cli(bin, &lb_args, password, cancel)?;
        let mut lb_entries: usize = 0;
        for line in lb_out.lines() {
            let member = line.trim_end_matches('\r');
            if !member.is_empty() {
                lb_entries = lb_entries.saturating_add(1);
                if lb_entries > MAX_ARCHIVE_ENTRIES {
                    return Err(ArchiveError::ArchiveBomb(format!(
                        "RAR listing exceeds maximum entry limit ({MAX_ARCHIVE_ENTRIES})"
                    )));
                }
                let _ = validate_cli_archive_member_path(member, dest_dir)?;
            }
        }
        if lb_entries == 0 {
            return Ok(());
        }
        return Err(ArchiveError::Failed(
            "unrar technical listing (vt) returned no inspectable entry sizes; refusing unbounded extraction via unrar lb"
                .into(),
        ));
    }

    let sep = std::path::MAIN_SEPARATOR;
    let mut dest_s = dest_dir.to_string_lossy().into_owned();
    if !dest_s.ends_with('/') && !dest_s.ends_with('\\') {
        dest_s.push(sep);
    }
    // `-ol-` skips symlinks, `-@` disables stdin/listfile parsing, `--` terminates option parsing.
    let args = vec![
        "x".into(),
        "-y".into(),
        "-o+".into(),
        "-ol-".into(),
        pw_arg,
        "-@".into(),
        "--".into(),
        safe_src,
        dest_s,
    ];
    run_extractor_cli(bin, &args, password, cancel)
}

fn build_bsdtar_extract_args(safe_src: &str, dest_dir: &Path, password: &str) -> Vec<String> {
    let mut args = Vec::new();
    if !password.is_empty() {
        // Single-argument `--passphrase=<pw>` prevents leading-dash passwords from being parsed as options.
        args.push(format!("--passphrase={password}"));
    }
    args.push("-xf".into());
    args.push(safe_src.to_string());
    args.push("-C".into());
    args.push(dest_dir.to_string_lossy().into_owned());
    args
}

fn run_bsdtar_cli(
    bin: &Path,
    src: &Path,
    dest_dir: &Path,
    password: &str,
    cancel: &Option<CancelToken>,
    budget: ArchiveBudget,
) -> Result<(), ArchiveError> {
    let safe_src = safe_cli_archive_path(src)?;

    // Pre-list with `-tvf` (symlink/hardlink/size check) and `-tf` (exact path check) BEFORE extracting!
    let mut tv_args = Vec::new();
    let mut t_args = Vec::new();
    if !password.is_empty() {
        let pp = format!("--passphrase={password}");
        tv_args.push(pp.clone());
        t_args.push(pp);
    }
    tv_args.push("-tvf".into());
    tv_args.push(safe_src.clone());
    t_args.push("-tf".into());
    t_args.push(safe_src.clone());

    let tv_out = run_listing_cli(bin, &tv_args, password, cancel)?;
    let t_out = run_listing_cli(bin, &t_args, password, cancel)?;
    let _ = validate_bsdtar_listing(&tv_out, &t_out, dest_dir, budget)?;

    let args = build_bsdtar_extract_args(&safe_src, dest_dir, password);
    run_extractor_cli(bin, &args, password, cancel)
}

fn has_unzip_glob_wildcards(path_str: &str) -> bool {
    path_str.chars().any(|c| matches!(c, '*' | '?' | '[' | ']'))
}

fn build_unzip_extract_args(safe_src: &str, dest_dir: &Path, password: &str) -> Vec<String> {
    // Always pass `-P <password>` (even when empty) so Info-ZIP `unzip` NEVER opens `/dev/tty` to prompt!
    vec![
        "-o".into(),
        "-P".into(),
        password.to_string(),
        safe_src.to_string(),
        "-d".into(),
        dest_dir.to_string_lossy().into_owned(),
    ]
}

fn run_unzip_cli(
    bin: &Path,
    src: &Path,
    dest_dir: &Path,
    password: &str,
    cancel: &Option<CancelToken>,
    budget: ArchiveBudget,
) -> Result<(), ArchiveError> {
    let safe_src = safe_cli_archive_path(src)?;
    if has_unzip_glob_wildcards(&safe_src) {
        return Err(ArchiveError::Failed(
            "Archive path contains unzip glob wildcard characters (* ? [ ]); refusing unsafe unzip invocation"
                .into(),
        ));
    }

    // Pre-list with `unzip -Z` (mode/symlink/size check) and `unzip -Z -1` (exact member paths) BEFORE extracting!
    let zv_out = run_listing_cli(bin, &["-Z".into(), safe_src.clone()], password, cancel)?;
    let z1_out = run_listing_cli(
        bin,
        &["-Z".into(), "-1".into(), safe_src.clone()],
        password,
        cancel,
    )?;
    let _ = validate_unzip_zipinfo_listing(&zv_out, &z1_out, dest_dir, budget)?;

    let args = build_unzip_extract_args(&safe_src, dest_dir, password);
    run_extractor_cli(bin, &args, password, cancel)
}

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
    extract_archive_depth(archive_path, opts, 0, ArchiveBudget::for_archive(root_disk_size))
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
        && split.volume_number > 1 {
            // Continuation volume (.part2.rar, .002, .r00, .z01) — extracted via volume 1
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
            budget.prior_extracted_bytes.saturating_add(layer_extracted_bytes),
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
    if depth < 2 && long_final_dest.is_dir()
        && let Ok(rd) = fs::read_dir(&long_final_dest) {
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
    fs::create_dir_all(&long_stage)
        .map_err(|e| map_io_err(e, "Failed to create staging directory"))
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
        match run_bsdtar_cli(&bin, archive_path, stage_dir, "", &opts.cancel_token, budget) {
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
        match run_7z_cli(&bin, archive_path, stage_dir, "", &opts.cancel_token, budget) {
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
    stage_dir: &Path,
    opts: &ExtractOptions,
    budget: ArchiveBudget,
) -> Result<(), ArchiveError> {
    let parent = parent_dir_or_dot(archive_path).unwrap_or_else(|| Path::new("."));
    let vols = collect_byte_split_volumes(parent, base_inner)?;
    if vols.is_empty() {
        return Err(ArchiveError::Failed("No split volumes found to extract".into()));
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
            .map_err(|e| ArchiveError::Failed(format!("Failed opening split TAR volumes: {e}")))?;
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
                    && let Some(joined) =
                        join_byte_split_volumes(parent, base_inner, &opts.cancel_token)?
                {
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
                    let _ = safe_unlink(&joined);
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
                    && let Some(joined) =
                        join_byte_split_volumes(parent, base_inner, &opts.cancel_token)?
                {
                    let res = extract_tar_with_fallbacks(&joined, stage_dir, opts, budget);
                    let _ = safe_unlink(&joined);
                    return res;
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
                .map_err(|e| ArchiveError::Failed(format!("Failed opening split ZIP volumes: {e}")))?;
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
            && let Some(joined) = join_byte_split_volumes(parent, base_inner, &opts.cancel_token)?
        {
            let res = extract_into_staging(&joined, stage_dir, opts, budget);
            let _ = safe_unlink(&joined);
            return res;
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
                .map_err(|e| ArchiveError::Failed(format!("Failed opening split 7z volumes: {e}")))?;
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

    // Fallback: join into temporary contiguous file for non-7z CLIs (e.g. `unrar`)
    let Some(joined) = join_byte_split_volumes(parent, base_inner, &opts.cancel_token)? else {
        return Err(ArchiveError::Failed("No split volumes found to join".into()));
    };
    let inner_res = extract_into_staging(&joined, stage_dir, opts, budget);
    let _ = safe_unlink(&joined);
    inner_res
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

    // 1. Byte-split numeric volumes (.7z.001, .zip.001, .rar.001, .tar.gz.001, ...) via zero-copy MultiVolumeReader
    if let Some(caps) = split_num_re().captures(&name) {
        let base_inner = &caps["base"];
        return extract_byte_split_zero_copy(archive_path, base_inner, stage_dir, opts, budget);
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
                match safe_extract_zip(archive_path, stage_dir, pw, &opts.cancel_token, Some(budget)) {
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
            match safe_extract_7z(archive_path, stage_dir, pw, &opts.cancel_token, Some(budget)) {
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

    Err(ArchiveError::Failed(format!("Unsupported archive format: {name}")))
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
mod tests {
    use super::*;
    use tempfile::tempdir;
    use zip::write::SimpleFileOptions;

    #[test]
    fn detect_encryption_headers_zip_rar4_rar5_7z() {
        // ZIP LFH with bit 0 (encrypted)
        let mut zip_enc = vec![0u8; 40];
        zip_enc[0..4].copy_from_slice(b"PK\x03\x04");
        zip_enc[6..8].copy_from_slice(&0x0001u16.to_le_bytes());
        assert_eq!(detect_archive_encryption(&zip_enc, &[], 40), Some(true));

        // ZIP LFH unencrypted non-dir file
        let mut zip_plain = vec![0u8; 40];
        zip_plain[0..4].copy_from_slice(b"PK\x03\x04");
        zip_plain[26..28].copy_from_slice(&5u16.to_le_bytes()); // fn_len = 5
        zip_plain[30..35].copy_from_slice(b"a.txt");
        assert_eq!(detect_archive_encryption(&zip_plain, &[], 40), Some(false));

        // RAR4 MHD_PASSWORD (0x73 with flag 0x0080)
        let mut rar4_enc = b"Rar!\x1a\x07\x00".to_vec();
        rar4_enc.extend_from_slice(&[0x00, 0x00, 0x73, 0x80, 0x00, 0x0d, 0x00, 0, 0, 0, 0, 0, 0]);
        assert_eq!(detect_archive_encryption(&rar4_enc, &[], 20), Some(true));

        // RAR5 header encryption (head_type == 4)
        let mut rar5_enc = b"Rar!\x1a\x07\x01\x00".to_vec();
        rar5_enc.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x00, 0x00, 0x00]);
        assert_eq!(detect_archive_encryption(&rar5_enc, &[], 17), Some(true));

        // 7z with kEncodedHeader (0x17) containing 7zAES coder `06 F1 07 01`
        let mut sz = vec![0u8; 48];
        sz[0..6].copy_from_slice(b"7z\xbc\xaf\x27\x1c");
        sz[12..20].copy_from_slice(&0u64.to_le_bytes()); // next_offset = 0 -> hdr at byte 32
        sz[20..28].copy_from_slice(&12u64.to_le_bytes()); // next_size = 12
        sz[32] = 0x17; // kEncodedHeader
        sz[34] = 0x24; // coder flags: id_size = 4
        sz[35..39].copy_from_slice(&[0x06, 0xF1, 0x07, 0x01]);
        assert_eq!(detect_archive_encryption(&sz, &[], 48), Some(true));
    }

    #[test]
    fn zip_slip_ads_and_windows_sanitization_work_cleanly() {
        let dir = tempdir().unwrap();
        // Traversal, absolute paths, NUL bytes, drive letters & ADS MUST stay strictly rejected!
        assert!(validate_archive_member_path("../evil.txt", dir.path()).is_err());
        assert!(validate_archive_member_path("/etc/passwd", dir.path()).is_err());
        assert!(validate_archive_member_path("foo/../../bar", dir.path()).is_err());
        assert!(validate_archive_member_path("good.txt:Zone.Identifier", dir.path()).is_err());
        assert!(validate_archive_member_path("C:evil.exe", dir.path()).is_err());
        assert!(validate_archive_member_path("bad\0name.txt", dir.path()).is_err());
        assert!(validate_archive_member_path("sub/good_file.txt", dir.path()).is_ok());

        // Windows-illegal characters, trailing dots/spaces, and reserved stems are cleanly sanitized
        // rather than failing benign Linux-authored archives!
        assert_eq!(
            sanitize_archive_member_path("sub/CON.txt", dir.path(), true).unwrap(),
            PathBuf::from("sub/_CON.txt")
        );
        assert_eq!(
            sanitize_archive_member_path("sub/AUX", dir.path(), true).unwrap(),
            PathBuf::from("sub/_AUX")
        );
        assert_eq!(
            sanitize_archive_member_path("sub/NUL.tar.gz", dir.path(), true).unwrap(),
            PathBuf::from("sub/_NUL.tar.gz")
        );
        assert_eq!(
            sanitize_archive_member_path("dir/a<b>c\"d|e?f*g . ", dir.path(), true).unwrap(),
            PathBuf::from("dir/a_b_c_d_e_f_g")
        );
        // External CLI pre-listing remains strict on reserved device stems
        assert!(validate_cli_archive_member_path("sub/CON.txt", dir.path()).is_err());
    }

    #[test]
    fn native_zip_extraction_and_zip_slip_blocking() {
        let dir = tempdir().unwrap();
        let good_zip = dir.path().join("bundle.zip");
        {
            let f = File::create(&good_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file("hello/world.txt", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"AetherDL-ZIP-OK").unwrap();
            zw.finish().unwrap();
        }
        assert_eq!(detect_archive_file_encryption(&good_zip), Some(false));
        let out = extract_archive(
            &good_zip,
            &ExtractOptions {
                disable_external_tools: true,
                ..Default::default()
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            fs::read_to_string(out.join("hello/world.txt")).unwrap(),
            "AetherDL-ZIP-OK"
        );

        // Malicious zip-slip archive MUST be rejected
        let evil_zip = dir.path().join("evil.zip");
        {
            let f = File::create(&evil_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file("../escape.txt", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"pwned").unwrap();
            zw.finish().unwrap();
        }
        let err = extract_archive(
            &evil_zip,
            &ExtractOptions {
                disable_external_tools: true,
                ..Default::default()
            },
        );
        assert!(matches!(err, Err(ArchiveError::UnsafePath(_))));
        assert!(!dir.path().join("escape.txt").exists());
    }

    #[test]
    fn native_7z_and_tar_gz_and_split_join_extraction() {
        let dir = tempdir().unwrap();

        // 1. Native 7z creation + extraction
        let src_dir = dir.path().join("src7z");
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(src_dir.join("payload.txt"), b"native-7z-payload").unwrap();
        let sz_path = dir.path().join("sample.7z");
        sevenz_rust2::compress_to_path(&src_dir, &sz_path).unwrap();
        assert_eq!(detect_archive_file_encryption(&sz_path), Some(false));
        let out7z = extract_archive(
            &sz_path,
            &ExtractOptions {
                disable_external_tools: true,
                ..Default::default()
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            fs::read_to_string(out7z.join("payload.txt")).unwrap(),
            "native-7z-payload"
        );

        // 2. Native .tar.gz + byte-split .tar.gz.001 / .002 joiner
        let tgz_bytes = {
            let mut gz_buf = Vec::new();
            {
                let enc = flate2::write::GzEncoder::new(&mut gz_buf, flate2::Compression::fast());
                let mut tb = tar::Builder::new(enc);
                let data = b"split-tar-gz-ok";
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(data.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                tb.append_data(&mut hdr, "inner/ok.txt", &data[..]).unwrap();
                let enc = tb.into_inner().unwrap();
                enc.finish().unwrap();
            }
            gz_buf
        };
        let half = tgz_bytes.len() / 2;
        let v1 = dir.path().join("pkg.tar.gz.001");
        let v2 = dir.path().join("pkg.tar.gz.002");
        fs::write(&v1, &tgz_bytes[..half]).unwrap();
        fs::write(&v2, &tgz_bytes[half..]).unwrap();
        assert_eq!(split_archive_info("pkg.tar.gz.001").unwrap().volume_number, 1);
        assert_eq!(split_archive_info("pkg.tar.gz.002").unwrap().volume_number, 2);
        // Volume 2 returns Ok(None)
        assert!(extract_archive(&v2, &ExtractOptions::default()).unwrap().is_none());
        let out_split = extract_archive(
            &v1,
            &ExtractOptions {
                disable_external_tools: true,
                ..Default::default()
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            fs::read_to_string(out_split.join("inner/ok.txt")).unwrap(),
            "split-tar-gz-ok"
        );
    }

    #[test]
    fn sevenz_overflow_header_offset_does_not_panic() {
        let dir = tempdir().unwrap();
        let bad_7z = dir.path().join("overflow.7z");
        let mut data = vec![0u8; 64];
        data[0..6].copy_from_slice(b"7z\xbc\xaf\x27\x1c");
        data[12..20].copy_from_slice(&u64::MAX.to_le_bytes()); // next_offset = u64::MAX
        data[20..28].copy_from_slice(&16u64.to_le_bytes()); // next_size = 16
        fs::write(&bad_7z, &data).unwrap();
        assert_eq!(detect_archive_encryption(&data, &[], 64), None);
        assert_eq!(detect_archive_file_encryption(&bad_7z), None);
    }

    fn test_budget() -> ArchiveBudget {
        ArchiveBudget::for_archive(1024)
    }

    #[test]
    fn external_cli_prelisting_validators_block_symlinks_reparse_zipslip_and_globs() {
        let dir = tempdir().unwrap();

        // 7z -slt listing: safe entry passes
        let ok_7z = "----------\nPath = sub/readme.txt\nSize = 12\nAttributes = -rw-r--r--\n";
        assert!(validate_7z_slt_listing(ok_7z, dir.path(), test_budget()).is_ok());

        // 7z -slt listing: Symbolic Link / POSIX `l` mode / Win32 `L` reparse / zip-slip rejected
        assert!(matches!(
            validate_7z_slt_listing("----------\nPath = link\nSymbolic Link = /etc/passwd\n", dir.path(), test_budget()),
            Err(ArchiveError::UnsafePath(_))
        ));
        assert!(matches!(
            validate_7z_slt_listing("----------\nPath = link\nAttributes = lrwxrwxrwx\n", dir.path(), test_budget()),
            Err(ArchiveError::UnsafePath(_))
        ));
        assert!(matches!(
            validate_7z_slt_listing("----------\nPath = junc\nAttributes = DL\n", dir.path(), test_budget()),
            Err(ArchiveError::UnsafePath(_))
        ));
        assert!(matches!(
            validate_7z_slt_listing("----------\nPath = ../escape.txt\nAttributes = -rw-r--r--\n", dir.path(), test_budget()),
            Err(ArchiveError::UnsafePath(_))
        ));

        // unrar vt listing: safe passes, Symlink/Target/zip-slip rejected
        let ok_unrar = "        Name: sub/file.bin\n        Type: File\n        Size: 12\n  Attributes: -rw-r--r--\n";
        assert!(validate_unrar_vt_listing(ok_unrar, dir.path(), test_budget()).unwrap().is_some());
        assert!(matches!(
            validate_unrar_vt_listing("        Name: lnk\n        Type: Symlink\n      Target: /etc/shadow\n", dir.path(), test_budget()),
            Err(ArchiveError::UnsafePath(_))
        ));
        assert!(matches!(
            validate_unrar_vt_listing("        Name: ../evil\n        Type: File\n", dir.path(), test_budget()),
            Err(ArchiveError::UnsafePath(_))
        ));

        // unzip -Z listing & glob wildcard guard
        assert!(has_unzip_glob_wildcards("/tmp/[evil]*.zip"));
        assert!(!has_unzip_glob_wildcards("/tmp/normal_file.zip"));
        assert!(matches!(
            validate_unzip_zipinfo_listing("lrwxrwxrwx  3.0 unx 7 tx stor 26-Dec-23 15:00 lnk\n", "lnk\n", dir.path(), test_budget()),
            Err(ArchiveError::UnsafePath(_))
        ));

        // safe_cli_archive_path neutralizes leading `-` and `@`
        assert!(safe_cli_archive_path(Path::new("@listfile.7z")).unwrap().starts_with('.'));
        assert!(safe_cli_archive_path(Path::new("-switch.rar")).unwrap().starts_with('.'));

        // unrar-free explicitly rejected
        let err = run_unrar_cli(Path::new("/usr/bin/unrar-free"), Path::new("a.rar"), dir.path(), "", &None, test_budget());
        assert!(matches!(err, Err(ArchiveError::ToolMissing(_))));
    }

    #[test]
    fn archive_attr_and_listing_hardening_blocks_combined_symlinks_newlines_and_allows_comments() {
        let dir = tempdir().unwrap();

        // 1. Combined Win+POSIX symlink/device tokens MUST be blocked
        for bad in [
            "A_lrwxrwxrwx",
            "_lrwxrwxrwx",
            "A_crw-rw----",
            "A_brw-rw----",
            "A_prw-r--r--",
            "DL_-rw-r--r--",
            "L_drwxr-xr-x",
            "lrwxrwxrwx",
            "crw-rw----",
            "brw-rw----",
            "prw-r--r--",
            "DL",
            "....L",
            "L",
        ] {
            assert!(is_unsafe_archive_attrs(bad), "must reject unsafe attr: {bad}");
        }

        // Safe attributes and English prose words MUST NEVER false-trigger
        for ok in [
            "A_-rw-r--r--",
            "D_drwxr-xr-x",
            "A -rw-r--r--",
            "-rw-r--r--",
            "drwxr-xr-x",
            "D....",
            "....A",
            "License",
            "Linux",
            "AetherDL",
            "local",
            "links",
        ] {
            assert!(!is_unsafe_archive_attrs(ok), "must not false-positive on: {ok}");
        }

        // 2. 7z -slt: combined `A_lrwxrwxrwx`, embedded newline filename, and trailing-space traversal
        assert!(matches!(
            validate_7z_slt_listing("----------\nPath = sym\nAttributes = A_lrwxrwxrwx\n", dir.path(), test_budget()),
            Err(ArchiveError::UnsafePath(_))
        ));
        assert!(matches!(
            validate_7z_slt_listing("----------\nPath = safe\n../../escape.txt\nSize = 5\n", dir.path(), test_budget()),
            Err(ArchiveError::UnsafePath(_))
        ));
        assert!(matches!(
            validate_7z_slt_listing("----------\nPath = sub/CON \nSize = 5\n", dir.path(), test_budget()),
            Err(ArchiveError::UnsafePath(_))
        ));
        // Empty value with `" = "` on optional fields still passes cleanly
        assert!(validate_7z_slt_listing(
            "----------\nPath = ok.txt\nSize = 5\nPacked Size = \nAttributes = A_-rw-r--r--\n",
            dir.path(),
            test_budget()
        )
        .is_ok());

        // 3. unrar vt: embedded newline continuation after Name: rejected; banner/prose allowed
        assert!(matches!(
            validate_unrar_vt_listing(
                "        Name: safe\n../../escape.txt\n        Type: File\n",
                dir.path(),
                test_budget()
            ),
            Err(ArchiveError::UnsafePath(_))
        ));
        assert!(matches!(
            validate_unrar_vt_listing(
                "        Name: safe\n\n../../escape.txt\n        Type: File\n",
                dir.path(),
                test_budget()
            ),
            Err(ArchiveError::UnsafePath(_))
        ));
        let ok_unrar_with_banner = "\
UNRAR 7.30 freeware      Copyright (c) 1993-2026 Alexander Roshal\n\
\n\
Archive: Linux-AetherDL-License.rar\n\
Details: RAR 5\n\
\n\
        Name: docs/readme.txt\n\
        Type: File\n\
        Size: 42\n\
  Attributes: -rw-r--r--\n";
        assert!(validate_unrar_vt_listing(ok_unrar_with_banner, dir.path(), test_budget()).unwrap().is_some());

        // 4. unzip -Z: archive comments with prose words allowed; tabular symlink/device entries blocked
        let ok_zipinfo = "\
Archive:  Linux-AetherDL.zip\n\
Zip file size: 512 bytes, number of entries: 2\n\
License: GPL-3.0-or-later\n\
Linux build by AetherDL\n\
LICENSE ALL LOCAL\n\
-rw-r--r--  3.0 unx       10 tx stor 26-Dec-23 15:00 readme.txt\n\
-rw-a--     2.0 fat       20 t- defN 26-Dec-23 15:00 win.txt\n\
2 files, 30 bytes uncompressed, 30 bytes compressed:  0.0%\n";
        assert!(validate_unzip_zipinfo_listing(ok_zipinfo, "readme.txt\nwin.txt\n", dir.path(), test_budget()).is_ok());
        assert!(matches!(
            validate_unzip_zipinfo_listing(
                "Archive: bad.zip\nA_lrwxrwxrwx  3.0 unx 7 tx stor 26-Dec-23 15:00 lnk\n",
                "lnk\n",
                dir.path(),
                test_budget()
            ),
            Err(ArchiveError::UnsafePath(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn unrar_cli_passes_no_comments_and_all_volumes_flags() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let args_log = dir.path().join("unrar_invocations.txt");
        let mock_unrar = dir.path().join("unrar");
        let script = format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> '{}'\n\
             if [ \"$1\" = \"vt\" ]; then\n\
               echo 'Archive: test.part1.rar'\n\
               echo '        Name: ok.txt'\n\
               echo '        Type: File'\n\
               echo '        Size: 12'\n\
               echo '  Attributes: -rw-r--r--'\n\
             fi\n\
             exit 0\n",
            args_log.display()
        );
        fs::write(&mock_unrar, script).unwrap();
        fs::set_permissions(&mock_unrar, fs::Permissions::from_mode(0o755)).unwrap();

        let src = dir.path().join("test.part1.rar");
        fs::write(&src, b"dummy").unwrap();
        let dest = dir.path().join("out");
        fs::create_dir_all(&dest).unwrap();

        run_unrar_cli(&mock_unrar, &src, &dest, "", &None, test_budget()).unwrap();
        let logged = fs::read_to_string(&args_log).unwrap();
        let first_line = logged.lines().next().unwrap_or("");
        assert!(first_line.starts_with("vt "), "expected vt invocation, got: {first_line}");
        assert!(first_line.contains(" -c- "), "unrar vt must pass -c-: {first_line}");
        assert!(first_line.contains(" -v "), "unrar vt must pass -v: {first_line}");
    }

    #[cfg(unix)]
    #[test]
    fn extractor_cli_drains_large_stderr_without_pipe_deadlock() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let mock_bin = dir.path().join("chatty-ext");
        let script = "#!/bin/sh\n\
            awk 'BEGIN{for(i=0;i<3000;i++) printf \"WARN0123456789abcdef0123456789abcdef0123456789ab\\n\"}' >&2\n\
            exit 0\n";
        fs::write(&mock_bin, script).unwrap();
        fs::set_permissions(&mock_bin, fs::Permissions::from_mode(0o755)).unwrap();
        run_extractor_cli(&mock_bin, &[], "", &None).expect("must drain stderr without deadlock");
    }

    #[test]
    fn listing_validators_fail_closed_and_block_embedded_newline_bypasses() {
        let dir = tempdir().unwrap();

        // 1. 7z -slt missing `----------` separator MUST fail closed (never Ok(()))
        assert!(matches!(
            validate_7z_slt_listing("Listing archive: test.7z\nPath = ok.txt\nSize = 5\n", dir.path(), test_budget()),
            Err(ArchiveError::UnsafePath(_))
        ));
        assert!(matches!(
            validate_7z_slt_listing("", dir.path(), test_budget()),
            Err(ArchiveError::UnsafePath(_))
        ));

        // 2. 7z -slt unknown key embedded-newline bypass (`safe\nX = /../../escape`)
        assert!(matches!(
            validate_7z_slt_listing(
                "----------\nPath = safe\nX = /../../escape\nSize = 5\n",
                dir.path(),
                test_budget()
            ),
            Err(ArchiveError::UnsafePath(_))
        ));
        // Entry block not starting with Path
        assert!(matches!(
            validate_7z_slt_listing(
                "----------\nSize = 5\nPath = ok.txt\n",
                dir.path(),
                test_budget()
            ),
            Err(ArchiveError::UnsafePath(_))
        ));

        // 3. 7z -slt duplicate key / invalid numeric or boolean syntax (`Size = /../../escape`, duplicate `Size`)
        assert!(matches!(
            validate_7z_slt_listing(
                "----------\nPath = safe\nSize = /../../escape\nSize = 5\n",
                dir.path(),
                test_budget()
            ),
            Err(ArchiveError::UnsafePath(_))
        ));
        assert!(matches!(
            validate_7z_slt_listing(
                "----------\nPath = safe\nSize = 10\nSize = 20\n",
                dir.path(),
                test_budget()
            ),
            Err(ArchiveError::UnsafePath(_))
        ));
        assert!(matches!(
            validate_7z_slt_listing(
                "----------\nPath = safe\nFolder = ../../escape\n",
                dir.path(),
                test_budget()
            ),
            Err(ArchiveError::UnsafePath(_))
        ));
        assert!(matches!(
            validate_7z_slt_listing(
                "----------\nPath = safe\nEncrypted = maybe\n",
                dir.path(),
                test_budget()
            ),
            Err(ArchiveError::UnsafePath(_))
        ));
        assert!(matches!(
            validate_7z_slt_listing(
                "----------\nPath = safe\nLink = /etc/passwd\n",
                dir.path(),
                test_budget()
            ),
            Err(ArchiveError::UnsafePath(_))
        ));

        // 4. unrar vt blank-line state-reset bypass (`\nType: File\n\n../../escape`)
        assert!(matches!(
            validate_unrar_vt_listing(
                "        Name: safe\nType: File\n\n../../escape\n        Type: File\n        Size: 10\n",
                dir.path(),
                test_budget()
            ),
            Err(ArchiveError::UnsafePath(_))
        ));
        // Valid multi-volume transition between entries MUST still succeed!
        let valid_multivol = "\
Archive: bundle.part1.rar\n\
Details: RAR 5, volume\n\
\n\
        Name: dir/a.bin\n\
        Type: File\n\
        Size: 1024\n\
 Packed size: 512\n\
       Ratio: -->\n\
  Attributes: -rw-r--r--\n\
\n\
Archive: bundle.part2.rar\n\
Details: RAR 5, volume\n\
\n\
        Name: dir/b.bin\n\
        Type: File\n\
        Size: 64\n\
 Packed size: 64\n\
       Ratio: 100%\n\
  Attributes: ..A....\n";
        assert!(validate_unrar_vt_listing(valid_multivol, dir.path(), test_budget()).unwrap().is_some());

        // 5. unrar vt spoofed `Comment:` / `Size:` / `Packed size:` / `Ratio:` / `Attributes:` / duplicate fields
        // Spoofed Comment: before Type: (Type: MUST come immediately after Name:)
        assert!(matches!(
            validate_unrar_vt_listing(
                "        Name: safe\nComment: ../../escape\n        Type: File\n        Size: 10\n",
                dir.path(),
                test_budget()
            ),
            Err(ArchiveError::UnsafePath(_))
        ));
        // Spoofed Type: + Comment: followed by real Type: (duplicate Type:)
        assert!(matches!(
            validate_unrar_vt_listing(
                "        Name: safe\nType: File\nComment: ../../escape\n        Type: File\n        Size: 10\n",
                dir.path(),
                test_budget()
            ),
            Err(ArchiveError::UnsafePath(_))
        ));
        // Duplicate Comment:
        assert!(matches!(
            validate_unrar_vt_listing(
                "        Name: safe\n        Type: File\n     Comment: first\n     Comment: ../../escape\n",
                dir.path(),
                test_budget()
            ),
            Err(ArchiveError::UnsafePath(_))
        ));
        // Spoofed non-numeric Size: / Packed size: / malformed Ratio: / malformed Attributes:
        assert!(matches!(
            validate_unrar_vt_listing(
                "        Name: safe\n        Type: File\n        Size: ../../escape\n",
                dir.path(),
                test_budget()
            ),
            Err(ArchiveError::UnsafePath(_))
        ));
        assert!(matches!(
            validate_unrar_vt_listing(
                "        Name: safe\n        Type: File\n Packed size: ../../escape\n",
                dir.path(),
                test_budget()
            ),
            Err(ArchiveError::UnsafePath(_))
        ));
        assert!(matches!(
            validate_unrar_vt_listing(
                "        Name: safe\n        Type: File\n       Ratio: ../../escape\n",
                dir.path(),
                test_budget()
            ),
            Err(ArchiveError::UnsafePath(_))
        ));
        assert!(matches!(
            validate_unrar_vt_listing(
                "        Name: safe\n        Type: File\n  Attributes: ../../escape\n",
                dir.path(),
                test_budget()
            ),
            Err(ArchiveError::UnsafePath(_))
        ));
    }

    #[test]
    fn unzip_and_bsdtar_arg_builders_handle_empty_and_leading_dash_passwords() {
        let dest = Path::new("/tmp/extract_out");

        // Info-ZIP `unzip` MUST always receive `["-P", ""]` even when password is empty (no /dev/tty prompt!)
        let empty_unzip = build_unzip_extract_args("./a.zip", dest, "");
        let p_pos = empty_unzip
            .iter()
            .position(|a| a == "-P")
            .expect("unzip args must always include -P");
        assert_eq!(empty_unzip.get(p_pos + 1).map(String::as_str), Some(""));

        let pw_unzip = build_unzip_extract_args("./a.zip", dest, "-leading-dash");
        let p_pos2 = pw_unzip.iter().position(|a| a == "-P").unwrap();
        assert_eq!(
            pw_unzip.get(p_pos2 + 1).map(String::as_str),
            Some("-leading-dash")
        );

        // `bsdtar` MUST pass `--passphrase=<pw>` as a single argument (never separate `--passphrase` + `<pw>`)
        let bsdtar_args = build_bsdtar_extract_args("./a.zip", dest, "-leading-dash");
        assert!(
            bsdtar_args.contains(&"--passphrase=-leading-dash".to_string()),
            "expected single --passphrase=<pw> arg, got: {bsdtar_args:?}"
        );
        assert!(
            !bsdtar_args.contains(&"--passphrase".to_string()),
            "must not split --passphrase into two args: {bsdtar_args:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn cli_extractors_pass_safe_flags_and_redact_passwords_from_errors() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let src = dir.path().join("sample.zip");
        fs::write(&src, b"dummy").unwrap();
        let dest = dir.path().join("out");
        fs::create_dir_all(&dest).unwrap();

        // 1. Mock `unzip`: verify empty password invokes `unzip` with `["-P", ""]`
        let unzip_log = dir.path().join("unzip_args.txt");
        let mock_unzip = dir.path().join("mock-unzip");
        let unzip_script = format!(
            "#!/bin/sh\n\
             if [ \"$1\" = \"-Z\" ]; then\n\
               if [ \"$2\" = \"-1\" ]; then\n\
                 echo 'ok.txt'\n\
               else\n\
                 echo '-rw-r--r--  3.0 unx 4 tx stor 26-Dec-23 15:00 ok.txt'\n\
               fi\n\
               exit 0\n\
             fi\n\
             printf '<%s>\\n' \"$@\" > '{}'\n\
             exit 0\n",
            unzip_log.display()
        );
        fs::write(&mock_unzip, unzip_script).unwrap();
        fs::set_permissions(&mock_unzip, fs::Permissions::from_mode(0o755)).unwrap();
        run_unzip_cli(&mock_unzip, &src, &dest, "", &None, test_budget()).unwrap();
        let unzip_recorded: Vec<String> = fs::read_to_string(&unzip_log)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        let p_idx = unzip_recorded
            .iter()
            .position(|a| a == "<-P>")
            .expect("run_unzip_cli must pass -P even on empty password");
        assert_eq!(
            unzip_recorded.get(p_idx + 1).map(String::as_str),
            Some("<>"),
            "empty password must be passed right after -P: {unzip_recorded:?}"
        );

        // 2. Mock `bsdtar`: verify `--passphrase=-DashSecret!42` single arg AND password redaction on error!
        let secret_pw = "-DashSecret!42";
        let bsdtar_log = dir.path().join("bsdtar_args.txt");
        let mock_bsdtar = dir.path().join("mock-bsdtar");
        let bsdtar_script = format!(
            "#!/bin/sh\n\
             printf '<%s>\\n' \"$@\" >> '{}'\n\
             echo '---' >> '{}'\n\
             for a in \"$@\"; do\n\
               if [ \"$a\" = \"-tvf\" ]; then\n\
                 echo '-rw-r--r--  0 user group 4 Dec 23 15:00 ok.txt'\n\
                 exit 0\n\
               fi\n\
               if [ \"$a\" = \"-tf\" ]; then\n\
                 echo 'ok.txt'\n\
                 exit 0\n\
               fi\n\
             done\n\
             echo \"bsdtar: Incorrect passphrase for -DashSecret!42\" >&2\n\
             exit 1\n",
            bsdtar_log.display(),
            bsdtar_log.display()
        );
        fs::write(&mock_bsdtar, bsdtar_script).unwrap();
        fs::set_permissions(&mock_bsdtar, fs::Permissions::from_mode(0o755)).unwrap();

        let err_wp = run_bsdtar_cli(&mock_bsdtar, &src, &dest, secret_pw, &None, test_budget()).unwrap_err();
        assert!(matches!(err_wp, ArchiveError::WrongPassword(_)), "got: {err_wp:?}");
        assert!(
            !err_wp.to_string().contains(secret_pw),
            "WrongPassword error leaked archive password: {err_wp}"
        );
        let bsdtar_recorded = fs::read_to_string(&bsdtar_log).unwrap();
        assert!(
            bsdtar_recorded.contains(&format!("<--passphrase={secret_pw}>")),
            "bsdtar must pass single --passphrase=<pw> arg: {bsdtar_recorded}"
        );
        assert!(
            !bsdtar_recorded.contains("<--passphrase>\n"),
            "bsdtar must never split --passphrase into two args: {bsdtar_recorded}"
        );

        // 3. Generic ArchiveError::Failed must also redact archive password (including leading-dash)!
        let mock_fail = dir.path().join("mock-fail-ext");
        fs::write(
            &mock_fail,
            "#!/bin/sh\necho \"fatal archive error with -DashSecret!42 in command\" >&2\nexit 2\n",
        )
        .unwrap();
        fs::set_permissions(&mock_fail, fs::Permissions::from_mode(0o755)).unwrap();
        let err_fail = run_extractor_cli(&mock_fail, &[], secret_pw, &None).unwrap_err();
        assert!(matches!(err_fail, ArchiveError::Failed(_)), "got: {err_fail:?}");
        assert!(
            !err_fail.to_string().contains(secret_pw),
            "Failed error leaked archive password: {err_fail}"
        );
        assert!(
            err_fail.to_string().contains("***"),
            "expected redacted placeholder in error: {err_fail}"
        );
    }

    #[test]
    fn pass4_7z_and_unrar_real_world_listings_and_embedded_newline_security_blocks() {
        let dir = tempdir().unwrap();

        // 1. Real-world unrar 7.x listing with Original OS, CRC32 MAC, Pack-CRC32, BLAKE2 MAC,
        //    Pack-BLAKE2, File version, Unix owner, Original name/time, and OS/2 Host OS MUST PASS.
        let unrar7_ok = "\
UNRAR 7.30 freeware      Copyright (c) 1993-2026 Alexander Roshal\n\
\n\
Archive: /tmp/release/pkg.part1.rar\n\
Details: RAR 5, solid, volume 1\n\
Original name: pkg_2026.rar\n\
Original time: 2026-12-23 18:52:26\n\
\n\
        Name: sub/payload.bin\n\
        Type: File\n\
        Size: 4096\n\
 Packed size: 2048\n\
       Ratio: 50%\n\
       mtime: 2026-12-23 18:52:26,123456789\n\
       ctime: 2026-12-23 18:50:00\n\
       atime: 2026-12-23 18:52:26\n\
  Attributes: -rw-r--r--\n\
   CRC32 MAC: 0D4A1185\n\
  Pack-CRC32: 1A2B3C4D\n\
 Original OS: Unix\n\
 Compression: RAR 5.0(v50) -m3 -md=32m\n\
       Flags: solid encrypted\n\
File version: 2\n\
  Unix owner: alice:users\n\
\n\
Archive: /tmp/release/pkg.part2.rar\n\
Details: RAR 5, solid, volume 2\n\
Original name: pkg_2026.part2.rar\n\
Original time: 2026-12-23 18:52:27\n\
\n\
        Name: os2/readme.txt\n\
        Type: File\n\
        Size: 12\n\
 Packed size: 12\n\
       Ratio: 100%\n\
  Attributes: ..A....\n\
  BLAKE2 MAC: 0123456789abcdef0123456789abcdef\n\
 Pack-BLAKE2: fedcba9876543210fedcba9876543210\n\
     Host OS: OS/2\n";
        assert!(validate_unrar_vt_listing(unrar7_ok, dir.path(), test_budget()).unwrap().is_some());

        // 2. Real-world 7z 26.06 RAR4/Unix/NTFS listing MUST PASS.
        let sevenz_ok = "\
7-Zip 26.06 (x64)\n\
----------\n\
Path = docs/manual.pdf\n\
Folder = -\n\
Size = 1024\n\
Packed Size = 512\n\
Modified = 2026-12-23 18:52:26.5591620\n\
Created = \n\
Accessed = \n\
Metadata Changed = 2026-12-23 18:52:26\n\
Attributes = A_-rw-r--r--\n\
Encrypted = -\n\
Commented = -\n\
Read-only = -\n\
Deleted = -\n\
IsHash = -\n\
Alternate Stream = -\n\
64-bit = +\n\
iNode = 12345\n\
User = alice\n\
Group = staff\n\
User ID = 1000\n\
Group ID = 100\n\
Host OS = Unix\n\
File System = NTFS\n\
Method = m3:20\n\
Dictionary Size = 32 MB\n\
CRC = 0D4A1185\n\
SHA-1 = a94a8fe5ccb19ba61c4c0873d391e987982fbbd3\n\
SHA-256 = 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\n\
Checksum = 0D4A1185\n\
Position = 0\n\
Unpack Size = 1024\n\
Alternate Streams = 0\n\
Alternate Streams Size = 0\n\
Stream ID = 1\n\
Total Size = 1024\n\
Free Space = 0\n\
Symbolic Link = \n\
Hard Link = \n\
Copy Link = \n\
Device Major = \n\
Device Minor = \n\
Comment = Build 2026/12 (see https://example.com/docs)\n";
        assert!(validate_7z_slt_listing(sevenz_ok, dir.path(), test_budget()).is_ok());

        // 3. 7z security blocks: Copy Link, Device Major/Minor, Dev Major/Minor, Alternate Stream = +,
        //    invalid booleans, invalid timestamps/checksums/numerics, and embedded-newline traversal.
        for bad_7z in [
            "----------\nPath = link\nCopy Link = target\n",
            "----------\nPath = dev\nDevice Major = 1\n",
            "----------\nPath = dev\nDevice Minor = 3\n",
            "----------\nPath = dev\nDev Major = 1\n",
            "----------\nPath = dev\nDev Minor = 3\n",
            "----------\nPath = file.txt\nAlternate Stream = +\n",
            "----------\nPath = file.txt\nCommented = maybe\n",
            "----------\nPath = file.txt\nRead-only = yes\n",
            "----------\nPath = file.txt\nDeleted = yes\n",
            "----------\nPath = file.txt\nIsHash = 1\n",
            "----------\nPath = safe\nUser = /../../../escape.txt\n",
            "----------\nPath = safe\nComment = /../../../escape.txt\n\nPath = ok\n",
            "----------\nPath = safe\nShort Comment = ..\\escape.txt\n",
            "----------\nPath = safe\nHost OS = OS/2/../../escape\n",
            "----------\nPath = safe\nMethod = LZMA2/../../escape\n",
            "----------\nPath = safe\nGroup = foo\\bar\n",
            "----------\nPath = safe\nModified = /../../../escape.txt\n",
            "----------\nPath = safe\nMetadata Changed = not-a-timestamp\n",
            "----------\nPath = safe\nSHA-256 = ../../escape\n",
            "----------\nPath = safe\nUser ID = ../../escape\n",
            "----------\nPath = safe\nDictionary Size = ../escape\n",
        ] {
            assert!(
                matches!(
                    validate_7z_slt_listing(bad_7z, dir.path(), test_budget()),
                    Err(ArchiveError::UnsafePath(_))
                ),
                "7z listing MUST be rejected:\n{bad_7z}"
            );
        }

        // 4. unrar vt security blocks: Comment inside entry, Host OS/Original OS traversal,
        //    inter-entry and pre-entry header traversal, malformed timestamps/checksums/fields.
        for bad_unrar in [
            "        Name: safe\n        Type: File\n     Comment: hidden comment\n",
            "        Name: safe\n        Type: File\n     Host OS: /../../../escape.txt\n\n        Name: ok\n        Type: File\n",
            "        Name: safe\n        Type: File\n Original OS: Unix/escape\n",
            "        Name: safe\n        Type: File\n\nArchive: /../../../escape.txt\n        Name: ok\n        Type: File\n",
            "Archive: /../../../escape.txt\n        Name: ok\n        Type: File\n",
            "        Name: safe\n        Type: File\n\nOriginal name: /../../../escape.txt\n        Name: ok\n        Type: File\n",
            "        Name: safe\n        Type: File\n\nOriginal time: /../../../escape.txt\n        Name: ok\n        Type: File\n",
            "        Name: safe\n        Type: File\n\nDetails: /../../../escape.txt\n        Name: ok\n        Type: File\n",
            "        Name: safe\n        Type: File\n\nDetails: RAR 5 /../../escape\n        Name: ok\n        Type: File\n",
            "        Name: safe\n        Type: File\n\n----/../../../escape.txt\n        Name: ok\n        Type: File\n",
            "        Name: safe\n        Type: File\n\nVolume /../../../escape.txt\n        Name: ok\n        Type: File\n",
            "        Name: safe\n        Type: File\n       mtime: ../../escape\n",
            "        Name: safe\n        Type: File\n   CRC32 MAC: ../../escape\n",
            "        Name: safe\n        Type: File\n Compression: RAR 5 /../../escape\n",
            "        Name: safe\n        Type: File\n       Flags: solid/../../escape\n",
            "        Name: safe\n        Type: File\nFile version: ../1\n",
            "        Name: safe\n        Type: File\n  Unix owner: root/../../escape\n",
            "        Name: safe\n        Type: File\n     Service: ../CMT\n",
            "        Name: safe\n        Type: File\n NTFS stream: :Zone.Identifier\n",
        ] {
            assert!(
                matches!(
                    validate_unrar_vt_listing(bad_unrar, dir.path(), test_budget()),
                    Err(ArchiveError::UnsafePath(_))
                ),
                "unrar listing MUST be rejected:\n{bad_unrar}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn real_7z_cli_slt_listing_validates_zip_7z_and_tar() {
        let Some(bin) = find_7z_bin() else {
            return;
        };
        let dir = tempdir().unwrap();
        let payload = dir.path().join("hello.txt");
        fs::write(&payload, b"real-7z-slt-check").unwrap();
        let dest = dir.path().join("dest");
        fs::create_dir_all(&dest).unwrap();

        for ext in ["zip", "7z", "tar"] {
            let arc = dir.path().join(format!("sample.{ext}"));
            let status = Command::new(&bin)
                .args(["a", "-y"])
                .arg(&arc)
                .arg(&payload)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .expect("spawn 7z a");
            assert!(status.success(), "7z a failed for {ext}");

            let listing = run_listing_cli(
                &bin,
                &[
                    "l".into(),
                    "-slt".into(),
                    "-y".into(),
                    "--".into(),
                    safe_cli_archive_path(&arc).unwrap(),
                ],
                "",
                &None,
            )
            .expect("7z l -slt failed");
            validate_7z_slt_listing(&listing, &dest, test_budget()).unwrap_or_else(|e| {
                panic!("real 7z l -slt failed validation for {ext}: {e}\n{listing}")
            });
        }
    }

    #[test]
    fn pass5_bsdtar_listing_blocks_ae_ifreg_hardlinks_and_desync_while_allowing_crlf_and_link_to_names() {
        let dir = tempdir().unwrap();

        // 1. Legitimate Windows tar.exe CRLF output including a filename literally containing " link to "
        let ok_verbose_crlf = "\
drwxr-xr-x  0 user group 0 Dec 23 15:00 docs/\r\n\
-rw-r--r--  0 user group 12 Dec 23 15:00 docs/readme.txt\r\n\
-rw-r--r--  0 user group 42 Dec 23 15:00 docs/notes link to readme.txt\r\n";
        let ok_names_crlf = "\
docs/\r\n\
docs/readme.txt\r\n\
docs/notes link to readme.txt\r\n";
        assert!(validate_bsdtar_listing(ok_verbose_crlf, ok_names_crlf, dir.path(), test_budget()).is_ok());

        // On non-Windows (where '>' is a legal filename char), filenames containing " -> " also pass.
        #[cfg(not(windows))]
        {
            assert!(validate_bsdtar_listing(
                "-rw-r--r--  0 user group 10 Dec 23 15:00 docs/a -> b.txt\n",
                "docs/a -> b.txt\n",
                dir.path(),
                test_budget()
            )
            .is_ok());
        }

        // 2. AE_IFREG RAR5 hardlinks (`-rw-r--r--` mode + trailing ` link to <target>`) MUST be blocked
        for (verbose, names) in [
            (
                "-rw-r--r--  0 user group 0 Dec 23 15:00 evil_link link to ../../target\n",
                "evil_link\n",
            ),
            (
                "-rw-r--r--  0 user group 0 Dec 23 15:00 evil_link link to ../../target\r\n",
                "evil_link\r\n",
            ),
            (
                "-rw-r--r--  0 user group 0 Dec 23 15:00 evil_link link to evil_link\n",
                "evil_link\n",
            ),
            (
                "-rw-r--r--  0 user group 0 Dec 23 15:00 evil_link link to ../../dir evil_link\n",
                "evil_link\n",
            ),
            // Symlink suffix even with regular-file mode char
            (
                "-rw-r--r--  0 user group 0 Dec 23 15:00 evil_sym -> ../../target\n",
                "evil_sym\n",
            ),
            // Classic 'h' hardlink and 'l' symlink modes
            (
                "hrw-r--r--  0 user group 0 Dec 23 15:00 hard_entry link to target\n",
                "hard_entry\n",
            ),
            (
                "lrwxrwxrwx  0 user group 0 Dec 23 15:00 sym_entry -> target\n",
                "sym_entry\n",
            ),
            // Embedded-newline line-count desync
            (
                "-rw-r--r--  0 user group 4 Dec 23 15:00 safe.txt\n",
                "safe.txt\nextra.txt\n",
            ),
            (
                "-rw-r--r--  0 user group 4 Dec 23 15:00 safe.txt\n-rw-r--r--  0 user group 4 Dec 23 15:00 extra.txt\n",
                "safe.txt\n",
            ),
            // Same-count embedded-newline continuation lacking metadata prefix
            (
                "-rw-r--r--  0 user group 4 Dec 23 15:00 safe\ninnocent.txt\n",
                "safe\ninnocent.txt\n",
            ),
        ] {
            assert!(
                matches!(
                    validate_bsdtar_listing(verbose, names, dir.path(), test_budget()),
                    Err(ArchiveError::UnsafePath(_))
                ),
                "bsdtar listing MUST be rejected:\nverbose={verbose:?}\nnames={names:?}"
            );
        }
    }

    #[test]
    fn pass5_unrar_vt_allows_unknown_question_mark_fields_and_rejects_malformed() {
        let dir = tempdir().unwrap();

        let unrar_unknown_fields = "\
UNRAR 7.30 freeware      Copyright (c) 1993-2026 Alexander Roshal\n\
\n\
Archive: /tmp/release/unknown_meta.rar\n\
Details: RAR 5\n\
Original time: ????-??-?? ??:??\n\
\n\
        Name: sub/unknown_meta.bin\n\
        Type: File\n\
        Size: 1024\n\
 Packed size: 512\n\
       mtime: ????-??-?? ??:??\n\
       ctime: ????-??-?? ??:??:??\n\
       atime: 2026-12-23 18:52:26\n\
  Attributes: ?\n";
        assert!(validate_unrar_vt_listing(unrar_unknown_fields, dir.path(), test_budget()).unwrap().is_some());

        // Strict rejections: Packed size / File version remain strictly numeric; malformed `?` rejected.
        for bad in [
            "        Name: ok.bin\n        Type: File\n Packed size: ?\n",
            "        Name: ok.bin\n        Type: File\nFile version: ?\n",
            "        Name: ok.bin\n        Type: File\n        Size: ??\n",
            "        Name: ok.bin\n        Type: File\n        Size: ? ../../escape\n",
            "        Name: ok.bin\n        Type: File\n  Attributes: ??\n",
            "        Name: ok.bin\n        Type: File\n  Attributes: ? ../../escape\n",
            "        Name: ok.bin\n        Type: File\n       mtime: ????-??-??\n",
            "        Name: ok.bin\n        Type: File\n       mtime: ????-??-?? ??:?? ../../escape\n",
            "Original time: ????-??-??\n        Name: ok.bin\n        Type: File\n",
        ] {
            assert!(
                matches!(
                    validate_unrar_vt_listing(bad, dir.path(), test_budget()),
                    Err(ArchiveError::UnsafePath(_))
                ),
                "malformed unrar '?' listing MUST be rejected:\n{bad}"
            );
        }
    }

    #[test]
    fn pass5_path_traversal_dotdot_allows_ellipsis_and_dotdot_prefix_while_blocking_traversal() {
        let dir = tempdir().unwrap();

        for blocked in [
            "..",
            "../x",
            "..\\x",
            "/../../../escape.txt",
            "C:../evil",
            "C:..\\evil",
            "RAR 5 /../../escape",
            "foo .. bar",
            "/home/user/..",
            "C:\\Users\\..",
            "C:..",
        ] {
            assert!(
                has_path_traversal_dotdot(blocked),
                "must detect traversal in: {blocked:?}"
            );
        }

        for allowed in [
            "/home/user/Downloads/Album.../disc1.rar",
            "C:\\Users\\Alice\\Downloads\\..backup.rar",
            "https://example.com/.../docs",
            "/tmp/..hidden/file.rar",
            "/tmp/foo../bar.rar",
        ] {
            assert!(
                !has_path_traversal_dotdot(allowed),
                "must NOT false-positive on: {allowed:?}"
            );
        }

        // End-to-end unrar Archive: headers with legitimate `.../` and `\..backup.rar`
        let ok_unrar_paths = "\
Archive: /home/user/Downloads/Album.../disc1.rar\n\
Details: RAR 5\n\
\n\
        Name: track01.flac\n\
        Type: File\n\
        Size: 100\n\
\n\
Archive: C:\\Users\\Alice\\Downloads\\..backup.rar\n\
Details: RAR 5\n\
\n\
        Name: notes.txt\n\
        Type: File\n\
        Size: 10\n";
        assert!(validate_unrar_vt_listing(ok_unrar_paths, dir.path(), test_budget()).unwrap().is_some());

        // End-to-end unrar Archive: traversal (`C:../evil`) MUST still be blocked
        assert!(matches!(
            validate_unrar_vt_listing(
                "Archive: C:../evil\n        Name: ok.txt\n        Type: File\n",
                dir.path(),
                test_budget()
            ),
            Err(ArchiveError::UnsafePath(_))
        ));

        // End-to-end 7z Comment with `https://example.com/.../docs` passes; `C:../evil` blocked
        assert!(validate_7z_slt_listing(
            "----------\nPath = ok.txt\nSize = 5\nComment = https://example.com/.../docs\n",
            dir.path(),
            test_budget()
        )
        .is_ok());
        assert!(matches!(
            validate_7z_slt_listing(
                "----------\nPath = ok.txt\nComment = C:../evil\n",
                dir.path(),
                test_budget()
            ),
            Err(ArchiveError::UnsafePath(_))
        ));
    }

    #[test]
    fn pass6_bsdtar_and_posix_acl_hardening_blocks_embedded_newline_hardlinks_and_unsafe_modes() {
        let dir = tempdir().unwrap();

        // 1. Valid 11-char ACL/xattr-suffixed regular files and directories MUST pass
        let ok_acl_verbose = "\
drwxr-xr-x@  0 user group 0 Dec 23 15:00 docs/\n\
-rw-r--r--+  0 user group 12 Dec 23 15:00 docs/readme.txt\n\
-rw-r--r--.  0 user group 12 Dec 23 15:00 docs/selinux.txt\n";
        let ok_acl_names = "docs/\ndocs/readme.txt\ndocs/selinux.txt\n";
        assert!(validate_bsdtar_listing(ok_acl_verbose, ok_acl_names, dir.path(), test_budget()).is_ok());

        for ok_attr in [
            "-rw-r--r--+",
            "drwxr-xr-x@",
            "-rw-r--r--.",
            "A_-rw-r--r--+",
            "D_drwxr-xr-x@",
        ] {
            assert!(
                !is_unsafe_archive_attrs(ok_attr),
                "valid ACL regular/dir mode must not be flagged unsafe: {ok_attr}"
            );
            let bare = ok_attr.rsplit('_').next().unwrap_or(ok_attr);
            assert!(
                is_strict_posix_mode(bare),
                "valid ACL mode must be recognized by is_strict_posix_mode: {bare}"
            );
        }

        // 2. Embedded-newline AE_IFREG hardlinks (including forged mode-like continuation) MUST fail
        for (verbose, names) in [
            (
                "-rw-r--r--  0 user group 0 Dec 23 15:00 a\nb link to ../../target b\n",
                "a\nb\n",
            ),
            (
                "-rw-r--r--  0 user group 0 Dec 23 15:00 a\n-rw-r--r-- b link to ../../target -rw-r--r-- b\n",
                "a\n-rw-r--r-- b\n",
            ),
            // 11-char ACL unsafe modes
            (
                "crw-rw----+  0 root wheel 1, 3 Dec 23 15:00 null\n",
                "null\n",
            ),
            (
                "brw-rw----+  0 root wheel 1, 0 Dec 23 15:00 disk\n",
                "disk\n",
            ),
            (
                "prw-r--r--+  0 user group 0 Dec 23 15:00 pipe\n",
                "pipe\n",
            ),
            (
                "lrwxrwxrwx+  0 user group 0 Dec 23 15:00 sym -> ../../target\n",
                "sym\n",
            ),
            (
                "hrw-r--r--+  0 user group 0 Dec 23 15:00 hard link to target\n",
                "hard\n",
            ),
            // Sockets and unknown mode type
            (
                "srwxr-xr-x   0 user group 0 Dec 23 15:00 sock\n",
                "sock\n",
            ),
            (
                "srwxr-xr-x+  0 user group 0 Dec 23 15:00 sock_acl\n",
                "sock_acl\n",
            ),
            (
                "?---------   0 user group 0 Dec 23 15:00 unknown\n",
                "unknown\n",
            ),
        ] {
            assert!(
                matches!(
                    validate_bsdtar_listing(verbose, names, dir.path(), test_budget()),
                    Err(ArchiveError::UnsafePath(_))
                ),
                "bsdtar listing MUST be rejected:\nverbose={verbose:?}\nnames={names:?}"
            );
        }

        // 3. `is_unsafe_archive_attrs` / `is_unsafe_posix_mode` must reject ACL devices/symlinks, sockets, and `?`
        for bad_attr in [
            "crw-rw----+",
            "brw-rw----+",
            "prw-r--r--+",
            "lrwxrwxrwx+",
            "lrwxrwxrwx@",
            "srwxr-xr-x",
            "srwxr-xr-x+",
            "?---------",
            "?---------+",
            "A_crw-rw----+",
            "A_srwxr-xr-x",
            "A_?---------",
        ] {
            assert!(
                is_unsafe_archive_attrs(bad_attr),
                "must reject unsafe POSIX/ACL attr: {bad_attr}"
            );
        }
    }

    #[test]
    fn pass6_parent_dir_or_dot_maps_empty_parent_to_current_dir() {
        assert_eq!(
            parent_dir_or_dot(Path::new("bundle.part1.rar")),
            Some(Path::new("."))
        );
        assert_eq!(
            parent_dir_or_dot(Path::new("/a/b.rar")),
            Some(Path::new("/a"))
        );
        assert_eq!(
            parent_dir_or_dot(Path::new("sub/b.rar")),
            Some(Path::new("sub"))
        );
        assert_eq!(parent_dir_or_dot(Path::new("")), None);
    }

    #[test]
    fn pass7_bsdtar_hardlink_to_prefix_and_zipinfo_unknown_dos_mode_hardening() {
        let dir = tempdir().unwrap();

        // 1. AE_IFREG hardlinks named "to <target>" (whose stripped prefix ends with " link "
        //    and extra entry text) MUST be rejected as UnsafePath.
        for (verbose, names) in [
            (
                "-rw-r--r--  0 user group 0 Dec 23 15:00 to /etc/passwd link to /etc/passwd\n",
                "to /etc/passwd\n",
            ),
            (
                "-rw-r--r--  0 user group 0 Dec 23 15:00 to target.txt link to target.txt\n",
                "to target.txt\n",
            ),
            (
                "-rw-r--r--  0 user group 0 Dec 23  2024 to target.txt link to target.txt\r\n",
                "to target.txt\r\n",
            ),
            // Malformed metadata prefixes (too few tokens, non-numeric nlink/size, bad time/year)
            (
                "-rw-r--r--  0 12 Dec 15:00 short.txt\n",
                "short.txt\n",
            ),
            (
                "-rw-r--r--  x user group 12 Dec 23 15:00 bad_nlink.txt\n",
                "bad_nlink.txt\n",
            ),
            (
                "-rw-r--r--  0 user group twelve Dec 23 15:00 bad_size.txt\n",
                "bad_size.txt\n",
            ),
            (
                "-rw-r--r--  0 user group 12 Dec 23 15:00 extra_tok bad_time.txt\n",
                "bad_time.txt\n",
            ),
            (
                "-rw-r--r--  0 user group 12 Dec 23 202 bad_year.txt\n",
                "bad_year.txt\n",
            ),
        ] {
            assert!(
                matches!(
                    validate_bsdtar_listing(verbose, names, dir.path(), test_budget()),
                    Err(ArchiveError::UnsafePath(_))
                ),
                "bsdtar listing MUST be rejected:\nverbose={verbose:?}\nnames={names:?}"
            );
        }

        // 2. Legitimate regular files (including "to /etc/passwd", "docs/notes link to readme.txt",
        //    YYYY timestamps, 1-digit hour, day-first locales, 6-token listings, multi-word owners) pass.
        for (verbose, names) in [
            (
                "-rw-r--r--  0 user group 12 Dec 23 15:00 to /etc/passwd\n",
                "to /etc/passwd\n",
            ),
            (
                "-rw-r--r--  0 user group 12 Dec 23 15:00 to target.txt\n",
                "to target.txt\n",
            ),
            (
                "-rw-r--r--  0 user group 42 Dec 23 15:00 docs/notes link to readme.txt\n",
                "docs/notes link to readme.txt\n",
            ),
            (
                "-rw-r--r--  1 1000 1000 1024 Dec 23  2024 archive.bin\n",
                "archive.bin\n",
            ),
            (
                "-rw-r--r--  0 user group 12 23 Dec  9:05 day_first.txt\n",
                "day_first.txt\n",
            ),
            (
                "-rw-r--r--  1 12 Dec 23 15:00 minimal_6tok.txt\n",
                "minimal_6tok.txt\n",
            ),
            (
                "-rw-r--r--  0 NT AUTHORITY\\SYSTEM Users 12 Dec 23 15:00 win_owner.txt\n",
                "win_owner.txt\n",
            ),
        ] {
            assert!(
                validate_bsdtar_listing(verbose, names, dir.path(), test_budget()).is_ok(),
                "valid bsdtar listing MUST pass:\nverbose={verbose:?}\nnames={names:?}"
            );
        }

        // 3. zipinfo DOS unknown type `?rw-a--` MUST fail closed as UnsafePath, while `-` and `d` pass.
        assert!(matches!(
            validate_unzip_zipinfo_listing(
                "?rw-a--     2.0 fat       20 t- defN 26-Dec-23 15:00 weird.bin\n",
                "weird.bin\n",
                dir.path(),
                test_budget()
            ),
            Err(ArchiveError::UnsafePath(_))
        ));
        assert!(validate_unzip_zipinfo_listing(
            "drw-a--     2.0 fat        0 bx stor 26-Dec-23 15:00 sub/\n\
             -rw-a--     2.0 fat       20 t- defN 26-Dec-23 15:00 sub/ok.txt\n",
            "sub/\nsub/ok.txt\n",
            dir.path(),
            test_budget()
        )
        .is_ok());
    }

    #[test]
    fn pass9_detect_archive_encryption_overflow_and_truncation_safety() {
        const VINT_U64_MAX: [u8; 10] = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01];

        // 0. read_rar5_vint near usize::MAX must never panic on offset + 10
        assert_eq!(read_rar5_vint(&VINT_U64_MAX, usize::MAX - 2), None);
        assert_eq!(read_rar5_vint(&VINT_U64_MAX, 0), Some((u64::MAX, 10)));

        // 1. Crafted RAR5 with head_size = u64::MAX (head_type = 1, 2, 4)
        let mut rar5_max_head_mhd = b"Rar!\x1a\x07\x01\x00".to_vec();
        rar5_max_head_mhd.extend_from_slice(&[0u8; 4]); // CRC
        rar5_max_head_mhd.extend_from_slice(&VINT_U64_MAX); // head_size = u64::MAX
        rar5_max_head_mhd.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]); // type=1, flags=0
        assert_eq!(
            detect_archive_encryption(&rar5_max_head_mhd, &[], rar5_max_head_mhd.len() as u64),
            None
        );

        let mut rar5_max_head_file = b"Rar!\x1a\x07\x01\x00".to_vec();
        rar5_max_head_file.extend_from_slice(&[0u8; 4]);
        rar5_max_head_file.extend_from_slice(&VINT_U64_MAX); // head_size = u64::MAX
        rar5_max_head_file.extend_from_slice(&[0x02, 0x00, 0x00, 0x00]); // type=2, flags=0
        assert_eq!(
            detect_archive_encryption(&rar5_max_head_file, &[], rar5_max_head_file.len() as u64),
            None
        );

        let mut rar5_max_head_enc = b"Rar!\x1a\x07\x01\x00".to_vec();
        rar5_max_head_enc.extend_from_slice(&[0u8; 4]);
        rar5_max_head_enc.extend_from_slice(&VINT_U64_MAX); // head_size = u64::MAX
        rar5_max_head_enc.extend_from_slice(&[0x04, 0x00, 0x00, 0x00]); // type=4 (encrypted)
        assert_eq!(
            detect_archive_encryption(&rar5_max_head_enc, &[], rar5_max_head_enc.len() as u64),
            Some(true)
        );

        // 2. Crafted RAR5 file block with data_size = u64::MAX -> bounded termination, unencrypted
        let mut rar5_max_data = b"Rar!\x1a\x07\x01\x00".to_vec();
        rar5_max_data.extend_from_slice(&[0u8; 4]); // CRC
        rar5_max_data.push(13); // head_size = 13 (covers type + flags + 10-byte data_size + file_flags)
        rar5_max_data.push(0x02); // head_type = 2 (file)
        rar5_max_data.push(0x02); // head_flags = DATA_SIZE present
        rar5_max_data.extend_from_slice(&VINT_U64_MAX); // data_size = u64::MAX
        rar5_max_data.push(0x00); // file_flags = 0 (non-dir)
        assert_eq!(
            detect_archive_encryption(&rar5_max_data, &[], u64::MAX),
            Some(false)
        );

        // 3. Crafted RAR5 file block with extra area rec_size = u64::MAX (non-enc & enc rec_type)
        let mut rar5_max_rec_plain = b"Rar!\x1a\x07\x01\x00".to_vec();
        rar5_max_rec_plain.extend_from_slice(&[0u8; 4]); // CRC
        rar5_max_rec_plain.push(15); // head_size = 15 (type + flags + extra_size + file_flags + 11-byte extra)
        rar5_max_rec_plain.push(0x02); // head_type = 2 (file)
        rar5_max_rec_plain.push(0x01); // head_flags = EXTRA_SIZE present
        rar5_max_rec_plain.push(11); // extra_size = 11
        rar5_max_rec_plain.push(0x00); // file_flags = 0 (non-dir)
        rar5_max_rec_plain.extend_from_slice(&VINT_U64_MAX); // rec_size = u64::MAX
        rar5_max_rec_plain.push(0x02); // rec_type = 0x02 (not encryption)
        assert_eq!(
            detect_archive_encryption(&rar5_max_rec_plain, &[], rar5_max_rec_plain.len() as u64),
            Some(false)
        );

        let mut rar5_max_rec_enc = rar5_max_rec_plain.clone();
        *rar5_max_rec_enc.last_mut().unwrap() = 0x01; // rec_type = 0x01 (encryption)
        assert_eq!(
            detect_archive_encryption(&rar5_max_rec_enc, &[], rar5_max_rec_enc.len() as u64),
            Some(true)
        );

        // 4. Crafted ZIP64 LFH with comp_sz = u32::MAX (0xFFFF_FFFF) and max fn_len/ex_len
        let mut zip64_max = vec![0u8; 64];
        zip64_max[0..4].copy_from_slice(b"PK\x03\x04");
        zip64_max[18..22].copy_from_slice(&u32::MAX.to_le_bytes()); // comp_sz = u32::MAX
        zip64_max[26..28].copy_from_slice(&5u16.to_le_bytes());
        zip64_max[28..30].copy_from_slice(&u16::MAX.to_le_bytes()); // ex_len = u16::MAX
        zip64_max[30..35].copy_from_slice(b"a.bin");
        assert_eq!(
            detect_archive_encryption(&zip64_max, &[], 5 * 1024 * 1024 * 1024),
            Some(false)
        );

        let mut zip64_max_fn = vec![0u8; 64];
        zip64_max_fn[0..4].copy_from_slice(b"PK\x03\x04");
        zip64_max_fn[18..22].copy_from_slice(&u32::MAX.to_le_bytes());
        zip64_max_fn[26..28].copy_from_slice(&u16::MAX.to_le_bytes());
        zip64_max_fn[28..30].copy_from_slice(&u16::MAX.to_le_bytes());
        assert_eq!(detect_archive_encryption(&zip64_max_fn, &[], 64), Some(false));

        // 5. Crafted RAR4 with pack_size = u32::MAX and service header add_size = u32::MAX
        let mut rar4_max_pack = b"Rar!\x1a\x07\x00".to_vec();
        rar4_max_pack.extend_from_slice(&[0x00, 0x00, 0x74, 0x00, 0x00, 0x20, 0x00]); // file hdr, size=32
        rar4_max_pack.extend_from_slice(&u32::MAX.to_le_bytes()); // pack_size = u32::MAX
        rar4_max_pack.resize(64, 0);
        assert_eq!(detect_archive_encryption(&rar4_max_pack, &[], u64::MAX), Some(false));

        let mut rar4_max_add = b"Rar!\x1a\x07\x00".to_vec();
        rar4_max_add.extend_from_slice(&[0x00, 0x00, 0x7A, 0x00, 0x80, 0x10, 0x00]); // ADD_SIZE flag 0x8000
        rar4_max_add.extend_from_slice(&u32::MAX.to_le_bytes()); // add_size = u32::MAX
        rar4_max_add.resize(64, 0);
        assert_eq!(detect_archive_encryption(&rar4_max_add, &[], u64::MAX), None);

        // Truncated 7-byte RAR4 0x74 header (no pack_size bytes remaining)
        let mut rar4_short = b"Rar!\x1a\x07\x00".to_vec();
        rar4_short.extend_from_slice(&[0x00, 0x00, 0x74, 0x00, 0x00, 0x07, 0x00]);
        assert_eq!(detect_archive_encryption(&rar4_short, &[], 14), Some(false));
    }

    #[cfg(unix)]
    #[test]
    fn pass9_strip_symlinks_in_tree_removes_directory_symlinks_without_touching_target() {
        use std::os::unix::fs::symlink;

        let dir = tempdir().unwrap();
        let outside = dir.path().join("outside_dir");
        fs::create_dir_all(&outside).unwrap();
        let secret = outside.join("keep.txt");
        fs::write(&secret, b"safe").unwrap();

        let stage = dir.path().join("stage");
        fs::create_dir_all(stage.join("sub")).unwrap();
        fs::write(stage.join("sub/normal.txt"), b"ok").unwrap();
        let dir_link = stage.join("sub/escape_dir");
        symlink(&outside, &dir_link).unwrap();

        strip_symlinks_in_tree(&stage);

        assert!(fs::symlink_metadata(&dir_link).is_err(), "directory symlink must be removed");
        assert!(stage.join("sub/normal.txt").is_file());
        assert!(secret.is_file(), "outside target contents must remain untouched");
    }

    #[cfg(unix)]
    #[test]
    fn pass10_merge_staged_tree_propagates_destination_symlink_unlink_failure() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let dir = tempdir().unwrap();
        let outside = dir.path().join("outside_secret.txt");
        fs::write(&outside, b"do-not-overwrite").unwrap();

        let stage = dir.path().join("stage");
        fs::create_dir_all(&stage).unwrap();
        fs::write(stage.join("victim.txt"), b"attacker-payload").unwrap();

        let dest = dir.path().join("dest");
        fs::create_dir_all(&dest).unwrap();
        let dest_link = dest.join("victim.txt");
        symlink(&outside, &dest_link).unwrap();

        // Make destination read-only so unlinking the pre-existing symlink fails (non-root)
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o555)).unwrap();
        let ro_enforced = fs::File::create(dest.join(".__ro_probe")).is_err();
        if ro_enforced {
            let err = merge_staged_tree(&stage, &dest, &dest).unwrap_err();
            assert!(
                matches!(err, ArchiveError::UnsafePath(ref msg) if msg.contains("Failed to remove existing symlink at destination")),
                "expected UnsafePath propagating destination symlink unlink failure, got: {err:?}"
            );
            assert_eq!(
                fs::read(&outside).unwrap(),
                b"do-not-overwrite",
                "outside symlink target must not be overwritten"
            );
        }
        // Restore write permissions so tempdir drops cleanly
        let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o755));
    }

    #[test]
    fn find_multipart_group_separates_split_archive_kinds_and_rejects_symlinks() {
        let dir = tempdir().unwrap();

        // 1. Bare `.zip` must never mix with `.partN.rar` sharing the same base stem
        let release_zip = dir.path().join("release.zip");
        let release_p1 = dir.path().join("release.part1.rar");
        let release_p2 = dir.path().join("release.part2.rar");
        fs::write(&release_zip, b"zip").unwrap();
        fs::write(&release_p1, b"rar1").unwrap();
        fs::write(&release_p2, b"rar2").unwrap();

        assert_eq!(find_multipart_group(&release_zip), vec![release_zip.clone()]);
        assert_eq!(
            find_multipart_group(&release_p1),
            vec![release_p1.clone(), release_p2.clone()]
        );
        assert_eq!(
            find_multipart_group(&release_p2),
            vec![release_p1.clone(), release_p2.clone()]
        );

        // 2. Bare `.rar` (OldRar) must never mix with `.zip` + `.z01` (WinZip)
        let backup_rar = dir.path().join("backup.rar");
        let backup_zip = dir.path().join("backup.zip");
        let backup_z01 = dir.path().join("backup.z01");
        fs::write(&backup_rar, b"rar").unwrap();
        fs::write(&backup_zip, b"zip").unwrap();
        fs::write(&backup_z01, b"z01").unwrap();

        assert_eq!(find_multipart_group(&backup_rar), vec![backup_rar.clone()]);
        assert_eq!(
            find_multipart_group(&backup_zip),
            vec![backup_zip.clone(), backup_z01.clone()]
        );
        assert_eq!(
            find_multipart_group(&backup_z01),
            vec![backup_zip.clone(), backup_z01.clone()]
        );

        // Adding OldRar `.r00` joins ONLY `backup.rar`, never `backup.zip` / `backup.z01`
        let backup_r00 = dir.path().join("backup.r00");
        fs::write(&backup_r00, b"r00").unwrap();
        assert_eq!(
            find_multipart_group(&backup_rar),
            vec![backup_rar.clone(), backup_r00.clone()]
        );
        assert_eq!(
            find_multipart_group(&backup_zip),
            vec![backup_zip.clone(), backup_z01.clone()]
        );

        // 3. Numeric split `foo.zip.001` must never mix with bare WinZip `foo.zip.zip`
        let foo_001 = dir.path().join("foo.zip.001");
        let foo_002 = dir.path().join("foo.zip.002");
        let foo_zip_zip = dir.path().join("foo.zip.zip");
        fs::write(&foo_001, b"001").unwrap();
        fs::write(&foo_002, b"002").unwrap();
        fs::write(&foo_zip_zip, b"zz").unwrap();

        assert_eq!(
            find_multipart_group(&foo_001),
            vec![foo_001.clone(), foo_002.clone()]
        );
        assert_eq!(find_multipart_group(&foo_zip_zip), vec![foo_zip_zip.clone()]);

        // 4. Symlinked sibling volumes MUST be ignored (never followed into group)
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let outside = dir.path().join("outside_secret.bin");
            fs::write(&outside, b"secret").unwrap();

            let sym_p3 = dir.path().join("release.part3.rar");
            let sym_z02 = dir.path().join("backup.z02");
            let sym_003 = dir.path().join("foo.zip.003");
            symlink(&outside, &sym_p3).unwrap();
            symlink(&outside, &sym_z02).unwrap();
            symlink(&outside, &sym_003).unwrap();

            assert_eq!(
                find_multipart_group(&release_p1),
                vec![release_p1.clone(), release_p2.clone()],
                "symlinked .part3.rar volume must be excluded"
            );
            assert_eq!(
                find_multipart_group(&backup_zip),
                vec![backup_zip.clone(), backup_z01.clone()],
                "symlinked .z02 volume must be excluded"
            );
            assert_eq!(
                find_multipart_group(&foo_001),
                vec![foo_001.clone(), foo_002.clone()],
                "symlinked .003 volume must be excluded"
            );
        }
    }

    #[test]
    fn multi_stream_tar_gz_and_tar_bz2_extract_all_members_without_truncation() {
        use bzip2::write::BzEncoder;
        use flate2::write::GzEncoder;

        // Build a raw TAR with two files spanning > 2 blocks, then compress into TWO concatenated
        // gzip members (like `pigz`) and TWO concatenated bzip2 members (like `pbzip2`)!
        let tar_bytes = {
            let mut tb = tar::Builder::new(Vec::new());
            let body1 = b"first-member-payload-0123456789".repeat(200);
            let mut h1 = tar::Header::new_gnu();
            h1.set_size(body1.len() as u64);
            h1.set_mode(0o644);
            h1.set_cksum();
            tb.append_data(&mut h1, "part1/alpha.txt", &body1[..])
                .unwrap();

            let body2 = b"second-member-payload-abcdefghij".repeat(200);
            let mut h2 = tar::Header::new_gnu();
            h2.set_size(body2.len() as u64);
            h2.set_mode(0o644);
            h2.set_cksum();
            tb.append_data(&mut h2, "part2/beta.txt", &body2[..])
                .unwrap();
            tb.into_inner().unwrap()
        };
        let split_at = tar_bytes.len() / 2;

        // Multi-stream .tar.gz (pigz-style)
        let dir = tempdir().unwrap();
        let mut gz_concat = Vec::new();
        for slice in [&tar_bytes[..split_at], &tar_bytes[split_at..]] {
            let mut enc = GzEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(slice).unwrap();
            gz_concat.extend_from_slice(&enc.finish().unwrap());
        }
        let tgz_path = dir.path().join("pigz_multi.tar.gz");
        fs::write(&tgz_path, &gz_concat).unwrap();
        let out_gz = extract_archive(
            &tgz_path,
            &ExtractOptions {
                disable_external_tools: true,
                ..Default::default()
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            fs::read(out_gz.join("part1/alpha.txt")).unwrap(),
            b"first-member-payload-0123456789".repeat(200)
        );
        assert_eq!(
            fs::read(out_gz.join("part2/beta.txt")).unwrap(),
            b"second-member-payload-abcdefghij".repeat(200)
        );

        // Multi-stream .tar.bz2 (pbzip2-style)
        let mut bz_concat = Vec::new();
        for slice in [&tar_bytes[..split_at], &tar_bytes[split_at..]] {
            let mut enc = BzEncoder::new(Vec::new(), bzip2::Compression::fast());
            enc.write_all(slice).unwrap();
            bz_concat.extend_from_slice(&enc.finish().unwrap());
        }
        let tbz_path = dir.path().join("pbzip2_multi.tar.bz2");
        fs::write(&tbz_path, &bz_concat).unwrap();
        let out_bz = extract_archive(
            &tbz_path,
            &ExtractOptions {
                disable_external_tools: true,
                ..Default::default()
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            fs::read(out_bz.join("part1/alpha.txt")).unwrap(),
            b"first-member-payload-0123456789".repeat(200)
        );
        assert_eq!(
            fs::read(out_bz.join("part2/beta.txt")).unwrap(),
            b"second-member-payload-abcdefghij".repeat(200)
        );
    }

    #[test]
    fn zero_copy_multivolume_reader_and_split_zip_7z_tar_extraction_create_no_joined_copy() {
        let dir = tempdir().unwrap();

        // 1. Direct Read + Seek tests across 3 unevenly sized volumes
        let v1 = dir.path().join("raw.bin.001");
        let v2 = dir.path().join("raw.bin.002");
        let v3 = dir.path().join("raw.bin.003");
        fs::write(&v1, b"AAAAABBBBB").unwrap();
        fs::write(&v2, b"CCCCC").unwrap();
        fs::write(&v3, b"DDDDDEEEEEFFFFF").unwrap();

        let mut mv = MultiVolumeReader::open(vec![v1, v2, v3]).unwrap();
        assert_eq!(mv.total_len(), 30);
        let mut all = Vec::new();
        mv.read_to_end(&mut all).unwrap();
        assert_eq!(all, b"AAAAABBBBBCCCCCDDDDDEEEEEFFFFF");
        mv.seek(SeekFrom::Start(8)).unwrap();
        let mut mid = [0u8; 9];
        mv.read_exact(&mut mid).unwrap();
        assert_eq!(&mid, b"BBCCCCCDD");
        mv.seek(SeekFrom::End(-5)).unwrap();
        let mut tail = [0u8; 5];
        mv.read_exact(&mut tail).unwrap();
        assert_eq!(&tail, b"FFFFF");
        assert!(mv.seek(SeekFrom::Start(0)).is_ok());
        assert!(mv.seek(SeekFrom::Current(-1)).is_err());

        // 2. Zero-copy `.zip.001` + `.zip.002` + `.zip.003` extraction!
        let zip_bytes = {
            let mut cur = io::Cursor::new(Vec::new());
            {
                let mut zw = zip::ZipWriter::new(&mut cur);
                zw.start_file("sub/hello.txt", SimpleFileOptions::default())
                    .unwrap();
                zw.write_all(&b"zero-copy-zip-volume-data!".repeat(100))
                    .unwrap();
                zw.finish().unwrap();
            }
            cur.into_inner()
        };
        let chunk_sz = (zip_bytes.len() / 3).max(1);
        for (idx, chunk) in zip_bytes.chunks(chunk_sz).enumerate() {
            fs::write(
                dir.path().join(format!("splitzip.zip.{:03}", idx + 1)),
                chunk,
            )
            .unwrap();
        }
        let zip001 = dir.path().join("splitzip.zip.001");
        let out_zip = extract_archive(
            &zip001,
            &ExtractOptions {
                disable_external_tools: true,
                ..Default::default()
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            fs::read(out_zip.join("sub/hello.txt")).unwrap(),
            b"zero-copy-zip-volume-data!".repeat(100)
        );
        // Ensure zero `.__aether_joined_*` files remain or were needed
        assert!(
            !fs::read_dir(dir.path())
                .unwrap()
                .flatten()
                .any(|e| e.file_name().to_string_lossy().starts_with(".__aether_joined_"))
        );

        // 3. Zero-copy `.7z.001` + `.7z.002` extraction!
        let sz_bytes = {
            let mut cur = io::Cursor::new(Vec::new());
            {
                let mut sw = sevenz_rust2::ArchiveWriter::new(&mut cur).unwrap();
                let data = b"zero-copy-7z-volume-payload!".repeat(80);
                sw.push_archive_entry(
                    ArchiveEntry::new_file("dir/item.txt"),
                    Some(io::Cursor::new(data)),
                )
                .unwrap();
                sw.finish().unwrap();
            }
            cur.into_inner()
        };
        let half = (sz_bytes.len() / 2).max(1);
        fs::write(dir.path().join("split7z.7z.001"), &sz_bytes[..half]).unwrap();
        fs::write(dir.path().join("split7z.7z.002"), &sz_bytes[half..]).unwrap();
        let out_7z = extract_archive(
            &dir.path().join("split7z.7z.001"),
            &ExtractOptions {
                disable_external_tools: true,
                ..Default::default()
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            fs::read(out_7z.join("dir/item.txt")).unwrap(),
            b"zero-copy-7z-volume-payload!".repeat(80)
        );
    }

    #[test]
    fn sevenz_symlink_and_reparse_point_entries_are_rejected() {
        let mut regular = ArchiveEntry::new_file("ok.txt");
        regular.has_windows_attributes = true;
        regular.windows_attributes = (0o100644u32 << 16) | 0x20;
        assert!(!is_7z_entry_unsafe_link_or_special(&regular));

        let mut unix_symlink = ArchiveEntry::new_file("evil_link");
        unix_symlink.has_windows_attributes = true;
        unix_symlink.windows_attributes = (0o120777u32 << 16) | 0x20;
        assert!(is_7z_entry_unsafe_link_or_special(&unix_symlink));

        let mut win_reparse = ArchiveEntry::new_file("evil_junction");
        win_reparse.has_windows_attributes = true;
        win_reparse.windows_attributes = 0x0400; // FILE_ATTRIBUTE_REPARSE_POINT
        assert!(is_7z_entry_unsafe_link_or_special(&win_reparse));

        // End-to-end: build a real 7z archive carrying a Unix S_IFLNK attribute and assert safe_extract_7z rejects it!
        let dir = tempdir().unwrap();
        let sz_path = dir.path().join("symlink_attack.7z");
        {
            let mut sw = sevenz_rust2::ArchiveWriter::create(&sz_path).unwrap();
            let mut entry = ArchiveEntry::new_file("escape_link");
            entry.has_windows_attributes = true;
            entry.windows_attributes = 0o120777u32 << 16;
            sw.push_archive_entry(entry, Some(io::Cursor::new(b"/etc/passwd".to_vec())))
                .unwrap();
            sw.finish().unwrap();
        }
        let err = extract_archive(
            &sz_path,
            &ExtractOptions {
                disable_external_tools: true,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, ArchiveError::UnsafePath(_)),
            "7z archive with Unix S_IFLNK attribute must be rejected with UnsafePath, got: {err:?}"
        );
    }

    #[test]
    fn wrong_password_short_circuits_directly_to_next_password_without_extractor_storm() {
        let dir = tempdir().unwrap();
        let zp = dir.path().join("aes_pw_loop.zip");
        {
            let f = File::create(&zp).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated)
                .with_aes_encryption(zip::AesMode::Aes256, "correct-horse-battery");
            zw.start_file("secret.txt", opts).unwrap();
            zw.write_all(b"top secret payload").unwrap();
            zw.finish().unwrap();
        }

        // Many wrong passwords before the valid one: native WrongPassword MUST short-circuit
        // straight to the next password without spawning external CLIs on every wrong guess.
        let mut pw_list: Vec<String> = (0..16).map(|i| format!("wrong-guess-{i}")).collect();
        pw_list.push("correct-horse-battery".into());
        let started = Instant::now();
        let out = extract_archive(
            &zp,
            &ExtractOptions {
                passwords: pw_list,
                disable_external_tools: false,
                ..Default::default()
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(fs::read(out.join("secret.txt")).unwrap(), b"top secret payload");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "password loop took too long ({:?}), suggesting Cartesian extractor storm",
            started.elapsed()
        );

        // When all passwords are wrong, return WrongPassword cleanly
        let err = extract_archive(
            &zp,
            &ExtractOptions {
                passwords: vec!["nope1".into(), "nope2".into()],
                disable_external_tools: false,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err, ArchiveError::WrongPassword(_)), "got: {err:?}");
    }

    #[test]
    fn wrong_password_mapping_gates_on_encryption_and_preserves_enospc() {
        // 1. 7z ENOSPC wrapped in MaybeBadPassword MUST return InsufficientDiskSpace even if encrypted
        #[cfg(unix)]
        let enospc_err = io::Error::from_raw_os_error(28);
        #[cfg(windows)]
        let enospc_err = io::Error::from_raw_os_error(112);
        assert!(matches!(
            map_7z_extract_error(SevenZError::MaybeBadPassword(enospc_err), true),
            ArchiveError::InsufficientDiskSpace(_)
        ));

        // 2. Unencrypted 7z ChecksumVerificationFailed / MaybeBadPassword must NOT map to WrongPassword
        assert!(matches!(
            map_7z_extract_error(SevenZError::ChecksumVerificationFailed, false),
            ArchiveError::Failed(_)
        ));
        assert!(matches!(
            map_7z_extract_error(
                SevenZError::MaybeBadPassword(io::Error::other("corrupt stream")),
                false
            ),
            ArchiveError::Failed(_)
        ));
        // Encrypted 7z checksum / bad-password errors DO map to WrongPassword
        assert!(matches!(
            map_7z_extract_error(SevenZError::ChecksumVerificationFailed, true),
            ArchiveError::WrongPassword(_)
        ));
        assert!(matches!(
            map_7z_extract_error(
                SevenZError::MaybeBadPassword(io::Error::other("bad key")),
                true
            ),
            ArchiveError::WrongPassword(_)
        ));

        // 3. Corrupt unencrypted ZIP entry returns Failed, NEVER WrongPassword
        let mut zip_bytes = {
            let mut cur = io::Cursor::new(Vec::new());
            {
                let mut zw = zip::ZipWriter::new(&mut cur);
                let opts = zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Deflated);
                zw.start_file("corrupt.bin", opts).unwrap();
                zw.write_all(&b"hello corrupt zip payload ".repeat(64))
                    .unwrap();
                zw.finish().unwrap();
            }
            cur.into_inner()
        };
        // Flip a byte inside the compressed deflate payload (well past the 30+11 local header)
        let flip_idx = 50.min(zip_bytes.len() - 1);
        zip_bytes[flip_idx] ^= 0xFF;
        let out_dir = tempdir().unwrap();
        let zip_err = safe_extract_zip_reader(
            io::Cursor::new(zip_bytes),
            out_dir.path(),
            "",
            &None,
            None,
        )
        .unwrap_err();
        assert!(
            matches!(zip_err, ArchiveError::Failed(_)),
            "corrupt unencrypted ZIP must return Failed (not WrongPassword), got: {zip_err:?}"
        );

        // 4. is_password_error_text rejects unsupported/unknown method and bare 'encrypted'
        assert!(!is_password_error_text("Unsupported Method for encrypted archive"));
        assert!(!is_password_error_text("unknown method: zstd"));
        assert!(!is_password_error_text("encrypted header metadata info"));
        assert!(is_password_error_text("Can not open encrypted archive. Wrong password?"));
        assert!(is_password_error_text("CRC failed in encrypted file. Incorrect password"));
        assert!(is_password_error_text("Enter password (will not be echoed):"));
    }

    #[test]
    fn maybe_unpack_7z_staged_tar_unpacks_single_inner_tar_file() {
        let dir = tempdir().unwrap();
        let stage_dir = dir.path().join("stage");
        fs::create_dir_all(&stage_dir).unwrap();

        // Simulate 7z stage-1 output for `release.tar.gz`: a single `release.tar` file in stage_dir
        let inner_tar = stage_dir.join("release.tar");
        {
            let f = File::create(&inner_tar).unwrap();
            let mut tb = tar::Builder::new(f);
            let data = b"two-stage-compressed-tar-contents!";
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(data.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            tb.append_data(&mut hdr, "sub/hello.txt", &data[..]).unwrap();
            tb.finish().unwrap();
        }

        // Non-compressed-tar names must leave stage_dir untouched
        assert!(!is_compressed_tar_name("bundle.7z"));
        assert!(is_compressed_tar_name("release.tar.gz"));
        assert!(is_compressed_tar_name("release.tgz"));
        assert!(is_compressed_tar_name("release.tar.xz.001"));
        let opts = ExtractOptions::default();
        maybe_unpack_7z_staged_tar(&stage_dir, "bundle.7z", &opts, test_budget()).unwrap();
        assert!(inner_tar.is_file());

        // Compressed TAR name triggers stage-2 TAR unpack and removes the intermediate `.tar`
        maybe_unpack_7z_staged_tar(&stage_dir, "release.tar.gz", &opts, test_budget()).unwrap();
        assert!(!inner_tar.exists(), "intermediate .tar file should be removed");
        assert_eq!(
            fs::read(stage_dir.join("sub/hello.txt")).unwrap(),
            b"two-stage-compressed-tar-contents!"
        );
    }

    #[test]
    fn missing_middle_split_volume_and_zip_bomb_ratio_fail_closed() {
        let dir = tempdir().unwrap();

        // 1. Missing middle volume (.zip.001 + .zip.003 without .002) must fail closed
        let mut zip_bytes = Vec::new();
        {
            let mut zw = zip::ZipWriter::new(std::io::Cursor::new(&mut zip_bytes));
            let fopts = zip::write::SimpleFileOptions::default();
            zw.start_file("payload.bin", fopts).unwrap();
            zw.write_all(&vec![0x5Au8; 16 * 1024]).unwrap();
            zw.finish().unwrap();
        }
        let third = zip_bytes.len() / 3;
        let p1 = dir.path().join("split.zip.001");
        let p3 = dir.path().join("split.zip.003");
        fs::write(&p1, &zip_bytes[..third]).unwrap();
        fs::write(&p3, &zip_bytes[third * 2..]).unwrap();

        let opts = ExtractOptions {
            disable_external_tools: true,
            ..Default::default()
        };
        let err = extract_archive(&p1, &opts)
            .expect_err("split archive missing .002 must fail closed");
        assert!(
            !dir.path().join("split").join("payload.bin").exists(),
            "failed split extraction must not publish corrupt payload: {err}"
        );

        // 2. Zip bomb exceeding MAX_ARCHIVE_RATIO (200x) must abort cleanly
        let bomb_zip = dir.path().join("bomb.zip");
        {
            let f = File::create(&bomb_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let fopts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated)
                .compression_level(Some(9));
            zw.start_file("zeros.bin", fopts).unwrap();
            let chunk = vec![0u8; 64 * 1024];
            // 20 MiB of zeros compresses to ~20 KiB (~1000x > MAX_ARCHIVE_RATIO=200)
            for _ in 0..320 {
                zw.write_all(&chunk).unwrap();
            }
            zw.finish().unwrap();
        }
        let bomb_err = extract_archive(&bomb_zip, &opts)
            .expect_err("zip bomb exceeding ratio cap must fail closed");
        assert!(
            matches!(bomb_err, ArchiveError::ArchiveBomb(_)),
            "expected ArchiveError::ArchiveBomb, got: {bomb_err:?}"
        );
    }

    #[test]
    fn lying_header_zip_bomb_and_compressed_tar_bomb_abort_on_actual_bytes() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use zip::write::SimpleFileOptions;

        let dir = tempdir().unwrap();

        // 1. Lying-header ZIP: real payload is 64 KiB, but we forge LFH & CD uncompressed_size = 16!
        let lying_zip_path = dir.path().join("lying.zip");
        {
            let mut raw_buf = std::io::Cursor::new(Vec::<u8>::new());
            {
                let mut zw = zip::ZipWriter::new(&mut raw_buf);
                let fopts = SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Deflated)
                    .compression_level(Some(9));
                zw.start_file("payload.bin", fopts).unwrap();
                zw.write_all(&vec![0x41u8; 64 * 1024]).unwrap();
                zw.finish().unwrap();
            }
            let mut zip_bytes = raw_buf.into_inner();
            // Patch LFH uncompressed_size at offset 22..26 -> 16 bytes
            assert_eq!(&zip_bytes[0..4], b"PK\x03\x04");
            zip_bytes[22..26].copy_from_slice(&16u32.to_le_bytes());
            // Patch Central Directory uncompressed_size at `cd_pos + 24..cd_pos + 28` -> 16 bytes
            let cd_pos = find_subslice(&zip_bytes, b"PK\x01\x02").expect("CD header");
            zip_bytes[cd_pos + 24..cd_pos + 28].copy_from_slice(&16u32.to_le_bytes());
            fs::write(&lying_zip_path, &zip_bytes).unwrap();
        }
        let dest_zip = dir.path().join("out_zip");
        fs::create_dir_all(&dest_zip).unwrap();
        let err_zip = safe_extract_zip(&lying_zip_path, &dest_zip, "", &None, None)
            .expect_err("lying-header ZIP exceeding declared uncompressed size MUST abort");
        assert!(
            matches!(err_zip, ArchiveError::ArchiveBomb(_)),
            "expected ArchiveError::ArchiveBomb for lying-header ZIP, got: {err_zip:?}"
        );

        // 2. Compressed `.tar.gz` bomb: 20 MiB zeros compresses to ~25 KiB (>200x expansion!)
        let bomb_targz = dir.path().join("bomb.tar.gz");
        {
            let f = File::create(&bomb_targz).unwrap();
            let gz = GzEncoder::new(f, Compression::best());
            let mut tar_b = tar::Builder::new(gz);
            let mut hdr = tar::Header::new_gnu();
            let payload_len = 20 * 1024 * 1024u64;
            hdr.set_size(payload_len);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            tar_b
                .append_data(
                    &mut hdr,
                    "zeros.bin",
                    std::io::repeat(0u8).take(payload_len),
                )
                .unwrap();
            let gz = tar_b.into_inner().unwrap();
            gz.finish().unwrap();
        }
        let dest_tar = dir.path().join("out_tar");
        fs::create_dir_all(&dest_tar).unwrap();
        let err_tar = safe_extract_tar(&bomb_targz, &dest_tar, &None, None)
            .expect_err("compressed TAR bomb exceeding 200x expansion MUST abort");
        assert!(
            matches!(err_tar, ArchiveError::ArchiveBomb(_)),
            "expected ArchiveError::ArchiveBomb for TAR bomb, got: {err_tar:?}"
        );
    }

    #[test]
    fn zip_bomb_ratio_checks_disk_size_independently_of_inflated_compressed_sum() {
        use zip::write::SimpleFileOptions;

        let dir = tempdir().unwrap();

        // Build a 20 MiB zeros ZIP (~20 KiB on disk -> disk_limit ~4 MiB), then inflate the
        // Central Directory compressed_size field to 1 MiB (simulating overlapping entries where
        // total_compressed * 200 = 200 MiB > 20 MiB, while archive_disk_size * 200 = ~4 MiB < 20 MiB).
        let mut raw_buf = std::io::Cursor::new(Vec::<u8>::new());
        {
            let mut zw = zip::ZipWriter::new(&mut raw_buf);
            let fopts = SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated)
                .compression_level(Some(9));
            zw.start_file("zeros.bin", fopts).unwrap();
            let chunk = vec![0u8; 64 * 1024];
            for _ in 0..320 {
                zw.write_all(&chunk).unwrap();
            }
            zw.finish().unwrap();
        }
        let mut zip_bytes = raw_buf.into_inner();
        let disk_size = zip_bytes.len() as u64;
        assert!(
            disk_size * MAX_ARCHIVE_EXPANSION_RATIO < 20 * 1024 * 1024,
            "test zip should be small enough to exceed disk_limit (disk_size={disk_size})"
        );
        // Patch Central Directory compressed_size at `cd_pos + 20..cd_pos + 24` to 1 MiB
        let cd_pos = find_subslice(&zip_bytes, b"PK\x01\x02").expect("CD header");
        zip_bytes[cd_pos + 20..cd_pos + 24].copy_from_slice(&(1024 * 1024u32).to_le_bytes());

        let dest = dir.path().join("out_overlap");
        fs::create_dir_all(&dest).unwrap();
        let err = safe_extract_zip_reader(std::io::Cursor::new(zip_bytes), &dest, "", &None, None)
            .expect_err("ZIP exceeding archive_disk_size * 200 MUST be rejected upfront");
        assert!(
            matches!(err, ArchiveError::ArchiveBomb(_)),
            "expected upfront ArchiveError::ArchiveBomb rejection, got: {err:?}"
        );
        assert!(
            err.to_string().contains("ratio limit"),
            "expected upfront ratio limit rejection (not mid-extraction), got: {err}"
        );
        assert!(
            fs::read_dir(&dest).unwrap().next().is_none(),
            "upfront disk_limit check must reject before creating any extracted file"
        );
    }

    #[test]
    fn archive_bomb_never_falls_back_to_external_clis_and_cli_validators_enforce_bomb_limits() {
        let dir = tempdir().unwrap();

        // 1. Native ZIP bomb with `disable_external_tools: false` MUST return ArchiveBomb immediately
        //    and NEVER fall through to system 7z/unzip/bsdtar!
        let bomb_zip = dir.path().join("no_fallback_bomb.zip");
        {
            let f = File::create(&bomb_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let fopts = SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated)
                .compression_level(Some(9));
            zw.start_file("zeros.bin", fopts).unwrap();
            let chunk = vec![0u8; 64 * 1024];
            for _ in 0..320 {
                zw.write_all(&chunk).unwrap();
            }
            zw.finish().unwrap();
        }
        let err = extract_archive(
            &bomb_zip,
            &ExtractOptions {
                disable_external_tools: false,
                ..Default::default()
            },
        )
        .expect_err("ZIP bomb must abort even when external CLIs are enabled");
        assert!(
            matches!(err, ArchiveError::ArchiveBomb(_)),
            "expected ArchiveError::ArchiveBomb without CLI fallback, got: {err:?}"
        );
        assert!(
            !dir.path().join("no_fallback_bomb").exists(),
            "bomb extraction must not create destination folder"
        );

        // 2. All 4 CLI pre-listing validators MUST reject declared uncompressed bombs with ArchiveBomb!
        let tiny_budget = ArchiveBudget::for_archive(1024); // 1 KiB -> 200 KiB budget, 16 MiB floor
        let bomb_sz: u64 = 20 * 1024 * 1024;
        assert!(matches!(
            validate_7z_slt_listing(
                &format!("----------\nPath = bomb.bin\nSize = {bomb_sz}\nAttributes = -rw-r--r--\n"),
                dir.path(),
                tiny_budget
            ),
            Err(ArchiveError::ArchiveBomb(_))
        ));
        assert!(matches!(
            validate_unrar_vt_listing(
                &format!("        Name: bomb.bin\n        Type: File\n        Size: {bomb_sz}\n"),
                dir.path(),
                tiny_budget
            ),
            Err(ArchiveError::ArchiveBomb(_))
        ));
        assert!(matches!(
            validate_bsdtar_listing(
                &format!("-rw-r--r--  0 user group {bomb_sz} Dec 23 15:00 bomb.bin\n"),
                "bomb.bin\n",
                dir.path(),
                tiny_budget
            ),
            Err(ArchiveError::ArchiveBomb(_))
        ));
        assert!(matches!(
            validate_unzip_zipinfo_listing(
                &format!("-rw-r--r--  3.0 unx {bomb_sz} tx defN 26-Dec-23 15:00 bomb.bin\n"),
                "bomb.bin\n",
                dir.path(),
                tiny_budget
            ),
            Err(ArchiveError::ArchiveBomb(_))
        ));

        // 3. Multi-volume split RAR continuation entries (`Ratio: <--`) must NOT double-count Size
        let split_rar_ok = "\
Archive: part1.rar\n\
Details: RAR 5, volume\n\
\n\
        Name: big.bin\n\
        Type: File\n\
        Size: 10000000\n\
       Ratio: -->\n\
\n\
Archive: part2.rar\n\
Details: RAR 5, volume\n\
\n\
        Name: big.bin\n\
        Type: File\n\
        Size: 10000000\n\
       Ratio: <--\n";
        let sum = validate_unrar_vt_listing(split_rar_ok, dir.path(), tiny_budget)
            .unwrap()
            .unwrap();
        assert_eq!(sum, 10_000_000, "split continuation must not double-count Size");
    }

    #[cfg(unix)]
    #[test]
    fn unrar_cli_fails_closed_when_vt_falls_back_to_nonempty_lb() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let x_ran = dir.path().join("unrar_x_ran.flag");
        let mock_unrar = dir.path().join("unrar");
        let script = format!(
            "#!/bin/sh\n\
             if [ \"$1\" = \"vt\" ]; then\n\
               echo 'UNRAR 7.30 freeware'\n\
               echo 'Archive: opaque.rar'\n\
               exit 0\n\
             fi\n\
             if [ \"$1\" = \"lb\" ]; then\n\
               echo 'huge_unbounded.bin'\n\
               exit 0\n\
             fi\n\
             touch '{}'\n\
             exit 0\n",
            x_ran.display()
        );
        fs::write(&mock_unrar, script).unwrap();
        fs::set_permissions(&mock_unrar, fs::Permissions::from_mode(0o755)).unwrap();

        let src = dir.path().join("opaque.rar");
        fs::write(&src, b"dummy").unwrap();
        let dest = dir.path().join("out");
        fs::create_dir_all(&dest).unwrap();

        let err = run_unrar_cli(&mock_unrar, &src, &dest, "", &None, test_budget())
            .expect_err("unrar lb fallback with non-empty archive must fail closed");
        assert!(
            matches!(err, ArchiveError::Failed(_)),
            "expected clear Failed error on unrar lb fallback, got: {err:?}"
        );
        assert!(
            !x_ran.exists(),
            "unrar x must NEVER run when technical vt listing lacked entry sizes"
        );
    }

    #[test]
    fn nested_archive_unwrapping_enforces_root_budget_across_layers() {
        let dir = tempdir().unwrap();

        // Build inner.zip (~10 KiB compressed -> 10 MiB uncompressed) AND store a 10 MiB uncompressed
        // inner.zip (Wait: to make inner.zip itself 10 MiB on disk while outer.zip is ~30 KiB,
        // store inner.zip with `CompressionMethod::Stored` inside inner? No: store `zeros.bin`
        // deflated to ~10 KiB + 9 MiB of zeros inside inner? Even simpler:
        // inner.zip = deflated 18 MiB zeros? Wait: inner alone would hit 16 MiB.
        // To specifically test that layer 0 + layer 1 cumulative bytes are enforced against
        // outer.zip's disk size:
        // - Layer 1 (`inner.zip`, stored with Store/zeros padding so inner.zip is 10 MiB on disk
        //   containing a 10 MiB file -> inner alone is 1x ratio and < 16 MiB floor!).
        // - Layer 0 (`outer.zip`, Deflated level 9): compresses 10 MiB `inner.zip` down to ~20 KiB!
        //   Layer 0 extracts 10 MiB (< 16 MiB floor, passes!).
        //   Layer 1 extracts 10 MiB (individually < 16 MiB floor and 1x of inner.zip's 10 MiB,
        //   so a reset per-layer budget would ALLOW it!).
        //   With cumulative root budget: 10 MiB + 10 MiB = 20 MiB >= 16 MiB AND > 20 KiB * 200 (4 MiB)
        //   -> MUST FAIL with ArchiveError::ArchiveBomb!
        let inner_zip_bytes = {
            let mut cur = io::Cursor::new(Vec::new());
            {
                let mut zw = zip::ZipWriter::new(&mut cur);
                let opts_store = SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Stored);
                zw.start_file("payload.bin", opts_store).unwrap();
                let chunk = vec![0u8; 64 * 1024];
                for _ in 0..160 {
                    // 10 MiB stored zeros (so inner.zip itself is ~10 MiB -> 1x ratio!)
                    zw.write_all(&chunk).unwrap();
                }
                zw.finish().unwrap();
            }
            cur.into_inner()
        };
        assert!(
            inner_zip_bytes.len() >= 10 * 1024 * 1024 && inner_zip_bytes.len() < 11 * 1024 * 1024
        );

        let outer_zip = dir.path().join("nested_bomb.zip");
        {
            let f = File::create(&outer_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts_best = SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated)
                .compression_level(Some(9));
            zw.start_file("inner.zip", opts_best).unwrap();
            zw.write_all(&inner_zip_bytes).unwrap();
            zw.finish().unwrap();
        }
        let outer_disk_size = fs::metadata(&outer_zip).unwrap().len();
        assert!(
            outer_disk_size * MAX_ARCHIVE_EXPANSION_RATIO < 16 * 1024 * 1024,
            "outer.zip should compress to a few KiB (got {outer_disk_size} bytes)"
        );

        let err = extract_archive(
            &outer_zip,
            &ExtractOptions {
                disable_external_tools: true,
                ..Default::default()
            },
        )
        .expect_err("nested archive exceeding cumulative root 200x budget MUST fail");
        assert!(
            matches!(err, ArchiveError::ArchiveBomb(_)),
            "expected ArchiveError::ArchiveBomb on nested layer, got: {err:?}"
        );
    }

    #[test]
    fn tar_bounded_decompressor_rejects_pre_entry_longname_and_zero_padding_bombs() {
        use flate2::write::GzEncoder;
        use flate2::Compression;

        let dir = tempdir().unwrap();

        // Build a `.tar.gz` containing a 20 MiB GNU LongName (`L`) metadata entry followed by a
        // tiny 4-byte regular file. Without `BoundedDecompressReader`, `tar::Archive::entries()`
        // allocates and decompresses all 20 MiB of LongName bytes BEFORE yielding the first entry!
        let longname_bomb = dir.path().join("longname_bomb.tar.gz");
        {
            let f = File::create(&longname_bomb).unwrap();
            let mut gz = GzEncoder::new(f, Compression::best());
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::GNULongName);
            let bomb_len = 20 * 1024 * 1024u64;
            hdr.set_size(bomb_len);
            hdr.set_mode(0o644);
            hdr.set_path("././@LongLink").unwrap();
            hdr.set_cksum();
            gz.write_all(hdr.as_bytes()).unwrap();
            let block = vec![b'a'; 64 * 1024];
            for _ in 0..320 {
                gz.write_all(&block).unwrap();
            }
            // Append EOF zero blocks
            gz.write_all(&[0u8; 1024]).unwrap();
            gz.finish().unwrap();
        }
        let dest = dir.path().join("out_longname");
        fs::create_dir_all(&dest).unwrap();
        let err = safe_extract_tar(&longname_bomb, &dest, &None, None)
            .expect_err("pre-entry TAR GNU LongName bomb MUST abort via BoundedDecompressReader");
        assert!(
            matches!(err, ArchiveError::ArchiveBomb(_)),
            "expected ArchiveError::ArchiveBomb on pre-entry TAR bomb, got: {err:?}"
        );
    }

    #[test]
    fn sevenz_bomb_and_early_stop_return_typed_errors() {
        let dir = tempdir().unwrap();
        let bomb_7z = dir.path().join("bomb.7z");
        {
            let mut sw = sevenz_rust2::ArchiveWriter::create(&bomb_7z).unwrap();
            // 20 MiB of zeros compresses to a few KiB in LZMA2 (>200x expansion)
            sw.push_archive_entry(
                ArchiveEntry::new_file("zeros.bin"),
                Some(std::io::repeat(0u8).take(20 * 1024 * 1024)),
            )
            .unwrap();
            sw.finish().unwrap();
        }
        let err = extract_archive(
            &bomb_7z,
            &ExtractOptions {
                disable_external_tools: false,
                ..Default::default()
            },
        )
        .expect_err("7z bomb must fail closed without falling back to external 7z CLI");
        assert!(
            matches!(err, ArchiveError::ArchiveBomb(_)),
            "expected ArchiveError::ArchiveBomb for 7z bomb, got: {err:?}"
        );
    }

    #[test]
    fn xz_4gib_dictionary_bomb_rejected_without_allocation_in_tar_and_zip() {
        let dir = tempdir().unwrap();

        // 24-byte valid XZ Stream Header + Block Header declaring LZMA2 props=40 (0x28),
        // which specifies a 4 GiB - 1 byte (0xFFFF_FFFF) dictionary!
        const XZ_4GIB_DICT_HDR: &[u8] = &[
            0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00, 0x00, 0x01, 0x69, 0x22, 0xDE, 0x36, 0x02, 0x00,
            0x21, 0x01, 0x28, 0x00, 0x00, 0x00, 0xE6, 0xA0, 0x11, 0xB3,
        ];

        // 1. `.tar.xz`: MUST fail closed with ArchiveBomb (never allocate 4 GiB, never fall back!)
        let bomb_tar_xz = dir.path().join("dict_bomb.tar.xz");
        fs::write(&bomb_tar_xz, XZ_4GIB_DICT_HDR).unwrap();
        let dest_tar = dir.path().join("out_tar_xz");
        fs::create_dir_all(&dest_tar).unwrap();
        let err_tar = safe_extract_tar(&bomb_tar_xz, &dest_tar, &None, None)
            .expect_err("4 GiB LZMA2 dictionary in .tar.xz MUST fail closed");
        assert!(
            matches!(err_tar, ArchiveError::ArchiveBomb(_)),
            "expected ArchiveError::ArchiveBomb for 4 GiB .tar.xz dict, got: {err_tar:?}"
        );
        let err_tar_top = extract_archive(
            &bomb_tar_xz,
            &ExtractOptions {
                disable_external_tools: false,
                ..Default::default()
            },
        )
        .expect_err("extract_archive must not fall back to external CLIs on XZ dict bomb");
        assert!(
            matches!(err_tar_top, ArchiveError::ArchiveBomb(_)),
            "expected ArchiveError::ArchiveBomb from extract_archive for .tar.xz, got: {err_tar_top:?}"
        );

        // Helper to build a single-file ZIP with raw payload patched to CompressionMethod::Xz (95)
        let make_xz_zip = |name: &str, raw_xz: &[u8], uncomp_len: u32, crc32: u32, encrypted: bool| -> Vec<u8> {
            let mut cur = io::Cursor::new(Vec::<u8>::new());
            {
                let mut zw = zip::ZipWriter::new(&mut cur);
                let fopts = SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Stored);
                zw.start_file(name, fopts).unwrap();
                zw.write_all(raw_xz).unwrap();
                zw.finish().unwrap();
            }
            let mut bytes = cur.into_inner();
            assert_eq!(&bytes[0..4], b"PK\x03\x04");
            let cd_pos = find_subslice(&bytes, b"PK\x01\x02").expect("CD header");
            // Patch compression method (LFH +8..10, CD +10..12) to 95 (Xz)
            bytes[8..10].copy_from_slice(&95u16.to_le_bytes());
            bytes[cd_pos + 10..cd_pos + 12].copy_from_slice(&95u16.to_le_bytes());
            // Patch CRC32 (LFH +14..18, CD +16..20) and uncompressed size (LFH +22..26, CD +24..28)
            bytes[14..18].copy_from_slice(&crc32.to_le_bytes());
            bytes[cd_pos + 16..cd_pos + 20].copy_from_slice(&crc32.to_le_bytes());
            bytes[22..26].copy_from_slice(&uncomp_len.to_le_bytes());
            bytes[cd_pos + 24..cd_pos + 28].copy_from_slice(&uncomp_len.to_le_bytes());
            if encrypted {
                // Set general-purpose bit 0 (encrypted) in LFH +6..8 and CD +8..10
                bytes[6] |= 0x01;
                bytes[cd_pos + 8] |= 0x01;
            }
            bytes
        };

        // 2. `.zip` (`CompressionMethod::Xz`): 4 GiB dict MUST fail closed with ArchiveBomb!
        let bomb_zip = dir.path().join("dict_bomb_xz.zip");
        fs::write(&bomb_zip, make_xz_zip("payload.bin", XZ_4GIB_DICT_HDR, 16, 0, false)).unwrap();
        let dest_zip = dir.path().join("out_zip_xz");
        fs::create_dir_all(&dest_zip).unwrap();
        let err_zip = safe_extract_zip(&bomb_zip, &dest_zip, "", &None, None)
            .expect_err("4 GiB LZMA2 dictionary in XZ-compressed ZIP MUST fail closed");
        assert!(
            matches!(err_zip, ArchiveError::ArchiveBomb(_)),
            "expected ArchiveError::ArchiveBomb for 4 GiB XZ ZIP dict, got: {err_zip:?}"
        );

        // 3. Valid normal XZ-compressed ZIP entry extracts cleanly and verifies IEEE CRC32!
        const VALID_XZ_HELLO: &[u8] = &[
            253, 55, 122, 88, 90, 0, 0, 4, 230, 214, 180, 70, 2, 0, 33, 1, 22, 0, 0, 0, 116, 47,
            229, 163, 1, 0, 11, 104, 101, 108, 108, 111, 32, 120, 122, 32, 122, 105, 112, 0, 97,
            74, 57, 208, 187, 124, 97, 164, 0, 1, 36, 12, 166, 24, 216, 216, 31, 182, 243, 125, 1,
            0, 0, 0, 0, 4, 89, 90,
        ];
        let valid_zip = dir.path().join("valid_xz.zip");
        fs::write(
            &valid_zip,
            make_xz_zip("hello.txt", VALID_XZ_HELLO, 12, 0x8a8f_6f8e, false),
        )
        .unwrap();
        let dest_ok = dir.path().join("out_zip_xz_ok");
        fs::create_dir_all(&dest_ok).unwrap();
        safe_extract_zip(&valid_zip, &dest_ok, "", &None, None)
            .expect("valid XZ-compressed ZIP entry must extract cleanly");
        assert_eq!(fs::read(dest_ok.join("hello.txt")).unwrap(), b"hello xz zip");

        // 4. Corrupted CRC32 on XZ ZIP entry MUST fail
        let bad_crc_zip = dir.path().join("bad_crc_xz.zip");
        fs::write(
            &bad_crc_zip,
            make_xz_zip("hello.txt", VALID_XZ_HELLO, 12, 0xdead_beef, false),
        )
        .unwrap();
        let dest_bad_crc = dir.path().join("out_zip_xz_bad_crc");
        fs::create_dir_all(&dest_bad_crc).unwrap();
        let err_crc = safe_extract_zip(&bad_crc_zip, &dest_bad_crc, "", &None, None)
            .expect_err("corrupted CRC32 on XZ ZIP entry must fail");
        assert!(
            matches!(err_crc, ArchiveError::Failed(ref m) if m.contains("CRC32")),
            "expected CRC32 failure, got: {err_crc:?}"
        );

        // 5. Encrypted XZ-compressed ZIP entry MUST fail closed
        let enc_xz_zip = dir.path().join("enc_xz.zip");
        fs::write(
            &enc_xz_zip,
            make_xz_zip("secret.txt", VALID_XZ_HELLO, 12, 0x8a8f_6f8e, true),
        )
        .unwrap();
        let dest_enc = dir.path().join("out_zip_xz_enc");
        fs::create_dir_all(&dest_enc).unwrap();
        let err_enc = safe_extract_zip(&enc_xz_zip, &dest_enc, "pw", &None, None)
            .expect_err("encrypted XZ ZIP entry must fail closed");
        assert!(
            matches!(err_enc, ArchiveError::ArchiveBomb(ref m) if m.contains("Encrypted XZ")),
            "expected ArchiveBomb for encrypted XZ, got: {err_enc:?}"
        );
        let err_enc_full = extract_archive(
            &enc_xz_zip,
            &ExtractOptions {
                passwords: vec!["pw".into()],
                disable_external_tools: false,
                ..Default::default()
            },
        )
        .expect_err("extract_archive MUST NOT fall back to CLIs on encrypted XZ ZIP");
        assert!(
            matches!(err_enc_full, ArchiveError::ArchiveBomb(ref m) if m.contains("Encrypted XZ")),
            "expected ArchiveBomb from extract_archive on encrypted XZ ZIP, got: {err_enc_full:?}"
        );
    }

    #[test]
    fn validate_7z_slt_supports_single_stream_without_path_and_rejects_blank_file_size() {
        let dir = tempdir().unwrap();

        // 1. Valid `Type = xz` single-stream listing without `Path = ` MUST pass within budget
        let xz_slt = "\
7-Zip 26.06 (x64)\n\
--\n\
Path = /tmp/release.tar.xz\n\
Type = xz\n\
Physical Size = 12345678\n\
Method = LZMA2:24 CRC64\n\
\n\
----------\n\
Size = 56535040\n\
Packed Size = 12345678\n\
Method = LZMA2:24 CRC64\n";
        let budget_ok = ArchiveBudget::for_archive(12_345_678);
        let parsed = validate_7z_slt_listing(xz_slt, dir.path(), budget_ok)
            .expect("valid single-stream Type = xz listing without Path must pass");
        assert_eq!(parsed, 56_535_040);

        // Same listing against a tiny 1 KiB archive budget MUST still trip ArchiveBomb
        assert!(matches!(
            validate_7z_slt_listing(xz_slt, dir.path(), test_budget()),
            Err(ArchiveError::ArchiveBomb(_))
        ));

        // 2. Blank `Size = ` on non-directory `Type = zstd` (and `Type = bzip2`) MUST fail closed
        let zstd_blank_size = "\
--\n\
Path = /tmp/release.tar.zst\n\
Type = zstd\n\
\n\
----------\n\
Size = \n\
Packed Size = 4096\n";
        assert!(matches!(
            validate_7z_slt_listing(zstd_blank_size, dir.path(), budget_ok),
            Err(ArchiveError::Failed(_))
        ));

        // 3. Valid directory entries (`Folder = +` or `Attributes = D...`) with blank/omitted Size MUST pass
        let dir_entries = "\
--\n\
Path = /tmp/sample.7z\n\
Type = 7z\n\
\n\
----------\n\
Path = sub_a\n\
Folder = +\n\
Size = \n\
Attributes = D drwxr-xr-x\n\
\n\
Path = sub_b\n\
Attributes = D_drwxr-xr-x\n\
\n\
Path = sub_a/file.txt\n\
Size = 42\n\
Attributes = A -rw-r--r--\n";
        let total = validate_7z_slt_listing(dir_entries, dir.path(), test_budget())
            .expect("directory entries without Size must remain allowed");
        assert_eq!(total, 42);
    }

    #[test]
    fn validate_unrar_vt_rejects_unknown_question_mark_and_missing_file_size() {
        let dir = tempdir().unwrap();

        // 1. RAR5 `Size: ?` (`FHFL_UNPUNKNOWN`) on `Type: File` MUST fail closed with ArchiveBomb
        let rar_unknown_size = "\
Archive: unknown.rar\n\
Details: RAR 5\n\
\n\
        Name: payload.bin\n\
        Type: File\n\
        Size: ?\n\
 Packed size: 512\n\
  Attributes: -rw-r--r--\n";
        assert!(matches!(
            validate_unrar_vt_listing(rar_unknown_size, dir.path(), test_budget()),
            Err(ArchiveError::ArchiveBomb(_))
        ));

        // 2. Omitted `Size:` on non-continuation `Type: File` MUST fail closed with ArchiveBomb
        let rar_missing_size = "\
Archive: missing.rar\n\
Details: RAR 5\n\
\n\
        Name: payload.bin\n\
        Type: File\n\
 Packed size: 512\n";
        assert!(matches!(
            validate_unrar_vt_listing(rar_missing_size, dir.path(), test_budget()),
            Err(ArchiveError::ArchiveBomb(_))
        ));

        // 3. `Type: Directory` without `Size:` remains allowed
        let rar_dir_only = "\
Archive: dirs.rar\n\
Details: RAR 5\n\
\n\
        Name: docs\n\
        Type: Directory\n\
  Attributes: drwxr-xr-x\n";
        assert_eq!(
            validate_unrar_vt_listing(rar_dir_only, dir.path(), test_budget()).unwrap(),
            Some(0)
        );
    }

    #[test]
    fn archive_member_path_handles_extended_win32_reserved_devices() {
        let dir = tempdir().unwrap();
        for name in ["COM0.txt", "LPT\u{00B9}.dat", "sub/COM0.txt", "sub/LPT\u{00B9}.dat"] {
            // CLI validator rejects unconditionally across all platforms
            assert!(
                matches!(
                    validate_cli_archive_member_path(name, dir.path()),
                    Err(ArchiveError::UnsafePath(_))
                ),
                "validate_cli_archive_member_path must reject extended Win32 device: {name}"
            );
            // Windows native sanitizer prefixes `_` on the reserved component
            let sanitized = sanitize_archive_member_path(name, dir.path(), true).unwrap();
            let leaf = sanitized.file_name().unwrap().to_string_lossy();
            assert!(
                leaf.starts_with('_'),
                "expected leading '_' for Windows-sanitized {name}, got {sanitized:?}"
            );
        }
    }

    #[test]
    fn zip_lzma_huge_dictionary_bomb_rejected_and_legit_lzma_extracts() {
        let dir = tempdir().unwrap();

        // Helper to build a single-file ZIP whose stored payload is patched to
        // `CompressionMethod::Lzma` (method 14).
        let make_lzma_zip =
            |name: &str, raw_lzma: &[u8], uncomp_len: u32, crc32: u32| -> Vec<u8> {
                let mut cur = io::Cursor::new(Vec::<u8>::new());
                {
                    let mut zw = zip::ZipWriter::new(&mut cur);
                    let fopts = SimpleFileOptions::default()
                        .compression_method(zip::CompressionMethod::Stored);
                    zw.start_file(name, fopts).unwrap();
                    zw.write_all(raw_lzma).unwrap();
                    zw.finish().unwrap();
                }
                let mut bytes = cur.into_inner();
                assert_eq!(&bytes[0..4], b"PK\x03\x04");
                let cd_pos = find_subslice(&bytes, b"PK\x01\x02").expect("CD header");
                // Patch compression method (LFH +8..10, CD +10..12) to 14 (Lzma)
                bytes[8..10].copy_from_slice(&14u16.to_le_bytes());
                bytes[cd_pos + 10..cd_pos + 12].copy_from_slice(&14u16.to_le_bytes());
                // Patch CRC32 (LFH +14..18, CD +16..20) and uncompressed size (LFH +22..26, CD +24..28)
                bytes[14..18].copy_from_slice(&crc32.to_le_bytes());
                bytes[cd_pos + 16..cd_pos + 20].copy_from_slice(&crc32.to_le_bytes());
                bytes[22..26].copy_from_slice(&uncomp_len.to_le_bytes());
                bytes[cd_pos + 24..cd_pos + 28].copy_from_slice(&uncomp_len.to_le_bytes());
                bytes
            };

        // Helper to build an AES-256 encrypted single-file ZIP whose `0x9901` AES extra field
        // actual compression method is patched from Stored (0) to Lzma (14).
        let make_aes_lzma_zip =
            |name: &str, raw_lzma: &[u8], uncomp_len: u32, crc32: u32, password: &str| -> Vec<u8> {
                let mut cur = io::Cursor::new(Vec::<u8>::new());
                {
                    let mut zw = zip::ZipWriter::new(&mut cur);
                    let fopts = SimpleFileOptions::default()
                        .compression_method(zip::CompressionMethod::Stored)
                        .with_aes_encryption(zip::AesMode::Aes256, password);
                    zw.start_file(name, fopts).unwrap();
                    zw.write_all(raw_lzma).unwrap();
                    zw.finish().unwrap();
                }
                let mut bytes = cur.into_inner();
                assert_eq!(&bytes[0..4], b"PK\x03\x04");
                let cd_pos = find_subslice(&bytes, b"PK\x01\x02").expect("CD header");
                // Patch uncompressed size (LFH +22..26, CD +24..28)
                bytes[22..26].copy_from_slice(&uncomp_len.to_le_bytes());
                bytes[cd_pos + 24..cd_pos + 28].copy_from_slice(&uncomp_len.to_le_bytes());
                // Patch actual_compression_method in both LFH and CD AES extra fields (0x9901, len=7),
                // handling both AE-1 (ver=1, CRC checked) and AE-2 (ver=2, CRC=0).
                let hdr_needle = [0x01u8, 0x99, 0x07, 0x00];
                let mut patched = 0usize;
                let mut is_ae1 = false;
                let mut search_from = 0usize;
                while let Some(rel) = find_subslice(&bytes[search_from..], &hdr_needle) {
                    let pos = search_from + rel;
                    if pos + 11 <= bytes.len()
                        && &bytes[pos + 6..pos + 9] == b"AE\x03"
                        && bytes[pos + 9..pos + 11] == [0x00, 0x00]
                    {
                        if bytes[pos + 4..pos + 6] == [0x01, 0x00] {
                            is_ae1 = true;
                        }
                        bytes[pos + 9..pos + 11].copy_from_slice(&14u16.to_le_bytes());
                        patched += 1;
                    }
                    search_from = pos + hdr_needle.len();
                }
                assert_eq!(patched, 2, "expected both LFH and CD AES extra fields");
                if is_ae1 {
                    bytes[14..18].copy_from_slice(&crc32.to_le_bytes());
                    bytes[cd_pos + 16..cd_pos + 20].copy_from_slice(&crc32.to_le_bytes());
                }
                bytes
            };

        // 1. Unencrypted ZIP LZMA bomb declaring a 512 MiB dictionary (> 256 MiB limit)
        let mut bomb_512m = Vec::with_capacity(14);
        bomb_512m.extend_from_slice(&[9, 20]); // LZMA SDK version
        bomb_512m.extend_from_slice(&5u16.to_le_bytes()); // props size = 5
        bomb_512m.push(0x5d); // valid props (lc=3, lp=0, pb=2)
        bomb_512m.extend_from_slice(&(512u32 * 1024 * 1024).to_le_bytes()); // 512 MiB dict
        bomb_512m.extend_from_slice(&[0u8; 5]); // range coder init bytes
        let bomb_512m_zip = make_lzma_zip("bomb.bin", &bomb_512m, 16, 0);

        let dest_512m = dir.path().join("out_lzma_512m");
        fs::create_dir_all(&dest_512m).unwrap();
        let err_reader = safe_extract_zip_reader(
            io::Cursor::new(bomb_512m_zip.clone()),
            &dest_512m,
            "",
            &None,
            None,
        )
        .expect_err("512 MiB LZMA dictionary in ZIP MUST fail closed");
        assert!(
            matches!(err_reader, ArchiveError::ArchiveBomb(_)),
            "expected ArchiveError::ArchiveBomb for 512 MiB LZMA dict, got: {err_reader:?}"
        );

        // Top-level extract_archive MUST return ArchiveBomb without attempting CLI fallback
        let bomb_512m_path = dir.path().join("lzma_512m_bomb.zip");
        fs::write(&bomb_512m_path, &bomb_512m_zip).unwrap();
        let err_top = extract_archive(
            &bomb_512m_path,
            &ExtractOptions {
                passwords: vec!["unused".into()],
                disable_external_tools: false,
                ..Default::default()
            },
        )
        .expect_err("extract_archive MUST NOT fall back to external CLIs on LZMA dict bomb");
        assert!(
            matches!(err_top, ArchiveError::ArchiveBomb(_)),
            "expected ArchiveError::ArchiveBomb from extract_archive, got: {err_top:?}"
        );

        // 2. Unencrypted ZIP LZMA bomb declaring dict_size = u32::MAX (> DICT_SIZE_MAX)
        let mut bomb_4g = vec![9, 20, 5, 0, 0x5d];
        bomb_4g.extend_from_slice(&u32::MAX.to_le_bytes());
        bomb_4g.extend_from_slice(&[0u8; 5]);
        let bomb_4g_zip = make_lzma_zip("bomb4g.bin", &bomb_4g, 16, 0);
        let dest_4g = dir.path().join("out_lzma_4g");
        fs::create_dir_all(&dest_4g).unwrap();
        let err_4g = safe_extract_zip_reader(
            io::Cursor::new(bomb_4g_zip),
            &dest_4g,
            "",
            &None,
            None,
        )
        .expect_err("4 GiB - 1 LZMA dictionary in ZIP MUST fail closed");
        assert!(
            matches!(err_4g, ArchiveError::ArchiveBomb(_)),
            "expected ArchiveError::ArchiveBomb for u32::MAX LZMA dict, got: {err_4g:?}"
        );

        // 3. Malformed (non-bomb) ZIP LZMA headers return ArchiveError::Failed
        let mut bad_props_size = vec![9, 20, 4, 0, 0x5d];
        bad_props_size.extend_from_slice(&4096u32.to_le_bytes());
        let dest_bad = dir.path().join("out_lzma_bad");
        fs::create_dir_all(&dest_bad).unwrap();
        let err_ps = safe_extract_zip_reader(
            io::Cursor::new(make_lzma_zip("bad_ps.bin", &bad_props_size, 16, 0)),
            &dest_bad,
            "",
            &None,
            None,
        )
        .expect_err("invalid LZMA properties size must fail");
        assert!(
            matches!(err_ps, ArchiveError::Failed(_)),
            "expected Failed for malformed LZMA props size, got: {err_ps:?}"
        );

        let mut bad_props_byte = vec![9, 20, 5, 0, 225];
        bad_props_byte.extend_from_slice(&4096u32.to_le_bytes());
        let err_pb = safe_extract_zip_reader(
            io::Cursor::new(make_lzma_zip("bad_pb.bin", &bad_props_byte, 16, 0)),
            &dest_bad,
            "",
            &None,
            None,
        )
        .expect_err("invalid LZMA props byte (> 224) must fail");
        assert!(
            matches!(err_pb, ArchiveError::Failed(_)),
            "expected Failed for invalid LZMA props byte, got: {err_pb:?}"
        );

        // 4. Legitimate small ZIP LZMA entry (8 MiB dict, props=0x5d -> "Hello, world!")
        const VALID_ZIP_LZMA_HELLO: &[u8] = &[
            // ZIP LZMA header: version (9.20), props_size (5), props (93=0x5d), dict_size (8 MiB)
            9, 20, 5, 0, 93, 0, 0, 128, 0,
            // Raw LZMA compressed stream for b"Hello, world!" (with EOS marker)
            0, 36, 25, 73, 152, 111, 22, 2, 140, 232, 230, 91, 177, 71, 198, 206, 183, 99, 255,
            255, 60, 172, 0, 0,
        ];
        let mut crc = flate2::Crc::new();
        crc.update(b"Hello, world!");
        let hello_crc = crc.sum();
        let valid_lzma_zip = make_lzma_zip("hello.txt", VALID_ZIP_LZMA_HELLO, 13, hello_crc);

        let dest_ok = dir.path().join("out_lzma_ok");
        fs::create_dir_all(&dest_ok).unwrap();
        safe_extract_zip_reader(io::Cursor::new(valid_lzma_zip.clone()), &dest_ok, "", &None, None)
            .expect("legitimate ZIP LZMA entry must extract cleanly");
        assert_eq!(fs::read(dest_ok.join("hello.txt")).unwrap(), b"Hello, world!");

        let valid_lzma_path = dir.path().join("valid_lzma.zip");
        fs::write(&valid_lzma_path, &valid_lzma_zip).unwrap();
        let extracted_dir = extract_archive(
            &valid_lzma_path,
            &ExtractOptions {
                disable_external_tools: true,
                ..Default::default()
            },
        )
        .expect("extract_archive must extract legitimate ZIP LZMA archive cleanly")
        .expect("extract_archive must return destination directory");
        assert_eq!(
            fs::read(extracted_dir.join("hello.txt")).unwrap(),
            b"Hello, world!"
        );

        // 5. AES-256 encrypted legitimate small ZIP LZMA entry still works with right password
        let enc_ok_zip =
            make_aes_lzma_zip("secret.txt", VALID_ZIP_LZMA_HELLO, 13, hello_crc, "pw123");
        let dest_enc_ok = dir.path().join("out_lzma_enc_ok");
        fs::create_dir_all(&dest_enc_ok).unwrap();
        assert!(matches!(
            safe_extract_zip_reader(
                io::Cursor::new(enc_ok_zip.clone()),
                &dest_enc_ok,
                "wrong",
                &None,
                None,
            ),
            Err(ArchiveError::WrongPassword(_))
        ));
        safe_extract_zip_reader(
            io::Cursor::new(enc_ok_zip),
            &dest_enc_ok,
            "pw123",
            &None,
            None,
        )
        .expect("encrypted legitimate small ZIP LZMA entry must extract cleanly");
        assert_eq!(
            fs::read(dest_enc_ok.join("secret.txt")).unwrap(),
            b"Hello, world!"
        );

        // 6. AES-256 encrypted ZIP LZMA entry whose decrypted header has dict_size = u32::MAX
        //    MUST map `zf.read(...)`'s "dict size too large" error to ArchiveBomb (never CLI fallback)
        let enc_bomb_zip = make_aes_lzma_zip("enc_bomb.bin", &bomb_4g, 16, 0, "pw123");
        let dest_enc_bomb = dir.path().join("out_lzma_enc_bomb");
        fs::create_dir_all(&dest_enc_bomb).unwrap();
        let err_enc_bomb = safe_extract_zip_reader(
            io::Cursor::new(enc_bomb_zip),
            &dest_enc_bomb,
            "pw123",
            &None,
            None,
        )
        .expect_err("encrypted ZIP LZMA entry with dict_size > DICT_SIZE_MAX must return ArchiveBomb");
        assert!(
            matches!(err_enc_bomb, ArchiveError::ArchiveBomb(_)),
            "expected ArchiveError::ArchiveBomb on encrypted LZMA dict bomb, got: {err_enc_bomb:?}"
        );

        // 7. Encrypted LZMA declared-size memory bound and OOM error classifier boundaries
        assert!(zip_encrypted_lzma_within_mem_limit(0));
        assert!(zip_encrypted_lzma_within_mem_limit(16));
        assert!(zip_encrypted_lzma_within_mem_limit(64 * 1024 * 1024));
        assert!(!zip_encrypted_lzma_within_mem_limit(256 * 1024 * 1024));
        assert!(!zip_encrypted_lzma_within_mem_limit(300 * 1024 * 1024));
        assert!(!zip_encrypted_lzma_within_mem_limit(u64::MAX));

        assert!(is_decompressor_oom_or_mem_limit_io(&io::Error::new(
            io::ErrorKind::OutOfMemory,
            "alloc failed"
        )));
        assert!(is_decompressor_oom_or_mem_limit_io(&io::Error::new(
            io::ErrorKind::InvalidInput,
            "i/o error: dict size too large"
        )));
        assert!(is_decompressor_oom_or_mem_limit_io(&io::Error::other(
            "Frame requires too much memory for decoding"
        )));
        assert!(!is_decompressor_oom_or_mem_limit_io(&io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid checksum"
        )));
    }

    #[test]
    fn tar_zst_excessive_window_log_fails_closed_as_archive_bomb() {
        let dir = tempdir().unwrap();
        let zst_path = dir.path().join("bomb.tar.zst");
        // Minimal RFC 8878 Zstd frame header with Window_Descriptor = 0xA8 (Exponent=21 =>
        // windowLog=31 => 2 GiB, exceeding ZSTD_WINDOWLOG_LIMIT_DEFAULT=27) + empty last block.
        let frame_window_log_31: &[u8] = &[0x28, 0xB5, 0x2F, 0xFD, 0x00, 0xA8, 0x01, 0x00, 0x00];
        fs::write(&zst_path, frame_window_log_31).unwrap();
        let err = extract_archive(
            &zst_path,
            &ExtractOptions {
                disable_external_tools: false,
                ..Default::default()
            },
        )
        .expect_err("excessive windowLog .tar.zst MUST fail closed without CLI fallback");
        assert!(
            matches!(err, ArchiveError::ArchiveBomb(_)),
            "expected ArchiveError::ArchiveBomb for .tar.zst windowLog=31, got: {err:?}"
        );
    }
}
