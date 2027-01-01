// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Pure-Rust Bencode codec (depth cap 64, verbatim `info_span` preservation),
//! BitTorrent v1 / v2 (BEP 52 `file tree`) / hybrid `.torrent` & `magnet:` parser,
//! BEP 47 pad file skipping, private torrent/passkey detection, tracker injection,
//! private `0o600` local `.torrent` store, and bounded `itorrents.org` cache resolution.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use aether_core::fs_io::{enforce_private_permissions, safe_replace, win_long_fs_path};
use aether_core::models::{GrabbedItem, infer_category};
use aether_core::platform::app_data_dir;
use aether_core::security::{
    is_internal_host, is_internal_ip, is_internal_url, is_valid_remote_api_host,
    is_valid_remote_http_url, sanitize_filename,
};
use aether_net::DEFAULT_USER_AGENT;
use aether_net::client::{HttpClientConfig, build_http_client, send_with_redirects_guarded};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64_STD;
use futures::stream::{FuturesUnordered, StreamExt};
use http::Method;
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::Sha256;
use tokio::net::UdpSocket;
use url::Url;

use crate::{ResolverContext, ResolverError};

/// Maximum bencode recursion depth before rejecting input.
pub const MAX_BENCODE_DEPTH: usize = 64;
/// Maximum allowed `.torrent` metadata byte size (32 MiB).
pub const MAX_MAGNET_TORRENT_BYTES: usize = 32 * 1024 * 1024;
const MAX_TORRENT_B64_CHARS: usize = MAX_MAGNET_TORRENT_BYTES.div_ceil(3) * 4 + 64;

/// 15 curated high-uptime public trackers for public `.torrent` & `magnet:` enrichment.
pub const DEFAULT_PUBLIC_TRACKERS: &[&str] = &[
    "udp://tracker.opentrackr.org:1337/announce",
    "http://tracker.opentrackr.org:1337/announce",
    "udp://open.stealth.si:80/announce",
    "udp://exodus.desync.com:6969/announce",
    "udp://open.demonii.com:1337/announce",
    "udp://tracker.torrent.eu.org:451/announce",
    "udp://tracker.dler.org:6969/announce",
    "udp://tracker.qu.ax:6969/announce",
    "udp://explodie.org:6969/announce",
    "udp://p4p.arenabg.com:1337/announce",
    "http://nyaa.tracker.wf:7777/announce",
    "https://tracker.gbitt.info:443/announce",
    "udp://tracker.openbittorrent.com:6969/announce",
    "udp://open.tracker.cl:1337/announce",
    "udp://tracker.tiny-vps.com:6969/announce",
];

const PRIVATE_TRACKER_PARAM_KEYS: &[&str] = &[
    "passkey",
    "authkey",
    "token",
    "key",
    "secret",
    "pid",
    "uid",
    "pk",
    "torrent_pass",
    "uk",
    "auth",
    "rsskey",
    "apikey",
];

/// Pure-Rust Bencode AST supporting verbatim raw slices for zero-mutation infohash preservation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BencodeValue {
    Int(i64),
    Bytes(Vec<u8>),
    List(Vec<BencodeValue>),
    Dict(BTreeMap<Vec<u8>, BencodeValue>),
    /// Verbatim pre-encoded bencode bytes (used to preserve the exact original `info` dict bytes).
    Raw(Vec<u8>),
}

impl BencodeValue {
    pub fn as_dict(&self) -> Option<&BTreeMap<Vec<u8>, BencodeValue>> {
        match self {
            Self::Dict(d) => Some(d),
            _ => None,
        }
    }

    pub fn as_dict_mut(&mut self) -> Option<&mut BTreeMap<Vec<u8>, BencodeValue>> {
        match self {
            Self::Dict(d) => Some(d),
            _ => None,
        }
    }

    pub fn as_list(&self) -> Option<&[BencodeValue]> {
        match self {
            Self::List(l) => Some(l),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn get(&self, key: &[u8]) -> Option<&BencodeValue> {
        self.as_dict()?.get(key)
    }
}

fn bdecode_next(
    buf: &[u8],
    idx: usize,
    info_span: &mut Option<(usize, usize)>,
    capture_info: bool,
    depth: usize,
) -> Result<(BencodeValue, usize), ResolverError> {
    if depth > MAX_BENCODE_DEPTH {
        return Err(ResolverError::Other(
            "Bencode nesting depth limit exceeded".into(),
        ));
    }
    if idx >= buf.len() {
        return Err(ResolverError::Other(
            "Unexpected end of bencoded data".into(),
        ));
    }
    match buf[idx] {
        b'i' => {
            let rel_end = buf[idx + 1..]
                .iter()
                .position(|&b| b == b'e')
                .ok_or_else(|| ResolverError::Other("Unterminated bencode integer".into()))?;
            let end = idx + 1 + rel_end;
            let num_str = std::str::from_utf8(&buf[idx + 1..end])
                .map_err(|_| ResolverError::Other("Invalid UTF-8 in bencode integer".into()))?;
            // BEP 3 canonical integer validation: reject empty, leading '+', '-0', and leading zeros like '03' or '-03'.
            let num_bytes = num_str.as_bytes();
            let canonical_int = !num_bytes.is_empty()
                && num_bytes != b"-0"
                && !num_bytes.starts_with(b"+")
                && !(num_bytes.len() > 1 && num_bytes[0] == b'0')
                && !(num_bytes.len() > 2 && num_bytes[0] == b'-' && num_bytes[1] == b'0')
                && num_bytes.iter().enumerate().all(|(i, &b)| {
                    b.is_ascii_digit() || (i == 0 && b == b'-' && num_bytes.len() > 1)
                });
            if !canonical_int {
                return Err(ResolverError::Other(format!(
                    "Non-canonical bencode integer: {num_str}"
                )));
            }
            let val = num_str
                .parse::<i64>()
                .map_err(|e| ResolverError::Other(format!("Invalid bencode integer: {e}")))?;
            Ok((BencodeValue::Int(val), end + 1))
        }
        b'l' => {
            let mut cur = idx + 1;
            let mut out = Vec::new();
            while cur < buf.len() && buf[cur] != b'e' {
                let (v, next) = bdecode_next(buf, cur, info_span, false, depth + 1)?;
                out.push(v);
                cur = next;
            }
            if cur >= buf.len() {
                return Err(ResolverError::Other("Unterminated bencode list".into()));
            }
            Ok((BencodeValue::List(out), cur + 1))
        }
        b'd' => {
            let mut cur = idx + 1;
            let mut map = BTreeMap::new();
            while cur < buf.len() && buf[cur] != b'e' {
                let (k_val, after_k) = bdecode_next(buf, cur, info_span, false, depth + 1)?;
                let BencodeValue::Bytes(k_bytes) = k_val else {
                    return Err(ResolverError::Other(
                        "Bencode dictionary keys must be byte strings".into(),
                    ));
                };
                if map.contains_key(&k_bytes) {
                    return Err(ResolverError::Other(
                        "Duplicate bencode dictionary key".into(),
                    ));
                }
                let v_start = after_k;
                let (v_val, after_v) = bdecode_next(buf, after_k, info_span, false, depth + 1)?;
                if capture_info && k_bytes.as_slice() == b"info" && info_span.is_none() {
                    *info_span = Some((v_start, after_v));
                }
                map.insert(k_bytes, v_val);
                cur = after_v;
            }
            if cur >= buf.len() {
                return Err(ResolverError::Other("Unterminated bencode dict".into()));
            }
            Ok((BencodeValue::Dict(map), cur + 1))
        }
        b'0'..=b'9' => {
            let rel_colon = buf[idx..]
                .iter()
                .position(|&b| b == b':')
                .ok_or_else(|| ResolverError::Other("Missing colon in bencode string".into()))?;
            let colon = idx + rel_colon;
            let len_str = std::str::from_utf8(&buf[idx..colon])
                .map_err(|_| ResolverError::Other("Invalid bencode string length".into()))?;
            let len_bytes = len_str.as_bytes();
            let canonical_len = !len_bytes.is_empty()
                && !(len_bytes.len() > 1 && len_bytes[0] == b'0')
                && len_bytes.iter().all(u8::is_ascii_digit);
            if !canonical_len {
                return Err(ResolverError::Other(format!(
                    "Non-canonical bencode string length: {len_str}"
                )));
            }
            let length = len_str
                .parse::<usize>()
                .map_err(|e| ResolverError::Other(format!("Invalid bencode string length: {e}")))?;
            let start = colon + 1;
            let end = start
                .checked_add(length)
                .ok_or_else(|| ResolverError::Other("Bencode string length overflow".into()))?;
            if end > buf.len() {
                return Err(ResolverError::Other("Truncated bencode byte string".into()));
            }
            Ok((BencodeValue::Bytes(buf[start..end].to_vec()), end))
        }
        other => Err(ResolverError::Other(format!(
            "Invalid bencode token at {idx}: 0x{other:02x}"
        ))),
    }
}

/// Decode a bencoded byte slice into a `BencodeValue` (enforcing `MAX_BENCODE_DEPTH = 64`
/// and rejecting trailing garbage/polyglot bytes).
pub fn bdecode(buf: &[u8]) -> Result<BencodeValue, ResolverError> {
    let mut span = None;
    let (val, next_idx) = bdecode_next(buf, 0, &mut span, false, 0)?;
    if next_idx != buf.len() {
        return Err(ResolverError::Other(
            "Invalid bencode: unexpected trailing bytes after root value".into(),
        ));
    }
    Ok(val)
}

/// Decode a bencoded byte slice while capturing the exact byte span of the root `"info"` dict
/// and rejecting trailing garbage/polyglot bytes.
pub fn bdecode_with_info_span(
    buf: &[u8],
) -> Result<(BencodeValue, Option<(usize, usize)>), ResolverError> {
    let mut span = None;
    let (val, next_idx) = bdecode_next(buf, 0, &mut span, true, 0)?;
    if next_idx != buf.len() {
        return Err(ResolverError::Other(
            "Invalid bencode: unexpected trailing bytes after root value".into(),
        ));
    }
    Ok((val, span))
}

fn bencode_into(val: &BencodeValue, out: &mut Vec<u8>) {
    match val {
        BencodeValue::Raw(raw) => out.extend_from_slice(raw),
        BencodeValue::Int(n) => {
            out.push(b'i');
            out.extend_from_slice(n.to_string().as_bytes());
            out.push(b'e');
        }
        BencodeValue::Bytes(b) => {
            out.extend_from_slice(b.len().to_string().as_bytes());
            out.push(b':');
            out.extend_from_slice(b);
        }
        BencodeValue::List(items) => {
            out.push(b'l');
            for item in items {
                bencode_into(item, out);
            }
            out.push(b'e');
        }
        BencodeValue::Dict(map) => {
            // BTreeMap<Vec<u8>, _> iterates keys in strict lexicographical raw-byte order!
            out.push(b'd');
            for (k, v) in map {
                out.extend_from_slice(k.len().to_string().as_bytes());
                out.push(b':');
                out.extend_from_slice(k);
                bencode_into(v, out);
            }
            out.push(b'e');
        }
    }
}

/// Encode a `BencodeValue` back to canonical bencode bytes.
pub fn bencode(val: &BencodeValue) -> Vec<u8> {
    let mut out = Vec::new();
    bencode_into(val, &mut out);
    out
}

// ── Metadata Parsing (v1 / v2 / hybrid .torrent & magnet:) ─────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TorrentFileEntry {
    pub path: String,
    pub size: u64,
    /// 0-based index in the raw `.torrent` file list (preserving gaps left by skipped BEP 47
    /// padding entries so BitTorrent backends select the exact intended file).
    #[serde(default)]
    pub raw_index: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TorrentMetadataInfo {
    pub name: String,
    pub info_hash: String,
    pub info_hash_v2: String,
    pub total_size: u64,
    pub files: Vec<TorrentFileEntry>,
    /// Total raw file count in the `.torrent` metadata (including skipped BEP 47 padding entries).
    #[serde(default)]
    pub raw_file_count: usize,
    pub is_private: bool,
    pub trackers: Vec<String>,
}

/// Translate 0-based logical indices into `TorrentMetadataInfo::files` into sorted, deduplicated
/// 0-based raw `.torrent` file indices (`TorrentFileEntry::raw_index`).
pub fn translate_logical_file_indices(
    meta: &TorrentMetadataInfo,
    logical_indices: &[usize],
) -> Result<Vec<usize>, String> {
    if logical_indices.is_empty() {
        return Err("Selective file list cannot be empty".into());
    }
    let mut raw_indices = Vec::with_capacity(logical_indices.len());
    for &idx in logical_indices {
        let entry = meta.files.get(idx).ok_or_else(|| {
            format!(
                "Selected file index {idx} is out of range (torrent has {} selectable files)",
                meta.files.len()
            )
        })?;
        raw_indices.push(entry.raw_index);
    }
    raw_indices.sort_unstable();
    raw_indices.dedup();
    Ok(raw_indices)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MagnetInfo {
    pub name: String,
    pub info_hash: String,
    pub info_hash_v2: String,
    pub size: u64,
    pub trackers: Vec<String>,
}

fn validate_torrent_name(raw_bytes: &[u8]) -> Result<(), ResolverError> {
    let name = String::from_utf8_lossy(raw_bytes);
    let has_drive_prefix =
        raw_bytes.len() >= 2 && raw_bytes[0].is_ascii_alphabetic() && raw_bytes[1] == b':';
    // Reject NTFS Alternate Data Stream suffixes (`file:$DATA`, `file:Zone.Identifier`,
    // `file:stream`, leading `:`, trailing `:`) while still permitting benign display titles
    // with a colon separator like `"Movie: Part 1"`.
    let has_ntfs_ads = raw_bytes.iter().enumerate().any(|(i, &b)| {
        b == b':' && (i == 0 || i + 1 >= raw_bytes.len() || raw_bytes[i + 1] != b' ')
    });
    if raw_bytes.is_empty()
        || name == "."
        || name == ".."
        || raw_bytes.contains(&b'/')
        || raw_bytes.contains(&b'\\')
        || raw_bytes.contains(&b'\0')
        || raw_bytes.iter().any(|&b| b < 0x20 || b == 0x7f)
        || name.chars().any(char::is_control)
        || has_drive_prefix
        || has_ntfs_ads
    {
        return Err(ResolverError::Other(
            "Invalid .torrent file (unsafe torrent name)".into(),
        ));
    }
    Ok(())
}

fn validate_torrent_path_segment(seg: &str) -> Result<(), ResolverError> {
    if seg.is_empty()
        || seg == "."
        || seg == ".."
        || seg.contains('/')
        || seg.contains('\\')
        || seg.contains('\0')
        || seg.contains(':')
        || seg.chars().any(char::is_control)
    {
        return Err(ResolverError::Other(
            "Invalid .torrent file (unsafe path segment in file list)".into(),
        ));
    }
    Ok(())
}

fn validate_torrent_path_list(val: &BencodeValue) -> Result<Vec<String>, ResolverError> {
    let Some(raw_parts) = val.as_list() else {
        return Err(ResolverError::Other(
            "Invalid .torrent file (file path is not a list)".into(),
        ));
    };
    let mut parts = Vec::with_capacity(raw_parts.len());
    for elem in raw_parts {
        let Some(b) = elem.as_bytes() else {
            return Err(ResolverError::Other(
                "Invalid .torrent file (non-string path segment)".into(),
            ));
        };
        if b.iter().any(|&byte| byte < 0x20 || byte == 0x7f) {
            return Err(ResolverError::Other(
                "Invalid .torrent file (unsafe path segment in file list)".into(),
            ));
        }
        let seg = String::from_utf8_lossy(b).into_owned();
        validate_torrent_path_segment(&seg)?;
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(ResolverError::Other(
            "Invalid .torrent file (empty file path list)".into(),
        ));
    }
    Ok(parts)
}

fn validate_bep47_symlink_fields(
    dict: &BTreeMap<Vec<u8>, BencodeValue>,
) -> Result<(), ResolverError> {
    if let Some(sym_val) = dict.get(b"symlink path".as_slice()) {
        validate_torrent_path_list(sym_val)?;
    }
    if let Some(sym_utf8) = dict.get(b"symlink path.utf-8".as_slice()) {
        validate_torrent_path_list(sym_utf8)?;
    }
    if let Some(attr_val) = dict.get(b"attr".as_slice())
        && attr_val.as_bytes().is_some_and(|attr| attr.contains(&b'l'))
        && !dict.contains_key(b"symlink path".as_slice())
    {
        return Err(ResolverError::Other(
            "Invalid .torrent file (BEP 47 symlink entry missing symlink path)".into(),
        ));
    }
    Ok(())
}

fn walk_v2_file_tree(
    tree: &BTreeMap<Vec<u8>, BencodeValue>,
    prefix: &[String],
    out: &mut Vec<TorrentFileEntry>,
    raw_idx: &mut usize,
) -> Result<u64, ResolverError> {
    let mut total: u64 = 0;
    for (k, v) in tree {
        if k.is_empty() {
            let Some(sub) = v.as_dict() else {
                return Err(ResolverError::Other(
                    "Invalid .torrent file (non-dict file tree entry)".into(),
                ));
            };
            validate_bep47_symlink_fields(sub)?;
            let joined = prefix.join("/");
            if joined.is_empty() {
                return Err(ResolverError::Other(
                    "Invalid .torrent file (empty v2 file path)".into(),
                ));
            }
            let is_symlink = sub.contains_key(b"symlink path".as_slice())
                || sub
                    .get(b"attr".as_slice())
                    .and_then(BencodeValue::as_bytes)
                    .is_some_and(|attr| attr.contains(&b'l'));
            if is_symlink {
                if let Some(len_val) = sub.get(b"length".as_slice()) {
                    let Some(len) = len_val.as_int() else {
                        return Err(ResolverError::Other(
                            "Invalid .torrent file (non-integer v2 file length)".into(),
                        ));
                    };
                    if len < 0 {
                        return Err(ResolverError::Other(
                            "Invalid .torrent file (negative file length)".into(),
                        ));
                    }
                }
                // Match v1 raw_idx parity & libtorrent 2.x file_storage indexing where symlink entries
                // occupy a file index slot in the torrent's file table.
                *raw_idx += 1;
            } else {
                match sub.get(b"length".as_slice()) {
                    Some(len_val) => {
                        let Some(len) = len_val.as_int() else {
                            return Err(ResolverError::Other(
                                "Invalid .torrent file (non-integer v2 file length)".into(),
                            ));
                        };
                        if len < 0 {
                            return Err(ResolverError::Other(
                                "Invalid .torrent file (negative file length)".into(),
                            ));
                        }
                        let sz = len as u64;
                        let cur_raw = *raw_idx;
                        *raw_idx += 1;
                        out.push(TorrentFileEntry {
                            path: joined,
                            size: sz,
                            raw_index: cur_raw,
                        });
                        total = total.saturating_add(sz);
                    }
                    None => {
                        return Err(ResolverError::Other(
                            "Invalid .torrent file (v2 file entry missing length)".into(),
                        ));
                    }
                }
            }
        } else {
            if k.iter().any(|&byte| byte < 0x20 || byte == 0x7f) {
                return Err(ResolverError::Other(
                    "Invalid .torrent file (unsafe path segment in file list)".into(),
                ));
            }
            let seg = String::from_utf8_lossy(k).into_owned();
            validate_torrent_path_segment(&seg)?;
            let Some(sub) = v.as_dict() else {
                return Err(ResolverError::Other(
                    "Invalid .torrent file (non-dict file tree entry)".into(),
                ));
            };
            let mut next_prefix = prefix.to_vec();
            next_prefix.push(seg);
            total = total.saturating_add(walk_v2_file_tree(sub, &next_prefix, out, raw_idx)?);
        }
    }
    Ok(total)
}

fn is_valid_remote_http_url_strict(raw: &str) -> bool {
    !raw.is_empty()
        && raw.trim() == raw
        && !contains_disallowed_magnet_control(raw)
        && is_valid_remote_http_url(raw)
}

/// Validate a remote BitTorrent tracker URL (`http`, `https`, `udp`, `ws`, `wss` with non-internal host).
pub fn is_valid_remote_tracker_url(raw: &str) -> bool {
    if raw.is_empty()
        || contains_disallowed_magnet_control(raw)
        || raw.chars().any(char::is_whitespace)
    {
        return false;
    }
    let Ok(parsed) = Url::parse(raw) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https" | "udp" | "ws" | "wss") {
        return false;
    }
    if parsed.port() == Some(0) {
        return false;
    }
    match parsed.host() {
        Some(url::Host::Ipv6(v6)) => !is_internal_ip(IpAddr::V6(v6)),
        Some(url::Host::Ipv4(v4)) => !is_internal_ip(IpAddr::V4(v4)),
        Some(url::Host::Domain(host)) => {
            !host.is_empty()
                && !host.contains('%')
                && is_valid_remote_api_host(host)
                && !is_internal_host(host)
        }
        None => false,
    }
}

/// Validate a magnet `x.pe` peer address (`host:port` or `[ipv6]:port`, port `1..=65535`, non-internal host).
pub fn is_valid_remote_peer_addr(raw: &str) -> bool {
    if raw.is_empty()
        || contains_disallowed_magnet_control(raw)
        || raw.chars().any(char::is_whitespace)
    {
        return false;
    }
    let (host, port_str, is_v6) = if let Some(rest) = raw.strip_prefix('[') {
        let Some((h, p)) = rest.split_once("]:") else {
            return false;
        };
        (h, p, true)
    } else {
        let Some((h, p)) = raw.rsplit_once(':') else {
            return false;
        };
        if h.contains(':') || h.contains('[') || h.contains(']') {
            return false;
        }
        (h, p, false)
    };
    if host.is_empty() || port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(port) = port_str.parse::<u16>() else {
        return false;
    };
    if port == 0 {
        return false;
    }
    if is_v6 {
        host.parse::<std::net::Ipv6Addr>()
            .is_ok_and(|v6| !is_internal_ip(IpAddr::V6(v6)))
    } else {
        !host.contains('%') && is_valid_remote_api_host(host) && !is_internal_host(host)
    }
}

fn is_valid_remote_dht_node_host(raw: &str) -> bool {
    if raw.is_empty()
        || contains_disallowed_magnet_control(raw)
        || raw.chars().any(char::is_whitespace)
    {
        return false;
    }
    let stripped = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    if let Ok(v6) = stripped.parse::<std::net::Ipv6Addr>() {
        return !is_internal_ip(IpAddr::V6(v6));
    }
    if raw.contains(':') || raw.contains('[') || raw.contains(']') || raw.contains('%') {
        return false;
    }
    is_valid_remote_api_host(raw) && !is_internal_host(raw)
}

fn validate_torrent_root_endpoints(
    root: &BTreeMap<Vec<u8>, BencodeValue>,
) -> Result<(), ResolverError> {
    if let Some(ann_val) = root.get(b"announce".as_slice()) {
        let Some(b) = ann_val.as_bytes() else {
            return Err(ResolverError::Other(
                "Invalid .torrent file (announce is not a byte string)".into(),
            ));
        };
        if !b.is_empty() {
            let s = std::str::from_utf8(b).map_err(|_| {
                ResolverError::Other("Invalid .torrent file (non-UTF-8 announce URL)".into())
            })?;
            if !is_valid_remote_tracker_url(s) {
                return Err(ResolverError::Other(
                    "Invalid .torrent file (unsafe or disallowed announce tracker URL)".into(),
                ));
            }
        }
    }

    if let Some(ann_list_val) = root.get(b"announce-list".as_slice()) {
        let Some(tiers) = ann_list_val.as_list() else {
            return Err(ResolverError::Other(
                "Invalid .torrent file (announce-list is not a list)".into(),
            ));
        };
        for tier in tiers {
            let Some(items) = tier.as_list() else {
                return Err(ResolverError::Other(
                    "Invalid .torrent file (announce-list tier is not a list)".into(),
                ));
            };
            for item in items {
                let Some(b) = item.as_bytes() else {
                    return Err(ResolverError::Other(
                        "Invalid .torrent file (announce-list entry is not a byte string)".into(),
                    ));
                };
                if !b.is_empty() {
                    let s = std::str::from_utf8(b).map_err(|_| {
                        ResolverError::Other(
                            "Invalid .torrent file (non-UTF-8 announce-list URL)".into(),
                        )
                    })?;
                    if !is_valid_remote_tracker_url(s) {
                        return Err(ResolverError::Other(
                            "Invalid .torrent file (unsafe or disallowed announce-list tracker URL)"
                                .into(),
                        ));
                    }
                }
            }
        }
    }

    if let Some(url_list_val) = root.get(b"url-list".as_slice()) {
        match url_list_val {
            BencodeValue::Bytes(b) => {
                if !b.is_empty() {
                    let s = std::str::from_utf8(b).map_err(|_| {
                        ResolverError::Other(
                            "Invalid .torrent file (non-UTF-8 url-list URL)".into(),
                        )
                    })?;
                    if !is_valid_remote_http_url_strict(s) {
                        return Err(ResolverError::Other(
                            "Invalid .torrent file (unsafe or disallowed url-list webseed URL)"
                                .into(),
                        ));
                    }
                }
            }
            BencodeValue::List(items) => {
                for item in items {
                    let Some(b) = item.as_bytes() else {
                        return Err(ResolverError::Other(
                            "Invalid .torrent file (url-list entry is not a byte string)".into(),
                        ));
                    };
                    if !b.is_empty() {
                        let s = std::str::from_utf8(b).map_err(|_| {
                            ResolverError::Other(
                                "Invalid .torrent file (non-UTF-8 url-list URL)".into(),
                            )
                        })?;
                        if !is_valid_remote_http_url_strict(s) {
                            return Err(ResolverError::Other(
                                "Invalid .torrent file (unsafe or disallowed url-list webseed URL)"
                                    .into(),
                            ));
                        }
                    }
                }
            }
            _ => {
                return Err(ResolverError::Other(
                    "Invalid .torrent file (url-list must be a byte string or list)".into(),
                ));
            }
        }
    }

    if let Some(httpseeds_val) = root.get(b"httpseeds".as_slice()) {
        let Some(items) = httpseeds_val.as_list() else {
            return Err(ResolverError::Other(
                "Invalid .torrent file (httpseeds is not a list)".into(),
            ));
        };
        for item in items {
            let Some(b) = item.as_bytes() else {
                return Err(ResolverError::Other(
                    "Invalid .torrent file (httpseeds entry is not a byte string)".into(),
                ));
            };
            if !b.is_empty() {
                let s = std::str::from_utf8(b).map_err(|_| {
                    ResolverError::Other("Invalid .torrent file (non-UTF-8 httpseeds URL)".into())
                })?;
                if !is_valid_remote_http_url_strict(s) {
                    return Err(ResolverError::Other(
                        "Invalid .torrent file (unsafe or disallowed httpseeds URL)".into(),
                    ));
                }
            }
        }
    }

    if let Some(nodes_val) = root.get(b"nodes".as_slice()) {
        let Some(entries) = nodes_val.as_list() else {
            return Err(ResolverError::Other(
                "Invalid .torrent file (nodes is not a list)".into(),
            ));
        };
        for entry in entries {
            let Some(pair) = entry.as_list() else {
                return Err(ResolverError::Other(
                    "Invalid .torrent file (nodes entry is not a list)".into(),
                ));
            };
            if pair.len() != 2 {
                return Err(ResolverError::Other(
                    "Invalid .torrent file (nodes entry must be [host, port])".into(),
                ));
            }
            let Some(host_bytes) = pair[0].as_bytes() else {
                return Err(ResolverError::Other(
                    "Invalid .torrent file (nodes host is not a byte string)".into(),
                ));
            };
            let Some(port) = pair[1].as_int() else {
                return Err(ResolverError::Other(
                    "Invalid .torrent file (nodes port is not an integer)".into(),
                ));
            };
            if !(1..=65535).contains(&port) {
                return Err(ResolverError::Other(
                    "Invalid .torrent file (nodes port out of range)".into(),
                ));
            }
            let host = std::str::from_utf8(host_bytes).map_err(|_| {
                ResolverError::Other("Invalid .torrent file (non-UTF-8 nodes host)".into())
            })?;
            if !is_valid_remote_dht_node_host(host) {
                return Err(ResolverError::Other(
                    "Invalid .torrent file (unsafe or internal DHT node host)".into(),
                ));
            }
        }
    }

    Ok(())
}

fn extract_root_trackers(root: &BTreeMap<Vec<u8>, BencodeValue>) -> Vec<String> {
    let mut trackers = Vec::new();
    if let Some(ann) = root
        .get(b"announce".as_slice())
        .and_then(BencodeValue::as_bytes)
    {
        let s = String::from_utf8_lossy(ann).trim().to_string();
        if !s.is_empty() {
            trackers.push(s);
        }
    }
    if let Some(tiers) = root
        .get(b"announce-list".as_slice())
        .and_then(BencodeValue::as_list)
    {
        for tier in tiers {
            if let Some(items) = tier.as_list() {
                for item in items {
                    if let Some(b) = item.as_bytes() {
                        let s = String::from_utf8_lossy(b).trim().to_string();
                        if !s.is_empty() {
                            trackers.push(s);
                        }
                    }
                }
            }
        }
    }
    trackers
}

fn info_has_private_flag(info: &BTreeMap<Vec<u8>, BencodeValue>) -> bool {
    match info.get(b"private".as_slice()) {
        Some(BencodeValue::Int(n)) => *n != 0,
        Some(BencodeValue::Bytes(b)) => std::str::from_utf8(b)
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .is_some_and(|n| n != 0),
        _ => false,
    }
}

/// Parse a v1, v2 (BEP 52), or hybrid `.torrent` payload into structured metadata.
pub fn parse_torrent_bytes(raw: &[u8]) -> Result<TorrentMetadataInfo, ResolverError> {
    if raw.len() > MAX_MAGNET_TORRENT_BYTES {
        return Err(ResolverError::Other(
            "Torrent file exceeds the 32 MiB safety limit".into(),
        ));
    }
    let (root_val, info_span) = bdecode_with_info_span(raw)?;
    let Some(root) = root_val.as_dict() else {
        return Err(ResolverError::Other(
            "Invalid .torrent file (root is not a dictionary)".into(),
        ));
    };
    let Some(info_val) = root.get(b"info".as_slice()) else {
        return Err(ResolverError::Other(
            "Invalid .torrent file (missing info dictionary)".into(),
        ));
    };
    let Some(info) = info_val.as_dict() else {
        return Err(ResolverError::Other(
            "Invalid .torrent file (info is not a dictionary)".into(),
        ));
    };

    let info_bytes: Vec<u8> = if let Some((s, e)) = info_span {
        raw[s..e].to_vec()
    } else {
        bencode(info_val)
    };

    let has_v2 = info
        .get(b"meta version".as_slice())
        .and_then(BencodeValue::as_int)
        == Some(2)
        && info
            .get(b"file tree".as_slice())
            .and_then(BencodeValue::as_dict)
            .is_some();
    let is_pure_v2 = has_v2 && !info.contains_key(b"pieces".as_slice());

    // Validate structural BEP 3 / BEP 52 `info` dictionary invariants:
    // 1. Reject empty `info` dict (must declare `files`, `file tree`, or `length`).
    if !info.contains_key(b"files".as_slice())
        && !info.contains_key(b"file tree".as_slice())
        && !info.contains_key(b"length".as_slice())
    {
        return Err(ResolverError::Other(
            "Invalid .torrent file (info dictionary missing files/file tree/length)".into(),
        ));
    }
    // 2. Validate `piece length` (required positive integer; power-of-two for BEP 52 v2/hybrid).
    let Some(piece_len) = info
        .get(b"piece length".as_slice())
        .and_then(BencodeValue::as_int)
    else {
        return Err(ResolverError::Other(
            "Invalid .torrent file (missing or non-integer piece length)".into(),
        ));
    };
    if piece_len <= 0 {
        return Err(ResolverError::Other(
            "Invalid .torrent file (piece length must be positive)".into(),
        ));
    }
    if has_v2 {
        let pl = piece_len as u64;
        if pl < 16384 || !pl.is_power_of_two() {
            return Err(ResolverError::Other(
                "Invalid v2 .torrent file (piece length must be a power of two >= 16384)".into(),
            ));
        }
    }
    // 3. Validate v1 `pieces` (required non-empty byte string with length multiple of 20).
    if !is_pure_v2 {
        let Some(pieces) = info
            .get(b"pieces".as_slice())
            .and_then(BencodeValue::as_bytes)
        else {
            return Err(ResolverError::Other(
                "Invalid .torrent file (missing or non-string pieces)".into(),
            ));
        };
        if pieces.is_empty() || pieces.len() % 20 != 0 {
            return Err(ResolverError::Other(
                "Invalid .torrent file (pieces length must be a non-zero multiple of 20)".into(),
            ));
        }
    }

    let info_hash_v2 = if has_v2 {
        hex::encode(Sha256::digest(&info_bytes))
    } else {
        String::new()
    };
    let info_hash = if is_pure_v2 {
        info_hash_v2.clone()
    } else {
        hex::encode(Sha1::digest(&info_bytes))
    };

    // Validate ALL present name fields (`name` and `name.utf-8`) before picking a preferred
    // display name, because different BitTorrent clients read different keys.
    for name_key in [b"name".as_slice(), b"name.utf-8".as_slice()] {
        if let Some(val) = info.get(name_key) {
            let Some(bytes) = val.as_bytes() else {
                return Err(ResolverError::Other(
                    "Invalid .torrent file (non-string torrent name)".into(),
                ));
            };
            validate_torrent_name(bytes)?;
        }
    }
    validate_bep47_symlink_fields(info)?;

    let raw_name = info
        .get(b"name.utf-8".as_slice())
        .or_else(|| info.get(b"name".as_slice()))
        .and_then(BencodeValue::as_bytes)
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_else(|| "torrent".into());
    let name = sanitize_filename(&raw_name);

    // Validate v1 `info["length"]` whenever present (including single-file hybrid torrents
    // that also declare a v2 `file tree`) so negative or non-integer lengths cannot smuggle through.
    if let Some(len_val) = info.get(b"length".as_slice()) {
        let Some(raw_sz) = len_val.as_int() else {
            return Err(ResolverError::Other(
                "Invalid .torrent file (missing or non-integer length)".into(),
            ));
        };
        if raw_sz < 0 {
            return Err(ResolverError::Other(
                "Invalid .torrent file (negative file length)".into(),
            ));
        }
    }

    let mut files_out = Vec::new();
    let (total_size, raw_file_count): (u64, usize) =
        if let Some(files_val) = info.get(b"files".as_slice()) {
            let Some(file_list) = files_val.as_list() else {
                return Err(ResolverError::Other(
                    "Invalid .torrent file (files is not a list)".into(),
                ));
            };
            let mut tot = 0u64;
            for (raw_idx, f) in file_list.iter().enumerate() {
                let Some(fd) = f.as_dict() else {
                    return Err(ResolverError::Other(
                        "Invalid .torrent file (file entry is not a dictionary)".into(),
                    ));
                };
                // Validate BOTH `path.utf-8` and `path` (whenever present) BEFORE skipping BEP 47
                // padding files so clients that read `path` or ignore BEP 47 (`attr="p"`) can never
                // receive traversal paths smuggled inside pad entries or alternate keys.
                let utf8_parts = match fd.get(b"path.utf-8".as_slice()) {
                    Some(v) => Some(validate_torrent_path_list(v)?),
                    None => None,
                };
                let raw_path_parts = match fd.get(b"path".as_slice()) {
                    Some(v) => Some(validate_torrent_path_list(v)?),
                    None => None,
                };
                validate_bep47_symlink_fields(fd)?;
                let Some(parts) = utf8_parts.or(raw_path_parts) else {
                    return Err(ResolverError::Other(
                        "Invalid .torrent file (missing file path list)".into(),
                    ));
                };
                let is_symlink = fd.contains_key(b"symlink path".as_slice())
                    || fd
                        .get(b"attr".as_slice())
                        .and_then(BencodeValue::as_bytes)
                        .is_some_and(|attr| attr.contains(&b'l'));
                // Validate `length` BEFORE skipping BEP 47 pad/symlink entries so malformed/negative
                // lengths cannot smuggle through; BEP 47 symlinks legitimately omit `length`.
                let raw_sz = match fd.get(b"length".as_slice()) {
                    Some(v) => {
                        let Some(n) = v.as_int() else {
                            return Err(ResolverError::Other(
                                "Invalid .torrent file (missing or non-integer file length)".into(),
                            ));
                        };
                        if n < 0 {
                            return Err(ResolverError::Other(
                                "Invalid .torrent file (negative file length)".into(),
                            ));
                        }
                        n
                    }
                    None if is_symlink => 0,
                    None => {
                        return Err(ResolverError::Other(
                            "Invalid .torrent file (missing or non-integer file length)".into(),
                        ));
                    }
                };
                let is_pad_attr = fd
                    .get(b"attr".as_slice())
                    .and_then(BencodeValue::as_bytes)
                    .is_some_and(|attr| attr.contains(&b'p'));
                if is_pad_attr || is_symlink || parts.first().map(String::as_str) == Some(".pad") {
                    continue;
                }
                let sz = raw_sz as u64;
                let path = parts.join("/");
                if path.is_empty() {
                    return Err(ResolverError::Other(
                        "Invalid .torrent file (empty joined file path)".into(),
                    ));
                }
                files_out.push(TorrentFileEntry {
                    path,
                    size: sz,
                    raw_index: raw_idx,
                });
                tot = tot.saturating_add(sz);
            }
            // In hybrid torrents, also validate the v2 `file tree` so unsafe segments cannot smuggle through
            if let Some(ftree_val) = info.get(b"file tree".as_slice()) {
                let Some(ftree) = ftree_val.as_dict() else {
                    return Err(ResolverError::Other(
                        "Invalid .torrent file (file tree is not a dictionary)".into(),
                    ));
                };
                let mut v2_check = Vec::new();
                let mut v2_raw_idx = 0usize;
                walk_v2_file_tree(ftree, &[], &mut v2_check, &mut v2_raw_idx)?;
            }
            (tot, file_list.len())
        } else if let Some(ftree_val) = info.get(b"file tree".as_slice()) {
            let Some(ftree) = ftree_val.as_dict() else {
                return Err(ResolverError::Other(
                    "Invalid .torrent file (file tree is not a dictionary)".into(),
                ));
            };
            let mut v2_raw_idx = 0usize;
            let tot = walk_v2_file_tree(ftree, &[], &mut files_out, &mut v2_raw_idx)?;
            (tot, v2_raw_idx)
        } else {
            let Some(raw_sz) = info
                .get(b"length".as_slice())
                .and_then(BencodeValue::as_int)
            else {
                return Err(ResolverError::Other(
                    "Invalid .torrent file (missing or non-integer length)".into(),
                ));
            };
            if raw_sz < 0 {
                return Err(ResolverError::Other(
                    "Invalid .torrent file (negative file length)".into(),
                ));
            }
            let sz = raw_sz as u64;
            files_out.push(TorrentFileEntry {
                path: name.clone(),
                size: sz,
                raw_index: 0,
            });
            (sz, 1)
        };

    validate_torrent_root_endpoints(root)?;

    let trackers = extract_root_trackers(root);
    let is_private = info_has_private_flag(info);

    Ok(TorrentMetadataInfo {
        name,
        info_hash,
        info_hash_v2,
        total_size,
        files: files_out,
        raw_file_count,
        is_private,
        trackers,
    })
}

/// Decode RFC 4648 Base32 (32 chars -> 20 bytes) for legacy BitTorrent v1 magnet hashes.
fn decode_base32_20(s: &str) -> Option<[u8; 20]> {
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 20];
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;
    let mut idx = 0usize;
    for ch in s.bytes() {
        let val = match ch.to_ascii_uppercase() {
            b'A'..=b'Z' => (ch.to_ascii_uppercase() - b'A') as u32,
            b'2'..=b'7' => (ch - b'2' + 26) as u32,
            _ => return None,
        };
        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            if idx >= 20 {
                return None;
            }
            out[idx] = ((buffer >> bits_left) & 0xFF) as u8;
            idx += 1;
        }
    }
    if idx == 20 { Some(out) } else { None }
}

/// Normalize a 40-char hex v1, 64-char hex v2, or 32-char Base32 v1 infohash to uppercase hex.
pub fn normalize_infohash_hex(info_hash: &str) -> Option<String> {
    let clean = info_hash.trim();
    if (clean.len() == 40 || clean.len() == 64) && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(clean.to_ascii_uppercase());
    }
    if clean.len() == 32
        && let Some(bytes) = decode_base32_20(clean)
    {
        return Some(hex::encode_upper(bytes));
    }
    None
}

/// Canonical lowercase collision-tracking key for an infohash (truncated to 40 hex chars per
/// BEP 52 so 64-char BitTorrent v2 hashes and their 40-char truncated peer/daemon forms always
/// map symmetrically to the same key in both directions).
pub(crate) fn canonical_infohash_key(raw: &str) -> String {
    raw.trim().to_ascii_lowercase().chars().take(40).collect()
}

fn strip_ascii_prefix_ignore_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.as_bytes().get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix.as_bytes()) {
        s.get(prefix.len()..)
    } else {
        None
    }
}

fn contains_disallowed_magnet_control(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
}

/// Extract display name, infohash (v1 `btih` or v2 `btmh`), optional byte size (`xl`), and trackers from a `magnet:?` URI.
///
/// Rejects non-`magnet:` schemes, authority/path smuggling (`magnet://...`), and control characters.
pub fn parse_magnet_url(raw_url: &str) -> MagnetInfo {
    let mut dn = String::new();
    let mut info_hash = String::new();
    let mut info_hash_v2 = String::new();
    let mut size: u64 = 0;
    let mut trackers = Vec::new();
    let mut seen_tr = HashSet::new();

    let trimmed = raw_url.trim_matches(' ');
    if !contains_disallowed_magnet_control(raw_url)
        && let Ok(parsed) = Url::parse(trimmed)
        && parsed.scheme().eq_ignore_ascii_case("magnet")
        && parsed.host().is_none()
        && parsed.path().is_empty()
    {
        for (k, v) in parsed.query_pairs() {
            let k_low = k.to_ascii_lowercase();
            if k_low == "dn" {
                if dn.is_empty() && !v.trim().is_empty() {
                    dn = sanitize_filename(v.trim());
                }
            } else if k_low == "xt" || k_low.starts_with("xt.") {
                if let Some(rest) = strip_ascii_prefix_ignore_case(&v, "urn:btih:") {
                    if info_hash.is_empty()
                        && !contains_disallowed_magnet_control(rest)
                        && !rest.chars().any(char::is_whitespace)
                        && normalize_infohash_hex(rest).is_some()
                    {
                        info_hash = rest.to_string();
                    }
                } else if let Some(rest) = strip_ascii_prefix_ignore_case(&v, "urn:btmh:1220")
                    && info_hash_v2.is_empty()
                    && rest.len() == 64
                    && rest.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    info_hash_v2 = rest.to_string();
                }
            } else if k_low == "xl" {
                if size == 0
                    && let Ok(n) = v.trim().parse::<u64>()
                {
                    size = n;
                }
            } else if (k_low == "tr" || k_low.starts_with("tr."))
                && !contains_disallowed_magnet_control(&v)
            {
                let tr = v.trim().to_string();
                if !tr.is_empty() && seen_tr.insert(tr.clone()) {
                    trackers.push(tr);
                }
            }
        }
    }

    if info_hash.is_empty() && !info_hash_v2.is_empty() {
        info_hash = info_hash_v2.clone();
    }

    let name = if !dn.is_empty() {
        dn
    } else if !info_hash.is_empty() {
        let short: String = info_hash.chars().take(10).collect();
        format!("torrent-{short}")
    } else {
        "Magnet Download".into()
    };

    MagnetInfo {
        name,
        info_hash,
        info_hash_v2,
        size,
        trackers,
    }
}

/// Strictly validate a `magnet:?` URI before passing it to any BitTorrent backend.
///
/// Rejects raw or percent-encoded control characters (preventing newline injection into RPC
/// endpoints such as qBittorrent's `\n`-delimited `urls` field), non-`magnet:` schemes,
/// unexpected host/path components, and missing or malformed `btih`/`btmh` infohashes.
pub fn validate_magnet_uri(raw_url: &str) -> Result<MagnetInfo, ResolverError> {
    if contains_disallowed_magnet_control(raw_url) {
        return Err(ResolverError::Other(
            "Invalid magnet URI: contains disallowed control characters".into(),
        ));
    }
    let trimmed = raw_url.trim_matches(' ');
    let parsed = Url::parse(trimmed)
        .map_err(|_| ResolverError::Other("Invalid magnet URI: malformed URL".into()))?;
    if !parsed.scheme().eq_ignore_ascii_case("magnet") {
        return Err(ResolverError::Other(
            "Invalid magnet URI: scheme must be magnet:".into(),
        ));
    }
    if parsed.host().is_some() || !parsed.path().is_empty() {
        return Err(ResolverError::Other(
            "Invalid magnet URI: unexpected host or path component".into(),
        ));
    }
    if parsed.fragment().is_some() {
        return Err(ResolverError::Other(
            "Invalid magnet URI: URL fragments are not permitted".into(),
        ));
    }
    for (k, v) in parsed.query_pairs() {
        if contains_disallowed_magnet_control(&k) || contains_disallowed_magnet_control(&v) {
            return Err(ResolverError::Other(
                "Invalid magnet URI: query contains disallowed control characters".into(),
            ));
        }
        let k_low = k.to_ascii_lowercase();
        let key_is = |base: &str| {
            k_low == base
                || k_low
                    .strip_prefix(base)
                    .is_some_and(|rest| rest.starts_with('.'))
        };
        if key_is("xs") || key_is("ws") || key_is("as") {
            if !is_valid_remote_http_url_strict(&v) {
                return Err(ResolverError::Other(format!(
                    "Invalid magnet URI: disallowed or unsafe '{k}' URL"
                )));
            }
        } else if key_is("tr") {
            if !is_valid_remote_tracker_url(&v) {
                return Err(ResolverError::Other(
                    "Invalid magnet URI: disallowed or unsafe tracker URL".into(),
                ));
            }
        } else if key_is("x.pe") && !is_valid_remote_peer_addr(&v) {
            return Err(ResolverError::Other(
                "Invalid magnet URI: disallowed or unsafe peer address".into(),
            ));
        }
    }
    let meta = parse_magnet_url(trimmed);
    if normalize_infohash_hex(&meta.info_hash).is_none() {
        return Err(ResolverError::Other(
            "Invalid magnet URI: missing a valid btih/btmh infohash".into(),
        ));
    }
    Ok(meta)
}

/// Return true if any tracker URL carries a private passkey/authkey/token or passkey path segment.
pub fn looks_like_private_magnet(trackers: &[String]) -> bool {
    static HEX_PATH_RE: OnceLock<Regex> = OnceLock::new();
    let hex_re = HEX_PATH_RE.get_or_init(|| Regex::new(r"(?i)/[0-9a-f]{32,64}(?:/|$)").unwrap());

    for tr in trackers {
        let Ok(parsed) = Url::parse(tr.trim()) else {
            continue;
        };
        for (k, _) in parsed.query_pairs() {
            let kl = k.to_ascii_lowercase();
            if PRIVATE_TRACKER_PARAM_KEYS.contains(&kl.as_str()) {
                return true;
            }
        }
        let path_str = parsed.path();
        if hex_re.is_match(path_str) {
            return true;
        }
        let path_low = path_str.to_ascii_lowercase();
        if ["passkey", "authkey", "torrent_pass", "pid", "uk"]
            .iter()
            .any(|seg| path_low.contains(&format!("/{seg}/")))
        {
            return true;
        }
        // Check mixed-alnum 24..=64 char passkey immediately before or after /announce or /scrape
        let segs: Vec<&str> = path_str.split('/').filter(|s| !s.is_empty()).collect();
        for (i, seg) in segs.iter().enumerate() {
            let low = seg.to_ascii_lowercase();
            let is_endpoint = low == "announce"
                || low.starts_with("announce.")
                || low == "scrape"
                || low.starts_with("scrape.");
            if is_endpoint {
                for neighbor in [i.checked_sub(1).and_then(|p| segs.get(p)), segs.get(i + 1)]
                    .into_iter()
                    .flatten()
                {
                    if is_mixed_alnum_passkey(neighbor) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn is_mixed_alnum_passkey(seg: &str) -> bool {
    if !(24..=64).contains(&seg.len()) {
        return false;
    }
    if !seg
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return false;
    }
    let has_digit = seg.bytes().any(|b| b.is_ascii_digit());
    let has_alpha = seg.bytes().any(|b| b.is_ascii_alphabetic());
    has_digit && has_alpha
}

/// Return true if raw `.torrent` bytes declare `private=1` or carry private passkey trackers.
/// Fails closed (`true`) on malformed bencode so unparseable inputs cannot leak to public DHT.
pub fn is_raw_torrent_private(raw: &[u8], extra_trackers: &[String]) -> bool {
    if looks_like_private_magnet(extra_trackers) {
        return true;
    }
    let Ok(root_val) = bdecode(raw) else {
        return true;
    };
    let Some(root) = root_val.as_dict() else {
        return true;
    };
    if root
        .get(b"info".as_slice())
        .and_then(BencodeValue::as_dict)
        .is_some_and(info_has_private_flag)
    {
        return true;
    }
    let trackers = extract_root_trackers(root);
    looks_like_private_magnet(&trackers)
}

/// Merge extra & public trackers into a `.torrent` WITHOUT mutating the raw `info` dict bytes
/// (preserving the exact SHA-1 / SHA-256 infohash!). Never injects public trackers into private torrents.
pub fn inject_trackers_into_torrent(raw: &[u8], extra_trackers: &[String]) -> Vec<u8> {
    let Ok((mut root_val, info_span)) = bdecode_with_info_span(raw) else {
        return raw.to_vec();
    };
    let Some(root) = root_val.as_dict_mut() else {
        return raw.to_vec();
    };
    if !root.contains_key(b"info".as_slice()) {
        return raw.to_vec();
    }

    let orig_trackers = extract_root_trackers(root);
    let mut all_tr = orig_trackers.clone();
    all_tr.extend(extra_trackers.iter().cloned());
    let is_private = root
        .get(b"info".as_slice())
        .and_then(BencodeValue::as_dict)
        .is_some_and(info_has_private_flag)
        || looks_like_private_magnet(&all_tr);

    if is_private && extra_trackers.is_empty() {
        return raw.to_vec();
    }
    if !is_private
        && extra_trackers.is_empty()
        && orig_trackers
            .iter()
            .any(|t| t == DEFAULT_PUBLIC_TRACKERS[0])
    {
        return raw.to_vec();
    }

    let mut merged = Vec::new();
    let mut seen = HashSet::new();
    let mut add = |tr: &str| {
        let clean = tr.trim();
        if !clean.is_empty() && seen.insert(clean.to_string()) {
            merged.push(clean.to_string());
        }
    };

    for t in extra_trackers {
        add(t);
    }
    if is_private {
        for t in &orig_trackers {
            add(t);
        }
    } else {
        for t in &DEFAULT_PUBLIC_TRACKERS[..6] {
            add(t);
        }
        for t in &orig_trackers {
            add(t);
        }
        for t in &DEFAULT_PUBLIC_TRACKERS[6..] {
            add(t);
        }
    }

    if !merged.is_empty() {
        if !is_private || !root.contains_key(b"announce".as_slice()) {
            root.insert(
                b"announce".to_vec(),
                BencodeValue::Bytes(merged[0].as_bytes().to_vec()),
            );
        }
        let tiers = merged
            .iter()
            .map(|t| BencodeValue::List(vec![BencodeValue::Bytes(t.as_bytes().to_vec())]))
            .collect();
        root.insert(b"announce-list".to_vec(), BencodeValue::List(tiers));
    }

    // Preserve the EXACT original `info` byte slice verbatim so the infohash NEVER changes!
    if let Some((start, end)) = info_span {
        root.insert(
            b"info".to_vec(),
            BencodeValue::Raw(raw[start..end].to_vec()),
        );
    }

    bencode(&root_val)
}

/// Append missing `DEFAULT_PUBLIC_TRACKERS` as `&tr=` parameters onto public `magnet:?` URIs.
pub fn enrich_magnet_trackers(magnet_url: &str) -> String {
    let Ok(meta) = validate_magnet_uri(magnet_url) else {
        return magnet_url.to_string();
    };
    let clean_url = magnet_url.trim_matches(' ');
    if looks_like_private_magnet(&meta.trackers) {
        return clean_url.to_string();
    }
    let existing: HashSet<&str> = meta.trackers.iter().map(String::as_str).collect();
    let extras: Vec<String> = DEFAULT_PUBLIC_TRACKERS
        .iter()
        .filter(|tr| !existing.contains(**tr))
        .map(|tr| format!("tr={}", utf8_percent_encode(tr, NON_ALPHANUMERIC)))
        .collect();
    if extras.is_empty() {
        return clean_url.to_string();
    }
    let sep = if clean_url.contains('?') { '&' } else { '?' };
    format!("{clean_url}{sep}{}", extras.join("&"))
}

// ── Local Private .torrent Store (0o600) & Optional itorrents.org Cache ────────────────────

fn create_private_store_dir(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let _ = fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir);
    }
    #[cfg(not(unix))]
    {
        let _ = fs::create_dir_all(dir);
    }
    enforce_private_permissions(dir, true);
}

pub fn torrents_store_dir() -> PathBuf {
    let dir = app_data_dir().join("torrents");
    create_private_store_dir(&dir);
    dir
}

pub fn read_bounded_torrent_bytes(path: &Path) -> Result<Vec<u8>, ResolverError> {
    let wp = win_long_fs_path(path);
    let meta = fs::metadata(&wp)
        .map_err(|e| ResolverError::Other(format!("Could not stat .torrent file: {e}")))?;
    if meta.len() > MAX_MAGNET_TORRENT_BYTES as u64 {
        return Err(ResolverError::Other(
            "Torrent file exceeds the 32 MiB safety limit".into(),
        ));
    }
    let mut f = fs::File::open(&wp)
        .map_err(|e| ResolverError::Other(format!("Could not open .torrent file: {e}")))?;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(256 * 1024));
    let mut limited = f.by_ref().take((MAX_MAGNET_TORRENT_BYTES + 1) as u64);
    limited
        .read_to_end(&mut buf)
        .map_err(|e| ResolverError::Other(format!("Could not read .torrent file: {e}")))?;
    if buf.len() > MAX_MAGNET_TORRENT_BYTES {
        return Err(ResolverError::Other(
            "Torrent file exceeds the 32 MiB safety limit".into(),
        ));
    }
    Ok(buf)
}

/// Persist raw `.torrent` bytes to `<data_home>/aether-dl/torrents/<ih>.torrent` with `0o600` permissions.
pub fn save_torrent_bytes_to_disk(
    raw: &[u8],
    info_hash: &str,
    overwrite: bool,
) -> Result<String, ResolverError> {
    let dir = torrents_store_dir();
    save_torrent_bytes_in_dir(&dir, raw, info_hash, overwrite)
}

fn save_torrent_bytes_in_dir(
    dir: &Path,
    raw: &[u8],
    info_hash: &str,
    overwrite: bool,
) -> Result<String, ResolverError> {
    create_private_store_dir(dir);
    let h = if !info_hash.trim().is_empty() {
        info_hash.trim().to_ascii_lowercase()
    } else {
        parse_torrent_bytes(raw)
            .map(|m| m.info_hash.to_ascii_lowercase())
            .unwrap_or_else(|_| hex::encode(Sha1::digest(raw)))
    };
    let safe_h: String = h
        .chars()
        .filter(|c| matches!(c, '0'..='9' | 'a'..='f'))
        .collect();
    let final_h = if safe_h.is_empty() {
        hex::encode(Sha1::digest(raw))
    } else {
        safe_h
    };
    let dest = dir.join(format!("{final_h}.torrent"));
    if !overwrite && dest.is_file() {
        return Ok(format!("torrent-file://{}", dest.to_string_lossy()));
    }
    let tmp = dir.join(format!(
        ".{final_h}.{}.{}.tmp",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let write_res: std::io::Result<()> = (|| {
        use std::io::Write;
        #[cfg(unix)]
        let mut f = {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?
        };
        #[cfg(not(unix))]
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(raw)?;
        f.flush()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(ResolverError::Other(format!(
            "Failed writing torrent cache: {e}"
        )));
    }
    enforce_private_permissions(&tmp, false);
    if let Err(e) = safe_replace(&tmp, &dest) {
        let _ = fs::remove_file(&tmp);
        return Err(ResolverError::Other(format!(
            "Failed finalizing torrent cache: {e}"
        )));
    }
    enforce_private_permissions(&dest, false);
    Ok(format!("torrent-file://{}", dest.to_string_lossy()))
}

/// Load base64-encoded `.torrent` bytes from `torrent-file://`, `torrent-b64://`, or `torrent_b64:`.
pub fn load_torrent_b64_from_resolved(resolved_url: &str) -> Option<String> {
    if let Some(path_str) = resolved_url.strip_prefix("torrent-file://") {
        let path = resolve_local_torrent_path(path_str);
        if path.is_file()
            && let Ok(raw) = read_bounded_torrent_bytes(&path)
        {
            return Some(B64_STD.encode(raw));
        }
        return None;
    }
    if let Some(b64) = resolved_url.strip_prefix("torrent-b64://") {
        let trimmed = b64.trim();
        if !trimmed.is_empty() && trimmed.len() <= MAX_TORRENT_B64_CHARS {
            return Some(trimmed.to_string());
        }
        return None;
    }
    if let Some(b64) = resolved_url.strip_prefix("torrent_b64:") {
        let trimmed = b64.trim();
        if !trimmed.is_empty() && trimmed.len() <= MAX_TORRENT_B64_CHARS {
            return Some(trimmed.to_string());
        }
        return None;
    }
    None
}

/// Resolve a local `.torrent` filesystem path or `file://` URI cleanly across Linux & Windows.
pub fn resolve_local_torrent_path(url_or_path: &str) -> PathBuf {
    let raw = url_or_path.trim();
    if raw
        .as_bytes()
        .get(..5)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"file:"))
        && let Ok(parsed) = Url::parse(raw)
    {
        if let Ok(p) = parsed.to_file_path() {
            return p;
        }
        let decoded = percent_decode_str(parsed.path())
            .decode_utf8_lossy()
            .into_owned();
        return PathBuf::from(decoded);
    }
    PathBuf::from(raw)
}

fn build_magnet_cache_client_config(
    cache_url: &str,
    proxy_url: Option<&str>,
    local_address: Option<&str>,
) -> Option<HttpClientConfig> {
    let validated_proxy = crate::resolve_validated_proxy(cache_url, proxy_url).ok()?;
    let mut cfg =
        HttpClientConfig::for_target(cache_url, validated_proxy.as_deref(), local_address);
    cfg.connect_timeout = Duration::from_secs(2);
    cfg.read_timeout = Some(Duration::from_millis(2500));
    cfg.timeout = Some(Duration::from_secs(5));
    cfg.identity_encoding = false;
    Some(cfg)
}

/// Resolve SHA-1 verified `.torrent` metadata from local store first, then `itorrents.org` (bounded 32 MiB).
pub async fn fetch_magnet_torrent_bytes(
    info_hash: &str,
    proxy_url: Option<&str>,
    allow_network_cache: bool,
) -> Option<Vec<u8>> {
    let ctx = ResolverContext {
        proxy_url: proxy_url.map(str::to_string),
        ..Default::default()
    };
    fetch_magnet_torrent_bytes_with_ctx(info_hash, &ctx, allow_network_cache).await
}

/// Resolve SHA-1 verified `.torrent` metadata honoring `ctx.proxy_url`, `ctx.local_address`,
/// and Always-Proxy redirect hop guards.
pub async fn fetch_magnet_torrent_bytes_with_ctx(
    info_hash: &str,
    ctx: &ResolverContext,
    allow_network_cache: bool,
) -> Option<Vec<u8>> {
    let hex_hash = normalize_infohash_hex(info_hash)?;
    let lower_hash = hex_hash.to_ascii_lowercase();

    // 1. Instant local store lookup
    let local_path = torrents_store_dir().join(format!("{lower_hash}.torrent"));
    if local_path.is_file()
        && let Ok(raw) = read_bounded_torrent_bytes(&local_path)
        && let Ok(meta) = parse_torrent_bytes(&raw)
        && (meta.info_hash.eq_ignore_ascii_case(&hex_hash)
            || (!meta.info_hash_v2.is_empty() && meta.info_hash_v2.eq_ignore_ascii_case(&hex_hash)))
    {
        return Some(raw);
    }

    if !allow_network_cache || hex_hash.len() != 40 {
        return None;
    }

    // 2. Bounded public metadata cache fetch from itorrents.org (fail closed on invalid proxy or Always-Proxy)
    let cache_url = format!("https://itorrents.org/torrent/{hex_hash}.torrent");
    if ctx.check_proxy_required(&cache_url) {
        return None;
    }
    let cfg = build_magnet_cache_client_config(
        &cache_url,
        ctx.proxy_url.as_deref(),
        ctx.local_address.as_deref(),
    )?;
    let client = build_http_client(&cfg).ok()?;

    let mut hdrs = std::collections::HashMap::new();
    hdrs.insert("User-Agent".into(), DEFAULT_USER_AGENT.into());
    let hop_guard = crate::make_proxy_hop_guard(ctx, &cache_url);
    let rr = send_with_redirects_guarded(
        &client,
        Method::GET,
        &cache_url,
        &hdrs,
        false,
        cfg.proxy_url.as_deref(),
        None,
        hop_guard.as_deref(),
    )
    .await
    .ok()?;
    if crate::check_proxy_hop(ctx, &cache_url, &rr.final_url).is_err() {
        return None;
    }
    if rr.response.status().as_u16() != 200 {
        return None;
    }
    if let Some(clen) = rr
        .response
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        && clen > MAX_MAGNET_TORRENT_BYTES
    {
        return None;
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut buf = Vec::new();
    let mut stream = rr.response.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.ok()?;
        buf.extend_from_slice(&chunk);
        if buf.len() > MAX_MAGNET_TORRENT_BYTES || Instant::now() > deadline {
            return None;
        }
    }
    if buf.is_empty() {
        return None;
    }
    let meta = parse_torrent_bytes(&buf).ok()?;
    if meta.info_hash.eq_ignore_ascii_case(&hex_hash) {
        Some(buf)
    } else {
        None
    }
}

fn should_allow_magnet_net_cache(norm_hash: &str, ctx: &ResolverContext) -> bool {
    let cache_url = format!("https://itorrents.org/torrent/{norm_hash}.torrent");
    ctx.allow_magnet_cache && !ctx.check_proxy_required(&cache_url)
}

// ── BEP-15 UDP & HTTP(S) Tracker Scrape ────────────────────────────────────────────────────

const BEP15_PROTOCOL_ID: u64 = 0x0000_0417_2710_1980;
const MAX_SCRAPE_RESPONSE_BYTES: usize = 256 * 1024;
const SCRAPE_TOTAL_TIMEOUT: Duration = Duration::from_millis(2500);
const SCRAPE_ANALYZE_TIMEOUT: Duration = Duration::from_millis(1500);

fn percent_encode_raw_bytes(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len() * 3);
    for &b in raw {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Convert a BEP-48 HTTP(S) tracker `/announce*` URL into its corresponding `/scrape*` URL
/// with the raw 20-byte `info_hash` percent-encoded in the query string.
fn derive_http_scrape_url(announce_url: &str, ih_raw: &[u8; 20]) -> Option<String> {
    let mut parsed = Url::parse(announce_url.trim()).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let path = parsed.path().to_string();
    let last_slash = path.rfind('/')?;
    let tail = &path[last_slash + 1..];
    let suffix = tail.strip_prefix("announce")?;
    let new_path = format!("{}/scrape{suffix}", &path[..last_slash]);
    parsed.set_path(&new_path);

    let encoded_ih = percent_encode_raw_bytes(ih_raw);
    let new_query = match parsed.query() {
        Some(existing) if !existing.is_empty() => format!("{existing}&info_hash={encoded_ih}"),
        _ => format!("info_hash={encoded_ih}"),
    };
    parsed.set_query(Some(&new_query));
    Some(parsed.to_string())
}

async fn scrape_http_tracker(
    tracker_url: &str,
    ih_raw: &[u8; 20],
    proxy_url: Option<&str>,
    local_address: Option<&str>,
    allow_loopback_for_test: bool,
) -> Option<(u32, u32)> {
    let scrape_url = derive_http_scrape_url(tracker_url, ih_raw)?;

    if !allow_loopback_for_test {
        if is_internal_url(tracker_url)
            || is_internal_url(&scrape_url)
            || !is_valid_remote_http_url(&scrape_url)
        {
            return None;
        }
    } else if !cfg!(test) {
        return None;
    }

    let validated_proxy = crate::resolve_validated_proxy("", proxy_url).ok()?;
    let eff_local = if validated_proxy.is_some() {
        None
    } else {
        local_address
            .map(str::trim)
            .map(|s| s.trim_matches(|c| c == '[' || c == ']'))
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };

    // `get_or_build_http_client` enforces `SsrfSafeResolver` (when direct) and `redirect::Policy::none()`.
    let cfg = HttpClientConfig {
        proxy_url: validated_proxy,
        local_address: eff_local,
        connect_timeout: Duration::from_millis(1500),
        read_timeout: Some(Duration::from_millis(2000)),
        timeout: Some(Duration::from_millis(2200)),
        chrome_tls: false,
        identity_encoding: false,
        trust_env_proxy: false,
        pool_max_idle_per_host: 2,
        ..HttpClientConfig::default()
    };
    let client = aether_net::client::get_or_build_http_client(&cfg).ok()?;
    let resp = client
        .get(&scrape_url)
        .header(http::header::USER_AGENT, DEFAULT_USER_AGENT)
        .send()
        .await
        .ok()?;
    if resp.status().as_u16() != 200 {
        return None;
    }

    let body = crate::try_read_bounded_bytes(resp, MAX_SCRAPE_RESPONSE_BYTES)
        .await
        .ok()?;
    if body.is_empty() {
        return None;
    }
    let root = bdecode(&body).ok()?;
    let files = root.get(b"files")?.as_dict()?;
    let entry = files.get(ih_raw.as_slice())?.as_dict()?;
    let complete_opt = entry
        .get(b"complete".as_slice())
        .and_then(BencodeValue::as_int);
    let incomplete_opt = entry
        .get(b"incomplete".as_slice())
        .and_then(BencodeValue::as_int);
    if complete_opt.is_none() && incomplete_opt.is_none() {
        return None;
    }
    let seeders = complete_opt.unwrap_or(0).clamp(0, u32::MAX as i64) as u32;
    let leechers = incomplete_opt.unwrap_or(0).clamp(0, u32::MAX as i64) as u32;
    Some((seeders, leechers))
}

async fn scrape_udp_single_addr(
    remote_addr: SocketAddr,
    ih_raw: &[u8; 20],
    local_ip: Option<IpAddr>,
    io_timeout: Duration,
) -> Option<(u32, u32)> {
    let bind_addr: SocketAddr = match local_ip {
        Some(lip) => {
            if lip.is_ipv4() != remote_addr.is_ipv4() {
                return None;
            }
            SocketAddr::new(lip, 0)
        }
        None => {
            if remote_addr.is_ipv4() {
                SocketAddr::from(([0, 0, 0, 0], 0))
            } else {
                SocketAddr::from(([0u16; 8], 0))
            }
        }
    };
    let sock = UdpSocket::bind(bind_addr).await.ok()?;
    sock.connect(remote_addr).await.ok()?;

    // Step 1: BEP-15 Connect request (protocol_id = 0x41727101980, action = 0, transaction_id)
    let tx_connect: u32 = rand::random();
    let mut connect_req = [0u8; 16];
    connect_req[0..8].copy_from_slice(&BEP15_PROTOCOL_ID.to_be_bytes());
    connect_req[8..12].copy_from_slice(&0u32.to_be_bytes());
    connect_req[12..16].copy_from_slice(&tx_connect.to_be_bytes());
    sock.send(&connect_req).await.ok()?;

    let mut connect_resp = [0u8; 64];
    let n1 = tokio::time::timeout(io_timeout, sock.recv(&mut connect_resp))
        .await
        .ok()?
        .ok()?;
    if n1 < 16 {
        return None;
    }
    let action1 = u32::from_be_bytes(connect_resp[0..4].try_into().ok()?);
    let resp_tx1 = u32::from_be_bytes(connect_resp[4..8].try_into().ok()?);
    if action1 != 0 || resp_tx1 != tx_connect {
        return None;
    }
    let conn_id = u64::from_be_bytes(connect_resp[8..16].try_into().ok()?);

    // Step 2: BEP-15 Scrape request (connection_id, action = 2, transaction_id, 20-byte info_hash)
    let tx_scrape: u32 = rand::random();
    let mut scrape_req = [0u8; 36];
    scrape_req[0..8].copy_from_slice(&conn_id.to_be_bytes());
    scrape_req[8..12].copy_from_slice(&2u32.to_be_bytes());
    scrape_req[12..16].copy_from_slice(&tx_scrape.to_be_bytes());
    scrape_req[16..36].copy_from_slice(ih_raw);
    sock.send(&scrape_req).await.ok()?;

    let mut scrape_resp = [0u8; 128];
    let n2 = tokio::time::timeout(io_timeout, sock.recv(&mut scrape_resp))
        .await
        .ok()?
        .ok()?;
    if n2 < 20 {
        return None;
    }
    let action2 = u32::from_be_bytes(scrape_resp[0..4].try_into().ok()?);
    let resp_tx2 = u32::from_be_bytes(scrape_resp[4..8].try_into().ok()?);
    if action2 != 2 || resp_tx2 != tx_scrape {
        return None;
    }
    let seeders = u32::from_be_bytes(scrape_resp[8..12].try_into().ok()?);
    let leechers = u32::from_be_bytes(scrape_resp[16..20].try_into().ok()?);
    Some((seeders, leechers))
}

async fn scrape_udp_addrs(
    addrs: &[SocketAddr],
    ih_raw: &[u8; 20],
    local_ip: Option<IpAddr>,
    per_addr_timeout: Duration,
) -> Option<(u32, u32)> {
    for &remote_addr in addrs.iter().take(6) {
        if let Some(res) =
            scrape_udp_single_addr(remote_addr, ih_raw, local_ip, per_addr_timeout).await
        {
            return Some(res);
        }
    }
    None
}

async fn scrape_udp_tracker(
    tracker_url: &str,
    ih_raw: &[u8; 20],
    local_address: Option<&str>,
    allow_loopback_for_test: bool,
) -> Option<(u32, u32)> {
    let parsed = Url::parse(tracker_url.trim()).ok()?;
    if parsed.scheme() != "udp" {
        return None;
    }
    let raw_host = parsed.host_str()?;
    let host = raw_host.trim_matches(|c| c == '[' || c == ']');
    let port = parsed.port().filter(|&p| p > 0)?;

    if !allow_loopback_for_test {
        if !is_valid_remote_tracker_url(tracker_url) || is_internal_host(host) {
            return None;
        }
    } else if !cfg!(test) {
        return None;
    }

    let raw_addrs: Vec<SocketAddr> = tokio::time::timeout(
        Duration::from_millis(1000),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .ok()?
    .ok()?
    .collect();
    if raw_addrs.is_empty() {
        return None;
    }

    // Strictly reject any internal/private/loopback/link-local IP BEFORE sending any UDP packet!
    let mut validated_addrs = Vec::with_capacity(raw_addrs.len());
    if !allow_loopback_for_test {
        if raw_addrs.iter().any(|a| is_internal_ip(a.ip())) {
            return None;
        }
        for addr in raw_addrs {
            if !validated_addrs.contains(&addr) {
                validated_addrs.push(addr);
            }
        }
    } else {
        for addr in raw_addrs {
            if addr.ip().is_loopback() && !validated_addrs.contains(&addr) {
                validated_addrs.push(addr);
            }
        }
    }
    if validated_addrs.is_empty() {
        return None;
    }

    let local_ip = local_address
        .map(str::trim)
        .map(|s| s.trim_matches(|c| c == '[' || c == ']'))
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<IpAddr>().ok());

    let per_addr_timeout = if validated_addrs.len() > 1 {
        Duration::from_millis(700)
    } else {
        Duration::from_millis(1000)
    };
    scrape_udp_addrs(&validated_addrs, ih_raw, local_ip, per_addr_timeout).await
}

async fn scrape_torrent_trackers_inner(
    info_hash_hex: &str,
    trackers: &[String],
    is_private: bool,
    proxy_mode: &str,
    proxy_url: Option<&str>,
    local_address: Option<&str>,
    allow_loopback_for_test: bool,
) -> Option<(u32, u32)> {
    // STRICT fail-closed privacy guard: never scrape private/passkey torrents!
    if is_private || trackers.is_empty() || looks_like_private_magnet(trackers) {
        return None;
    }

    // Validate optional proxy URL (fail closed if non-empty & invalid).
    let eff_proxy = match proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => match aether_core::proxy::normalize_proxy_url(raw) {
            Some(norm) => Some(norm),
            None => return None,
        },
        None => None,
    };

    // Never leak real IP in Always-Proxy mode without an active proxy!
    if eff_proxy.is_none() && proxy_mode.trim().eq_ignore_ascii_case("always_proxy") {
        return None;
    }

    let norm_hex = normalize_infohash_hex(info_hash_hex)?;
    // BEP 52 specifies truncating 64-hex SHA-256 v2 infohashes to their first 20 bytes (40 hex)
    // for HTTP and UDP tracker announces/scrapes.
    let scrape_hex = match norm_hex.len() {
        40 => norm_hex.as_str(),
        64 => &norm_hex[..40],
        _ => return None,
    };
    let ih_vec = hex::decode(scrape_hex).ok()?;
    let ih_raw: [u8; 20] = ih_vec.try_into().ok()?;

    let is_proxied = eff_proxy.is_some();
    let mut seen = HashSet::new();
    let mut candidates = Vec::new();
    for raw_tr in trackers {
        let tr = raw_tr.trim();
        if tr.is_empty() || !seen.insert(tr.to_string()) {
            continue;
        }
        let Ok(parsed) = Url::parse(tr) else {
            continue;
        };
        let scheme = parsed.scheme();
        // When a proxy is active, NEVER send direct UDP packets (skip udp:// trackers);
        // route HTTP(S) tracker scrapes through the configured proxy.
        let allowed = if is_proxied {
            matches!(scheme, "http" | "https")
        } else {
            matches!(scheme, "http" | "https" | "udp")
        };
        if allowed {
            candidates.push((scheme.to_string(), tr.to_string()));
            if candidates.len() >= 6 {
                break;
            }
        }
    }
    if candidates.is_empty() {
        return None;
    }

    let eff_local = if is_proxied {
        None
    } else {
        local_address.map(str::to_string)
    };

    let scrape_fut = async move {
        let mut futs = FuturesUnordered::new();
        for (scheme, tr_url) in candidates {
            let p_clone = eff_proxy.clone();
            let l_clone = eff_local.clone();
            futs.push(async move {
                if scheme == "udp" {
                    scrape_udp_tracker(
                        &tr_url,
                        &ih_raw,
                        l_clone.as_deref(),
                        allow_loopback_for_test,
                    )
                    .await
                } else {
                    scrape_http_tracker(
                        &tr_url,
                        &ih_raw,
                        p_clone.as_deref(),
                        l_clone.as_deref(),
                        allow_loopback_for_test,
                    )
                    .await
                }
            });
        }
        let mut best: Option<(u32, u32)> = None;
        while let Some(res) = futs.next().await {
            if let Some((s, l)) = res {
                best = Some(match best {
                    Some(prev) if prev >= (s, l) => prev,
                    _ => (s, l),
                });
                if s > 0 || l > 0 {
                    return best;
                }
            }
        }
        best
    };

    tokio::time::timeout(SCRAPE_TOTAL_TIMEOUT, scrape_fut)
        .await
        .ok()
        .flatten()
}

/// Perform a bounded (2.5s), SSRF-safe BEP-15 UDP and BEP-48 HTTP(S) tracker scrape to
/// fetch `(seeders, leechers)` for a public torrent.
///
/// Strictly fails closed and returns `None` without network contact when `is_private == true`
/// or `proxy_mode == "always_proxy"`.
pub async fn scrape_torrent_trackers(
    info_hash_hex: &str,
    trackers: &[String],
    is_private: bool,
    proxy_mode: &str,
) -> Option<(u32, u32)> {
    scrape_torrent_trackers_inner(
        info_hash_hex,
        trackers,
        is_private,
        proxy_mode,
        None,
        None,
        false,
    )
    .await
}

async fn apply_best_effort_tracker_scrape(
    item: &mut GrabbedItem,
    info_hash: &str,
    trackers: &[String],
    is_private: bool,
    ctx: &ResolverContext,
) {
    if is_private
        || looks_like_private_magnet(trackers)
        || !(info_hash.len() == 40 || info_hash.len() == 64)
        || trackers.is_empty()
    {
        return;
    }

    let raw_proxy = ctx
        .proxy_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let eff_proxy = match raw_proxy {
        Some(p) => match aether_core::proxy::normalize_proxy_url(p) {
            Some(norm) => Some(norm),
            None => return, // fail closed on invalid proxy URL
        },
        None => None,
    };

    if eff_proxy.is_none()
        && (ctx
            .settings
            .proxy_mode
            .trim()
            .eq_ignore_ascii_case("always_proxy")
            || ctx.proxy_required_check.is_some())
    {
        return;
    }

    if let Ok(Some((seeders, leechers))) = tokio::time::timeout(
        SCRAPE_ANALYZE_TIMEOUT,
        scrape_torrent_trackers_inner(
            info_hash,
            trackers,
            is_private,
            &ctx.settings.proxy_mode,
            eff_proxy.as_deref(),
            ctx.local_address.as_deref(),
            false,
        ),
    )
    .await
        && (seeders > 0 || leechers > 0)
    {
        let peers = seeders.saturating_add(leechers);
        item.uploader = format!("{seeders} seeders • {peers} peers");
    }
}

/// Analyze a `magnet:?` URI or `.torrent` file/bytes into a staged `GrabbedItem`.
/// Built-in `librqbit` is always available, so torrents are always ready!
pub async fn analyze_torrent_source(
    url_or_path: &str,
    raw_bytes: Option<&[u8]>,
    ctx: &ResolverContext,
) -> Vec<GrabbedItem> {
    let is_magnet = url_or_path
        .trim()
        .as_bytes()
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"magnet:"));

    if is_magnet {
        let valid_magnet = validate_magnet_uri(url_or_path)
            .ok()
            .and_then(|meta| normalize_infohash_hex(&meta.info_hash).map(|h| (meta, h)));
        let Some((meta, norm_hash)) = valid_magnet else {
            let fallback = parse_magnet_url(url_or_path);
            let mut err = GrabbedItem::error(
                url_or_path.to_string(),
                "Invalid magnet link: missing a valid 40-char hex or 32-char base32 btih infohash."
                    .into(),
                false,
            );
            err.filename = fallback.name;
            err.package_name = "BitTorrent".into();
            err.engine = "torrent".into();
            err.category = "archive".into();
            return vec![err];
        };

        let mut fname = meta.name.clone();
        let mut sz = meta.size;
        let mut resolved = url_or_path.trim_matches(' ').to_string();
        let mut cat = if fname.contains('.') {
            infer_category(&fname, "")
        } else {
            "archive".into()
        };

        let is_priv_magnet = looks_like_private_magnet(&meta.trackers);
        let mut is_priv_effective = is_priv_magnet;
        let mut scrape_trackers = meta.trackers.clone();
        if !is_priv_magnet {
            let allow_net_cache = should_allow_magnet_net_cache(&norm_hash, ctx);
            if let Some(mut cached_raw) =
                fetch_magnet_torrent_bytes_with_ctx(&norm_hash, ctx, allow_net_cache).await
                && let Ok(t_pre) = parse_torrent_bytes(&cached_raw)
            {
                let mut use_cached = true;
                if t_pre.is_private {
                    is_priv_effective = true;
                    if !meta.trackers.is_empty() {
                        cached_raw = inject_trackers_into_torrent(&cached_raw, &meta.trackers);
                    } else if t_pre.trackers.is_empty() {
                        use_cached = false;
                    }
                } else {
                    cached_raw = inject_trackers_into_torrent(&cached_raw, &meta.trackers);
                }
                if use_cached && let Ok(t_meta) = parse_torrent_bytes(&cached_raw) {
                    if !t_meta.name.is_empty() {
                        fname = t_meta.name;
                    }
                    if t_meta.total_size > 0 {
                        sz = t_meta.total_size;
                    }
                    if !t_meta.is_private {
                        for tr in t_meta.trackers {
                            if !scrape_trackers.contains(&tr) {
                                scrape_trackers.push(tr);
                            }
                        }
                    }
                    resolved = format!("torrent-b64://{}", B64_STD.encode(&cached_raw));
                    cat = if t_meta.files.len() == 1 {
                        infer_category(&fname, "")
                    } else {
                        "archive".into()
                    };
                }
            }
        }

        let mut item = GrabbedItem::ready(url_or_path.to_string(), fname);
        item.resolved_url = resolved;
        item.package_name = "BitTorrent".into();
        item.size_bytes = sz;
        item.engine = "torrent".into();
        item.category = cat;
        item.formats = vec!["best".into()];
        item.selected_format = "best".into();
        item.supports_range = true;
        item.speed_tier = "fast".into();
        apply_best_effort_tracker_scrape(
            &mut item,
            &norm_hash,
            &scrape_trackers,
            is_priv_effective || looks_like_private_magnet(&scrape_trackers),
            ctx,
        )
        .await;
        return vec![item];
    }

    // Local .torrent file or raw bytes
    let owned_bytes: Vec<u8> = match raw_bytes {
        Some(b) => {
            if b.len() > MAX_MAGNET_TORRENT_BYTES {
                let mut err = GrabbedItem::error(
                    url_or_path.to_string(),
                    "Torrent file exceeds 32 MB limit.".into(),
                    false,
                );
                err.package_name = "BitTorrent".into();
                err.engine = "torrent".into();
                return vec![err];
            }
            b.to_vec()
        }
        None => {
            let p = resolve_local_torrent_path(url_or_path);
            match read_bounded_torrent_bytes(&p) {
                Ok(b) => b,
                Err(e) => {
                    let mut err = GrabbedItem::error(url_or_path.to_string(), e.to_string(), false);
                    err.package_name = "BitTorrent".into();
                    err.engine = "torrent".into();
                    return vec![err];
                }
            }
        }
    };

    match parse_torrent_bytes(&owned_bytes) {
        Ok(meta) => {
            let cat = if meta.files.len() == 1 {
                infer_category(&meta.name, "")
            } else {
                "archive".into()
            };
            let mut item = GrabbedItem::ready(url_or_path.to_string(), meta.name);
            item.resolved_url = format!("torrent-b64://{}", B64_STD.encode(&owned_bytes));
            item.package_name = "BitTorrent".into();
            item.size_bytes = meta.total_size;
            item.engine = "torrent".into();
            item.category = cat;
            item.formats = vec!["best".into()];
            item.selected_format = "best".into();
            item.supports_range = true;
            item.speed_tier = "fast".into();
            apply_best_effort_tracker_scrape(
                &mut item,
                &meta.info_hash,
                &meta.trackers,
                meta.is_private || looks_like_private_magnet(&meta.trackers),
                ctx,
            )
            .await;
            vec![item]
        }
        Err(e) => {
            let mut err = GrabbedItem::error(url_or_path.to_string(), e.to_string(), false);
            err.package_name = "BitTorrent".into();
            err.engine = "torrent".into();
            vec![err]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_sample_v1_torrent(private: bool) -> Vec<u8> {
        let mut info = BTreeMap::new();
        info.insert(b"length".to_vec(), BencodeValue::Int(123456));
        info.insert(
            b"name".to_vec(),
            BencodeValue::Bytes(b"ubuntu.iso".to_vec()),
        );
        info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
        info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0xAA; 20]));
        if private {
            info.insert(b"private".to_vec(), BencodeValue::Int(1));
        }
        let mut root = BTreeMap::new();
        root.insert(
            b"announce".to_vec(),
            BencodeValue::Bytes(b"http://tracker.example.org/announce".to_vec()),
        );
        root.insert(b"info".to_vec(), BencodeValue::Dict(info));
        bencode(&BencodeValue::Dict(root))
    }

    #[test]
    fn bencode_roundtrip_and_depth_cap() {
        let raw = build_sample_v1_torrent(false);
        let decoded = bdecode(&raw).unwrap();
        assert_eq!(bencode(&decoded), raw);

        // Depth > 64 must fail cleanly without stack overflow
        let mut deep = vec![b'l'; 70];
        deep.extend(std::iter::repeat_n(b'e', 70));
        assert!(bdecode(&deep).is_err());
    }

    #[test]
    fn verbatim_info_span_preserves_exact_sha1_infohash_with_noncanonical_info() {
        // Construct a torrent whose info dict has an intentionally non-canonical key order (z before a).
        let raw_info = b"d1:z1:11:a1:24:name8:test.bin6:lengthi42e12:piece lengthi16384e6:pieces20:01234567890123456789e";
        let expected_hash = hex::encode(Sha1::digest(raw_info));

        let mut raw = Vec::new();
        raw.extend_from_slice(b"d8:announce27:http://orig.example/announc4:info");
        raw.extend_from_slice(raw_info);
        raw.push(b'e');

        let pre = parse_torrent_bytes(&raw).unwrap();
        assert_eq!(pre.info_hash, expected_hash);

        let injected =
            inject_trackers_into_torrent(&raw, &["udp://extra.example:6969/announce".into()]);
        let post = parse_torrent_bytes(&injected).unwrap();
        assert_eq!(
            post.info_hash, expected_hash,
            "infohash MUST NOT change on tracker injection"
        );
        assert!(
            post.trackers
                .iter()
                .any(|t| t == "udp://extra.example:6969/announce")
        );
        assert!(
            post.trackers
                .iter()
                .any(|t| t == DEFAULT_PUBLIC_TRACKERS[0])
        );
    }

    #[test]
    fn parse_v1_v2_hybrid_and_bep47_pad_skipping() {
        // Multi-file v1 with BEP 47 pad file
        let pad_file = {
            let mut d = BTreeMap::new();
            d.insert(b"attr".to_vec(), BencodeValue::Bytes(b"p".to_vec()));
            d.insert(b"length".to_vec(), BencodeValue::Int(4096));
            d.insert(
                b"path".to_vec(),
                BencodeValue::List(vec![
                    BencodeValue::Bytes(b".pad".to_vec()),
                    BencodeValue::Bytes(b"4096".to_vec()),
                ]),
            );
            BencodeValue::Dict(d)
        };
        let real_file = {
            let mut d = BTreeMap::new();
            d.insert(b"length".to_vec(), BencodeValue::Int(1000));
            d.insert(
                b"path".to_vec(),
                BencodeValue::List(vec![
                    BencodeValue::Bytes(b"docs".to_vec()),
                    BencodeValue::Bytes(b"readme.txt".to_vec()),
                ]),
            );
            BencodeValue::Dict(d)
        };
        let mut info = BTreeMap::new();
        info.insert(b"name".to_vec(), BencodeValue::Bytes(b"pack".to_vec()));
        info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
        info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0u8; 20]));
        info.insert(
            b"files".to_vec(),
            BencodeValue::List(vec![real_file, pad_file]),
        );
        let mut root = BTreeMap::new();
        root.insert(b"info".to_vec(), BencodeValue::Dict(info));
        let raw_v1 = bencode(&BencodeValue::Dict(root));
        let meta_v1 = parse_torrent_bytes(&raw_v1).unwrap();
        assert_eq!(meta_v1.total_size, 1000);
        assert_eq!(meta_v1.files.len(), 1);
        assert_eq!(meta_v1.raw_file_count, 2);
        assert_eq!(meta_v1.files[0].path, "docs/readme.txt");
        assert_eq!(meta_v1.files[0].raw_index, 0);

        // Pure v2 (BEP 52 file tree, no `pieces`)
        let mut leaf_meta = BTreeMap::new();
        leaf_meta.insert(b"length".to_vec(), BencodeValue::Int(2048));
        let mut file_node = BTreeMap::new();
        file_node.insert(b"".to_vec(), BencodeValue::Dict(leaf_meta));
        let mut dir_node = BTreeMap::new();
        dir_node.insert(b"movie.mkv".to_vec(), BencodeValue::Dict(file_node));
        let mut ftree = BTreeMap::new();
        ftree.insert(b"media".to_vec(), BencodeValue::Dict(dir_node));

        let mut info_v2 = BTreeMap::new();
        info_v2.insert(b"meta version".to_vec(), BencodeValue::Int(2));
        info_v2.insert(b"name".to_vec(), BencodeValue::Bytes(b"v2pack".to_vec()));
        info_v2.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
        info_v2.insert(b"file tree".to_vec(), BencodeValue::Dict(ftree));
        let mut root_v2 = BTreeMap::new();
        root_v2.insert(b"info".to_vec(), BencodeValue::Dict(info_v2));
        let raw_v2 = bencode(&BencodeValue::Dict(root_v2));
        let meta_v2 = parse_torrent_bytes(&raw_v2).unwrap();
        assert_eq!(meta_v2.info_hash.len(), 64);
        assert_eq!(meta_v2.info_hash, meta_v2.info_hash_v2);
        assert_eq!(meta_v2.total_size, 2048);
        assert_eq!(meta_v2.raw_file_count, 1);
        assert_eq!(meta_v2.files[0].path, "media/movie.mkv");
        assert_eq!(meta_v2.files[0].raw_index, 0);

        // Hybrid (has BOTH `pieces` and `meta version=2` + `file tree`)
        let mut info_hyb = BTreeMap::new();
        info_hyb.insert(b"meta version".to_vec(), BencodeValue::Int(2));
        info_hyb.insert(b"name".to_vec(), BencodeValue::Bytes(b"hybrid".to_vec()));
        info_hyb.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
        info_hyb.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0u8; 20]));
        info_hyb.insert(b"length".to_vec(), BencodeValue::Int(512));
        info_hyb.insert(b"file tree".to_vec(), BencodeValue::Dict(BTreeMap::new()));
        let mut root_hyb = BTreeMap::new();
        root_hyb.insert(b"info".to_vec(), BencodeValue::Dict(info_hyb));
        let raw_hyb = bencode(&BencodeValue::Dict(root_hyb));
        let meta_hyb = parse_torrent_bytes(&raw_hyb).unwrap();
        assert_eq!(meta_hyb.info_hash.len(), 40);
        assert_eq!(meta_hyb.info_hash_v2.len(), 64);
    }

    #[test]
    fn magnet_parsing_and_private_passkey_detection() {
        // 32-char Base32 btih + v2 btmh
        let mag = "magnet:?xt=urn:btih:Y5Y5Y5Y5Y5Y5Y5Y5Y5Y5Y5Y5Y5Y5Y5Y5&xt=urn:btmh:1220aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&dn=Linux+ISO&xl=9999&tr=https%3A%2F%2Fpriv.example%2Fannounce%3Fpasskey%3D123456";
        let m = parse_magnet_url(mag);
        assert_eq!(m.name, "Linux ISO");
        assert_eq!(m.size, 9999);
        assert_eq!(normalize_infohash_hex(&m.info_hash).unwrap().len(), 40);
        assert_eq!(m.info_hash_v2.len(), 64);
        assert!(looks_like_private_magnet(&m.trackers));
        // Must NOT inject public trackers into private magnet
        assert_eq!(enrich_magnet_trackers(mag), mag);

        // Passkey in path (32 hex chars)
        assert!(looks_like_private_magnet(&[
            "https://tracker.private.org/0123456789abcdef0123456789abcdef/announce".into()
        ]));
        // Mixed alnum passkey before /announce
        assert!(looks_like_private_magnet(&[
            "https://tracker.private.org/AbCdEf1234567890GhIjKlMnOp/announce".into()
        ]));
        // Public tracker is NOT private
        assert!(!looks_like_private_magnet(&[
            "udp://tracker.opentrackr.org:1337/announce".into()
        ]));

        // Private torrent must NOT receive public trackers
        let priv_raw = build_sample_v1_torrent(true);
        let after_priv = inject_trackers_into_torrent(&priv_raw, &[]);
        assert_eq!(after_priv, priv_raw);
    }

    #[test]
    fn torrent_size_cap_rejects_oversized_payload() {
        let oversized = vec![b'd'; MAX_MAGNET_TORRENT_BYTES + 1];
        assert!(parse_torrent_bytes(&oversized).is_err());
    }

    #[tokio::test]
    async fn analyze_local_torrent_file_and_b64_loader() {
        let dir = tempfile::tempdir().unwrap();
        let raw = build_sample_v1_torrent(false);
        let tor_path = dir.path().join("ubuntu.torrent");
        fs::write(&tor_path, &raw).unwrap();

        let ctx = ResolverContext {
            allow_magnet_cache: false,
            ..Default::default()
        };
        let items = analyze_torrent_source(tor_path.to_str().unwrap(), None, &ctx).await;
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].status, "ready");
        assert_eq!(items[0].engine, "torrent");
        assert_eq!(items[0].filename, "ubuntu.iso");
        assert_eq!(items[0].size_bytes, 123456);
        assert!(items[0].resolved_url.starts_with("torrent-b64://"));

        let b64 = load_torrent_b64_from_resolved(&items[0].resolved_url).unwrap();
        assert_eq!(B64_STD.decode(b64).unwrap(), raw);

        let file_uri = format!("torrent-file://{}", tor_path.to_string_lossy());
        let b64_file = load_torrent_b64_from_resolved(&file_uri).unwrap();
        assert_eq!(B64_STD.decode(b64_file).unwrap(), raw);
    }

    #[tokio::test]
    async fn utf8_multibyte_paths_and_magnets_never_panic_on_byte_slicing() {
        // Non-ASCII strings whose UTF-8 char boundaries do not align with byte indices 4, 5, 7
        let jp_path = "日本語.torrent";
        assert_eq!(resolve_local_torrent_path(jp_path), PathBuf::from(jp_path));

        // 68-byte candidate in btmh with multibyte UTF-8 across byte index 4
        let evil_btmh = format!("magnet:?xt=urn:btmh:1220:あ{}", "a".repeat(65));
        let parsed = parse_magnet_url(&evil_btmh);
        assert!(parsed.info_hash_v2.is_empty());

        let ctx = ResolverContext {
            allow_magnet_cache: false,
            ..Default::default()
        };
        let raw = build_sample_v1_torrent(false);
        let items = analyze_torrent_source("日本語.torrent", Some(&raw), &ctx).await;
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].status, "ready");
    }

    #[test]
    fn bdecode_rejects_duplicate_dictionary_keys() {
        // Duplicate key at root
        assert!(bdecode(b"d1:ai1e1:ai2ee").is_err());
        // Duplicate `private` key inside `info` dict (anti-smuggling)
        let dup_private = b"d4:infod6:lengthi10e4:name1:a12:piece lengthi16384e6:pieces20:012345678901234567897:privatei1e7:privatei0eee";
        assert!(bdecode(dup_private).is_err());
        assert!(parse_torrent_bytes(dup_private).is_err());
    }

    #[test]
    fn parse_torrent_bytes_rejects_v1_and_v2_path_traversal_and_unsafe_segments() {
        let make_v1_with_path = |segs: &[&[u8]]| -> Vec<u8> {
            let mut fd = BTreeMap::new();
            fd.insert(b"length".to_vec(), BencodeValue::Int(100));
            fd.insert(
                b"path".to_vec(),
                BencodeValue::List(
                    segs.iter()
                        .map(|s| BencodeValue::Bytes(s.to_vec()))
                        .collect(),
                ),
            );
            let mut info = BTreeMap::new();
            info.insert(b"name".to_vec(), BencodeValue::Bytes(b"pack".to_vec()));
            info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
            info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0u8; 20]));
            info.insert(
                b"files".to_vec(),
                BencodeValue::List(vec![BencodeValue::Dict(fd)]),
            );
            let mut root = BTreeMap::new();
            root.insert(b"info".to_vec(), BencodeValue::Dict(info));
            bencode(&BencodeValue::Dict(root))
        };

        let bad_paths: &[&[&[u8]]] = &[
            &[],
            &[b""],
            &[b"."],
            &[b"..", b"evil.txt"],
            &[b"a/b", b"c.txt"],
            &[b"a\\b", b"c.txt"],
            &[b"a\0b"],
            &[b"C:", b"windows.ini"],
        ];
        for bad_path in bad_paths {
            let raw = make_v1_with_path(bad_path);
            assert!(
                parse_torrent_bytes(&raw).is_err(),
                "v1 path {bad_path:?} must be rejected"
            );
        }

        // v2 file tree unsafe segments & root-level empty file path
        let make_v2_with_key = |key: &[u8]| -> Vec<u8> {
            let mut leaf_meta = BTreeMap::new();
            leaf_meta.insert(b"length".to_vec(), BencodeValue::Int(64));
            let mut file_node = BTreeMap::new();
            file_node.insert(b"".to_vec(), BencodeValue::Dict(leaf_meta));
            let mut ftree = BTreeMap::new();
            ftree.insert(key.to_vec(), BencodeValue::Dict(file_node));
            let mut info = BTreeMap::new();
            info.insert(b"meta version".to_vec(), BencodeValue::Int(2));
            info.insert(b"name".to_vec(), BencodeValue::Bytes(b"v2".to_vec()));
            info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
            info.insert(b"file tree".to_vec(), BencodeValue::Dict(ftree));
            let mut root = BTreeMap::new();
            root.insert(b"info".to_vec(), BencodeValue::Dict(info));
            bencode(&BencodeValue::Dict(root))
        };
        for bad_key in [
            &b".."[..],
            &b"."[..],
            &b"sub/file"[..],
            &b"sub\\file"[..],
            &b"file\0name"[..],
            &b"C:evil"[..],
        ] {
            let raw = make_v2_with_key(bad_key);
            assert!(
                parse_torrent_bytes(&raw).is_err(),
                "v2 key {bad_key:?} must be rejected"
            );
        }
        // Root-level empty key with length (empty joined path)
        let mut root_leaf = BTreeMap::new();
        root_leaf.insert(b"length".to_vec(), BencodeValue::Int(64));
        let mut root_ftree = BTreeMap::new();
        root_ftree.insert(b"".to_vec(), BencodeValue::Dict(root_leaf));
        let mut info_empty_v2 = BTreeMap::new();
        info_empty_v2.insert(b"meta version".to_vec(), BencodeValue::Int(2));
        info_empty_v2.insert(b"name".to_vec(), BencodeValue::Bytes(b"v2".to_vec()));
        info_empty_v2.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
        info_empty_v2.insert(b"file tree".to_vec(), BencodeValue::Dict(root_ftree));
        let mut root_empty_v2 = BTreeMap::new();
        root_empty_v2.insert(b"info".to_vec(), BencodeValue::Dict(info_empty_v2));
        assert!(parse_torrent_bytes(&bencode(&BencodeValue::Dict(root_empty_v2))).is_err());
    }

    #[test]
    fn is_raw_torrent_private_fails_closed_and_checks_extra_trackers_first() {
        // Malformed bencode MUST fail closed (true)
        assert!(is_raw_torrent_private(b"not valid bencode", &[]));
        // Non-dict bencode root MUST fail closed (true)
        assert!(is_raw_torrent_private(b"li1ei2ee", &[]));
        // Public torrent with private extra_trackers MUST return true
        let pub_raw = build_sample_v1_torrent(false);
        assert!(!is_raw_torrent_private(&pub_raw, &[]));
        assert!(is_raw_torrent_private(
            &pub_raw,
            &["https://priv.example/announce?passkey=abcdef123456".into()]
        ));
    }

    #[test]
    fn save_torrent_bytes_enforces_0700_dir_and_0600_file_atomically() {
        let base = tempfile::tempdir().unwrap();
        let store = base.path().join("torrents");
        let raw = build_sample_v1_torrent(false);
        let uri = save_torrent_bytes_in_dir(&store, &raw, "", true).unwrap();
        let path_str = uri.strip_prefix("torrent-file://").unwrap();
        let saved_path = Path::new(path_str);
        assert!(saved_path.is_file());
        assert_eq!(fs::read(saved_path).unwrap(), raw);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&store).unwrap().permissions().mode() & 0o777;
            let file_mode = fs::metadata(saved_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700, "torrents store dir must be mode 0o700");
            assert_eq!(file_mode, 0o600, "saved .torrent file must be mode 0o600");
        }
    }

    #[tokio::test]
    async fn fetch_magnet_torrent_bytes_fails_closed_on_invalid_proxy_url() {
        let cache_url =
            "https://itorrents.org/torrent/0123456789ABCDEF0123456789ABCDEF01234567.torrent";
        for bad_proxy in [
            "://bad-proxy",
            "ftp://proxy.example:21",
            "http://proxy.example:0",
            "socks5h://bad host:1080",
            "invalid://proxy",
        ] {
            assert!(
                build_magnet_cache_client_config(cache_url, Some(bad_proxy), None).is_none(),
                "invalid proxy {bad_proxy:?} must never build a direct itorrents.org config"
            );
            assert!(
                fetch_magnet_torrent_bytes(
                    "0123456789abcdef0123456789abcdef01234567",
                    Some(bad_proxy),
                    true,
                )
                .await
                .is_none(),
                "fetch_magnet_torrent_bytes must fail closed immediately for {bad_proxy:?}"
            );
        }

        // None / whitespace-only allow direct config; valid proxy preserves normalized proxy
        for empty in [None, Some(""), Some("   \t ")] {
            let cfg = build_magnet_cache_client_config(cache_url, empty, None).unwrap();
            assert!(cfg.proxy_url.is_none());
        }
        let local_bound =
            build_magnet_cache_client_config(cache_url, None, Some("127.0.0.1")).unwrap();
        assert_eq!(local_bound.local_address.as_deref(), Some("127.0.0.1"));
        let proxied = build_magnet_cache_client_config(
            cache_url,
            Some("socks5h://127.0.0.1:1080"),
            Some("127.0.0.1"),
        )
        .unwrap();
        assert_eq!(
            proxied.proxy_url.as_deref(),
            Some("socks5h://127.0.0.1:1080")
        );
        assert!(proxied.local_address.is_none());
    }

    #[tokio::test]
    async fn analyze_torrent_source_gates_itorrents_network_cache_with_check_proxy_required() {
        use std::sync::{Arc, Mutex};

        let norm_hash = "0123456789ABCDEF0123456789ABCDEF01234567";
        let expected_cache_url = format!("https://itorrents.org/torrent/{norm_hash}.torrent");
        let checked_urls = Arc::new(Mutex::new(Vec::<String>::new()));
        let checked_cb = checked_urls.clone();
        let itorrents_requires_proxy: crate::ProxyRequiredCheck = Arc::new(move |u: &str| {
            checked_cb.lock().unwrap().push(u.to_string());
            u.starts_with("https://itorrents.org/")
        });

        // Always-Proxy mode with proxy_url == None must disable network cache fetch
        let ctx_no_proxy = ResolverContext {
            allow_magnet_cache: true,
            proxy_url: None,
            proxy_required_check: Some(itorrents_requires_proxy.clone()),
            ..Default::default()
        };
        assert!(
            !should_allow_magnet_net_cache(norm_hash, &ctx_no_proxy),
            "allow_net_cache must be false when proxy_required_check returns true for itorrents.org and proxy_url is None"
        );
        assert_eq!(
            checked_urls.lock().unwrap().as_slice(),
            std::slice::from_ref(&expected_cache_url)
        );

        // Invalid proxy_url must ALSO keep allow_net_cache == false
        let ctx_bad_proxy = ResolverContext {
            allow_magnet_cache: true,
            proxy_url: Some("ftp://bad-proxy:21".into()),
            proxy_required_check: Some(itorrents_requires_proxy.clone()),
            ..Default::default()
        };
        assert!(
            !should_allow_magnet_net_cache(norm_hash, &ctx_bad_proxy),
            "allow_net_cache must be false when proxy_url is invalid"
        );

        // Valid proxy_url satisfies check_proxy_required -> allow_net_cache == true
        let ctx_valid_proxy = ResolverContext {
            allow_magnet_cache: true,
            proxy_url: Some("socks5h://127.0.0.1:1080".into()),
            proxy_required_check: Some(itorrents_requires_proxy.clone()),
            ..Default::default()
        };
        assert!(
            should_allow_magnet_net_cache(norm_hash, &ctx_valid_proxy),
            "allow_net_cache must be true when a valid proxy is configured"
        );

        // Explicitly disabled magnet cache stays false
        let ctx_disabled = ResolverContext {
            allow_magnet_cache: false,
            proxy_url: Some("socks5h://127.0.0.1:1080".into()),
            proxy_required_check: Some(itorrents_requires_proxy),
            ..Default::default()
        };
        assert!(!should_allow_magnet_net_cache(norm_hash, &ctx_disabled));

        // End-to-end analyze_torrent_source invokes check_proxy_required with itorrents.org URL and skips network
        checked_urls.lock().unwrap().clear();
        let magnet = format!("magnet:?xt=urn:btih:{norm_hash}&dn=GatedIso");
        let items = analyze_torrent_source(&magnet, None, &ctx_no_proxy).await;
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].status, "ready");
        assert_eq!(items[0].filename, "GatedIso");
        assert_eq!(items[0].resolved_url, magnet);
        assert_eq!(
            checked_urls.lock().unwrap().as_slice(),
            &[expected_cache_url]
        );
    }

    #[tokio::test]
    async fn parse_magnet_url_and_validate_magnet_uri_enforce_scheme_controls_and_infohash() {
        let hex40 = "0123456789abcdef0123456789abcdef01234567";
        let b32 = "Y5Y5Y5Y5Y5Y5Y5Y5Y5Y5Y5Y5Y5Y5Y5Y5";
        let hex64 = "a".repeat(64);

        // Valid v1 hex, uppercase scheme + outer ASCII spaces, v1 base32, v2 btmh
        let valid_cases = [
            format!("magnet:?xt=urn:btih:{hex40}&dn=Ubuntu.iso"),
            format!("  MAGNET:?xt=urn:btih:{hex40}&dn=Ubuntu+ISO  "),
            format!("magnet:?xt=urn:btih:{b32}&dn=Base32"),
            format!("magnet:?xt=urn:btmh:1220{hex64}&dn=V2Pack"),
        ];
        for good in &valid_cases {
            let meta = validate_magnet_uri(good)
                .unwrap_or_else(|e| panic!("expected valid magnet {good:?}, got err: {e}"));
            assert!(normalize_infohash_hex(&meta.info_hash).is_some());
        }

        // Invalid non-magnet schemes, local paths, authority smuggling, raw & encoded control chars, missing hash
        let bad_cases = [
            format!("http://127.0.0.1:9222/json?xt=urn:btih:{hex40}"),
            format!("https://example.com/a?xt=urn:btih:{hex40}"),
            "/etc/passwd".to_string(),
            "file:///etc/passwd".to_string(),
            format!("magnet://127.0.0.1:9222/json?xt=urn:btih:{hex40}"),
            format!("magnet:?xt=urn:btih:{hex40}\nhttp://127.0.0.1:9222/json"),
            format!("magnet:?xt=urn:btih:{hex40}\rhttp://127.0.0.1:9222/json"),
            format!("magnet:?xt=urn:btih:{hex40}\0http://127.0.0.1:9222/json"),
            format!("magnet:?xt=urn:btih:{hex40}\t"),
            format!("magnet:?xt=urn:btih:{hex40}\n"),
            format!("magnet:?xt=urn:btih:{hex40}%0ahttp://127.0.0.1:9222/json"),
            format!("magnet:?xt=urn:btih:{hex40}%0a"),
            format!("magnet:?xt=urn:btih:{hex40}%0dhttp://127.0.0.1:9222/json"),
            format!("magnet:?xt=urn:btih:{hex40}&dn=foo%0ahttp://127.0.0.1:9222/json"),
            format!("magnet:?xt=urn:btih:{hex40}&tr=http%3A%2F%2Fevil%0a"),
            format!("magnet:?xt=urn:btih:{hex40}%0ahttp://evil:{hex40}"),
            "magnet:?dn=NoHashAtAll".to_string(),
            "magnet:?".to_string(),
            "magnet:?xt=urn:btih:not-a-valid-hash".to_string(),
        ];
        for bad in &bad_cases {
            assert!(
                validate_magnet_uri(bad).is_err(),
                "validate_magnet_uri MUST reject {bad:?}"
            );
        }

        // parse_magnet_url specifically returns empty info_hash on non-magnet schemes, raw \n, and %0a in xt
        for empty_hash_case in [
            format!("http://127.0.0.1:9222/json?xt=urn:btih:{hex40}"),
            "/etc/passwd".to_string(),
            format!("magnet:?xt=urn:btih:{hex40}\nhttp://127.0.0.1:9222/json"),
            format!("magnet:?xt=urn:btih:{hex40}%0ahttp://127.0.0.1:9222/json"),
            format!("magnet:?xt=urn:btih:{hex40}%0ahttp://evil:{hex40}"),
            format!("magnet://127.0.0.1:9222/json?xt=urn:btih:{hex40}"),
        ] {
            let parsed = parse_magnet_url(&empty_hash_case);
            assert!(
                parsed.info_hash.is_empty(),
                "parse_magnet_url must yield empty info_hash for {empty_hash_case:?}, got {:?}",
                parsed.info_hash
            );
        }

        // analyze_torrent_source rejects raw newline injection in magnet: URI
        let ctx = ResolverContext {
            allow_magnet_cache: false,
            ..Default::default()
        };
        let injected = format!("magnet:?xt=urn:btih:{hex40}\nhttp://127.0.0.1:9222/json");
        let items = analyze_torrent_source(&injected, None, &ctx).await;
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].status, "error");
    }

    #[test]
    fn parse_torrent_bytes_validates_info_name_bep47_pads_dual_paths_and_nonzero_private() {
        let make_single =
            |name: Option<&[u8]>, name_utf8: Option<&[u8]>, private: Option<BencodeValue>| {
                let mut info = BTreeMap::new();
                info.insert(b"length".to_vec(), BencodeValue::Int(1024));
                info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
                info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0x11; 20]));
                if let Some(n) = name {
                    info.insert(b"name".to_vec(), BencodeValue::Bytes(n.to_vec()));
                }
                if let Some(nu) = name_utf8 {
                    info.insert(b"name.utf-8".to_vec(), BencodeValue::Bytes(nu.to_vec()));
                }
                if let Some(p) = private {
                    info.insert(b"private".to_vec(), p);
                }
                let mut root = BTreeMap::new();
                root.insert(b"info".to_vec(), BencodeValue::Dict(info));
                bencode(&BencodeValue::Dict(root))
            };

        // 1. Unsafe info["name"] values MUST be rejected
        for bad_name in [
            &b""[..],
            &b"."[..],
            &b".."[..],
            &b"../pwn"[..],
            &b"a/b"[..],
            &b"a\\b"[..],
            &b"a\0b"[..],
            &b"a\nb"[..],
            &b"a\x1fb"[..],
            &b"a\x7fb"[..],
            &b"C:evil"[..],
            &b"c:"[..],
        ] {
            let raw = make_single(Some(bad_name), None, None);
            assert!(
                parse_torrent_bytes(&raw).is_err(),
                "info[name]={bad_name:?} must be rejected"
            );
            // Also rejected when hidden in `name` while `name.utf-8` is benign
            let hidden_in_name = make_single(Some(bad_name), Some(b"benign.iso"), None);
            assert!(
                parse_torrent_bytes(&hidden_in_name).is_err(),
                "info[name]={bad_name:?} with benign name.utf-8 must be rejected"
            );
            // Also rejected when hidden in `name.utf-8` while `name` is benign
            let hidden_in_utf8 = make_single(Some(b"benign.iso"), Some(bad_name), None);
            assert!(
                parse_torrent_bytes(&hidden_in_utf8).is_err(),
                "info[name.utf-8]={bad_name:?} with benign name must be rejected"
            );
        }

        // Benign title containing colon MUST be accepted
        let benign_colon = make_single(Some(b"Movie: Part 1"), None, None);
        let meta_colon = parse_torrent_bytes(&benign_colon)
            .expect("benign title with colon like 'Movie: Part 1' must be accepted");
        assert_eq!(meta_colon.total_size, 1024);

        // 2. Traversal inside BEP-47 pad file (`attr = "p"`) MUST be rejected
        let make_multifile = |entry: BTreeMap<Vec<u8>, BencodeValue>| {
            let mut info = BTreeMap::new();
            info.insert(b"name".to_vec(), BencodeValue::Bytes(b"pack".to_vec()));
            info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
            info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0x22; 20]));
            info.insert(
                b"files".to_vec(),
                BencodeValue::List(vec![BencodeValue::Dict(entry)]),
            );
            let mut root = BTreeMap::new();
            root.insert(b"info".to_vec(), BencodeValue::Dict(info));
            bencode(&BencodeValue::Dict(root))
        };

        let mut evil_pad = BTreeMap::new();
        evil_pad.insert(b"attr".to_vec(), BencodeValue::Bytes(b"p".to_vec()));
        evil_pad.insert(b"length".to_vec(), BencodeValue::Int(4096));
        evil_pad.insert(
            b"path".to_vec(),
            BencodeValue::List(vec![
                BencodeValue::Bytes(b"..".to_vec()),
                BencodeValue::Bytes(b"evil.sh".to_vec()),
            ]),
        );
        assert!(
            parse_torrent_bytes(&make_multifile(evil_pad)).is_err(),
            "traversal inside BEP-47 attr='p' pad file must be rejected"
        );

        // 3. Traversal hidden in `path` when `path.utf-8` is benign MUST be rejected (and vice versa)
        let mut hidden_path = BTreeMap::new();
        hidden_path.insert(b"length".to_vec(), BencodeValue::Int(128));
        hidden_path.insert(
            b"path.utf-8".to_vec(),
            BencodeValue::List(vec![
                BencodeValue::Bytes(b"docs".to_vec()),
                BencodeValue::Bytes(b"readme.txt".to_vec()),
            ]),
        );
        hidden_path.insert(
            b"path".to_vec(),
            BencodeValue::List(vec![
                BencodeValue::Bytes(b"..".to_vec()),
                BencodeValue::Bytes(b"pwned.sh".to_vec()),
            ]),
        );
        assert!(
            parse_torrent_bytes(&make_multifile(hidden_path)).is_err(),
            "traversal hidden in `path` when `path.utf-8` is benign must be rejected"
        );

        let mut hidden_utf8_path = BTreeMap::new();
        hidden_utf8_path.insert(b"length".to_vec(), BencodeValue::Int(128));
        hidden_utf8_path.insert(
            b"path".to_vec(),
            BencodeValue::List(vec![BencodeValue::Bytes(b"ok.txt".to_vec())]),
        );
        hidden_utf8_path.insert(
            b"path.utf-8".to_vec(),
            BencodeValue::List(vec![BencodeValue::Bytes(b"bad\nname.txt".to_vec())]),
        );
        assert!(
            parse_torrent_bytes(&make_multifile(hidden_utf8_path)).is_err(),
            "control char in `path.utf-8` when `path` is benign must be rejected"
        );

        // 4. Any non-zero `private` integer (2, -1) MUST be treated as private; 0 is public
        for priv_val in [
            BencodeValue::Int(2),
            BencodeValue::Int(-1),
            BencodeValue::Bytes(b"2".to_vec()),
        ] {
            let raw = make_single(Some(b"secret.iso"), None, Some(priv_val.clone()));
            let meta = parse_torrent_bytes(&raw).unwrap();
            assert!(
                meta.is_private,
                "private={priv_val:?} must set is_private=true"
            );
            assert!(
                is_raw_torrent_private(&raw, &[]),
                "is_raw_torrent_private must return true for private={priv_val:?}"
            );
            assert_eq!(
                inject_trackers_into_torrent(&raw, &[]),
                raw,
                "private={priv_val:?} must NOT receive public trackers"
            );
        }

        for pub_val in [BencodeValue::Int(0), BencodeValue::Bytes(b"0".to_vec())] {
            let raw = make_single(Some(b"public.iso"), None, Some(pub_val.clone()));
            let meta = parse_torrent_bytes(&raw).unwrap();
            assert!(
                !meta.is_private,
                "private={pub_val:?} must set is_private=false"
            );
            assert!(!is_raw_torrent_private(&raw, &[]));
        }
    }

    #[test]
    fn validate_magnet_uri_rejects_fragments_ssrf_params_and_accepts_valid_public_endpoints() {
        let hex40 = "0123456789abcdef0123456789abcdef01234567";

        // Valid public trackers, webseeds, exact source, acceptable source, IPv4/IPv6 peers
        let valid_cases = [
            format!(
                "magnet:?xt=urn:btih:{hex40}&tr=udp%3A%2F%2Ftracker.example.com%3A6969%2Fannounce&ws=https%3A%2F%2Fcdn.example.com%2Ffile.iso&x.pe=93.184.216.34%3A6881"
            ),
            format!(
                "magnet:?xt=urn:btih:{hex40}&tr=wss%3A%2F%2Ftracker.example.com%2Fws&xs=https%3A%2F%2Fmirror.example.com%2Fa.torrent&as=https%3A%2F%2Ffallback.example.com%2Ffile.iso&x.pe=%5B2606%3A4700%3A4700%3A%3A1111%5D%3A6881"
            ),
            format!(
                "magnet:?xt=urn:btih:{hex40}&ws=https%3A%2F%2Fcdn.example.com%2Fmy%20file.iso&x.pe=peer.example.com%3A51413"
            ),
        ];
        for ok_uri in &valid_cases {
            assert!(
                validate_magnet_uri(ok_uri).is_ok(),
                "expected valid magnet URI {ok_uri:?} to succeed"
            );
        }

        // Rejected: fragment smuggling, file://, loopback/metadata SSRF in xs/ws/as/tr/x.pe (mixed case too)
        let bad_cases = [
            format!("magnet:?xt=urn:btih:{hex40}#frag"),
            format!("magnet:?xt=urn:btih:{hex40}#%0ahttp://127.0.0.1:9222/json"),
            format!("magnet:?xt=urn:btih:{hex40}#"),
            format!("magnet:?xt=urn:btih:{hex40}&xs=file%3A%2F%2F%2Fetc%2Fpasswd"),
            format!("magnet:?xt=urn:btih:{hex40}&xs=http%3A%2F%2F127.0.0.1%3A9222%2Fjson"),
            format!(
                "magnet:?xt=urn:btih:{hex40}&XS=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F"
            ),
            format!(
                "magnet:?xt=urn:btih:{hex40}&ws=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F"
            ),
            format!("magnet:?xt=urn:btih:{hex40}&ws=file%3A%2F%2F%2Fetc%2Fhosts"),
            format!("magnet:?xt=urn:btih:{hex40}&as=http%3A%2F%2F%5B%3A%3A1%5D%3A8080%2Ffile"),
            format!("magnet:?xt=urn:btih:{hex40}&as=ftp%3A%2F%2Fcdn.example.com%2Ffile"),
            format!("magnet:?xt=urn:btih:{hex40}&tr=http%3A%2F%2F127.0.0.1%3A9222%2Fjson"),
            format!("magnet:?xt=urn:btih:{hex40}&tr=file%3A%2F%2F%2Fetc%2Fpasswd"),
            format!("magnet:?xt=urn:btih:{hex40}&TR=udp%3A%2F%2F%5B%3A%3A1%5D%3A6969%2Fannounce"),
            format!(
                "magnet:?xt=urn:btih:{hex40}&tr=udp%3A%2F%2Ftracker.example.com%3A0%2Fannounce"
            ),
            format!("magnet:?xt=urn:btih:{hex40}&tr.1=http%3A%2F%2F169.254.169.254%2Fannounce"),
            format!("magnet:?xt=urn:btih:{hex40}&x.pe=127.0.0.1%3A6881"),
            format!("magnet:?xt=urn:btih:{hex40}&X.PE=169.254.169.254%3A80"),
            format!("magnet:?xt=urn:btih:{hex40}&x.pe=%5B%3A%3A1%5D%3A6881"),
            format!("magnet:?xt=urn:btih:{hex40}&x.pe=localhost%3A6881"),
            format!("magnet:?xt=urn:btih:{hex40}&x.pe=93.184.216.34%3A0"),
            format!("magnet:?xt=urn:btih:{hex40}&x.pe=93.184.216.34%3A99999"),
        ];
        for bad in &bad_cases {
            assert!(
                validate_magnet_uri(bad).is_err(),
                "validate_magnet_uri MUST reject {bad:?}"
            );
        }
    }

    #[test]
    fn parse_torrent_bytes_validates_endpoints_and_v2_file_tree_sibling_keys() {
        let make_base_root = || -> BTreeMap<Vec<u8>, BencodeValue> {
            let mut info = BTreeMap::new();
            info.insert(b"length".to_vec(), BencodeValue::Int(1024));
            info.insert(
                b"name".to_vec(),
                BencodeValue::Bytes(b"distro.iso".to_vec()),
            );
            info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
            info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0x33; 20]));
            let mut root = BTreeMap::new();
            root.insert(b"info".to_vec(), BencodeValue::Dict(info));
            root
        };

        // Valid public announce, announce-list, url-list (bytes & list), httpseeds, nodes
        {
            let mut root = make_base_root();
            root.insert(
                b"announce".to_vec(),
                BencodeValue::Bytes(b"udp://tracker.example.com:6969/announce".to_vec()),
            );
            root.insert(
                b"announce-list".to_vec(),
                BencodeValue::List(vec![BencodeValue::List(vec![BencodeValue::Bytes(
                    b"https://tracker.example.com/announce".to_vec(),
                )])]),
            );
            root.insert(
                b"url-list".to_vec(),
                BencodeValue::List(vec![BencodeValue::Bytes(
                    b"https://cdn.example.com/distro.iso".to_vec(),
                )]),
            );
            root.insert(
                b"httpseeds".to_vec(),
                BencodeValue::List(vec![BencodeValue::Bytes(
                    b"https://seed.example.com/seed.php".to_vec(),
                )]),
            );
            root.insert(
                b"nodes".to_vec(),
                BencodeValue::List(vec![
                    BencodeValue::List(vec![
                        BencodeValue::Bytes(b"dht.example.com".to_vec()),
                        BencodeValue::Int(6881),
                    ]),
                    BencodeValue::List(vec![
                        BencodeValue::Bytes(b"2606:4700:4700::1111".to_vec()),
                        BencodeValue::Int(6881),
                    ]),
                ]),
            );
            assert!(parse_torrent_bytes(&bencode(&BencodeValue::Dict(root))).is_ok());

            // BEP-19 single byte string url-list also accepted
            let mut root_single_ul = make_base_root();
            root_single_ul.insert(
                b"url-list".to_vec(),
                BencodeValue::Bytes(b"https://cdn.example.com/distro.iso".to_vec()),
            );
            assert!(parse_torrent_bytes(&bencode(&BencodeValue::Dict(root_single_ul))).is_ok());
        }

        // Unsafe announce / announce-list
        for bad_tr in [
            &b"http://127.0.0.1:9222/json"[..],
            &b"http://169.254.169.254/latest/meta-data/"[..],
            &b"file:///etc/passwd"[..],
            &b"udp://[::1]:6969/announce"[..],
            &b"http://tracker.example.com/a\nb"[..],
            &[0xff, 0xfe][..],
        ] {
            let mut r1 = make_base_root();
            r1.insert(b"announce".to_vec(), BencodeValue::Bytes(bad_tr.to_vec()));
            assert!(
                parse_torrent_bytes(&bencode(&BencodeValue::Dict(r1))).is_err(),
                "announce={bad_tr:?} must be rejected"
            );

            let mut r2 = make_base_root();
            r2.insert(
                b"announce-list".to_vec(),
                BencodeValue::List(vec![BencodeValue::List(vec![BencodeValue::Bytes(
                    bad_tr.to_vec(),
                )])]),
            );
            assert!(
                parse_torrent_bytes(&bencode(&BencodeValue::Dict(r2))).is_err(),
                "announce-list={bad_tr:?} must be rejected"
            );
        }

        // Unsafe url-list (single & list) and httpseeds
        for bad_http in [
            &b"http://127.0.0.1:8080/secret"[..],
            &b"http://169.254.169.254/latest/meta-data/"[..],
            &b"file:///etc/passwd"[..],
            &b"ftp://cdn.example.com/file"[..],
            &b"https://cdn.example.com/a\nb"[..],
        ] {
            let mut r_ul_single = make_base_root();
            r_ul_single.insert(b"url-list".to_vec(), BencodeValue::Bytes(bad_http.to_vec()));
            assert!(
                parse_torrent_bytes(&bencode(&BencodeValue::Dict(r_ul_single))).is_err(),
                "url-list(bytes)={bad_http:?} must be rejected"
            );

            let mut r_ul_list = make_base_root();
            r_ul_list.insert(
                b"url-list".to_vec(),
                BencodeValue::List(vec![BencodeValue::Bytes(bad_http.to_vec())]),
            );
            assert!(
                parse_torrent_bytes(&bencode(&BencodeValue::Dict(r_ul_list))).is_err(),
                "url-list(list)={bad_http:?} must be rejected"
            );

            let mut r_hs = make_base_root();
            r_hs.insert(
                b"httpseeds".to_vec(),
                BencodeValue::List(vec![BencodeValue::Bytes(bad_http.to_vec())]),
            );
            assert!(
                parse_torrent_bytes(&bencode(&BencodeValue::Dict(r_hs))).is_err(),
                "httpseeds={bad_http:?} must be rejected"
            );
        }

        // Unsafe BEP-5 nodes
        for (bad_host, port) in [
            (&b"127.0.0.1"[..], 6881i64),
            (&b"169.254.169.254"[..], 80),
            (&b"localhost"[..], 6881),
            (&b"::1"[..], 6881),
            (&b"::ffff:127.0.0.1"[..], 6881),
            (&b"dht.example.com"[..], 0),
            (&b"dht.example.com"[..], 70000),
            (&b"dht.example.com\n"[..], 6881),
            (&[0xff, 0xfe][..], 6881),
        ] {
            let mut r_nodes = make_base_root();
            r_nodes.insert(
                b"nodes".to_vec(),
                BencodeValue::List(vec![BencodeValue::List(vec![
                    BencodeValue::Bytes(bad_host.to_vec()),
                    BencodeValue::Int(port),
                ])]),
            );
            assert!(
                parse_torrent_bytes(&bencode(&BencodeValue::Dict(r_nodes))).is_err(),
                "nodes=({bad_host:?}, {port}) must be rejected"
            );
        }

        // BEP-52 v2 file tree: dict having BOTH `""` leaf AND sibling `".."` traversal key MUST be rejected!
        let mut leaf_meta = BTreeMap::new();
        leaf_meta.insert(b"length".to_vec(), BencodeValue::Int(128));
        let mut evil_leaf_meta = BTreeMap::new();
        evil_leaf_meta.insert(b"length".to_vec(), BencodeValue::Int(32));
        let mut evil_file = BTreeMap::new();
        evil_file.insert(b"".to_vec(), BencodeValue::Dict(evil_leaf_meta));
        let mut evil_dotdot = BTreeMap::new();
        evil_dotdot.insert(b"pwn.sh".to_vec(), BencodeValue::Dict(evil_file));

        let mut dual_node = BTreeMap::new();
        dual_node.insert(b"".to_vec(), BencodeValue::Dict(leaf_meta));
        dual_node.insert(b"..".to_vec(), BencodeValue::Dict(evil_dotdot));

        let mut ftree = BTreeMap::new();
        ftree.insert(b"benign.txt".to_vec(), BencodeValue::Dict(dual_node));

        let mut info_v2 = BTreeMap::new();
        info_v2.insert(b"meta version".to_vec(), BencodeValue::Int(2));
        info_v2.insert(b"name".to_vec(), BencodeValue::Bytes(b"v2pack".to_vec()));
        info_v2.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
        info_v2.insert(b"file tree".to_vec(), BencodeValue::Dict(ftree));
        let mut root_v2 = BTreeMap::new();
        root_v2.insert(b"info".to_vec(), BencodeValue::Dict(info_v2));
        assert!(
            parse_torrent_bytes(&bencode(&BencodeValue::Dict(root_v2))).is_err(),
            "BEP-52 file tree node with both empty leaf key and sibling '..' MUST be rejected"
        );
    }

    #[test]
    fn tracker_peer_and_dht_validators_reject_percent_encoded_and_legacy_internal_hosts() {
        let hex40 = "0123456789abcdef0123456789abcdef01234567";

        // Valid remote UDP/HTTP/WSS trackers (domain, public IPv4, public IPv6)
        for ok_tr in [
            "udp://tracker.opentrackr.org:1337/announce",
            "udp://93.184.216.34:6969/announce",
            "udp://[2606:4700:4700::1111]:6969/announce",
            "https://tracker.example.com/announce",
            "wss://tracker.example.com/ws",
        ] {
            assert!(
                is_valid_remote_tracker_url(ok_tr),
                "expected valid remote tracker URL {ok_tr:?}"
            );
        }

        // Percent-encoded and legacy-IPv4 internal/loopback UDP trackers MUST be rejected everywhere
        let bad_trackers = [
            "udp://%31%32%37.0.0.1:6969/announce",
            "udp://%6c%6f%63%61%6c%68%6f%73%74:6969/announce",
            "udp://169.254.169.%32%35%34:80/announce",
            "udp://localhost%00.example:6969/announce",
            "udp://0x7f000001:6969/announce",
            "udp://2130706433:6969/announce",
            "udp://0177.0.0.1:6969/announce",
            "udp://127.1:6969/announce",
            "udp://[::ffff:127.0.0.1]:6969/announce",
            "udp://[::1]:6969/announce",
            "http://%31%32%37.0.0.1:6969/announce",
        ];
        for bad_tr in bad_trackers {
            assert!(
                !is_valid_remote_tracker_url(bad_tr),
                "is_valid_remote_tracker_url MUST reject {bad_tr:?}"
            );

            let enc = utf8_percent_encode(bad_tr, NON_ALPHANUMERIC);
            let mag = format!("magnet:?xt=urn:btih:{hex40}&tr={enc}");
            assert!(
                validate_magnet_uri(&mag).is_err(),
                "validate_magnet_uri MUST reject tracker {bad_tr:?}"
            );

            let mut info = BTreeMap::new();
            info.insert(b"length".to_vec(), BencodeValue::Int(128));
            info.insert(b"name".to_vec(), BencodeValue::Bytes(b"pack.bin".to_vec()));
            info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
            info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0x44; 20]));
            let mut root = BTreeMap::new();
            root.insert(b"info".to_vec(), BencodeValue::Dict(info));
            root.insert(
                b"announce".to_vec(),
                BencodeValue::Bytes(bad_tr.as_bytes().to_vec()),
            );
            assert!(
                parse_torrent_bytes(&bencode(&BencodeValue::Dict(root))).is_err(),
                "parse_torrent_bytes MUST reject announce={bad_tr:?}"
            );
        }

        // Percent-encoded hosts in peer addresses and DHT nodes MUST also be rejected
        for bad_peer in [
            "%31%32%37.0.0.1:6881",
            "%6c%6f%63%61%6c%68%6f%73%74:6881",
            "localhost%00.example:6881",
            "example%2ecom:6881",
            "0x7f000001:6881",
        ] {
            assert!(
                !is_valid_remote_peer_addr(bad_peer),
                "is_valid_remote_peer_addr MUST reject {bad_peer:?}"
            );
        }
        for bad_dht in [
            "%31%32%37.0.0.1",
            "%6c%6f%63%61%6c%68%6f%73%74",
            "localhost%00.example",
            "example%2ecom",
            "0x7f000001",
        ] {
            assert!(
                !is_valid_remote_dht_node_host(bad_dht),
                "is_valid_remote_dht_node_host MUST reject {bad_dht:?}"
            );
        }
    }

    #[tokio::test]
    async fn parse_magnet_url_extracts_uppercase_and_dot_indexed_private_trackers() {
        use std::sync::{Arc, Mutex};

        let hex40 = "0123456789abcdef0123456789abcdef01234567";
        let hex64 = "b".repeat(64);
        let priv_tr = "https://priv.example/announce?passkey=SECRET";
        let priv_tr_enc = utf8_percent_encode(priv_tr, NON_ALPHANUMERIC).to_string();

        let cases = [
            format!("magnet:?xt=urn:btih:{hex40}&tr.0={priv_tr_enc}"),
            format!("magnet:?xt=urn:btih:{hex40}&TR={priv_tr_enc}"),
            format!("magnet:?XT.0=urn:btih:{hex40}&TR.1={priv_tr_enc}&DN=SecretPack&XL=2048"),
            format!("magnet:?xt.0=urn:btih:{hex40}&xt.1=urn:btmh:1220{hex64}&tr.0={priv_tr_enc}"),
        ];

        for mag in &cases {
            let parsed = parse_magnet_url(mag);
            assert_eq!(
                parsed.trackers,
                vec![priv_tr.to_string()],
                "parse_magnet_url must extract tracker from {mag:?}"
            );
            assert!(
                looks_like_private_magnet(&parsed.trackers),
                "looks_like_private_magnet must return true for {mag:?}"
            );

            let validated = validate_magnet_uri(mag)
                .unwrap_or_else(|e| panic!("validate_magnet_uri failed for {mag:?}: {e}"));
            assert_eq!(validated.trackers, vec![priv_tr.to_string()]);
            assert!(looks_like_private_magnet(&validated.trackers));

            // Public tracker enrichment MUST leave private magnets untouched
            assert_eq!(
                enrich_magnet_trackers(mag),
                *mag,
                "enrich_magnet_trackers must NOT append public trackers to {mag:?}"
            );

            // RPC magnet prep MUST route into private slot without public enrichment
            let (rpc_url, rpc_is_priv) = crate::torrent_rpc::prepare_rpc_magnet_url(
                mag,
                &crate::torrent_native::NativeTorrentConfig::default(),
            );
            assert!(
                rpc_is_priv,
                "prepare_rpc_magnet_url must mark {mag:?} private"
            );
            assert_eq!(rpc_url, *mag);

            // analyze_torrent_source MUST skip itorrents.org cache lookup entirely
            let checked = Arc::new(Mutex::new(Vec::<String>::new()));
            let checked_c = Arc::clone(&checked);
            let ctx = ResolverContext {
                allow_magnet_cache: true,
                proxy_url: None,
                proxy_required_check: Some(Arc::new(move |u: &str| {
                    checked_c.lock().unwrap().push(u.to_string());
                    true
                })),
                ..Default::default()
            };
            let items = analyze_torrent_source(mag, None, &ctx).await;
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].status, "ready");
            assert!(
                checked.lock().unwrap().is_empty(),
                "private magnet {mag:?} must skip itorrents.org lookup, got {:?}",
                checked.lock().unwrap()
            );
        }

        // Verify uppercase DN and XL were also extracted
        let meta_upper = parse_magnet_url(&cases[2]);
        assert_eq!(meta_upper.name, "SecretPack");
        assert_eq!(meta_upper.size, 2048);
        // Verify hybrid xt.0 + xt.1 extracted both hashes
        let meta_hybrid = parse_magnet_url(&cases[3]);
        assert_eq!(meta_hybrid.info_hash, hex40);
        assert_eq!(meta_hybrid.info_hash_v2, hex64);
    }

    #[test]
    fn parse_torrent_bytes_validates_bep47_symlink_path_in_v1_and_v2() {
        let make_v1_files = |entry: BTreeMap<Vec<u8>, BencodeValue>| {
            let mut info = BTreeMap::new();
            info.insert(b"name".to_vec(), BencodeValue::Bytes(b"pack".to_vec()));
            info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
            info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0x55; 20]));
            info.insert(
                b"files".to_vec(),
                BencodeValue::List(vec![BencodeValue::Dict(entry)]),
            );
            let mut root = BTreeMap::new();
            root.insert(b"info".to_vec(), BencodeValue::Dict(info));
            bencode(&BencodeValue::Dict(root))
        };

        let make_v2_leaf = |leaf_dict: BTreeMap<Vec<u8>, BencodeValue>| {
            let mut file_node = BTreeMap::new();
            file_node.insert(b"".to_vec(), BencodeValue::Dict(leaf_dict));
            let mut ftree = BTreeMap::new();
            ftree.insert(b"link.txt".to_vec(), BencodeValue::Dict(file_node));
            let mut info = BTreeMap::new();
            info.insert(b"meta version".to_vec(), BencodeValue::Int(2));
            info.insert(b"name".to_vec(), BencodeValue::Bytes(b"v2sym".to_vec()));
            info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
            info.insert(b"file tree".to_vec(), BencodeValue::Dict(ftree));
            let mut root = BTreeMap::new();
            root.insert(b"info".to_vec(), BencodeValue::Dict(info));
            bencode(&BencodeValue::Dict(root))
        };

        let bad_symlinks = [
            BencodeValue::List(vec![
                BencodeValue::Bytes(b"..".to_vec()),
                BencodeValue::Bytes(b"etc".to_vec()),
                BencodeValue::Bytes(b"passwd".to_vec()),
            ]),
            BencodeValue::List(vec![
                BencodeValue::Bytes(b"".to_vec()),
                BencodeValue::Bytes(b"etc".to_vec()),
                BencodeValue::Bytes(b"passwd".to_vec()),
            ]),
            BencodeValue::List(vec![BencodeValue::Bytes(b"/etc/passwd".to_vec())]),
            BencodeValue::List(vec![
                BencodeValue::Bytes(b"C:".to_vec()),
                BencodeValue::Bytes(b"Windows".to_vec()),
            ]),
            BencodeValue::List(vec![]),
            BencodeValue::Bytes(b"/etc/passwd".to_vec()),
        ];

        // 1. v1 multi-file: traversal symlink path (with attr="l", without attr, and smuggled in attr="pl" pad file)
        for bad_sym in &bad_symlinks {
            for attr_opt in [Some(&b"l"[..]), None, Some(&b"pl"[..])] {
                let mut e = BTreeMap::new();
                e.insert(b"length".to_vec(), BencodeValue::Int(0));
                e.insert(
                    b"path".to_vec(),
                    BencodeValue::List(vec![BencodeValue::Bytes(b"safe.txt".to_vec())]),
                );
                if let Some(a) = attr_opt {
                    e.insert(b"attr".to_vec(), BencodeValue::Bytes(a.to_vec()));
                }
                e.insert(b"symlink path".to_vec(), bad_sym.clone());
                assert!(
                    parse_torrent_bytes(&make_v1_files(e)).is_err(),
                    "v1 symlink path={bad_sym:?} attr={attr_opt:?} MUST be rejected"
                );
            }
        }

        // 2. v1 multi-file: attr="l" (and attr="pl") missing `symlink path` MUST be rejected
        for attr in [&b"l"[..], &b"pl"[..]] {
            let mut missing = BTreeMap::new();
            missing.insert(b"length".to_vec(), BencodeValue::Int(0));
            missing.insert(
                b"path".to_vec(),
                BencodeValue::List(vec![BencodeValue::Bytes(b"safe.txt".to_vec())]),
            );
            missing.insert(b"attr".to_vec(), BencodeValue::Bytes(attr.to_vec()));
            assert!(
                parse_torrent_bytes(&make_v1_files(missing)).is_err(),
                "v1 attr={attr:?} missing symlink path MUST be rejected"
            );
        }

        // 3. v1 multi-file: valid safe relative symlink path MUST be accepted
        {
            let mut ok = BTreeMap::new();
            ok.insert(b"length".to_vec(), BencodeValue::Int(0));
            ok.insert(
                b"path".to_vec(),
                BencodeValue::List(vec![BencodeValue::Bytes(b"alias.txt".to_vec())]),
            );
            ok.insert(b"attr".to_vec(), BencodeValue::Bytes(b"l".to_vec()));
            ok.insert(
                b"symlink path".to_vec(),
                BencodeValue::List(vec![
                    BencodeValue::Bytes(b"subdir".to_vec()),
                    BencodeValue::Bytes(b"target.txt".to_vec()),
                ]),
            );
            assert!(parse_torrent_bytes(&make_v1_files(ok)).is_ok());
        }

        // 4. v2 file tree: traversal symlink path (WITHOUT length key and WITH length key) MUST be rejected
        for bad_sym in &bad_symlinks {
            for with_length in [false, true] {
                let mut leaf = BTreeMap::new();
                if with_length {
                    leaf.insert(b"length".to_vec(), BencodeValue::Int(0));
                }
                leaf.insert(b"attr".to_vec(), BencodeValue::Bytes(b"l".to_vec()));
                leaf.insert(b"symlink path".to_vec(), bad_sym.clone());
                assert!(
                    parse_torrent_bytes(&make_v2_leaf(leaf)).is_err(),
                    "v2 symlink path={bad_sym:?} with_length={with_length} MUST be rejected"
                );
            }
        }

        // 5. v2 file tree: attr="l" missing `symlink path` (without length key) MUST be rejected
        {
            let mut leaf_missing = BTreeMap::new();
            leaf_missing.insert(b"attr".to_vec(), BencodeValue::Bytes(b"l".to_vec()));
            assert!(
                parse_torrent_bytes(&make_v2_leaf(leaf_missing)).is_err(),
                "v2 attr='l' missing symlink path MUST be rejected"
            );
        }

        // 6. v2 file tree: valid safe relative symlink path (without length key) MUST be accepted
        {
            let mut leaf_ok = BTreeMap::new();
            leaf_ok.insert(b"attr".to_vec(), BencodeValue::Bytes(b"l".to_vec()));
            leaf_ok.insert(
                b"symlink path".to_vec(),
                BencodeValue::List(vec![
                    BencodeValue::Bytes(b"subdir".to_vec()),
                    BencodeValue::Bytes(b"target.txt".to_vec()),
                ]),
            );
            assert!(parse_torrent_bytes(&make_v2_leaf(leaf_ok)).is_ok());
        }
    }

    #[tokio::test]
    async fn tracker_scrape_http_and_bep15_udp_validate_responses_ssrf_and_privacy_guards() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let ih_hex = "0123456789abcdef0123456789abcdef01234567";
        let ih_raw = hex::decode(ih_hex).unwrap();

        // 1. Mock local HTTP tracker serving BEP-48 /scrape bencode
        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_port = http_listener.local_addr().unwrap().port();
        let http_hits = Arc::new(AtomicUsize::new(0));
        let http_hits_srv = Arc::clone(&http_hits);
        let ih_http = ih_raw.clone();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = http_listener.accept().await {
                http_hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                assert!(
                    first_line.starts_with("GET /scrape?info_hash="),
                    "expected BEP-48 /scrape request, got: {first_line}"
                );

                let mut entry = BTreeMap::new();
                entry.insert(b"complete".to_vec(), BencodeValue::Int(42));
                entry.insert(b"downloaded".to_vec(), BencodeValue::Int(1000));
                entry.insert(b"incomplete".to_vec(), BencodeValue::Int(7));
                let mut files = BTreeMap::new();
                files.insert(ih_http.clone(), BencodeValue::Dict(entry));
                let mut root = BTreeMap::new();
                root.insert(b"files".to_vec(), BencodeValue::Dict(files));
                let body = bencode(&BencodeValue::Dict(root));

                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(header.as_bytes()).await;
                let _ = sock.write_all(&body).await;
            }
        });

        // 2. Mock local BEP-15 UDP tracker server
        let udp_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = udp_srv.local_addr().unwrap().port();
        let udp_hits = Arc::new(AtomicUsize::new(0));
        let udp_hits_srv = Arc::clone(&udp_hits);
        let ih_udp = ih_raw.clone();

        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            let conn_id: u64 = 0x1122_3344_5566_7788;
            while let Ok((n, peer)) = udp_srv.recv_from(&mut buf).await {
                udp_hits_srv.fetch_add(1, Ordering::SeqCst);
                if n == 16 {
                    let proto = u64::from_be_bytes(buf[0..8].try_into().unwrap());
                    let action = u32::from_be_bytes(buf[8..12].try_into().unwrap());
                    let tx = &buf[12..16];
                    if proto == BEP15_PROTOCOL_ID && action == 0 {
                        let mut resp = [0u8; 16];
                        resp[0..4].copy_from_slice(&0u32.to_be_bytes());
                        resp[4..8].copy_from_slice(tx);
                        resp[8..16].copy_from_slice(&conn_id.to_be_bytes());
                        let _ = udp_srv.send_to(&resp, peer).await;
                    }
                } else if n == 36 {
                    let cid = u64::from_be_bytes(buf[0..8].try_into().unwrap());
                    let action = u32::from_be_bytes(buf[8..12].try_into().unwrap());
                    let tx = &buf[12..16];
                    if cid == conn_id && action == 2 && buf[16..36] == ih_udp[..] {
                        let mut resp = [0u8; 20];
                        resp[0..4].copy_from_slice(&2u32.to_be_bytes());
                        resp[4..8].copy_from_slice(tx);
                        resp[8..12].copy_from_slice(&128u32.to_be_bytes()); // seeders
                        resp[12..16].copy_from_slice(&999u32.to_be_bytes()); // completed
                        resp[16..20].copy_from_slice(&19u32.to_be_bytes()); // leechers
                        let _ = udp_srv.send_to(&resp, peer).await;
                    }
                }
            }
        });

        // 3. Mock BEP-15 UDP tracker that returns a MISMATCHED transaction ID (must be rejected!)
        let bad_udp_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bad_udp_port = bad_udp_srv.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            while let Ok((n, peer)) = bad_udp_srv.recv_from(&mut buf).await {
                if n >= 16 {
                    let tx = u32::from_be_bytes(buf[12..16].try_into().unwrap());
                    let mut resp = [0u8; 16];
                    resp[0..4].copy_from_slice(&0u32.to_be_bytes());
                    resp[4..8].copy_from_slice(&tx.wrapping_add(1).to_be_bytes());
                    resp[8..16].copy_from_slice(&0xDEAD_BEEFu64.to_be_bytes());
                    let _ = bad_udp_srv.send_to(&resp, peer).await;
                }
            }
        });

        let http_tracker = format!("http://127.0.0.1:{http_port}/announce");
        let udp_tracker = format!("udp://127.0.0.1:{udp_port}/announce");
        let bad_udp_tracker = format!("udp://127.0.0.1:{bad_udp_port}/announce");

        // A. Private torrents and Always-Proxy mode MUST fail closed with ZERO packets!
        assert_eq!(
            scrape_torrent_trackers_inner(
                ih_hex,
                &[http_tracker.clone(), udp_tracker.clone()],
                true,
                "auto_rotate",
                None,
                None,
                true,
            )
            .await,
            None
        );
        assert_eq!(
            scrape_torrent_trackers_inner(
                ih_hex,
                &[http_tracker.clone(), udp_tracker.clone()],
                false,
                "always_proxy",
                None,
                None,
                true,
            )
            .await,
            None
        );
        assert_eq!(http_hits.load(Ordering::SeqCst), 0);
        assert_eq!(udp_hits.load(Ordering::SeqCst), 0);

        // B. Public API SSRF guard MUST block loopback HTTP and UDP trackers with ZERO packets!
        assert_eq!(
            scrape_torrent_trackers(
                ih_hex,
                &[http_tracker.clone(), udp_tracker.clone()],
                false,
                "off",
            )
            .await,
            None
        );
        assert_eq!(http_hits.load(Ordering::SeqCst), 0);
        assert_eq!(udp_hits.load(Ordering::SeqCst), 0);

        // C. HTTP /announce -> /scrape succeeds and parses bencode complete/incomplete
        assert_eq!(
            scrape_torrent_trackers_inner(ih_hex, &[http_tracker], false, "off", None, None, true,)
                .await,
            Some((42, 7))
        );
        assert_eq!(http_hits.load(Ordering::SeqCst), 1);

        // D. BEP-15 UDP connect + scrape succeeds with transaction-ID validation
        assert_eq!(
            scrape_torrent_trackers_inner(ih_hex, &[udp_tracker], false, "off", None, None, true,)
                .await,
            Some((128, 19))
        );
        assert_eq!(udp_hits.load(Ordering::SeqCst), 2);

        // E. Mismatched BEP-15 UDP transaction ID is rejected
        assert_eq!(
            scrape_torrent_trackers_inner(
                ih_hex,
                &[bad_udp_tracker],
                false,
                "off",
                None,
                None,
                true,
            )
            .await,
            None
        );

        // F. analyze_torrent_source skips scraping for private torrents and always_proxy mode
        let priv_raw = build_sample_v1_torrent(true);
        let pub_raw = build_sample_v1_torrent(false);
        let mut ctx_always = ResolverContext {
            allow_magnet_cache: false,
            ..Default::default()
        };
        ctx_always.settings.proxy_mode = "always_proxy".into();
        let items_priv = analyze_torrent_source(
            "priv.torrent",
            Some(&priv_raw),
            &ResolverContext {
                allow_magnet_cache: false,
                ..Default::default()
            },
        )
        .await;
        assert_eq!(items_priv.len(), 1);
        assert!(items_priv[0].uploader.is_empty());

        let items_always = analyze_torrent_source("pub.torrent", Some(&pub_raw), &ctx_always).await;
        assert_eq!(items_always.len(), 1);
        assert!(items_always[0].uploader.is_empty());
    }

    #[tokio::test]
    async fn tracker_scrape_blocks_passkey_torrents_skips_udp_when_proxied_and_falls_back_across_udp_addrs()
     {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let ih_hex = "0123456789abcdef0123456789abcdef01234567";
        let ih_raw: [u8; 20] = hex::decode(ih_hex).unwrap().try_into().unwrap();

        // 1. Mock HTTP proxy server returning BEP-48 scrape bencode
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let proxy_hits = Arc::new(AtomicUsize::new(0));
        let proxy_hits_srv = Arc::clone(&proxy_hits);
        let ih_proxy = ih_raw.to_vec();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = proxy_listener.accept().await {
                proxy_hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;

                let mut entry = BTreeMap::new();
                entry.insert(b"complete".to_vec(), BencodeValue::Int(77));
                entry.insert(b"incomplete".to_vec(), BencodeValue::Int(5));
                let mut files = BTreeMap::new();
                files.insert(ih_proxy.clone(), BencodeValue::Dict(entry));
                let mut root = BTreeMap::new();
                root.insert(b"files".to_vec(), BencodeValue::Dict(files));
                let body = bencode(&BencodeValue::Dict(root));

                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&body).await;
            }
        });

        // 2. Mock local BEP-15 UDP tracker
        let udp_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_srv.local_addr().unwrap();
        let udp_hits = Arc::new(AtomicUsize::new(0));
        let udp_hits_srv = Arc::clone(&udp_hits);
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            let conn_id: u64 = 0x2233_4455_6677_8899;
            while let Ok((n, peer)) = udp_srv.recv_from(&mut buf).await {
                udp_hits_srv.fetch_add(1, Ordering::SeqCst);
                if n == 16 {
                    let tx = &buf[12..16];
                    let mut resp = [0u8; 16];
                    resp[0..4].copy_from_slice(&0u32.to_be_bytes());
                    resp[4..8].copy_from_slice(tx);
                    resp[8..16].copy_from_slice(&conn_id.to_be_bytes());
                    let _ = udp_srv.send_to(&resp, peer).await;
                } else if n == 36 {
                    let tx = &buf[12..16];
                    let mut resp = [0u8; 20];
                    resp[0..4].copy_from_slice(&2u32.to_be_bytes());
                    resp[4..8].copy_from_slice(tx);
                    resp[8..12].copy_from_slice(&99u32.to_be_bytes());
                    resp[12..16].copy_from_slice(&100u32.to_be_bytes());
                    resp[16..20].copy_from_slice(&11u32.to_be_bytes());
                    let _ = udp_srv.send_to(&resp, peer).await;
                }
            }
        });

        // A. Passkey tracker WITHOUT private=1 flag MUST skip scrape with ZERO network hits
        let passkey_tracker =
            format!("http://127.0.0.1:{proxy_port}/0123456789abcdef0123456789abcdef/announce");
        assert_eq!(
            scrape_torrent_trackers_inner(
                ih_hex,
                &[passkey_tracker],
                false,
                "off",
                None,
                None,
                true,
            )
            .await,
            None
        );
        assert_eq!(proxy_hits.load(Ordering::SeqCst), 0);

        // B. When proxy_url is configured, UDP trackers MUST be skipped (0 UDP hits) while HTTP routes via proxy!
        let proxy_url = format!("http://127.0.0.1:{proxy_port}");
        let udp_tracker = format!("udp://127.0.0.1:{}/announce", udp_addr.port());
        assert_eq!(
            scrape_torrent_trackers_inner(
                ih_hex,
                std::slice::from_ref(&udp_tracker),
                false,
                "auto_rotate",
                Some(&proxy_url),
                None,
                true,
            )
            .await,
            None
        );
        assert_eq!(
            udp_hits.load(Ordering::SeqCst),
            0,
            "proxied scrape must NEVER send direct UDP packets"
        );

        let proxied_http_res = scrape_torrent_trackers_inner(
            ih_hex,
            &[
                udp_tracker,
                "http://tracker.example.org/announce".to_string(),
            ],
            false,
            "always_proxy",
            Some(&proxy_url),
            None,
            true,
        )
        .await;
        assert_eq!(proxied_http_res, Some((77, 5)));
        assert_eq!(udp_hits.load(Ordering::SeqCst), 0);
        assert_eq!(proxy_hits.load(Ordering::SeqCst), 1);

        // C. scrape_udp_addrs falls back from dead/unresponsive first address to working IPv4 address!
        let dead_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_sock.local_addr().unwrap();
        // Keep `dead_sock` open without reading so packets time out / fail, forcing fallback to `udp_addr`
        let res = scrape_udp_addrs(
            &[dead_addr, udp_addr],
            &ih_raw,
            None,
            Duration::from_millis(120),
        )
        .await;
        drop(dead_sock);
        assert_eq!(res, Some((99, 11)));
    }

    #[test]
    fn bdecode_rejects_non_canonical_ints_and_lengths_and_malformed_torrents() {
        for bad in [
            b"i03e".as_slice(),
            b"i+5e".as_slice(),
            b"i-0e".as_slice(),
            b"i-03e".as_slice(),
            b"ie".as_slice(),
            b"0005:hello".as_slice(),
            b"00:".as_slice(),
        ] {
            assert!(
                bdecode_with_info_span(bad).is_err(),
                "non-canonical bencode {:?} MUST be rejected",
                String::from_utf8_lossy(bad)
            );
        }
        // Canonical zero and negative ints remain valid
        assert_eq!(bdecode_with_info_span(b"i0e").unwrap().0.as_int(), Some(0));
        assert_eq!(
            bdecode_with_info_span(b"i-42e").unwrap().0.as_int(),
            Some(-42)
        );
        assert_eq!(
            bdecode_with_info_span(b"0:").unwrap().0.as_bytes(),
            Some(b"".as_slice())
        );

        // Empty info dict rejected
        assert!(parse_torrent_bytes(b"d4:infodee").is_err());

        // Negative single-file length rejected
        let mut neg_info = BTreeMap::new();
        neg_info.insert(b"name".to_vec(), BencodeValue::Bytes(b"a.bin".to_vec()));
        neg_info.insert(b"length".to_vec(), BencodeValue::Int(-1));
        neg_info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
        neg_info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0u8; 20]));
        let mut neg_root = BTreeMap::new();
        neg_root.insert(b"info".to_vec(), BencodeValue::Dict(neg_info));
        assert!(parse_torrent_bytes(&bencode(&BencodeValue::Dict(neg_root))).is_err());

        // v1 pieces not multiple of 20 rejected
        let mut bad_pieces_info = BTreeMap::new();
        bad_pieces_info.insert(b"name".to_vec(), BencodeValue::Bytes(b"a.bin".to_vec()));
        bad_pieces_info.insert(b"length".to_vec(), BencodeValue::Int(128));
        bad_pieces_info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
        bad_pieces_info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0u8; 19]));
        let mut bad_pieces_root = BTreeMap::new();
        bad_pieces_root.insert(b"info".to_vec(), BencodeValue::Dict(bad_pieces_info));
        assert!(parse_torrent_bytes(&bencode(&BencodeValue::Dict(bad_pieces_root))).is_err());

        // v2 non-power-of-two piece length rejected
        let mut bad_v2_info = BTreeMap::new();
        bad_v2_info.insert(b"name".to_vec(), BencodeValue::Bytes(b"a.bin".to_vec()));
        bad_v2_info.insert(b"meta version".to_vec(), BencodeValue::Int(2));
        bad_v2_info.insert(b"piece length".to_vec(), BencodeValue::Int(20000));
        let mut leaf = BTreeMap::new();
        leaf.insert(b"length".to_vec(), BencodeValue::Int(128));
        let mut empty_k = BTreeMap::new();
        empty_k.insert(Vec::new(), BencodeValue::Dict(leaf));
        let mut ftree = BTreeMap::new();
        ftree.insert(b"a.bin".to_vec(), BencodeValue::Dict(empty_k));
        bad_v2_info.insert(b"file tree".to_vec(), BencodeValue::Dict(ftree));
        let mut bad_v2_root = BTreeMap::new();
        bad_v2_root.insert(b"info".to_vec(), BencodeValue::Dict(bad_v2_info));
        assert!(parse_torrent_bytes(&bencode(&BencodeValue::Dict(bad_v2_root))).is_err());
    }

    #[test]
    fn bep47_pad_files_preserve_raw_index_and_translate_logical_indices() {
        let mk_file = |parts: &[&[u8]], len: i64, pad_attr: bool| {
            let mut d = BTreeMap::new();
            if pad_attr {
                d.insert(b"attr".to_vec(), BencodeValue::Bytes(b"p".to_vec()));
            }
            d.insert(b"length".to_vec(), BencodeValue::Int(len));
            d.insert(
                b"path".to_vec(),
                BencodeValue::List(
                    parts
                        .iter()
                        .map(|p| BencodeValue::Bytes((*p).to_vec()))
                        .collect(),
                ),
            );
            BencodeValue::Dict(d)
        };
        let mut info = BTreeMap::new();
        info.insert(
            b"name".to_vec(),
            BencodeValue::Bytes(b"bep47-pack".to_vec()),
        );
        info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
        info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0x11; 20]));
        info.insert(
            b"files".to_vec(),
            BencodeValue::List(vec![
                mk_file(&[b"alpha.bin"], 12000, false),   // raw 0 -> logical 0
                mk_file(&[b".pad", b"4384"], 4384, true), // raw 1 -> skipped
                mk_file(&[b"sub", b"beta.bin"], 10000, false), // raw 2 -> logical 1
                mk_file(&[b".pad", b"6384"], 6384, false), // raw 3 -> skipped (.pad path)
                mk_file(&[b"gamma.bin"], 8192, false),    // raw 4 -> logical 2
            ]),
        );
        let mut root = BTreeMap::new();
        root.insert(b"info".to_vec(), BencodeValue::Dict(info));
        let raw = bencode(&BencodeValue::Dict(root));

        let meta = parse_torrent_bytes(&raw).unwrap();
        assert_eq!(meta.raw_file_count, 5);
        assert_eq!(meta.files.len(), 3);
        assert_eq!(meta.files[0].path, "alpha.bin");
        assert_eq!(meta.files[0].raw_index, 0);
        assert_eq!(meta.files[1].path, "sub/beta.bin");
        assert_eq!(meta.files[1].raw_index, 2);
        assert_eq!(meta.files[2].path, "gamma.bin");
        assert_eq!(meta.files[2].raw_index, 4);

        assert_eq!(
            translate_logical_file_indices(&meta, &[2, 0, 2]).unwrap(),
            vec![0, 4]
        );
        assert_eq!(
            translate_logical_file_indices(&meta, &[1]).unwrap(),
            vec![2]
        );
        assert!(translate_logical_file_indices(&meta, &[]).is_err());
        assert!(translate_logical_file_indices(&meta, &[3]).is_err());

        // Multi-file pure v2 `file tree` assigns sequential raw_index and raw_file_count
        let mk_v2_leaf = |len: i64| {
            let mut m = BTreeMap::new();
            m.insert(b"length".to_vec(), BencodeValue::Int(len));
            let mut node = BTreeMap::new();
            node.insert(Vec::new(), BencodeValue::Dict(m));
            BencodeValue::Dict(node)
        };
        let mut ftree = BTreeMap::new();
        ftree.insert(b"a.bin".to_vec(), mk_v2_leaf(1024));
        ftree.insert(b"b.bin".to_vec(), mk_v2_leaf(2048));
        let mut info_v2 = BTreeMap::new();
        info_v2.insert(b"meta version".to_vec(), BencodeValue::Int(2));
        info_v2.insert(b"name".to_vec(), BencodeValue::Bytes(b"v2-multi".to_vec()));
        info_v2.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
        info_v2.insert(b"file tree".to_vec(), BencodeValue::Dict(ftree));
        let mut root_v2 = BTreeMap::new();
        root_v2.insert(b"info".to_vec(), BencodeValue::Dict(info_v2));
        let meta_v2 = parse_torrent_bytes(&bencode(&BencodeValue::Dict(root_v2))).unwrap();
        assert_eq!(meta_v2.raw_file_count, 2);
        assert_eq!(meta_v2.files.len(), 2);
        assert_eq!(meta_v2.files[0].raw_index, 0);
        assert_eq!(meta_v2.files[1].raw_index, 1);
    }

    #[test]
    fn v2_file_tree_rejects_negative_lengths_non_dict_children_and_missing_non_symlink_lengths() {
        let wrap_v2 = |ftree: BTreeMap<Vec<u8>, BencodeValue>| -> Vec<u8> {
            let mut info = BTreeMap::new();
            info.insert(b"meta version".to_vec(), BencodeValue::Int(2));
            info.insert(b"name".to_vec(), BencodeValue::Bytes(b"v2-test".to_vec()));
            info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
            info.insert(b"file tree".to_vec(), BencodeValue::Dict(ftree));
            let mut root = BTreeMap::new();
            root.insert(b"info".to_vec(), BencodeValue::Dict(info));
            bencode(&BencodeValue::Dict(root))
        };

        // 1. Negative file length MUST be rejected (never clamped to 0)
        {
            let mut leaf = BTreeMap::new();
            leaf.insert(b"length".to_vec(), BencodeValue::Int(-1024));
            let mut node = BTreeMap::new();
            node.insert(Vec::new(), BencodeValue::Dict(leaf));
            let mut ftree = BTreeMap::new();
            ftree.insert(b"bad.bin".to_vec(), BencodeValue::Dict(node));
            let err = parse_torrent_bytes(&wrap_v2(ftree))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("negative file length"),
                "expected negative file length error, got: {err}"
            );
        }

        // 2. Non-dict file tree child (directory/file key) MUST be rejected
        {
            let mut ftree = BTreeMap::new();
            ftree.insert(b"corrupt".to_vec(), BencodeValue::Int(123));
            assert!(parse_torrent_bytes(&wrap_v2(ftree)).is_err());
        }

        // 3. Non-dict leaf "" entry MUST be rejected
        {
            let mut node = BTreeMap::new();
            node.insert(Vec::new(), BencodeValue::Bytes(b"not-a-dict".to_vec()));
            let mut ftree = BTreeMap::new();
            ftree.insert(b"badleaf.bin".to_vec(), BencodeValue::Dict(node));
            assert!(parse_torrent_bytes(&wrap_v2(ftree)).is_err());
        }

        // 4. Non-symlink leaf "" missing length MUST be rejected
        {
            let mut leaf = BTreeMap::new();
            leaf.insert(b"pieces root".to_vec(), BencodeValue::Bytes(vec![0u8; 32]));
            let mut node = BTreeMap::new();
            node.insert(Vec::new(), BencodeValue::Dict(leaf));
            let mut ftree = BTreeMap::new();
            ftree.insert(b"nolength.bin".to_vec(), BencodeValue::Dict(node));
            assert!(parse_torrent_bytes(&wrap_v2(ftree)).is_err());
        }

        // 5. Non-symlink leaf "" with non-integer length MUST be rejected
        {
            let mut leaf = BTreeMap::new();
            leaf.insert(b"length".to_vec(), BencodeValue::Bytes(b"100".to_vec()));
            let mut node = BTreeMap::new();
            node.insert(Vec::new(), BencodeValue::Dict(leaf));
            let mut ftree = BTreeMap::new();
            ftree.insert(b"strlength.bin".to_vec(), BencodeValue::Dict(node));
            assert!(parse_torrent_bytes(&wrap_v2(ftree)).is_err());
        }

        // 6. Valid BEP 47 symlink leaf "" without length alongside a regular file stays accepted
        {
            let mut reg_leaf = BTreeMap::new();
            reg_leaf.insert(b"length".to_vec(), BencodeValue::Int(512));
            let mut reg_node = BTreeMap::new();
            reg_node.insert(Vec::new(), BencodeValue::Dict(reg_leaf));

            let mut sym_leaf = BTreeMap::new();
            sym_leaf.insert(b"attr".to_vec(), BencodeValue::Bytes(b"l".to_vec()));
            sym_leaf.insert(
                b"symlink path".to_vec(),
                BencodeValue::List(vec![BencodeValue::Bytes(b"real.bin".to_vec())]),
            );
            let mut sym_node = BTreeMap::new();
            sym_node.insert(Vec::new(), BencodeValue::Dict(sym_leaf));

            let mut ftree = BTreeMap::new();
            ftree.insert(b"real.bin".to_vec(), BencodeValue::Dict(reg_node));
            ftree.insert(b"link.bin".to_vec(), BencodeValue::Dict(sym_node));
            let meta = parse_torrent_bytes(&wrap_v2(ftree)).unwrap();
            assert_eq!(meta.files.len(), 1);
            assert_eq!(meta.files[0].path, "real.bin");
            assert_eq!(meta.files[0].size, 512);
        }
    }

    #[test]
    fn parse_torrent_bytes_validates_hybrid_single_file_length_and_bep47_pad_lengths() {
        let make_single_file_hybrid = |v1_length: BencodeValue| -> Vec<u8> {
            let mut leaf = BTreeMap::new();
            leaf.insert(b"length".to_vec(), BencodeValue::Int(512));
            let mut node = BTreeMap::new();
            node.insert(Vec::new(), BencodeValue::Dict(leaf));
            let mut ftree = BTreeMap::new();
            ftree.insert(b"file.bin".to_vec(), BencodeValue::Dict(node));

            let mut info = BTreeMap::new();
            info.insert(b"meta version".to_vec(), BencodeValue::Int(2));
            info.insert(b"name".to_vec(), BencodeValue::Bytes(b"file.bin".to_vec()));
            info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
            info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0x22; 20]));
            info.insert(b"length".to_vec(), v1_length);
            info.insert(b"file tree".to_vec(), BencodeValue::Dict(ftree));

            let mut root = BTreeMap::new();
            root.insert(b"info".to_vec(), BencodeValue::Dict(info));
            bencode(&BencodeValue::Dict(root))
        };

        // 1. Valid single-file hybrid with non-negative v1 info["length"] succeeds
        let ok_meta =
            parse_torrent_bytes(&make_single_file_hybrid(BencodeValue::Int(512))).unwrap();
        assert_eq!(ok_meta.total_size, 512);

        // 2. Single-file hybrid with negative v1 info["length"] MUST be rejected
        let neg_err = parse_torrent_bytes(&make_single_file_hybrid(BencodeValue::Int(-1)))
            .unwrap_err()
            .to_string();
        assert!(
            neg_err.contains("negative file length"),
            "expected negative file length error, got: {neg_err}"
        );

        // 3. Single-file hybrid with non-integer v1 info["length"] MUST be rejected
        let str_err = parse_torrent_bytes(&make_single_file_hybrid(BencodeValue::Bytes(
            b"512".to_vec(),
        )))
        .unwrap_err()
        .to_string();
        assert!(
            str_err.contains("missing or non-integer length"),
            "expected missing/non-integer length error, got: {str_err}"
        );

        // 4. v1 multi-file BEP 47 pad entries with negative, non-integer, or missing length MUST be rejected
        let make_v1_with_pad = |pad_entry: BTreeMap<Vec<u8>, BencodeValue>| -> Vec<u8> {
            let mut real = BTreeMap::new();
            real.insert(b"length".to_vec(), BencodeValue::Int(1024));
            real.insert(
                b"path".to_vec(),
                BencodeValue::List(vec![BencodeValue::Bytes(b"real.bin".to_vec())]),
            );
            let mut info = BTreeMap::new();
            info.insert(b"name".to_vec(), BencodeValue::Bytes(b"pad-pack".to_vec()));
            info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
            info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0x33; 20]));
            info.insert(
                b"files".to_vec(),
                BencodeValue::List(vec![
                    BencodeValue::Dict(real),
                    BencodeValue::Dict(pad_entry),
                ]),
            );
            let mut root = BTreeMap::new();
            root.insert(b"info".to_vec(), BencodeValue::Dict(info));
            bencode(&BencodeValue::Dict(root))
        };

        // 4a. attr="p" pad entry with negative length
        {
            let mut pad = BTreeMap::new();
            pad.insert(b"attr".to_vec(), BencodeValue::Bytes(b"p".to_vec()));
            pad.insert(b"length".to_vec(), BencodeValue::Int(-1));
            pad.insert(
                b"path".to_vec(),
                BencodeValue::List(vec![
                    BencodeValue::Bytes(b".pad".to_vec()),
                    BencodeValue::Bytes(b"1".to_vec()),
                ]),
            );
            let err = parse_torrent_bytes(&make_v1_with_pad(pad))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("negative file length"),
                "expected negative file length error on BEP 47 pad entry, got: {err}"
            );
        }

        // 4b. attr="p" pad entry with non-integer length
        {
            let mut pad = BTreeMap::new();
            pad.insert(b"attr".to_vec(), BencodeValue::Bytes(b"p".to_vec()));
            pad.insert(b"length".to_vec(), BencodeValue::Bytes(b"4096".to_vec()));
            pad.insert(
                b"path".to_vec(),
                BencodeValue::List(vec![
                    BencodeValue::Bytes(b".pad".to_vec()),
                    BencodeValue::Bytes(b"4096".to_vec()),
                ]),
            );
            assert!(parse_torrent_bytes(&make_v1_with_pad(pad)).is_err());
        }

        // 4c. attr="p" pad entry missing length
        {
            let mut pad = BTreeMap::new();
            pad.insert(b"attr".to_vec(), BencodeValue::Bytes(b"p".to_vec()));
            pad.insert(
                b"path".to_vec(),
                BencodeValue::List(vec![
                    BencodeValue::Bytes(b".pad".to_vec()),
                    BencodeValue::Bytes(b"0".to_vec()),
                ]),
            );
            assert!(parse_torrent_bytes(&make_v1_with_pad(pad)).is_err());
        }

        // 4d. .pad path entry (without attr="p") with negative length
        {
            let mut pad = BTreeMap::new();
            pad.insert(b"length".to_vec(), BencodeValue::Int(-16));
            pad.insert(
                b"path".to_vec(),
                BencodeValue::List(vec![
                    BencodeValue::Bytes(b".pad".to_vec()),
                    BencodeValue::Bytes(b"16".to_vec()),
                ]),
            );
            assert!(parse_torrent_bytes(&make_v1_with_pad(pad)).is_err());
        }
    }

    #[test]
    fn bencode_rejects_trailing_bytes_and_ads_while_allowing_colon_space_titles() {
        // Strict bdecode must reject trailing garbage bytes
        assert!(bdecode(b"i42eEXTRA").is_err());

        // Single-file torrent with ": " movie title is legitimate
        let make_single = |name: &[u8]| {
            let mut info = BTreeMap::new();
            info.insert(b"name".to_vec(), BencodeValue::Bytes(name.to_vec()));
            info.insert(b"length".to_vec(), BencodeValue::Int(1024));
            info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
            info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0x11; 20]));
            let mut root = BTreeMap::new();
            root.insert(b"info".to_vec(), BencodeValue::Dict(info));
            bencode(&BencodeValue::Dict(root))
        };
        assert!(parse_torrent_bytes(&make_single(b"Movie: Part 1.mkv")).is_ok());
        assert!(
            parse_torrent_bytes(&make_single(b"payload.exe:Zone.Identifier")).is_err(),
            "NTFS ADS colon segment must be rejected"
        );
    }

    #[test]
    fn parse_magnet_url_rejects_malformed_btih_hashes() {
        let bad = parse_magnet_url("magnet:?xt=urn:btih:not-a-valid-hash&dn=Bad");
        assert!(
            bad.info_hash.is_empty(),
            "invalid btih must be rejected: {:?}",
            bad.info_hash
        );
        // Valid 32-char Base32 btih is accepted
        let b32 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let ok = parse_magnet_url(&format!("magnet:?xt=urn:btih:{b32}&dn=Good"));
        assert_eq!(ok.info_hash, b32);
    }
}
