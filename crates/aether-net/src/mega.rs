// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Native MEGA (`mega.nz` / `mega.co.nz`) link parser, JSON-RPC API client,
//! seekable AES-128-CTR stream decryptor at arbitrary unaligned offsets,
//! parallel multi-chunk streaming (up to 6 workers, bisection up to 48 chunks),
//! HTTP 509 quota cooldown parsing, and crash-safe contiguous prefix truncation.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use aes::Aes128;
use aether_core::fs_io::{
    ensure_disk_space, fast_preallocate_async, is_enospc, pread_at, reserve_unique_target_filename,
    safe_replace, safe_replace_async, safe_unlink_async, win_long_fs_path,
};
use aether_core::models::{ChunkState, GrabbedItem, RouteSpec, infer_category};
use aether_core::quotas::parse_retry_after_header;
use aether_core::security::{
    constant_time_eq, is_loopback_url, is_valid_remote_http_url, redact_proxy_secrets,
    sanitize_filename,
};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cipher::{
    BlockCipherEncrypt, BlockModeDecrypt, KeyInit, KeyIvInit, StreamCipher, StreamCipherSeek,
};
use futures::StreamExt;
use http::Method;
use parking_lot::Mutex;
use regex::Regex;
use serde_json::{Value, json};
use tokio::sync::Notify;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::archives::detect_archive_encryption;
use crate::chunk_pool::{ChunkPoolCoordinator, ChunkWritePipeline};
use crate::client::{
    HttpClientConfig, StreamDecompressor, get_or_build_http_client, map_wreq_error,
    parse_content_encoding_chain, parse_content_range, send_with_redirects,
};
use crate::http_engine::{
    EncryptionDetectedCallback, MetadataCallback, MetadataUpdate, ProgressCallback, ProgressUpdate,
    SOLO_STALL_TIMEOUT, SequentialWritePipeline, StopOrTimeout, dynamic_stall_timeout,
    sleep_interruptible_notify, wait_for_stop_signal, wait_or_cancel,
};
use crate::limiter::{SpeedMeter, TokenBucketLimiter};
use crate::{
    CancelToken, DEFAULT_USER_AGENT, DYNAMIC_SPLIT_MIN_BYTES, HTTP_SLICE_MAX, HTTP_SLICE_PEAK,
    MAX_CHUNKS, NetError, NetResult,
};

pub const MEGA_API_URL: &str = "https://g.api.mega.co.nz/cs";
pub const MEGA_FOLDER_MAX_ITEMS: usize = 500;
pub const MEGA_MULTI_CHUNK_THRESHOLD: u64 = 2 * 1024 * 1024;
pub const MEGA_MAX_PARALLEL_WORKERS: usize = 6;
pub const MEGA_MAX_BISECT_CHUNKS: usize = 48;
const MAX_MEGA_API_BODY_BYTES: usize = 16 * 1024 * 1024;
const MEGA_MAC_CHUNK_STEP: usize = 128 * 1024;
const MEGA_MAC_CHUNK_MAX: usize = 1024 * 1024;

type Aes128Ctr = ctr::Ctr128BE<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;
type Aes128EcbDec = ecb::Decryptor<Aes128>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MegaLinkKind {
    File,
    Folder,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MegaParsedUrl {
    pub kind: MegaLinkKind,
    pub id: String,
    pub key: String,
    pub node_id: String,
}

/// Parse modern (`/file/{id}#{key}`, `/folder/{id}#{key}[/file/{nid}]`) and legacy
/// (`/#!{id}!{key}`, `/#F!{id}!{key}`) MEGA URLs.
pub fn parse_mega_url(raw_url: &str) -> Option<MegaParsedUrl> {
    static FILE_RE: OnceLock<Regex> = OnceLock::new();
    static FOLDER_RE: OnceLock<Regex> = OnceLock::new();

    let parsed = Url::parse(raw_url.trim()).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    if !(host == "mega.nz"
        || host == "mega.co.nz"
        || host.ends_with(".mega.nz")
        || host.ends_with(".mega.co.nz"))
    {
        return None;
    }

    let path = parsed.path().trim_matches('/');
    let frag = parsed.fragment().unwrap_or("").trim();
    if frag.is_empty() {
        return None;
    }

    let file_re = FILE_RE.get_or_init(|| Regex::new(r"^file/([A-Za-z0-9_-]+)$").unwrap());
    if let Some(caps) = file_re.captures(path) {
        let key = frag
            .split('/')
            .next()
            .unwrap_or("")
            .split('?')
            .next()
            .unwrap_or("")
            .to_string();
        if !key.is_empty() {
            return Some(MegaParsedUrl {
                kind: MegaLinkKind::File,
                id: caps[1].to_string(),
                key,
                node_id: String::new(),
            });
        }
    }

    let folder_re = FOLDER_RE.get_or_init(|| Regex::new(r"^folder/([A-Za-z0-9_-]+)$").unwrap());
    if let Some(caps) = folder_re.captures(path) {
        let parts: Vec<&str> = frag.split('/').collect();
        let key = parts
            .first()
            .copied()
            .unwrap_or("")
            .split('?')
            .next()
            .unwrap_or("")
            .to_string();
        let node_id = if parts.len() >= 3 && parts[1] == "file" {
            parts[2].to_string()
        } else {
            String::new()
        };
        if !key.is_empty() {
            return Some(MegaParsedUrl {
                kind: MegaLinkKind::Folder,
                id: caps[1].to_string(),
                key,
                node_id,
            });
        }
    }

    // Legacy: /#!{id}!{key} or /#F!{id}!{key}
    if let Some(rest) = frag.strip_prefix('!') {
        let segs: Vec<&str> = rest.split('!').filter(|s| !s.is_empty()).collect();
        if segs.len() >= 2 {
            return Some(MegaParsedUrl {
                kind: MegaLinkKind::File,
                id: segs[0].to_string(),
                key: segs[1].to_string(),
                node_id: String::new(),
            });
        }
    } else if let Some(rest) = frag.strip_prefix("F!") {
        let segs: Vec<&str> = rest.split('!').filter(|s| !s.is_empty()).collect();
        if segs.len() >= 2 {
            return Some(MegaParsedUrl {
                kind: MegaLinkKind::Folder,
                id: segs[0].to_string(),
                key: segs[1].to_string(),
                node_id: String::new(),
            });
        }
    }

    None
}

/// Decode MEGA unpadded URL-safe Base64 (tolerating optional trailing `=`).
pub fn mega_b64decode(s: &str) -> NetResult<Vec<u8>> {
    let clean = s
        .trim()
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_");
    URL_SAFE_NO_PAD
        .decode(clean.as_bytes())
        .map_err(|e| NetError::MegaPermanent(format!("Invalid MEGA Base64 key: {e}")))
}

/// Encode bytes into MEGA unpadded URL-safe Base64.
pub fn mega_b64encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Split a 32-byte MEGA file key into `(16-byte AES-128 key, 8-byte IV nonce, 8-byte condensed meta-MAC)`.
pub fn split_file_key(raw_key: &[u8]) -> NetResult<([u8; 16], [u8; 8], [u8; 8])> {
    if raw_key.len() < 32 {
        return Err(NetError::MegaPermanent(
            "Invalid MEGA file key length (expected >= 32 bytes)".into(),
        ));
    }
    let mut aes_key = [0u8; 16];
    for i in 0..16 {
        aes_key[i] = raw_key[i] ^ raw_key[i + 16];
    }
    let mut iv_nonce = [0u8; 8];
    iv_nonce.copy_from_slice(&raw_key[16..24]);
    let mut expected_mac = [0u8; 8];
    expected_mac.copy_from_slice(&raw_key[24..32]);
    Ok((aes_key, iv_nonce, expected_mac))
}

/// Construct a valid 32-byte MEGA URL file key from `(aes_key, iv_nonce, meta_mac)`.
pub fn make_mega_raw_key(aes_key: &[u8; 16], iv_nonce: &[u8; 8], meta_mac: &[u8; 8]) -> [u8; 32] {
    let mut raw = [0u8; 32];
    for i in 0..8 {
        raw[i] = aes_key[i] ^ iv_nonce[i];
        raw[i + 8] = aes_key[i + 8] ^ meta_mac[i];
    }
    raw[16..24].copy_from_slice(iv_nonce);
    raw[24..32].copy_from_slice(meta_mac);
    raw
}

/// Streaming MEGA 64-bit condensed AES-128-CBC-MAC calculator.
///
/// Chunks follow the standard MEGA schedule: `128 KiB, 256 KiB, 384 KiB, 512 KiB, 640 KiB,
/// 768 KiB, 896 KiB, 1 MiB, 1 MiB, ...`. Each chunk computes AES-128-CBC-MAC initialized with
/// `[iv_nonce, iv_nonce]` (zero-padding a partial final 16-byte block). Chunk MACs are folded via
/// AES-128-CBC with a zero IV into a 16-byte meta-MAC, then condensed by XORing `(m0^m1, m2^m3)`.
pub struct MegaMacHasher {
    cipher: Aes128,
    iv_nonce: [u8; 8],
    meta_mac: [u8; 16],
    chunk_mac: [u8; 16],
    cur_chunk_size: usize,
    chunk_bytes: usize,
    block_buf: [u8; 16],
    block_len: usize,
}

impl Drop for MegaMacHasher {
    fn drop(&mut self) {
        self.iv_nonce.zeroize();
        self.meta_mac.zeroize();
        self.chunk_mac.zeroize();
        self.block_buf.zeroize();
    }
}

impl MegaMacHasher {
    pub fn new(aes_key: &[u8; 16], iv_nonce: &[u8; 8]) -> Self {
        Self {
            cipher: Aes128::new(aes_key.into()),
            iv_nonce: *iv_nonce,
            meta_mac: [0u8; 16],
            chunk_mac: [0u8; 16],
            cur_chunk_size: MEGA_MAC_CHUNK_STEP,
            chunk_bytes: 0,
            block_buf: [0u8; 16],
            block_len: 0,
        }
    }

    #[inline]
    fn absorb_block(&mut self, block: &[u8]) {
        for (dst, &src) in self.chunk_mac.iter_mut().zip(block.iter()) {
            *dst ^= src;
        }
        let mut blk = aes::Block::default();
        blk.copy_from_slice(&self.chunk_mac);
        self.cipher.encrypt_block(&mut blk);
        self.chunk_mac.copy_from_slice(&blk);
    }

    #[inline]
    fn fold_chunk_mac(&mut self) {
        if self.block_len > 0 {
            let len = self.block_len;
            let partial = self.block_buf;
            self.absorb_block(&partial[..len]);
            self.block_len = 0;
        }
        for i in 0..16 {
            self.meta_mac[i] ^= self.chunk_mac[i];
        }
        let mut blk = aes::Block::default();
        blk.copy_from_slice(&self.meta_mac);
        self.cipher.encrypt_block(&mut blk);
        self.meta_mac.copy_from_slice(&blk);
        self.chunk_bytes = 0;
        if self.cur_chunk_size < MEGA_MAC_CHUNK_MAX {
            self.cur_chunk_size += MEGA_MAC_CHUNK_STEP;
        }
    }

    #[optimize(speed)]
    pub fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.chunk_bytes == 0 {
                self.chunk_mac[..8].copy_from_slice(&self.iv_nonce);
                self.chunk_mac[8..16].copy_from_slice(&self.iv_nonce);
            }
            let room = self.cur_chunk_size - self.chunk_bytes;
            let take = data.len().min(room);
            let mut slice = &data[..take];
            data = &data[take..];

            if self.block_len > 0 {
                let need = 16 - self.block_len;
                let fill = slice.len().min(need);
                self.block_buf[self.block_len..self.block_len + fill]
                    .copy_from_slice(&slice[..fill]);
                self.block_len += fill;
                slice = &slice[fill..];
                if self.block_len == 16 {
                    let full = self.block_buf;
                    self.absorb_block(&full);
                    self.block_len = 0;
                }
            }
            let (full_blocks, rem) = slice.as_chunks::<16>();
            for blk in full_blocks {
                self.absorb_block(blk);
            }
            if !rem.is_empty() {
                self.block_buf[..rem.len()].copy_from_slice(rem);
                self.block_len = rem.len();
            }

            self.chunk_bytes += take;
            if self.chunk_bytes == self.cur_chunk_size {
                self.fold_chunk_mac();
            }
        }
    }

    pub fn finalize(mut self) -> [u8; 8] {
        if self.chunk_bytes > 0 {
            self.fold_chunk_mac();
        }
        let mut condensed = [0u8; 8];
        for i in 0..4 {
            condensed[i] = self.meta_mac[i] ^ self.meta_mac[i + 4];
            condensed[i + 4] = self.meta_mac[i + 8] ^ self.meta_mac[i + 12];
        }
        condensed
    }
}

/// Compute MEGA's 64-bit condensed CBC-MAC over an in-memory plaintext slice.
pub fn compute_mega_file_mac(data: &[u8], aes_key: &[u8; 16], iv_nonce: &[u8; 8]) -> [u8; 8] {
    let mut hasher = MegaMacHasher::new(aes_key, iv_nonce);
    hasher.update(data);
    hasher.finalize()
}

/// Compute a single independent MEGA CBC-MAC chunk (`128 KiB..1 MiB`) initialized with `[iv, iv]`.
#[optimize(speed)]
fn compute_mega_single_chunk_mac(cipher: &Aes128, iv_nonce: &[u8; 8], data: &[u8]) -> [u8; 16] {
    let mut mac = [0u8; 16];
    mac[..8].copy_from_slice(iv_nonce);
    mac[8..16].copy_from_slice(iv_nonce);
    let (full_blocks, rem) = data.as_chunks::<16>();
    for blk in full_blocks {
        for (dst, &src) in mac.iter_mut().zip(blk.iter()) {
            *dst ^= src;
        }
        let mut b = aes::Block::default();
        b.copy_from_slice(&mac);
        cipher.encrypt_block(&mut b);
        mac.copy_from_slice(&b);
    }
    if !rem.is_empty() {
        for (dst, &src) in mac.iter_mut().zip(rem.iter()) {
            *dst ^= src;
        }
        let mut b = aes::Block::default();
        b.copy_from_slice(&mac);
        cipher.encrypt_block(&mut b);
        mac.copy_from_slice(&b);
    }
    mac
}

/// Build MEGA's deterministic `(offset, len)` chunk schedule (`128 KiB..1 MiB`) for `file_len`.
fn mega_mac_chunk_ranges(file_len: u64) -> Vec<(u64, usize)> {
    let mut ranges = Vec::new();
    let mut off = 0u64;
    let mut step = MEGA_MAC_CHUNK_STEP as u64;
    while off < file_len {
        let len = (file_len - off).min(step) as usize;
        ranges.push((off, len));
        off += len as u64;
        if step < MEGA_MAC_CHUNK_MAX as u64 {
            step += MEGA_MAC_CHUNK_STEP as u64;
        }
    }
    ranges
}

/// Stream-verify a decrypted MEGA `.aetherpart` file against `expected_mac` via `spawn_blocking`,
/// using 1 MiB reads (and multi-threaded independent chunk-MAC verification for files >= 8 MiB)
/// and unlinking both `.aetherpart` and `.megasrc` on any MAC mismatch.
async fn verify_mega_part_mac_async(
    part_path: &Path,
    part_sidecar: &Path,
    aes_key: &[u8; 16],
    iv_nonce: &[u8; 8],
    expected_mac: &[u8; 8],
    cancel_token: &CancelToken,
) -> NetResult<()> {
    let long_p = win_long_fs_path(part_path);
    let key_copy = Zeroizing::new(*aes_key);
    let iv_copy = Zeroizing::new(*iv_nonce);
    let cancel_bg = cancel_token.clone();
    let computed = tokio::task::spawn_blocking(move || -> NetResult<[u8; 8]> {
        let file_len = fs::metadata(&long_p)
            .map_err(|e| {
                NetError::Other(format!(
                    "Failed to stat MEGA part for MAC verification: {e}"
                ))
            })?
            .len();

        // Parallelize independent MEGA chunk MACs across up to 4 worker threads for >= 8 MiB files
        let workers = std::thread::available_parallelism()
            .map(|n| n.get().clamp(1, 4))
            .unwrap_or(1);
        if file_len >= 8 * 1024 * 1024 && workers > 1 {
            let ranges = mega_mac_chunk_ranges(file_len);
            let total_chunks = ranges.len();
            let file = Arc::new(File::open(&long_p).map_err(|e| {
                NetError::Other(format!(
                    "Failed to open MEGA part for MAC verification: {e}"
                ))
            })?);
            let ranges_ref = &ranges;
            let key_ref = &*key_copy;
            let iv_ref = &*iv_copy;
            let cancel_ref = &cancel_bg;
            let chunk_size = total_chunks.div_ceil(workers);
            let mut chunk_macs: Vec<[u8; 16]> = vec![[0u8; 16]; total_chunks];
            let first_err: std::sync::Mutex<Option<NetError>> = std::sync::Mutex::new(None);
            std::thread::scope(|scope| {
                for (w_idx, out_slice) in chunk_macs.chunks_mut(chunk_size).enumerate() {
                    let start_idx = w_idx * chunk_size;
                    let f = Arc::clone(&file);
                    let err_slot = &first_err;
                    scope.spawn(move || {
                        let cipher = Aes128::new(key_ref.into());
                        let mut buf = vec![0u8; MEGA_MAC_CHUNK_MAX];
                        for (rel_i, dst_mac) in out_slice.iter_mut().enumerate() {
                            if cancel_ref.load(Ordering::Relaxed) {
                                let mut g = err_slot.lock().unwrap_or_else(|e| e.into_inner());
                                if g.is_none() {
                                    *g = Some(NetError::Cancelled);
                                }
                                return;
                            }
                            let (off, len) = ranges_ref[start_idx + rel_i];
                            let mut got = 0usize;
                            while got < len {
                                match aether_core::fs_io::pread_at(
                                    &f,
                                    off + got as u64,
                                    &mut buf[got..len],
                                ) {
                                    Ok(0) => {
                                        let mut g =
                                            err_slot.lock().unwrap_or_else(|e| e.into_inner());
                                        if g.is_none() {
                                            *g = Some(NetError::Other(
                                                "Unexpected EOF during MEGA MAC verification"
                                                    .into(),
                                            ));
                                        }
                                        return;
                                    }
                                    Ok(n) => got += n,
                                    Err(e) => {
                                        let mut g =
                                            err_slot.lock().unwrap_or_else(|e| e.into_inner());
                                        if g.is_none() {
                                            *g = Some(NetError::Other(format!(
                                                "Failed reading MEGA part for MAC verification: {e}"
                                            )));
                                        }
                                        return;
                                    }
                                }
                            }
                            *dst_mac = compute_mega_single_chunk_mac(&cipher, iv_ref, &buf[..len]);
                        }
                    });
                }
            });
            if let Some(err) = first_err.into_inner().unwrap_or_else(|e| e.into_inner()) {
                return Err(err);
            }
            let cipher = Aes128::new((&*key_copy).into());
            let mut meta_mac = [0u8; 16];
            for cm in &chunk_macs {
                for i in 0..16 {
                    meta_mac[i] ^= cm[i];
                }
                let mut blk = aes::Block::default();
                blk.copy_from_slice(&meta_mac);
                cipher.encrypt_block(&mut blk);
                meta_mac.copy_from_slice(&blk);
            }
            let mut condensed = [0u8; 8];
            for i in 0..4 {
                condensed[i] = meta_mac[i] ^ meta_mac[i + 4];
                condensed[i + 4] = meta_mac[i + 8] ^ meta_mac[i + 12];
            }
            return Ok(condensed);
        }

        let mut f = File::open(&long_p).map_err(|e| {
            NetError::Other(format!(
                "Failed to open MEGA part for MAC verification: {e}"
            ))
        })?;
        let mut hasher = MegaMacHasher::new(&key_copy, &iv_copy);
        let mut buf = vec![0u8; 1024 * 1024];
        loop {
            if cancel_bg.load(Ordering::Relaxed) {
                return Err(NetError::Cancelled);
            }
            let n = f.read(&mut buf).map_err(|e| {
                NetError::Other(format!(
                    "Failed reading MEGA part for MAC verification: {e}"
                ))
            })?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Ok(hasher.finalize())
    })
    .await
    .map_err(|e| NetError::Other(format!("MEGA MAC verification task join error: {e}")))??;

    if !constant_time_eq(&computed, expected_mac) {
        let _ = safe_unlink_async(part_path).await;
        let _ = safe_unlink_async(part_sidecar).await;
        return Err(NetError::MegaPermanent(
            "MEGA file integrity check failed (64-bit condensed CBC-MAC mismatch)".into(),
        ));
    }
    Ok(())
}

/// Decrypt a MEGA node key using AES-128-ECB (input length must be a non-zero multiple of 16).
pub fn aes_ecb_decrypt(data: &[u8], key: &[u8; 16]) -> NetResult<Vec<u8>> {
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return Err(NetError::MegaPermanent(
            "Invalid AES-128-ECB ciphertext block length".into(),
        ));
    }
    let mut out = data.to_vec();
    let mut dec = Aes128EcbDec::new(key.into());
    for chunk in out.as_chunks_mut::<16>().0 {
        let mut block = aes::Block::default();
        block.copy_from_slice(chunk);
        dec.decrypt_block(&mut block);
        chunk.copy_from_slice(&block);
    }
    Ok(out)
}

/// Decrypt a MEGA attribute payload (`MEGA{...}`) using AES-128-CBC with zero IV.
pub fn decrypt_attr(attr_b64: &str, aes_key: &[u8; 16]) -> NetResult<Value> {
    let mut raw = mega_b64decode(attr_b64)?;
    if raw.is_empty() || !raw.len().is_multiple_of(16) {
        return Err(NetError::MegaPermanent(
            "Invalid MEGA attribute ciphertext length".into(),
        ));
    }
    let iv = [0u8; 16];
    let mut dec = Aes128CbcDec::new(aes_key.into(), &iv.into());
    for chunk in raw.as_chunks_mut::<16>().0 {
        let mut block = aes::Block::default();
        block.copy_from_slice(chunk);
        dec.decrypt_block(&mut block);
        chunk.copy_from_slice(&block);
    }
    while raw.last() == Some(&0) {
        raw.pop();
    }
    if !raw.starts_with(b"MEGA") {
        return Err(NetError::MegaPermanent(
            "Failed to decrypt MEGA metadata (wrong key)".into(),
        ));
    }
    let json_slice = &raw[4..];
    let trimmed = match json_slice.iter().rposition(|&b| b == b'}') {
        Some(end) => &json_slice[..=end],
        None => json_slice,
    };
    serde_json::from_slice(trimmed)
        .map_err(|e| NetError::MegaPermanent(format!("Invalid MEGA attribute JSON: {e}")))
}

/// Seekable AES-128-CTR decryptor supporting arbitrary unaligned byte offsets.
pub struct MegaCtrDecryptor {
    cipher: Aes128Ctr,
}

impl MegaCtrDecryptor {
    /// Decrypt/encrypt `buf` in-place from the current stream offset.
    #[optimize(speed)]
    pub fn apply_keystream(&mut self, buf: &mut [u8]) {
        self.cipher.apply_keystream(buf);
    }

    /// Decrypt `src` into a newly allocated plaintext `Vec<u8>`.
    pub fn decrypt_copy(&mut self, src: &[u8]) -> Vec<u8> {
        let mut out = src.to_vec();
        self.cipher.apply_keystream(&mut out);
        out
    }
}

/// Create a seekable AES-128-CTR decryptor positioned at exact byte `offset` (aligned or unaligned).
pub fn make_ctr_keystream(aes_key: &[u8; 16], iv_nonce: &[u8; 8], offset: u64) -> MegaCtrDecryptor {
    let mut initial_iv = [0u8; 16];
    initial_iv[..8].copy_from_slice(iv_nonce);
    let mut cipher = Aes128Ctr::new(aes_key.into(), &initial_iv.into());
    if offset > 0 {
        cipher.seek(offset);
    }
    MegaCtrDecryptor { cipher }
}

fn api_error_message(code: i64) -> &'static str {
    match code {
        -2 => "Invalid MEGA link or missing key.",
        -3 => "Temporary MEGA server congestion — retry shortly.",
        -4 => "MEGA API rate limit reached — wait a moment.",
        -9 => "File or folder no longer exists on MEGA.",
        -11 => "Access denied by MEGA.",
        -14 => "MEGA decryption key mismatch.",
        -16 => "This MEGA account or link has been suspended.",
        -17 => "MEGA quota limit exceeded.",
        -18 => "Resource temporarily unavailable on MEGA.",
        _ => "MEGA API returned an error.",
    }
}

fn check_mega_api_code(code: i64) -> NetResult<()> {
    if code >= 0 {
        return Ok(());
    }
    if code == -17 {
        return Err(NetError::MegaQuotaExceeded {
            wait_seconds: 3600.0,
            exact: false,
        });
    }
    if code == -4 {
        return Err(NetError::QuotaCooldown {
            wait_seconds: 60.0,
            exact: false,
            reason: api_error_message(-4).into(),
        });
    }
    if matches!(code, -2 | -9 | -11 | -14 | -16) {
        return Err(NetError::MegaPermanent(api_error_message(code).into()));
    }
    Err(NetError::Other(format!(
        "{} (code {code})",
        api_error_message(code)
    )))
}

async fn mega_api_call(
    payload: &Value,
    query_params: &[(&str, &str)],
    route: &RouteSpec,
    api_base: &str,
) -> NetResult<Value> {
    let mut url =
        Url::parse(api_base).map_err(|e| NetError::Other(format!("Invalid MEGA API URL: {e}")))?;
    {
        let mut qp = url.query_pairs_mut();
        for (k, v) in query_params {
            qp.append_pair(k, v);
        }
    }
    let url_str = url.to_string();
    if !route.is_direct
        && !is_loopback_url(&url_str)
        && route
            .proxy_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
    {
        return Err(NetError::ProxyRequired(
            "Proxy route required for MEGA API request but proxy_url is missing".into(),
        ));
    }
    let mut cfg = HttpClientConfig::for_target(
        &url_str,
        route.proxy_url.as_deref(),
        route.local_address.as_deref(),
    );
    cfg.connect_timeout = Duration::from_secs(6);
    cfg.read_timeout = Some(Duration::from_secs(12));
    cfg.identity_encoding = false;
    let client = get_or_build_http_client(&cfg)?;

    let resp = client
        .post(&url_str)
        .header("User-Agent", DEFAULT_USER_AGENT)
        .json(payload)
        .send()
        .await
        .map_err(|e| map_wreq_error(e, cfg.proxy_url.as_deref()))?;

    let status = resp.status().as_u16();
    if status == 509 {
        let mega_tl = resp
            .headers()
            .get("x-mega-time-left")
            .and_then(|v| v.to_str().ok());
        let retry_after = resp
            .headers()
            .get(http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok());
        let (wait_seconds, exact) = parse_retry_after_header(mega_tl, retry_after);
        return Err(NetError::MegaQuotaExceeded {
            wait_seconds,
            exact,
        });
    }
    if status == 429 {
        let mega_tl = resp
            .headers()
            .get("x-mega-time-left")
            .and_then(|v| v.to_str().ok());
        let retry_after = resp
            .headers()
            .get(http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok());
        let (wait_seconds, exact) = parse_retry_after_header(mega_tl, retry_after);
        return Err(NetError::QuotaCooldown {
            wait_seconds: if exact { wait_seconds } else { 300.0 },
            exact,
            reason: "MEGA API rate limit reached (HTTP 429)".into(),
        });
    }
    if status == 407 && cfg.proxy_url.is_some() {
        return Err(NetError::ProxyTransport(
            "HTTP 407 Proxy Authentication Required".into(),
        ));
    }
    if status >= 400 {
        return Err(NetError::Other(format!("MEGA API returned HTTP {status}")));
    }

    if let Some(clen) = resp
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        && clen > MAX_MEGA_API_BODY_BYTES as u64
    {
        return Err(NetError::Other(format!(
            "MEGA API response exceeded maximum size limit ({clen} > {MAX_MEGA_API_BODY_BYTES} bytes)"
        )));
    }

    let mut body = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(|e| map_wreq_error(e, cfg.proxy_url.as_deref()))?;
        if body.len().saturating_add(chunk.len()) > MAX_MEGA_API_BODY_BYTES {
            return Err(NetError::Other(format!(
                "MEGA API response exceeded maximum size limit ({MAX_MEGA_API_BODY_BYTES} bytes)"
            )));
        }
        body.extend_from_slice(&chunk);
    }

    serde_json::from_slice::<Value>(&body).map_err(|e| {
        NetError::Other(format!(
            "Invalid JSON from MEGA API: {}",
            redact_proxy_secrets(&e.to_string(), &[])
        ))
    })
}

/// Resolved file metadata returned by MEGA JSON-RPC `a=g`.
#[derive(Debug, Clone)]
pub struct MegaFileMeta {
    pub filename: String,
    pub size: u64,
    pub dl_url: String,
    pub aes_key: [u8; 16],
    pub iv_nonce: [u8; 8],
    pub expected_mac: [u8; 8],
}

impl Drop for MegaFileMeta {
    fn drop(&mut self) {
        self.aes_key.zeroize();
        self.iv_nonce.zeroize();
        self.expected_mac.zeroize();
    }
}

/// Query MEGA API for file metadata and fresh encrypted HTTPS stream URL.
pub async fn fetch_mega_file_download(
    file_id: &str,
    raw_key: &[u8],
    folder_id: &str,
    route: &RouteSpec,
    api_url_override: Option<&str>,
) -> NetResult<MegaFileMeta> {
    let (aes_key, iv_nonce, expected_mac) = split_file_key(raw_key)?;
    let (req_obj, params): (Value, Vec<(&str, &str)>) = if !folder_id.is_empty() {
        (
            json!([{"a": "g", "g": 1, "n": file_id}]),
            vec![("id", "1"), ("n", folder_id)],
        )
    } else {
        (json!([{"a": "g", "g": 1, "p": file_id}]), vec![("id", "1")])
    };

    let api_base = api_url_override.unwrap_or(MEGA_API_URL);
    let data = mega_api_call(&req_obj, &params, route, api_base).await?;

    if let Some(code) = data.as_i64() {
        check_mega_api_code(code)?;
    }
    let arr = data
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| NetError::Other("Unexpected response from MEGA API".into()))?;
    let entry = &arr[0];
    if let Some(code) = entry.as_i64() {
        check_mega_api_code(code)?;
    }
    let dl_url = entry
        .get("g")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| NetError::Other("MEGA API returned no download URL".into()))?
        .to_string();
    if !is_loopback_url(api_base) && !is_valid_remote_http_url(&dl_url) {
        return Err(NetError::permanent_http(
            403,
            "Blocked untrusted or internal MEGA download URL",
        ));
    }
    let attr_b64 = entry.get("at").and_then(|v| v.as_str()).unwrap_or("");
    let attrs = decrypt_attr(attr_b64, &aes_key)?;
    let raw_name = attrs.get("n").and_then(|v| v.as_str()).unwrap_or("");
    let fname = if raw_name.is_empty() {
        sanitize_filename(&format!("mega_{file_id}"))
    } else {
        sanitize_filename(raw_name)
    };
    let size = entry.get("s").and_then(|v| v.as_u64()).unwrap_or(0);

    Ok(MegaFileMeta {
        filename: fname,
        size,
        dl_url,
        aes_key,
        iv_nonce,
        expected_mac,
    })
}

/// Resolve a MEGA file or folder URL into `GrabbedItem`s (folder listing capped at 500 items).
pub async fn resolve_mega_url(
    url: &str,
    route: &RouteSpec,
    api_url_override: Option<&str>,
) -> NetResult<Vec<GrabbedItem>> {
    let Some(parsed) = parse_mega_url(url) else {
        return Err(NetError::MegaPermanent(
            "Missing MEGA decryption key (#...) or invalid link format.".into(),
        ));
    };
    let raw_key = Zeroizing::new(mega_b64decode(&parsed.key)?);

    if parsed.kind == MegaLinkKind::File {
        let meta =
            fetch_mega_file_download(&parsed.id, &raw_key, "", route, api_url_override).await?;
        let mut item = GrabbedItem::ready(url.to_string(), meta.filename.clone());
        item.resolved_url = meta.dl_url.clone();
        item.package_name = "MEGA".into();
        item.size_bytes = meta.size;
        item.engine = "mega".into();
        item.host_key = "mega".into();
        item.category = infer_category(&meta.filename, "");
        item.supports_range = true;
        return Ok(vec![item]);
    }

    // Folder listing via `a=f`
    if raw_key.len() < 16 {
        return Err(NetError::MegaPermanent("Invalid MEGA folder key".into()));
    }
    let mut folder_key = Zeroizing::new([0u8; 16]);
    folder_key.copy_from_slice(&raw_key[..16]);

    let api_base = api_url_override.unwrap_or(MEGA_API_URL);
    let data = mega_api_call(
        &json!([{"a": "f", "c": 1, "r": 1}]),
        &[("id", "1"), ("n", &parsed.id)],
        route,
        api_base,
    )
    .await?;

    if let Some(code) = data.as_i64() {
        check_mega_api_code(code)?;
    }
    let entry = data
        .as_array()
        .and_then(|a| a.first())
        .ok_or_else(|| NetError::Other("Unexpected MEGA folder response".into()))?;
    if let Some(code) = entry.as_i64() {
        check_mega_api_code(code)?;
    }
    if let Some(code) = entry.get("f").and_then(|v| v.as_i64()) {
        check_mega_api_code(code)?;
    }
    let nodes = entry
        .get("f")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let all_ids: HashSet<String> = nodes
        .iter()
        .filter_map(|n| n.get("h").and_then(|v| v.as_str()).map(str::to_string))
        .collect();

    let mut folder_name = format!("MEGA ({})", parsed.id);
    for node in &nodes {
        if node.get("t").and_then(|v| v.as_i64()) != Some(1) {
            continue;
        }
        let nid = node.get("h").and_then(|v| v.as_str()).unwrap_or("");
        let raw_k = node.get("k").and_then(|v| v.as_str()).unwrap_or("");
        let attr_b64 = node.get("a").and_then(|v| v.as_str()).unwrap_or("");
        let parent_id = node.get("p").and_then(|v| v.as_str()).unwrap_or("");
        let is_root = nid == parsed.id || !all_ids.contains(parent_id);
        if let Some((_, attrs)) = decrypt_mega_folder_node(raw_k, attr_b64, &folder_key, false)
            && let Some(n) = attrs.get("n").and_then(|v| v.as_str())
        {
            let clean = sanitize_filename(n);
            if !clean.is_empty() {
                folder_name = clean;
                if is_root {
                    break;
                }
            }
        }
    }

    let mut items = Vec::new();
    let mut total_files = 0usize;
    let mut truncated = 0usize;
    for node in &nodes {
        if node.get("t").and_then(|v| v.as_i64()) != Some(0) {
            continue;
        }
        let nid = node.get("h").and_then(|v| v.as_str()).unwrap_or("");
        let raw_k = node.get("k").and_then(|v| v.as_str()).unwrap_or("");
        let attr_b64 = node.get("a").and_then(|v| v.as_str()).unwrap_or("");
        if nid.is_empty() || !raw_k.contains(':') {
            continue;
        }
        if !parsed.node_id.is_empty() && nid != parsed.node_id {
            continue;
        }
        total_files += 1;
        if items.len() >= MEGA_FOLDER_MAX_ITEMS {
            truncated += 1;
            continue;
        }
        let Some((node_raw_key, attrs)) =
            decrypt_mega_folder_node(raw_k, attr_b64, &folder_key, true)
        else {
            continue;
        };
        let fname = attrs
            .get("n")
            .and_then(|v| v.as_str())
            .map(sanitize_filename)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("mega_{nid}.bin"));

        let node_url = format!(
            "https://mega.nz/file/{nid}#{}",
            mega_b64encode(&node_raw_key)
        );
        let mut item = GrabbedItem::ready(node_url, fname.clone());
        item.resolved_url = format!("mega-node://{}/{nid}", parsed.id);
        item.package_name = folder_name.clone();
        item.size_bytes = node.get("s").and_then(|v| v.as_u64()).unwrap_or(0);
        item.engine = "mega".into();
        item.host_key = "mega".into();
        item.category = infer_category(&fname, "");
        item.supports_range = true;
        items.push(item);
    }

    if truncated > 0 {
        let mut notice = GrabbedItem::error(
            url.to_string(),
            format!(
                "MEGA folder contains {total_files} files; staged the first {MEGA_FOLDER_MAX_ITEMS} files."
            ),
            false,
        );
        notice.filename =
            format!("+ {truncated} more files in folder (limit {MEGA_FOLDER_MAX_ITEMS})");
        notice.package_name = folder_name;
        notice.engine = "mega".into();
        notice.host_key = "mega".into();
        items.push(notice);
    }

    if items.is_empty() {
        return Err(NetError::MegaPermanent(
            "No downloadable files found in MEGA folder.".into(),
        ));
    }
    Ok(items)
}

/// Iterate all `/`-delimited `<owner>:<enc_key>` pairs in a MEGA shared-folder node's `k` field,
/// enforcing key length (`>= 32` for files, `>= 16` for folders), and return the candidate that
/// validly decrypts the node's `a` attribute block.
fn decrypt_mega_folder_node(
    raw_k: &str,
    attr_b64: &str,
    folder_key: &[u8; 16],
    is_file: bool,
) -> Option<(Zeroizing<Vec<u8>>, Value)> {
    let min_len = if is_file { 32 } else { 16 };
    for pair in raw_k.split('/') {
        let Some((_, enc_b64)) = pair.split_once(':') else {
            continue;
        };
        let Ok(enc_bytes) = mega_b64decode(enc_b64) else {
            continue;
        };
        let Ok(dec_key) = aes_ecb_decrypt(&enc_bytes, folder_key).map(Zeroizing::new) else {
            continue;
        };
        if dec_key.len() < min_len {
            continue;
        }
        let aes_k = Zeroizing::new(if is_file {
            match split_file_key(&dec_key) {
                Ok((k, _, _)) => k,
                Err(_) => continue,
            }
        } else {
            let mut k16 = [0u8; 16];
            k16.copy_from_slice(&dec_key[..16]);
            k16
        });
        if let Ok(attrs) = decrypt_attr(attr_b64, &aes_k) {
            return Some((dec_key, attrs));
        }
    }
    None
}

fn mega_part_sidecar_path(part_path: &Path) -> PathBuf {
    let mut os = part_path.as_os_str().to_os_string();
    os.push(".megasrc");
    PathBuf::from(os)
}

fn mega_part_source_fingerprint(file_id: &str, folder_id: &str, raw_key: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"aether-mega-v1\0");
    h.update(file_id.as_bytes());
    h.update([0u8]);
    h.update(folder_id.as_bytes());
    h.update([0u8]);
    h.update(raw_key);
    hex::encode(h.finalize())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MegaSidecarMeta {
    source_fp: String,
    is_prealloc: bool,
    contiguous_bytes: Option<u64>,
}

fn parse_mega_sidecar(raw: &str) -> Option<MegaSidecarMeta> {
    let mut lines = raw.lines();
    let fp = lines.next()?.trim().to_string();
    if fp.is_empty() {
        return None;
    }
    let mut is_prealloc = false;
    let mut contiguous_bytes = None;
    for line in lines {
        let t = line.trim();
        if let Some(st) = t.strip_prefix("state=") {
            is_prealloc = st.trim().eq_ignore_ascii_case("prealloc");
        } else if let Some(cb) = t.strip_prefix("contiguous=") {
            contiguous_bytes = cb.trim().parse::<u64>().ok();
        }
    }
    Some(MegaSidecarMeta {
        source_fp: fp,
        is_prealloc,
        contiguous_bytes,
    })
}

fn write_mega_sidecar_atomic(sidecar: &Path, fp: &str, state: &str, contiguous_bytes: u64) {
    let content = format!("{fp}\nstate={state}\ncontiguous={contiguous_bytes}\n");
    let mut tmp_os = sidecar.as_os_str().to_os_string();
    tmp_os.push(".tmp");
    let tmp_path = PathBuf::from(tmp_os);
    if fs::write(win_long_fs_path(&tmp_path), content.as_bytes()).is_ok()
        && safe_replace(&tmp_path, sidecar).is_ok()
    {
        return;
    }
    let _ = fs::remove_file(win_long_fs_path(&tmp_path));
    let _ = fs::write(win_long_fs_path(sidecar), content.as_bytes());
}

// ── Streaming Parallel & Single-Stream MEGA Downloader ─────────────────────────────────────

pub struct MegaDownloadOptions {
    pub download_id: String,
    pub url: String,
    pub resolved_url: String,
    pub save_dir: PathBuf,
    pub filename: String,
    pub expected_size: u64,
    pub max_chunks: usize,
    pub route: RouteSpec,
    pub limiter: Arc<TokenBucketLimiter>,
    pub pause_token: CancelToken,
    pub cancel_token: CancelToken,
    pub pause_notify: Option<Arc<Notify>>,
    pub cancel_notify: Option<Arc<Notify>>,
    pub on_progress: Option<ProgressCallback>,
    pub on_metadata: Option<MetadataCallback>,
    pub on_encryption_detected: Option<EncryptionDetectedCallback>,
    pub api_url_override: Option<String>,
    /// Optional persisted contiguous byte count from DB/engine for crash-safe resume clamping.
    pub persisted_downloaded_bytes: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct MegaDownloadOutcome {
    pub final_path: PathBuf,
    pub filename: String,
    pub total_bytes: u64,
    pub downloaded_bytes: u64,
    pub password_protected: bool,
    pub used_parallel: bool,
}

fn select_mega_flush_bytes(bytes_hint: u64, limiter: &TokenBucketLimiter) -> usize {
    if limiter.is_throttled() {
        64 * 1024
    } else if bytes_hint >= 64 * 1024 * 1024 {
        HTTP_SLICE_PEAK
    } else if bytes_hint >= 8 * 1024 * 1024 {
        1024 * 1024
    } else if bytes_hint >= 2 * 1024 * 1024 {
        512 * 1024
    } else {
        256 * 1024
    }
}

/// Return true if an error from `run_mega_parallel` must fast-fail in `stream_mega_file`
/// without triggering a wasted MEGA API refresh or single-stream fallback.
fn should_fast_fail_mega_parallel(err: &NetError) -> bool {
    matches!(
        err,
        NetError::MegaQuotaExceeded { .. }
            | NetError::QuotaCooldown { .. }
            | NetError::MegaPermanent(_)
            | NetError::DecompressionBomb(_)
            | NetError::InsufficientDiskSpace(_)
            | NetError::PermanentHttp { .. }
            | NetError::ProxyRequired(_)
            | NetError::ProxyTransport(_)
            | NetError::Cancelled
            | NetError::Paused
    )
}

/// Extract the highest-priority fatal/policy error from parallel MEGA worker errors
/// so quota, disk-full, SSRF/permanent HTTP, and proxy errors take precedence over
/// single-stream downshifts and generic transient errors.
fn prioritize_mega_parallel_error(errors: &mut Vec<NetError>) -> Option<NetError> {
    for pred in [
        (|e: &NetError| matches!(e, NetError::MegaQuotaExceeded { .. })) as fn(&NetError) -> bool,
        |e: &NetError| matches!(e, NetError::QuotaCooldown { .. }),
        |e: &NetError| matches!(e, NetError::InsufficientDiskSpace(_)),
        |e: &NetError| matches!(e, NetError::DecompressionBomb(_)),
        |e: &NetError| matches!(e, NetError::ProxyRequired(_)),
        |e: &NetError| matches!(e, NetError::PermanentHttp { .. }),
        |e: &NetError| matches!(e, NetError::MegaPermanent(_)),
        |e: &NetError| matches!(e, NetError::ProxyTransport(_)),
    ] {
        if let Some(idx) = errors.iter().position(pred) {
            return Some(errors.swap_remove(idx));
        }
    }
    None
}

/// Resolve post-join parallel MEGA worker results into an early exit (`Some(NetResult<bool>)`)
/// or `None` when all workers completed cleanly without cancel/pause/downshift/errors.
fn resolve_mega_parallel_exit(
    errors: &mut Vec<NetError>,
    cancelled: bool,
    paused: bool,
    downshifted: bool,
) -> Option<NetResult<bool>> {
    if !cancelled && let Some(err) = prioritize_mega_parallel_error(errors) {
        return Some(Err(err));
    }
    if cancelled {
        return Some(Err(NetError::Cancelled));
    }
    if paused {
        return Some(Err(NetError::Paused));
    }
    if downshifted {
        return Some(Ok(false));
    }
    if !errors.is_empty() {
        return Some(Err(errors.remove(0)));
    }
    None
}

/// Compute contiguous completed prefix starting at `base_offset` across sorted chunks.
fn contiguous_prefix(base_offset: u64, chunks: &[ChunkState], total_size: u64) -> u64 {
    let mut ordered = chunks.to_vec();
    ordered.sort_by_key(|c| c.start);
    let mut prefix = base_offset;
    for ch in ordered {
        if ch.start != prefix {
            break;
        }
        prefix = ch.current.max(ch.start);
        if ch.current <= ch.end {
            break;
        }
    }
    prefix.clamp(base_offset, total_size)
}

/// Offload head (8 KiB) + tail (64 KiB) archive encryption inspection for a completed MEGA file.
async fn check_mega_tail_encryption_async(
    part_path: &Path,
    total_size: u64,
    filename: &str,
    password_protected: &Arc<AtomicBool>,
    on_encryption_detected: &Option<EncryptionDetectedCallback>,
) {
    if total_size < 64 || password_protected.load(Ordering::Relaxed) {
        return;
    }
    let long_p = win_long_fs_path(part_path);
    let read_res = tokio::task::spawn_blocking(move || {
        let rf = File::open(&long_p).ok()?;
        let hlen = total_size.min(8192) as usize;
        let tlen = total_size.min(65536) as usize;
        let mut hs = vec![0u8; hlen];
        let mut ts = vec![0u8; tlen];
        match (
            pread_at(&rf, 0, &mut hs),
            pread_at(&rf, total_size.saturating_sub(tlen as u64), &mut ts),
        ) {
            (Ok(hn), Ok(tn)) => {
                hs.truncate(hn);
                ts.truncate(tn);
                Some((hs, ts))
            }
            _ => None,
        }
    })
    .await
    .ok()
    .flatten();

    if let Some((hs, ts)) = read_res
        && detect_archive_encryption(&hs, &ts, total_size) == Some(true)
        && !password_protected.swap(true, Ordering::AcqRel)
        && let Some(cb) = on_encryption_detected
    {
        cb(filename);
    }
}

async fn cleanup_mega_sidecar_on_err(err: &NetError, pp: &Path, sc: &Path) {
    let part_len = fs::metadata(win_long_fs_path(pp))
        .map(|m| m.len())
        .unwrap_or(0);
    if part_len == 0 && win_long_fs_path(pp).exists() {
        let _ = safe_unlink_async(pp).await;
    }
    if matches!(
        err,
        NetError::Cancelled | NetError::MegaPermanent(_) | NetError::InsufficientDiskSpace(_)
    ) || part_len == 0
    {
        let _ = safe_unlink_async(sc).await;
    }
}

/// Download and AES-128-CTR decrypt a MEGA file with parallel multi-chunk streaming (up to 6
/// independent HTTP/1.1 workers, straggler bisection up to 48 chunks), single-stream fallback,
/// HTTP 509 cooldown handling, and crash-safe contiguous prefix truncation on pause/509/downshift/error!
pub async fn stream_mega_file(opts: MegaDownloadOptions) -> NetResult<MegaDownloadOutcome> {
    let parsed = parse_mega_url(&opts.url)
        .ok_or_else(|| NetError::MegaPermanent("Invalid MEGA URL".into()))?;
    let raw_key = Zeroizing::new(mega_b64decode(&parsed.key)?);

    let mut folder_id = String::new();
    let mut file_id = parsed.id.clone();
    if let Some(rest) = opts.resolved_url.strip_prefix("mega-node://")
        && let Some((fid, nid)) = rest.split_once('/')
    {
        folder_id = fid.to_string();
        file_id = nid.to_string();
    }

    let api_override = opts.api_url_override.as_deref();
    let api_base = api_override.unwrap_or(MEGA_API_URL);

    // SEC-5: Fail closed immediately when a non-direct route lacks a proxy_url (unless loopback test)
    let route_missing_proxy = !opts.route.is_direct
        && opts
            .route
            .proxy_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none();
    if route_missing_proxy && !is_loopback_url(api_base) {
        return Err(NetError::ProxyRequired(
            "Proxy route required for MEGA download but proxy_url is empty".into(),
        ));
    }

    let mut url_is_fresh = false;
    let (mut dl_url, mut total_size, aes_key, iv_nonce, expected_mac, initial_filename) =
        if (opts.resolved_url.starts_with("http://") || opts.resolved_url.starts_with("https://"))
            && opts.resolved_url != opts.url
            && parse_mega_url(&opts.resolved_url).is_none()
            && folder_id.is_empty()
            && opts.expected_size > 0
            && !opts.filename.is_empty()
            && (is_loopback_url(api_base) || is_valid_remote_http_url(&opts.resolved_url))
        {
            if route_missing_proxy && !is_loopback_url(&opts.resolved_url) {
                return Err(NetError::ProxyRequired(
                    "Proxy route required for MEGA stream but proxy_url is empty".into(),
                ));
            }
            let (k, iv, mac) = split_file_key(&raw_key)?;
            (
                opts.resolved_url.clone(),
                opts.expected_size,
                Zeroizing::new(k),
                Zeroizing::new(iv),
                Zeroizing::new(mac),
                sanitize_filename(&opts.filename),
            )
        } else {
            let meta =
                fetch_mega_file_download(&file_id, &raw_key, &folder_id, &opts.route, api_override)
                    .await?;
            url_is_fresh = true;
            (
                meta.dl_url.clone(),
                meta.size,
                Zeroizing::new(meta.aes_key),
                Zeroizing::new(meta.iv_nonce),
                Zeroizing::new(meta.expected_mac),
                meta.filename.clone(),
            )
        };
    if route_missing_proxy && !is_loopback_url(&dl_url) {
        return Err(NetError::ProxyRequired(
            "Proxy route required for MEGA stream but proxy_url is empty".into(),
        ));
    }

    fs::create_dir_all(win_long_fs_path(&opts.save_dir))
        .map_err(|e| NetError::Other(format!("Failed to create save_dir: {e}")))?;

    // Compute a deterministic source fingerprint (SHA-256 of file_id + folder_id + key)
    // so resuming a `.aetherpart` NEVER splices bytes from a different same-name/same-size MEGA file
    // AND never promotes a sparse preallocated `.aetherpart` left behind after an unclean crash (BUG-1)!
    let source_fp = mega_part_source_fingerprint(&file_id, &folder_id, &raw_key);
    let cand_target = opts.save_dir.join(&initial_filename);
    let cand_part = aether_core::fs_io::part_path(&cand_target);
    let cand_sidecar = mega_part_sidecar_path(&cand_part);
    let cand_part_len = fs::metadata(win_long_fs_path(&cand_part))
        .map(|m| m.len())
        .unwrap_or(0);
    let cand_part_exists = win_long_fs_path(&cand_part).exists() && cand_part_len > 0;
    let parsed_sidecar = if cand_part_exists {
        fs::read_to_string(win_long_fs_path(&cand_sidecar))
            .ok()
            .and_then(|s| parse_mega_sidecar(&s))
            .filter(|m| m.source_fp == source_fp)
    } else {
        None
    };
    let can_resume = parsed_sidecar.is_some();
    let (mut filename, mut target_path, part_path, _target_slot_guard) = if can_resume {
        (initial_filename, cand_target, cand_part, None)
    } else {
        let (uniq, guard) = reserve_unique_target_filename(&opts.save_dir, &initial_filename);
        let tp = opts.save_dir.join(&uniq);
        let pp = aether_core::fs_io::part_path(&tp);
        // If a stale part without matching sidecar happened to sit at this path, unlink it cleanly.
        if win_long_fs_path(&pp).exists() {
            let _ = safe_unlink_async(&pp).await;
        }
        let _ = safe_unlink_async(&mega_part_sidecar_path(&pp)).await;
        (uniq, tp, pp, Some(guard))
    };
    if let Some(ref cb) = opts.on_metadata
        && (filename != opts.filename || (total_size > 0 && opts.expected_size == 0))
    {
        cb(MetadataUpdate {
            filename: (filename != opts.filename).then(|| filename.clone()),
            total_bytes: (total_size > 0).then_some(total_size),
            ..MetadataUpdate::default()
        });
    }
    let part_sidecar = mega_part_sidecar_path(&part_path);

    let mut existing_init = fs::metadata(win_long_fs_path(&part_path))
        .map(|m| m.len())
        .unwrap_or(0);
    // Crash-recovery guard (BUG-1): if `.megasrc` still says `state=prealloc`, the prior parallel
    // download crashed before truncating sparse preallocated tail holes! Clamp & truncate back to
    // the known contiguous prefix (or 0) so we NEVER treat sparse zeros as downloaded bytes!
    if let Some(ref sc_meta) = parsed_sidecar {
        let mut safe_len = if sc_meta.is_prealloc {
            sc_meta.contiguous_bytes.unwrap_or(0).min(existing_init)
        } else {
            existing_init
        };
        if let Some(persisted) = opts.persisted_downloaded_bytes {
            safe_len = safe_len.min(persisted);
        }
        if safe_len < existing_init {
            if safe_len == 0 {
                let _ = safe_unlink_async(&part_path).await;
                existing_init = 0;
            } else {
                let trunc_ok = OpenOptions::new()
                    .write(true)
                    .open(win_long_fs_path(&part_path))
                    .and_then(|f| f.set_len(safe_len))
                    .is_ok();
                if trunc_ok {
                    existing_init = safe_len;
                } else {
                    let _ = safe_unlink_async(&part_path).await;
                    existing_init = 0;
                }
            }
        }
    }
    if total_size > 0 && existing_init > total_size {
        existing_init = 0;
    }

    if total_size > 0
        && let Err(msg) = ensure_disk_space(&opts.save_dir, total_size, Some(&part_path))
    {
        let err = NetError::InsufficientDiskSpace(msg);
        cleanup_mega_sidecar_on_err(&err, &part_path, &part_sidecar).await;
        return Err(err);
    }

    write_mega_sidecar_atomic(&part_sidecar, &source_fp, "contiguous", existing_init);

    let password_protected = Arc::new(AtomicBool::new(false));
    if total_size > 0 && existing_init == total_size {
        if opts.cancel_token.load(Ordering::Relaxed) {
            let err = NetError::Cancelled;
            cleanup_mega_sidecar_on_err(&err, &part_path, &part_sidecar).await;
            return Err(err);
        }
        if opts.pause_token.load(Ordering::Relaxed) {
            return Err(NetError::Paused);
        }
        check_mega_tail_encryption_async(
            &part_path,
            total_size,
            &filename,
            &password_protected,
            &opts.on_encryption_detected,
        )
        .await;
        if win_long_fs_path(&part_path).exists() {
            verify_mega_part_mac_async(
                &part_path,
                &part_sidecar,
                &aes_key,
                &iv_nonce,
                &expected_mac,
                &opts.cancel_token,
            )
            .await?;
            let mut _fin_guard = None;
            if win_long_fs_path(&target_path).exists() && part_path != target_path {
                let (uniq, guard) = reserve_unique_target_filename(&opts.save_dir, &filename);
                filename = uniq;
                target_path = opts.save_dir.join(&filename);
                _fin_guard = Some(guard);
            }
            safe_replace_async(&part_path, &target_path)
                .await
                .map_err(|e| NetError::Other(format!("Failed to finalize MEGA file: {e}")))?;
            let _ = safe_unlink_async(&part_sidecar).await;
        }
        return Ok(MegaDownloadOutcome {
            final_path: target_path,
            filename,
            total_bytes: total_size,
            downloaded_bytes: total_size,
            password_protected: password_protected.load(Ordering::Relaxed),
            used_parallel: false,
        });
    }

    let should_stop = {
        let p = opts.pause_token.clone();
        let c = opts.cancel_token.clone();
        move || p.load(Ordering::Relaxed) || c.load(Ordering::Relaxed)
    };

    let eff_parallel = opts.max_chunks.clamp(1, MEGA_MAX_PARALLEL_WORKERS);
    let mut used_parallel = false;

    if eff_parallel > 1
        && total_size > 0
        && total_size.saturating_sub(existing_init) >= MEGA_MULTI_CHUNK_THRESHOLD
        && !should_stop()
    {
        for parallel_try in 0..2u8 {
            match run_mega_parallel(
                &opts,
                &dl_url,
                &aes_key,
                &iv_nonce,
                &part_path,
                &part_sidecar,
                &source_fp,
                total_size,
                existing_init,
                eff_parallel,
                &password_protected,
            )
            .await
            {
                Ok(MegaParallelOutcome::Completed) => {
                    used_parallel = true;
                    if opts.cancel_token.load(Ordering::Relaxed) {
                        let err = NetError::Cancelled;
                        cleanup_mega_sidecar_on_err(&err, &part_path, &part_sidecar).await;
                        return Err(err);
                    }
                    if opts.pause_token.load(Ordering::Relaxed) {
                        return Err(NetError::Paused);
                    }
                    check_mega_tail_encryption_async(
                        &part_path,
                        total_size,
                        &filename,
                        &password_protected,
                        &opts.on_encryption_detected,
                    )
                    .await;
                    verify_mega_part_mac_async(
                        &part_path,
                        &part_sidecar,
                        &aes_key,
                        &iv_nonce,
                        &expected_mac,
                        &opts.cancel_token,
                    )
                    .await?;
                    let mut _fin_guard = None;
                    if win_long_fs_path(&target_path).exists() && part_path != target_path {
                        let (uniq, guard) =
                            reserve_unique_target_filename(&opts.save_dir, &filename);
                        filename = uniq;
                        target_path = opts.save_dir.join(&filename);
                        _fin_guard = Some(guard);
                    }
                    safe_replace_async(&part_path, &target_path)
                        .await
                        .map_err(|e| {
                            NetError::Other(format!("Failed to promote MEGA part: {e}"))
                        })?;
                    let _ = safe_unlink_async(&part_sidecar).await;
                    return Ok(MegaDownloadOutcome {
                        final_path: target_path,
                        filename,
                        total_bytes: total_size,
                        downloaded_bytes: total_size,
                        password_protected: password_protected.load(Ordering::Relaxed),
                        used_parallel,
                    });
                }
                Ok(MegaParallelOutcome::Downshift) => {
                    // Clean downshift to single-stream (contiguous prefix already truncated!)
                    break;
                }
                Ok(MegaParallelOutcome::AbortNoFallback(e)) => {
                    // Truncation failed while sparse preallocated tail holes remain:
                    // leave `.megasrc` at `state=prealloc`, NEVER downshift to single-stream!
                    return Err(e);
                }
                Err(e) if should_fast_fail_mega_parallel(&e) => {
                    cleanup_mega_sidecar_on_err(&e, &part_path, &part_sidecar).await;
                    return Err(e);
                }
                Err(_) => {
                    // When parallel mode fails on an expired cached MEGA `gfs` URL, refresh once
                    // and retry `run_mega_parallel` once before falling back to single-stream!
                    if should_stop() || url_is_fresh {
                        break;
                    }
                    let can_retry_parallel = parallel_try == 0 && !url_is_fresh && !should_stop();
                    url_is_fresh = true;
                    match fetch_mega_file_download(
                        &file_id,
                        &raw_key,
                        &folder_id,
                        &opts.route,
                        api_override,
                    )
                    .await
                    {
                        Ok(meta) => {
                            dl_url = meta.dl_url.clone();
                            if meta.size > 0 {
                                total_size = meta.size;
                            }
                            existing_init = fs::metadata(win_long_fs_path(&part_path))
                                .map(|m| m.len())
                                .unwrap_or(0)
                                .min(total_size);
                            if can_retry_parallel
                                && total_size.saturating_sub(existing_init)
                                    >= MEGA_MULTI_CHUNK_THRESHOLD
                                && !should_stop()
                            {
                                continue;
                            }
                            break;
                        }
                        Err(e) if should_fast_fail_mega_parallel(&e) => {
                            cleanup_mega_sidecar_on_err(&e, &part_path, &part_sidecar).await;
                            return Err(e);
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    }

    // Single-stream AES-128-CTR fallback with Range resume + inline CBC-MAC when fresh from offset 0
    let inline_mac: Option<[u8; 8]> = match run_mega_single_stream(
        &opts,
        &dl_url,
        &aes_key,
        &iv_nonce,
        &part_path,
        total_size,
        &password_protected,
    )
    .await
    {
        Ok(m) => m,
        Err(e) => {
            if !should_fast_fail_mega_parallel(&e) && !url_is_fresh && !should_stop() {
                match fetch_mega_file_download(
                    &file_id,
                    &raw_key,
                    &folder_id,
                    &opts.route,
                    api_override,
                )
                .await
                {
                    Ok(meta) => {
                        dl_url = meta.dl_url.clone();
                        if meta.size > 0 {
                            total_size = meta.size;
                        }
                        match run_mega_single_stream(
                            &opts,
                            &dl_url,
                            &aes_key,
                            &iv_nonce,
                            &part_path,
                            total_size,
                            &password_protected,
                        )
                        .await
                        {
                            Ok(m) => m,
                            Err(e_retry) => {
                                cleanup_mega_sidecar_on_err(&e_retry, &part_path, &part_sidecar)
                                    .await;
                                return Err(e_retry);
                            }
                        }
                    }
                    Err(e2) if should_fast_fail_mega_parallel(&e2) => {
                        cleanup_mega_sidecar_on_err(&e2, &part_path, &part_sidecar).await;
                        return Err(e2);
                    }
                    Err(_) => {
                        cleanup_mega_sidecar_on_err(&e, &part_path, &part_sidecar).await;
                        return Err(e);
                    }
                }
            } else {
                cleanup_mega_sidecar_on_err(&e, &part_path, &part_sidecar).await;
                return Err(e);
            }
        }
    };

    if opts.cancel_token.load(Ordering::Relaxed) {
        let err = NetError::Cancelled;
        cleanup_mega_sidecar_on_err(&err, &part_path, &part_sidecar).await;
        return Err(err);
    }
    if opts.pause_token.load(Ordering::Relaxed) {
        let part_len = fs::metadata(win_long_fs_path(&part_path))
            .map(|m| m.len())
            .unwrap_or(0);
        if part_len == 0 {
            let _ = safe_unlink_async(&part_path).await;
            let _ = safe_unlink_async(&part_sidecar).await;
        } else {
            write_mega_sidecar_atomic(&part_sidecar, &source_fp, "contiguous", part_len);
        }
        return Err(NetError::Paused);
    }

    let final_check_sz = if total_size > 0 {
        total_size
    } else {
        fs::metadata(win_long_fs_path(&part_path))
            .map(|m| m.len())
            .unwrap_or(0)
    };
    check_mega_tail_encryption_async(
        &part_path,
        final_check_sz,
        &filename,
        &password_protected,
        &opts.on_encryption_detected,
    )
    .await;

    if let Some(actual_mac) = inline_mac {
        if !constant_time_eq(&actual_mac, &*expected_mac) {
            let _ = safe_unlink_async(&part_path).await;
            let _ = safe_unlink_async(&part_sidecar).await;
            return Err(NetError::MegaPermanent(
                "MEGA file integrity check failed (64-bit condensed CBC-MAC mismatch)".into(),
            ));
        }
    } else {
        verify_mega_part_mac_async(
            &part_path,
            &part_sidecar,
            &aes_key,
            &iv_nonce,
            &expected_mac,
            &opts.cancel_token,
        )
        .await?;
    }

    let mut _fin_guard = None;
    if win_long_fs_path(&target_path).exists() && part_path != target_path {
        let (uniq, guard) = reserve_unique_target_filename(&opts.save_dir, &filename);
        filename = uniq;
        target_path = opts.save_dir.join(&filename);
        _fin_guard = Some(guard);
    }
    safe_replace_async(&part_path, &target_path)
        .await
        .map_err(|e| NetError::Other(format!("Failed to promote MEGA part: {e}")))?;
    let _ = safe_unlink_async(&part_sidecar).await;

    Ok(MegaDownloadOutcome {
        final_path: target_path,
        filename,
        total_bytes: final_check_sz,
        downloaded_bytes: final_check_sz,
        password_protected: password_protected.load(Ordering::Relaxed),
        used_parallel,
    })
}

/// Clamp the requested MEGA parallel worker count to `[1, min(rem_total, usize::MAX)]`
/// without `u64 -> usize` truncation wrap-around on 32-bit platforms (e.g., `4 GiB = 2^32`).
fn clamp_mega_workers(num_workers: usize, rem_total: u64) -> usize {
    if rem_total == 0 {
        return 0;
    }
    num_workers.clamp(1, rem_total.min(usize::MAX as u64) as usize)
}

enum MegaParallelOutcome {
    Completed,
    Downshift,
    AbortNoFallback(NetError),
}

/// Truncate a preallocated MEGA `.aetherpart` back to its verified contiguous prefix `prefix`.
/// If `file.set_len(prefix)` fails, keep `.megasrc` at `state=prealloc\ncontiguous={prefix}`
/// and propagate the error so callers never downshift to single-stream over sparse tail holes.
fn truncate_mega_part_to_prefix(
    file: &File,
    part_sidecar: &Path,
    source_fp: &str,
    prefix: u64,
) -> NetResult<()> {
    if let Err(e) = file.set_len(prefix) {
        write_mega_sidecar_atomic(part_sidecar, source_fp, "prealloc", prefix);
        return Err(NetError::Other(format!(
            "Failed to truncate MEGA part file to contiguous prefix ({prefix} bytes): {e}"
        )));
    }
    // BUG-1: Atomically mark sidecar `state=contiguous` AFTER truncating sparse tail holes!
    write_mega_sidecar_atomic(part_sidecar, source_fp, "contiguous", prefix);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_mega_parallel(
    opts: &MegaDownloadOptions,
    dl_url: &str,
    aes_key: &Zeroizing<[u8; 16]>,
    iv_nonce: &Zeroizing<[u8; 8]>,
    part_path: &Path,
    part_sidecar: &Path,
    source_fp: &str,
    total_size: u64,
    start_offset: u64,
    num_workers: usize,
    password_protected: &Arc<AtomicBool>,
) -> NetResult<MegaParallelOutcome> {
    let base_offset = start_offset.min(total_size);
    let rem_total = total_size.saturating_sub(base_offset);
    if rem_total == 0 {
        return Ok(MegaParallelOutcome::Completed);
    }

    let eff_workers = clamp_mega_workers(num_workers, rem_total);
    let step = rem_total / eff_workers as u64;
    let mut chunks = Vec::with_capacity(eff_workers);
    for idx in 0..eff_workers {
        let c_start = base_offset + (idx as u64) * step;
        let c_end = if idx == eff_workers - 1 {
            total_size - 1
        } else {
            c_start + step - 1
        };
        chunks.push(ChunkState {
            id: idx as u32,
            start: c_start,
            end: c_end,
            current: c_start,
        });
    }

    let mut open_opts = OpenOptions::new();
    open_opts.create(true).read(true).write(true);
    if base_offset == 0 {
        open_opts.truncate(true);
    }
    let file = open_opts
        .open(win_long_fs_path(part_path))
        .map_err(|e| NetError::Other(format!("Failed to open MEGA part file: {e}")))?;

    // BUG-1: Mark sidecar as `state=prealloc` BEFORE inflating `.aetherpart` to `total_size`!
    write_mega_sidecar_atomic(part_sidecar, source_fp, "prealloc", base_offset);

    if let Err(e) = fast_preallocate_async(&file, total_size, false).await {
        if let Err(trunc_err) =
            truncate_mega_part_to_prefix(&file, part_sidecar, source_fp, base_offset)
        {
            if is_enospc(&e) {
                return Ok(MegaParallelOutcome::AbortNoFallback(
                    NetError::InsufficientDiskSpace(
                        "Insufficient disk space preallocating MEGA download".into(),
                    ),
                ));
            }
            return Ok(MegaParallelOutcome::AbortNoFallback(trunc_err));
        }
        if is_enospc(&e) {
            return Err(NetError::InsufficientDiskSpace(
                "Insufficient disk space preallocating MEGA download".into(),
            ));
        }
        return Err(NetError::Other(format!("MEGA preallocate failed: {e}")));
    }

    let file = Arc::new(file);
    // PERF-5: Lower MEGA bisect floor from 2 MiB to 1 MiB for tighter tail rescue!
    let coord = Arc::new(ChunkPoolCoordinator::with_limits(
        chunks,
        0..eff_workers,
        [],
        DYNAMIC_SPLIT_MIN_BYTES,
        MEGA_MAX_BISECT_CHUNKS,
    ));

    let truncate_to_prefix = |file: &File, coord: &ChunkPoolCoordinator| -> NetResult<u64> {
        let snap = coord.snapshot_chunks();
        let prefix = contiguous_prefix(base_offset, &snap, total_size);
        truncate_mega_part_to_prefix(file, part_sidecar, source_fp, prefix)?;
        if let Some(ref cb) = opts.on_progress {
            cb(ProgressUpdate {
                downloaded_bytes: prefix,
                total_bytes: total_size,
                speed_bps: 0.0,
                eta_seconds: 0,
                chunks: Vec::new(),
            });
        }
        Ok(prefix)
    };

    // PERF-1: Share ONE pooled `force_http1: true` `wreq::Client` across all MEGA workers
    // (wreq HTTP/1.1 uses Reservation::Unique, so 6 workers genuinely open 6 independent TCP sockets!).
    let mut cfg = HttpClientConfig::for_target(
        dl_url,
        opts.route.proxy_url.as_deref(),
        opts.route.local_address.as_deref(),
    );
    cfg.force_http1 = true;
    cfg.pool_max_idle_per_host = MAX_CHUNKS.max(32);
    let shared_worker_client = match get_or_build_http_client(&cfg) {
        Ok(c) => c,
        Err(e) => {
            if let Err(trunc_err) = truncate_to_prefix(&file, &coord) {
                return Ok(MegaParallelOutcome::AbortNoFallback(trunc_err));
            }
            return Err(e);
        }
    };

    let abort_ev = Arc::new(AtomicBool::new(false));
    let downshift_ev = Arc::new(AtomicBool::new(false));
    let stop_any = Arc::new(AtomicBool::new(false));
    let ever_healthy = Arc::new(Mutex::new(HashSet::<usize>::new()));
    let meter = Arc::new(Mutex::new(SpeedMeter::new()));
    let head_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let head_done = Arc::new(AtomicBool::new(base_offset > 0));
    let last_report = Arc::new(Mutex::new(Instant::now()));

    let mut handles = Vec::with_capacity(eff_workers);
    for worker_id in 0..eff_workers {
        let client = shared_worker_client.clone();
        let file = file.clone();
        let coord = coord.clone();
        let ever_healthy = ever_healthy.clone();
        let meter = meter.clone();
        let head_buf = head_buf.clone();
        let head_done = head_done.clone();
        let last_report = last_report.clone();
        let abort_ev = abort_ev.clone();
        let downshift_ev = downshift_ev.clone();
        let stop_any = stop_any.clone();
        let pause_tok = opts.pause_token.clone();
        let cancel_tok = opts.cancel_token.clone();
        let pause_notify = opts.pause_notify.clone();
        let cancel_notify = opts.cancel_notify.clone();
        let limiter = opts.limiter.clone();
        let dl_url = dl_url.to_string();
        let proxy_url = cfg.proxy_url.clone();
        let on_progress = opts.on_progress.clone();
        let on_enc = opts.on_encryption_detected.clone();
        let pw_flag = password_protected.clone();
        let fname_enc = opts.filename.clone();
        let worker_aes_key = Zeroizing::new(**aes_key);
        let worker_iv_nonce = Zeroizing::new(**iv_nonce);

        handles.push(tokio::spawn(async move {
            let w_stop = || {
                pause_tok.load(Ordering::Relaxed)
                    || cancel_tok.load(Ordering::Relaxed)
                    || abort_ev.load(Ordering::Relaxed)
                    || downshift_ev.load(Ordering::Relaxed)
            };
            let signal_abort = || {
                abort_ev.store(true, Ordering::Release);
                stop_any.store(true, Ordering::Release);
                coord.notify_all();
            };
            let signal_downshift = || {
                downshift_ev.store(true, Ordering::Release);
                stop_any.store(true, Ordering::Release);
                coord.notify_all();
            };

            let mut cur_chunk = Some(worker_id);
            let mut result: NetResult<()> = Ok(());
            let mut plain_buf: Vec<u8> = Vec::with_capacity(HTTP_SLICE_MAX);
            let mut spare_buf: Vec<u8> = Vec::with_capacity(HTTP_SLICE_MAX);

            while let Some(chunk_idx) = cur_chunk {
                if w_stop() {
                    break;
                }

                let mut w_try = 0u32;
                let mut chunk_ok = false;
                let mut yielded = false;

                while w_try < 3 && !w_stop() {
                    let Some((c_start, mut end, mut pos)) = coord.chunk_bounds(chunk_idx) else {
                        chunk_ok = true;
                        break;
                    };
                    if pos > end {
                        chunk_ok = true;
                        break;
                    }
                    let req_end = end;
                    let mut dec = make_ctr_keystream(&worker_aes_key, &worker_iv_nonce, pos);
                    let mut hdrs = HashMap::new();
                    hdrs.insert("Range".into(), format!("bytes={pos}-{req_end}"));
                    hdrs.insert("Accept-Encoding".into(), "identity".into());

                    let has_healthy_peers =
                        !ever_healthy.lock().is_empty() && coord.has_other_alive_workers(worker_id);
                    let hdr_timeout = if has_healthy_peers {
                        Some(dynamic_stall_timeout(2))
                    } else {
                        None
                    };

                    let send_res = match wait_or_cancel(
                        send_with_redirects(
                            &client,
                            Method::GET,
                            &dl_url,
                            &hdrs,
                            true,
                            proxy_url.as_deref(),
                            None,
                        ),
                        hdr_timeout,
                        &pause_tok,
                        &cancel_tok,
                        pause_notify.as_ref(),
                        cancel_notify.as_ref(),
                        Some(&stop_any),
                    )
                    .await
                    {
                        StopOrTimeout::Ready(r) => r,
                        StopOrTimeout::Stopped => break,
                        StopOrTimeout::TimedOut => Err(NetError::Stalled(format!(
                            "MEGA chunk {chunk_idx} header wait stalled ({}s timeout)",
                            hdr_timeout.map(|d| d.as_secs()).unwrap_or(0)
                        ))),
                    };

                    let rr = match send_res {
                        Ok(r) => r,
                        Err(e) if e.is_permanent() || e.is_proxy_transport() => {
                            signal_abort();
                            result = Err(e);
                            break;
                        }
                        Err(e) => {
                            if cancel_tok.load(Ordering::Relaxed)
                                || pause_tok.load(Ordering::Relaxed)
                            {
                                break;
                            }
                            let peers_ok = !ever_healthy.lock().is_empty()
                                && coord.has_other_alive_workers(worker_id);
                            if (e.is_stalled() || w_try >= 2)
                                && coord.yield_chunk_to_peer(worker_id, chunk_idx, peers_ok)
                            {
                                yielded = true;
                                break;
                            }
                            w_try += 1;
                            if w_try >= 3 || w_stop() {
                                if coord.yield_chunk_to_peer(worker_id, chunk_idx, peers_ok) {
                                    yielded = true;
                                    break;
                                }
                                signal_abort();
                                result = Err(e);
                                break;
                            }
                            sleep_interruptible_notify(
                                Duration::from_millis(350 * w_try as u64),
                                &pause_tok,
                                &cancel_tok,
                                pause_notify.as_ref(),
                                cancel_notify.as_ref(),
                                Some(&stop_any),
                            )
                            .await;
                            continue;
                        }
                    };
                    if pause_tok.load(Ordering::Relaxed)
                        || cancel_tok.load(Ordering::Relaxed)
                        || abort_ev.load(Ordering::Relaxed)
                    {
                        break;
                    }

                    let status = rr.response.status().as_u16();
                    if status == 509 {
                        let mega_tl = rr
                            .response
                            .headers()
                            .get("x-mega-time-left")
                            .and_then(|v| v.to_str().ok());
                        let ra = rr
                            .response
                            .headers()
                            .get(http::header::RETRY_AFTER)
                            .and_then(|v| v.to_str().ok());
                        let (wait_seconds, exact) = parse_retry_after_header(mega_tl, ra);
                        signal_abort();
                        result = Err(NetError::MegaQuotaExceeded {
                            wait_seconds,
                            exact,
                        });
                        break;
                    }
                    if status == 407 && proxy_url.is_some() {
                        signal_abort();
                        result = Err(NetError::ProxyTransport(
                            "HTTP 407 Proxy Authentication Required".into(),
                        ));
                        break;
                    }
                    if status == 200 || status == 429 {
                        signal_downshift();
                        break;
                    }
                    if matches!(status, 502 | 503) {
                        w_try += 1;
                        if w_try < 3 && !w_stop() {
                            sleep_interruptible_notify(
                                Duration::from_millis(350 * w_try as u64),
                                &pause_tok,
                                &cancel_tok,
                                pause_notify.as_ref(),
                                cancel_notify.as_ref(),
                                Some(&stop_any),
                            )
                            .await;
                            continue;
                        }
                        signal_downshift();
                        break;
                    }
                    if status != 206 {
                        signal_abort();
                        result = Err(NetError::Other(format!(
                            "MEGA stream returned HTTP {status}"
                        )));
                        break;
                    }
                    // BUG-4: Reject force-compressed 206 responses (compressed wire offsets != ciphertext offsets!)
                    match parse_content_encoding_chain(rr.response.headers()) {
                        Ok(chain) if chain.is_empty() => {}
                        Ok(_) => {
                            signal_downshift();
                            break;
                        }
                        Err(enc_err) => {
                            signal_abort();
                            result = Err(enc_err);
                            break;
                        }
                    }
                    let cr = rr
                        .response
                        .headers()
                        .get(http::header::CONTENT_RANGE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    match parse_content_range(cr) {
                        Some((cr_start, _, _)) if cr_start == pos => {}
                        _ => {
                            signal_downshift();
                            break;
                        }
                    }

                    if w_stop() {
                        break;
                    }
                    ever_healthy.lock().insert(worker_id);

                    let mut stream = rr.response.bytes_stream();
                    plain_buf.clear();
                    let mut pipe = ChunkWritePipeline::new(
                        Arc::clone(&coord),
                        Arc::clone(&file),
                        chunk_idx,
                        pos,
                        end,
                        std::mem::take(&mut spare_buf),
                    );
                    let mut last_flush = Instant::now();
                    let mut cached_bver = coord.bisect_version();
                    let mut stream_err: Option<NetError> = None;

                    let stop_fut = wait_for_stop_signal(
                        &pause_tok,
                        &cancel_tok,
                        pause_notify.as_ref(),
                        cancel_notify.as_ref(),
                        Some(&stop_any),
                    );
                    tokio::pin!(stop_fut);
                    let mut last_data_at = tokio::time::Instant::now();
                    let init_timeout = dynamic_stall_timeout(coord.alive_worker_count());
                    let mut armed_deadline = last_data_at + init_timeout;
                    let stall_sleep = tokio::time::sleep_until(armed_deadline);
                    tokio::pin!(stall_sleep);

                    let mut head_cb = |prev_pos: u64, written: &[u8]| {
                        if chunk_idx == 0 && !head_done.load(Ordering::Relaxed) && prev_pos < 8192 {
                            let mut hb = head_buf.lock();
                            if prev_pos == hb.len() as u64 {
                                let need = 8192usize.saturating_sub(hb.len());
                                hb.extend_from_slice(&written[..written.len().min(need)]);
                                if hb.len() >= 64 {
                                    let enc_det = detect_archive_encryption(&hb, &[], total_size);
                                    if enc_det == Some(true)
                                        && !pw_flag.swap(true, Ordering::AcqRel)
                                        && let Some(ref cb) = on_enc
                                    {
                                        cb(&fname_enc);
                                    }
                                    if enc_det.is_some() || hb.len() >= 8192 {
                                        head_done.store(true, Ordering::Relaxed);
                                    }
                                }
                            } else {
                                head_done.store(true, Ordering::Relaxed);
                            }
                        }
                    };

                    while !w_stop() {
                        let next_item = loop {
                            let cur_t = dynamic_stall_timeout(coord.alive_worker_count());
                            let desired_dl = last_data_at + cur_t;
                            if desired_dl < armed_deadline {
                                armed_deadline = desired_dl;
                                stall_sleep.as_mut().reset(armed_deadline);
                            }
                            tokio::select! {
                                biased;
                                _ = &mut stop_fut => break None,
                                item = stream.next() => {
                                    let now_t = tokio::time::Instant::now();
                                    last_data_at = now_t;
                                    let next_dl = now_t + cur_t;
                                    if next_dl.saturating_duration_since(armed_deadline)
                                        >= Duration::from_millis(250)
                                    {
                                        armed_deadline = next_dl;
                                        stall_sleep.as_mut().reset(armed_deadline);
                                    }
                                    break Some(item);
                                }
                                _ = &mut stall_sleep => {
                                    let now_t = tokio::time::Instant::now();
                                    let eff_t =
                                        dynamic_stall_timeout(coord.alive_worker_count());
                                    let actual_dl = last_data_at + eff_t;
                                    if now_t >= actual_dl {
                                        stream_err = Some(NetError::Stalled(format!(
                                            "MEGA chunk {chunk_idx} stalled ({}s timeout)",
                                            eff_t.as_secs()
                                        )));
                                        break None;
                                    }
                                    armed_deadline = actual_dl;
                                    stall_sleep.as_mut().reset(armed_deadline);
                                }
                            }
                        };
                        let Some(Some(item)) = next_item else {
                            break;
                        };
                        if w_stop() {
                            break;
                        }
                        let enc_bytes = match item {
                            Ok(b) => b,
                            Err(e) => {
                                stream_err = Some(map_wreq_error(e, proxy_url.as_deref()));
                                break;
                            }
                        };
                        if enc_bytes.is_empty() {
                            continue;
                        }

                        let cur_bv = coord.bisect_version();
                        if cur_bv != cached_bver {
                            end = coord.chunk_end(chunk_idx);
                            pipe.set_cur_end(end);
                            cached_bver = cur_bv;
                        }
                        let buffered_pos = pipe.logical_pos() + plain_buf.len() as u64;
                        if buffered_pos > end {
                            break;
                        }
                        let rem = (end - buffered_pos).saturating_add(1);
                        let take = (enc_bytes.len() as u64).min(rem) as usize;
                        if take == 0 {
                            break;
                        }

                        if limiter.is_throttled() {
                            limiter.consume_async(take as u64, w_stop).await;
                            last_data_at = tokio::time::Instant::now();
                            let next_dl =
                                last_data_at + dynamic_stall_timeout(coord.alive_worker_count());
                            if next_dl.saturating_duration_since(armed_deadline)
                                >= Duration::from_millis(250)
                            {
                                armed_deadline = next_dl;
                                stall_sleep.as_mut().reset(armed_deadline);
                            }
                            if w_stop() {
                                break;
                            }
                        }

                        let start_off = plain_buf.len();
                        plain_buf.extend_from_slice(&enc_bytes[..take]);
                        dec.apply_keystream(&mut plain_buf[start_off..]);

                        let transferred =
                            pipe.logical_pos().saturating_sub(c_start) + plain_buf.len() as u64;
                        let flush_thresh = select_mega_flush_bytes(transferred, &limiter);
                        let flush_iv = if limiter.is_throttled() {
                            Duration::from_millis(100)
                        } else {
                            Duration::from_millis(250)
                        };
                        if plain_buf.len() >= flush_thresh
                            || last_flush.elapsed() >= flush_iv
                            || pipe.logical_pos() + plain_buf.len() as u64 > end
                        {
                            let flush_res = pipe
                                .submit_and_drain(&mut plain_buf, Some(&meter), Some(&mut head_cb))
                                .await;
                            match flush_res {
                                Ok((new_pos, new_end, finished)) => {
                                    pos = new_pos;
                                    end = new_end;
                                    last_flush = Instant::now();
                                    let mut lr = last_report.lock();
                                    if lr.elapsed() >= Duration::from_millis(120) || finished {
                                        *lr = Instant::now();
                                        drop(lr);
                                        if let Some(ref cb) = on_progress {
                                            let (snap, c_done) =
                                                coord.snapshot_chunks_and_downloaded();
                                            let done = base_offset + c_done;
                                            let bps = meter.lock().sample();
                                            let eta = if total_size > done && bps > 1.0 {
                                                ((total_size - done) as f64 / bps) as u64
                                            } else {
                                                0
                                            };
                                            cb(ProgressUpdate {
                                                downloaded_bytes: done,
                                                total_bytes: total_size,
                                                speed_bps: bps,
                                                eta_seconds: eta,
                                                chunks: snap,
                                            });
                                        }
                                    }
                                    if finished && end < req_end {
                                        break;
                                    }
                                }
                                Err(e) => {
                                    signal_abort();
                                    stream_err = Some(e);
                                    break;
                                }
                            }
                        }
                    }

                    // Always drain in-flight write + flush residual plain_buf WITH head_cb (BUG-5)!
                    match pipe
                        .flush_all(&mut plain_buf, Some(&meter), Some(&mut head_cb))
                        .await
                    {
                        Ok((new_pos, _, _)) => {
                            pos = new_pos;
                        }
                        Err(e) => {
                            signal_abort();
                            if stream_err.is_none()
                                || matches!(e, NetError::InsufficientDiskSpace(_))
                            {
                                stream_err = Some(e);
                            }
                        }
                    }
                    spare_buf = pipe.into_spare_buf();

                    if let Some(e) = stream_err {
                        if matches!(
                            e,
                            NetError::InsufficientDiskSpace(_) | NetError::ProxyTransport(_)
                        ) {
                            signal_abort();
                            result = Err(e);
                            break;
                        }
                        if w_stop() {
                            if !cancel_tok.load(Ordering::Relaxed)
                                && !pause_tok.load(Ordering::Relaxed)
                            {
                                result = Err(e);
                            }
                            break;
                        }
                        // PERF-5: Yield stalled/transient chunk to healthy peers before burning retries/aborting!
                        let peers_ok = !ever_healthy.lock().is_empty()
                            && coord.has_other_alive_workers(worker_id);
                        if e.is_stalled()
                            && coord.yield_chunk_to_peer(worker_id, chunk_idx, peers_ok)
                        {
                            yielded = true;
                            break;
                        }
                        w_try += 1;
                        if w_try >= 3 {
                            if coord.yield_chunk_to_peer(worker_id, chunk_idx, peers_ok) {
                                yielded = true;
                                break;
                            }
                            signal_abort();
                            result = Err(e);
                            break;
                        }
                        sleep_interruptible_notify(
                            Duration::from_millis(350 * w_try as u64),
                            &pause_tok,
                            &cancel_tok,
                            pause_notify.as_ref(),
                            cancel_notify.as_ref(),
                            Some(&stop_any),
                        )
                        .await;
                        continue;
                    }

                    end = coord.chunk_end(chunk_idx);
                    if pos > end || w_stop() {
                        chunk_ok = true;
                        break;
                    }
                    w_try += 1;
                    if w_try < 3 {
                        sleep_interruptible_notify(
                            Duration::from_millis(350 * w_try as u64),
                            &pause_tok,
                            &cancel_tok,
                            pause_notify.as_ref(),
                            cancel_notify.as_ref(),
                            Some(&stop_any),
                        )
                        .await;
                    } else {
                        let peers_ok = !ever_healthy.lock().is_empty()
                            && coord.has_other_alive_workers(worker_id);
                        if coord.yield_chunk_to_peer(worker_id, chunk_idx, peers_ok) {
                            yielded = true;
                            break;
                        }
                        signal_abort();
                        result = Err(NetError::Other(format!(
                            "Incomplete MEGA chunk {chunk_idx}"
                        )));
                        break;
                    }
                }

                if yielded || result.is_err() || w_stop() || !chunk_ok {
                    break;
                }

                // PERF-5: Pass `can_wait_for_peers = true` so fast workers stay alive to rescue stalled tails!
                let (next_idx, bisect_snap, bisect_done) = coord
                    .claim_next_chunk_async(
                        worker_id,
                        w_stop,
                        || {
                            !abort_ev.load(Ordering::Relaxed)
                                && !downshift_ev.load(Ordering::Relaxed)
                        },
                        true,
                    )
                    .await;
                if let Some(snap) = bisect_snap
                    && let Some(ref cb) = on_progress
                {
                    let mut lr = last_report.lock();
                    *lr = Instant::now();
                    drop(lr);
                    let done = base_offset + bisect_done;
                    let bps = meter.lock().sample();
                    let eta = if total_size > done && bps > 1.0 {
                        ((total_size - done) as f64 / bps) as u64
                    } else {
                        0
                    };
                    cb(ProgressUpdate {
                        downloaded_bytes: done,
                        total_bytes: total_size,
                        speed_bps: bps,
                        eta_seconds: eta,
                        chunks: snap,
                    });
                }
                cur_chunk = next_idx;
            }

            coord.release_worker(worker_id);
            result
        }));
    }

    let mut errors = Vec::new();
    for h in handles {
        match h.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => errors.push(e),
            Err(join_e) => {
                errors.push(NetError::Other(format!("MEGA worker join error: {join_e}")))
            }
        }
    }

    // Prioritize quota / disk-full / permanent / proxy errors ahead of downshift,
    // AND ALWAYS truncate to contiguous prefix + mark sidecar contiguous on any early exit!
    if let Some(exit_res) = resolve_mega_parallel_exit(
        &mut errors,
        opts.cancel_token.load(Ordering::Relaxed),
        opts.pause_token.load(Ordering::Relaxed),
        downshift_ev.load(Ordering::Acquire),
    ) {
        if let Err(trunc_err) = truncate_to_prefix(&file, &coord) {
            return Ok(MegaParallelOutcome::AbortNoFallback(trunc_err));
        }
        return match exit_res {
            Ok(true) => Ok(MegaParallelOutcome::Completed),
            Ok(false) => Ok(MegaParallelOutcome::Downshift),
            Err(e) => Err(e),
        };
    }

    let final_done = base_offset + coord.total_downloaded();
    if final_done < total_size {
        if let Err(trunc_err) = truncate_to_prefix(&file, &coord) {
            return Ok(MegaParallelOutcome::AbortNoFallback(trunc_err));
        }
        return Err(NetError::Other(format!(
            "Incomplete MEGA parallel stream ({final_done} / {total_size} bytes)"
        )));
    }
    write_mega_sidecar_atomic(part_sidecar, source_fp, "contiguous", final_done);
    Ok(MegaParallelOutcome::Completed)
}

async fn run_mega_single_stream(
    opts: &MegaDownloadOptions,
    dl_url: &str,
    aes_key: &Zeroizing<[u8; 16]>,
    iv_nonce: &Zeroizing<[u8; 8]>,
    part_path: &Path,
    total_size: u64,
    password_protected: &Arc<AtomicBool>,
) -> NetResult<Option<[u8; 8]>> {
    let cfg = HttpClientConfig::for_target(
        dl_url,
        opts.route.proxy_url.as_deref(),
        opts.route.local_address.as_deref(),
    );
    let client = get_or_build_http_client(&cfg)?;
    let should_stop =
        || opts.pause_token.load(Ordering::Relaxed) || opts.cancel_token.load(Ordering::Relaxed);
    let mut force_restart = false;
    let mut plain_buf = Vec::with_capacity(HTTP_SLICE_MAX);
    let mut spare_buf = Vec::with_capacity(HTTP_SLICE_MAX);
    let mut decoded_scratch = Vec::new();

    for attempt in 0..3u32 {
        if should_stop() {
            break;
        }
        let mut existing = fs::metadata(win_long_fs_path(part_path))
            .map(|m| m.len())
            .unwrap_or(0);
        if (total_size > 0 && existing > total_size) || force_restart {
            existing = 0;
        }
        if total_size > 0 && existing == total_size {
            return Ok(None);
        }

        let mut hdrs = HashMap::new();
        hdrs.insert("Accept-Encoding".into(), "identity".into());
        if existing > 0 {
            hdrs.insert("Range".into(), format!("bytes={existing}-"));
        }

        let send_res = match wait_or_cancel(
            send_with_redirects(
                &client,
                Method::GET,
                dl_url,
                &hdrs,
                true,
                cfg.proxy_url.as_deref(),
                None,
            ),
            None,
            &opts.pause_token,
            &opts.cancel_token,
            opts.pause_notify.as_ref(),
            opts.cancel_notify.as_ref(),
            None,
        )
        .await
        {
            StopOrTimeout::Ready(r) => r,
            StopOrTimeout::Stopped | StopOrTimeout::TimedOut => {
                return Err(if opts.cancel_token.load(Ordering::Relaxed) {
                    NetError::Cancelled
                } else {
                    NetError::Paused
                });
            }
        };

        let rr = match send_res {
            Ok(r) => r,
            Err(e) => {
                if opts.cancel_token.load(Ordering::Relaxed) {
                    return Err(NetError::Cancelled);
                }
                if opts.pause_token.load(Ordering::Relaxed)
                    && !e.is_permanent()
                    && !e.is_proxy_transport()
                {
                    return Err(NetError::Paused);
                }
                if e.is_permanent() || e.is_proxy_transport() || attempt >= 2 {
                    return Err(e);
                }
                sleep_interruptible_notify(
                    Duration::from_secs((attempt + 1) as u64),
                    &opts.pause_token,
                    &opts.cancel_token,
                    opts.pause_notify.as_ref(),
                    opts.cancel_notify.as_ref(),
                    None,
                )
                .await;
                continue;
            }
        };
        if opts.cancel_token.load(Ordering::Relaxed) {
            return Err(NetError::Cancelled);
        }
        if opts.pause_token.load(Ordering::Relaxed) {
            return Err(NetError::Paused);
        }

        let status = rr.response.status().as_u16();
        if status == 509 {
            let mega_tl = rr
                .response
                .headers()
                .get("x-mega-time-left")
                .and_then(|v| v.to_str().ok());
            let ra = rr
                .response
                .headers()
                .get(http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok());
            let (wait_seconds, exact) = parse_retry_after_header(mega_tl, ra);
            return Err(NetError::MegaQuotaExceeded {
                wait_seconds,
                exact,
            });
        }
        if status == 429 {
            let mega_tl = rr
                .response
                .headers()
                .get("x-mega-time-left")
                .and_then(|v| v.to_str().ok());
            let ra = rr
                .response
                .headers()
                .get(http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok());
            let (wait_seconds, exact) = parse_retry_after_header(mega_tl, ra);
            return Err(NetError::QuotaCooldown {
                wait_seconds: if exact { wait_seconds } else { 300.0 },
                exact,
                reason: "MEGA rate limit reached (HTTP 429)".into(),
            });
        }
        if status == 407 && cfg.proxy_url.is_some() {
            return Err(NetError::ProxyTransport(
                "HTTP 407 Proxy Authentication Required".into(),
            ));
        }
        if status >= 400 {
            return Err(NetError::Other(format!(
                "MEGA stream returned HTTP {status}"
            )));
        }
        if status != 200 && status != 206 {
            return Err(NetError::Other(format!(
                "Unexpected HTTP {status} while downloading"
            )));
        }

        let mut append = false;
        if status == 206 {
            let cr = rr
                .response
                .headers()
                .get(http::header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let cr_start = parse_content_range(cr).map(|(s, _, _)| s);
            if existing > 0 {
                if cr_start == Some(existing) {
                    append = true;
                } else {
                    force_restart = true;
                    continue;
                }
            } else if cr_start != Some(0) {
                force_restart = true;
                continue;
            }
        }

        // BUG-4: Check Content-Encoding on MEGA stream!
        let enc_chain = parse_content_encoding_chain(rr.response.headers())?;
        if append && existing > 0 && !enc_chain.is_empty() {
            // Cannot decode a mid-stream compressed byte offset: restart cleanly from byte 0!
            force_restart = true;
            continue;
        }
        let mut decompressor = StreamDecompressor::from_chain(&enc_chain)?;
        let is_encoded_stream = decompressor.is_active();

        let offset = if append { existing } else { 0 };
        if offset == 0 {
            force_restart = false;
        }
        let mut open_opts = OpenOptions::new();
        open_opts.create(true).write(true);
        if append {
            open_opts.append(true);
        } else {
            open_opts.truncate(true);
        }
        let fp = open_opts
            .open(win_long_fs_path(part_path))
            .map_err(|e| NetError::Other(format!("Failed to open MEGA part: {e}")))?;
        if offset == 0 && total_size > 0 {
            let _ = fast_preallocate_async(&fp, total_size, true).await;
        }
        let mut writer = SequentialWritePipeline::new(fp, std::mem::take(&mut spare_buf));

        let mut dec = make_ctr_keystream(aes_key, iv_nonce, offset);
        let mut inline_hasher = if offset == 0 {
            Some(MegaMacHasher::new(aes_key, iv_nonce))
        } else {
            None
        };
        let mut written = offset;
        let mut meter = SpeedMeter::new();
        let mut head_buf = Vec::new();
        let mut head_done = offset > 0;
        plain_buf.clear();
        let mut last_flush = Instant::now();
        let mut last_ui = Instant::now();
        let mut stream = rr.response.bytes_stream();

        let stop_fut = wait_for_stop_signal(
            &opts.pause_token,
            &opts.cancel_token,
            opts.pause_notify.as_ref(),
            opts.cancel_notify.as_ref(),
            None,
        );
        tokio::pin!(stop_fut);
        let mut last_data_at = tokio::time::Instant::now();
        let mut armed_deadline = last_data_at + SOLO_STALL_TIMEOUT;
        let stall_sleep = tokio::time::sleep_until(armed_deadline);
        tokio::pin!(stall_sleep);

        let mut stream_err: Option<NetError> = None;
        while !should_stop() {
            let next_item = loop {
                tokio::select! {
                    biased;
                    _ = &mut stop_fut => break None,
                    item = stream.next() => {
                        let now_t = tokio::time::Instant::now();
                        last_data_at = now_t;
                        let next_dl = now_t + SOLO_STALL_TIMEOUT;
                        if next_dl.saturating_duration_since(armed_deadline)
                            >= Duration::from_millis(250)
                        {
                            armed_deadline = next_dl;
                            stall_sleep.as_mut().reset(armed_deadline);
                        }
                        break Some(item);
                    }
                    _ = &mut stall_sleep => {
                        let now_t = tokio::time::Instant::now();
                        let actual_dl = last_data_at + SOLO_STALL_TIMEOUT;
                        if now_t >= actual_dl {
                            stream_err = Some(NetError::Stalled(format!(
                                "MEGA stream stalled ({}s timeout)",
                                SOLO_STALL_TIMEOUT.as_secs()
                            )));
                            break None;
                        }
                        armed_deadline = actual_dl;
                        stall_sleep.as_mut().reset(armed_deadline);
                    }
                }
            };
            let Some(Some(item)) = next_item else {
                if stream_err.is_none() && !should_stop() && is_encoded_stream {
                    decoded_scratch.clear();
                    if let Err(e) = decompressor.finish(&mut decoded_scratch) {
                        stream_err = Some(e);
                    } else if !decoded_scratch.is_empty() {
                        let off = plain_buf.len();
                        plain_buf.extend_from_slice(&decoded_scratch);
                        dec.apply_keystream(&mut plain_buf[off..]);
                        if let Some(ref mut h) = inline_hasher {
                            h.update(&plain_buf[off..]);
                        }
                    }
                }
                break;
            };
            if should_stop() {
                break;
            }
            let raw_chunk = match item {
                Ok(b) => b,
                Err(e) => {
                    stream_err = Some(map_wreq_error(e, cfg.proxy_url.as_deref()));
                    break;
                }
            };
            if raw_chunk.is_empty() {
                continue;
            }
            let enc_slice: &[u8] = if is_encoded_stream {
                decoded_scratch.clear();
                if let Err(e) = decompressor.push(&raw_chunk, &mut decoded_scratch) {
                    stream_err = Some(e);
                    break;
                }
                if decoded_scratch.is_empty() {
                    continue;
                }
                &decoded_scratch
            } else {
                &raw_chunk
            };
            if opts.limiter.is_throttled() {
                opts.limiter
                    .consume_async(enc_slice.len() as u64, should_stop)
                    .await;
                last_data_at = tokio::time::Instant::now();
                let next_dl = last_data_at + SOLO_STALL_TIMEOUT;
                if next_dl.saturating_duration_since(armed_deadline) >= Duration::from_millis(250) {
                    armed_deadline = next_dl;
                    stall_sleep.as_mut().reset(armed_deadline);
                }
                if should_stop() {
                    break;
                }
            }
            let off = plain_buf.len();
            plain_buf.extend_from_slice(enc_slice);
            dec.apply_keystream(&mut plain_buf[off..]);
            if let Some(ref mut h) = inline_hasher {
                h.update(&plain_buf[off..]);
            }
            meter.record(enc_slice.len() as u64);

            if !head_done && head_buf.len() < 8192 {
                let need = 8192usize.saturating_sub(head_buf.len());
                let added = &plain_buf[off..];
                head_buf.extend_from_slice(&added[..added.len().min(need)]);
                if head_buf.len() >= 64 {
                    let det = detect_archive_encryption(&head_buf, &[], total_size);
                    if det == Some(true)
                        && !password_protected.swap(true, Ordering::AcqRel)
                        && let Some(ref cb) = opts.on_encryption_detected
                    {
                        cb(&opts.filename);
                    }
                    if det.is_some() || head_buf.len() >= 8192 {
                        head_done = true;
                    }
                }
            }

            let live_written = written
                .saturating_add(writer.pending_bytes())
                .saturating_add(plain_buf.len() as u64);
            let thresh = select_mega_flush_bytes(live_written - offset, &opts.limiter);
            let flush_iv = if opts.limiter.is_throttled() {
                Duration::from_millis(100)
            } else {
                Duration::from_millis(250)
            };
            if plain_buf.len() >= thresh || last_flush.elapsed() >= flush_iv {
                let committed = writer.submit_and_drain(&mut plain_buf).await?;
                written = written.saturating_add(committed);
                last_flush = Instant::now();
            }

            // PERF-5: Gate `on_progress` with a 100ms throttle!
            if let Some(ref cb) = opts.on_progress
                && last_ui.elapsed() >= Duration::from_millis(100)
            {
                last_ui = Instant::now();
                let ui_bytes = written
                    .saturating_add(writer.pending_bytes())
                    .saturating_add(plain_buf.len() as u64);
                let bps = meter.sample();
                let eta = if total_size > ui_bytes && bps > 1.0 {
                    ((total_size - ui_bytes) as f64 / bps) as u64
                } else {
                    0
                };
                cb(ProgressUpdate {
                    downloaded_bytes: ui_bytes,
                    total_bytes: total_size,
                    speed_bps: bps,
                    eta_seconds: eta,
                    chunks: Vec::new(),
                });
            }
        }

        let discard_plain_buf = matches!(
            stream_err,
            Some(NetError::InsufficientDiskSpace(_) | NetError::DecompressionBomb(_))
        );
        if discard_plain_buf {
            plain_buf.clear();
        }
        let tail_committed = match writer.flush_all(&mut plain_buf).await {
            Ok(n) => n,
            Err(flush_err) => {
                if discard_plain_buf {
                    0
                } else {
                    return Err(flush_err);
                }
            }
        };
        written = written.saturating_add(tail_committed);
        spare_buf = writer.into_spare_buf();
        if !head_done && head_buf.len() >= 64 {
            let det = detect_archive_encryption(&head_buf, &[], total_size);
            if det == Some(true)
                && !password_protected.swap(true, Ordering::AcqRel)
                && let Some(ref cb) = opts.on_encryption_detected
            {
                cb(&opts.filename);
            }
        }
        if let Some(ref cb) = opts.on_progress {
            let bps = meter.sample();
            let eta = if total_size > written && bps > 1.0 {
                ((total_size - written) as f64 / bps) as u64
            } else {
                0
            };
            cb(ProgressUpdate {
                downloaded_bytes: written,
                total_bytes: total_size,
                speed_bps: bps,
                eta_seconds: eta,
                chunks: Vec::new(),
            });
        }

        if let Some(e) = stream_err {
            if opts.cancel_token.load(Ordering::Relaxed) {
                return Err(NetError::Cancelled);
            }
            if opts.pause_token.load(Ordering::Relaxed)
                && !e.is_permanent()
                && !e.is_proxy_transport()
            {
                return Err(NetError::Paused);
            }
            if e.is_permanent() || e.is_proxy_transport() || attempt >= 2 {
                return Err(e);
            }
            sleep_interruptible_notify(
                Duration::from_secs((attempt + 1) as u64),
                &opts.pause_token,
                &opts.cancel_token,
                opts.pause_notify.as_ref(),
                opts.cancel_notify.as_ref(),
                None,
            )
            .await;
            continue;
        }
        if should_stop() {
            if written == 0 {
                let _ = safe_unlink_async(part_path).await;
            }
            return Ok(None);
        }
        if total_size > 0 && written < total_size {
            if attempt < 2 {
                sleep_interruptible_notify(
                    Duration::from_secs((attempt + 1) as u64),
                    &opts.pause_token,
                    &opts.cancel_token,
                    opts.pause_notify.as_ref(),
                    opts.cancel_notify.as_ref(),
                    None,
                )
                .await;
                continue;
            }
            return Err(NetError::Other(format!(
                "Incomplete MEGA stream ({written} / {total_size} bytes)"
            )));
        }
        return Ok(inline_hasher.map(MegaMacHasher::finalize));
    }

    if should_stop() {
        return Ok(None);
    }
    Err(NetError::Other(
        "MEGA single-stream failed after exhausting retries (HTTP 206 Content-Range mismatch)"
            .into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cipher::BlockModeEncrypt;

    #[test]
    fn parse_modern_and_legacy_mega_urls() {
        let p1 = parse_mega_url("https://mega.nz/file/AbCdEf12#keyXYZ123").unwrap();
        assert_eq!(p1.kind, MegaLinkKind::File);
        assert_eq!(p1.id, "AbCdEf12");
        assert_eq!(p1.key, "keyXYZ123");

        let p2 = parse_mega_url("https://mega.nz/folder/Fold99#fkey00/file/Node77").unwrap();
        assert_eq!(p2.kind, MegaLinkKind::Folder);
        assert_eq!(p2.id, "Fold99");
        assert_eq!(p2.key, "fkey00");
        assert_eq!(p2.node_id, "Node77");

        let p3 = parse_mega_url("https://mega.co.nz/#!OldId!OldKey").unwrap();
        assert_eq!(p3.kind, MegaLinkKind::File);
        assert_eq!(p3.id, "OldId");
        assert_eq!(p3.key, "OldKey");

        let p4 = parse_mega_url("https://mega.nz/#F!OldFold!OldFKey").unwrap();
        assert_eq!(p4.kind, MegaLinkKind::Folder);
        assert_eq!(p4.id, "OldFold");
        assert_eq!(p4.key, "OldFKey");

        assert!(parse_mega_url("https://example.com/file/abc#key").is_none());
    }

    #[test]
    fn mega_key_split_ecb_cbc_and_arbitrary_offset_ctr_decryption() {
        let raw_key: [u8; 32] = [
            0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed,
            0xfe, 0x0f, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
            0x0d, 0x0e, 0x0f, 0x10,
        ];
        let (aes_key, iv_nonce, expected_mac) = split_file_key(&raw_key).unwrap();
        assert_eq!(aes_key[0], 0x10 ^ 0x01);
        assert_eq!(iv_nonce, [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
        assert_eq!(
            expected_mac,
            [0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10]
        );

        // Encrypt + decrypt attribute JSON with AES-128-CBC (zero IV)
        let mut attr_plain = b"MEGA{\"n\":\"test_archive.7z\"}".to_vec();
        while !attr_plain.len().is_multiple_of(16) {
            attr_plain.push(0);
        }
        let mut attr_ct = attr_plain.clone();
        let mut enc = cbc::Encryptor::<Aes128>::new((&aes_key).into(), (&[0u8; 16]).into());
        for chunk in attr_ct.as_chunks_mut::<16>().0 {
            let mut blk = aes::Block::default();
            blk.copy_from_slice(chunk);
            enc.encrypt_block(&mut blk);
            chunk.copy_from_slice(&blk);
        }
        let attr_val = decrypt_attr(&mega_b64encode(&attr_ct), &aes_key).unwrap();
        assert_eq!(attr_val["n"], "test_archive.7z");

        // Arbitrary unaligned AES-128-CTR offsets must match full-stream decryption byte-for-byte!
        let plaintext: Vec<u8> = (0..100_000u32)
            .map(|i| ((i * 31 + 7) % 251) as u8)
            .collect();
        let mut enc_ctr = make_ctr_keystream(&aes_key, &iv_nonce, 0);
        let ciphertext = enc_ctr.decrypt_copy(&plaintext);

        for &(off, len) in &[
            (0usize, 13usize),
            (1, 37),
            (15, 1),
            (16, 16),
            (17, 100),
            (4099, 8197),
            (65533, 4096),
            (99990, 10),
        ] {
            let mut dec_sub = make_ctr_keystream(&aes_key, &iv_nonce, off as u64);
            let got = dec_sub.decrypt_copy(&ciphertext[off..off + len]);
            assert_eq!(
                got,
                &plaintext[off..off + len],
                "CTR mismatch at unaligned offset {off} len {len}"
            );
        }
    }

    #[test]
    fn shared_folder_multi_entry_k_selects_valid_key_and_rejects_short_file_keys() {
        let folder_key: [u8; 16] = [0x42; 16];
        let wrong_owner_key: [u8; 16] = [0x99; 16];
        let file_raw_key: [u8; 32] = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11,
        ];
        let (aes_key, _, _) = split_file_key(&file_raw_key).unwrap();

        // Encrypt attribute JSON with `aes_key`
        let mut attr_plain = b"MEGA{\"n\":\"multi_k_ok.zip\"}".to_vec();
        while !attr_plain.len().is_multiple_of(16) {
            attr_plain.push(0);
        }
        let mut attr_ct = attr_plain.clone();
        let mut cbc_enc = cbc::Encryptor::<Aes128>::new((&aes_key).into(), (&[0u8; 16]).into());
        for chunk in attr_ct.as_chunks_mut::<16>().0 {
            let mut blk = aes::Block::default();
            blk.copy_from_slice(chunk);
            cbc_enc.encrypt_block(&mut blk);
            chunk.copy_from_slice(&blk);
        }
        let attr_b64 = mega_b64encode(&attr_ct);

        // Encrypt `file_raw_key` with wrong owner key (entry 0), short 16B key (entry 1), and valid folder_key (entry 2)
        let ecb_encrypt = |plain: &[u8], k: &[u8; 16]| -> String {
            let mut buf = plain.to_vec();
            let mut enc = ecb::Encryptor::<Aes128>::new(k.into());
            for chunk in buf.as_chunks_mut::<16>().0 {
                let mut blk = aes::Block::default();
                blk.copy_from_slice(chunk);
                enc.encrypt_block(&mut blk);
                chunk.copy_from_slice(&blk);
            }
            mega_b64encode(&buf)
        };
        let k_wrong = ecb_encrypt(&file_raw_key, &wrong_owner_key);
        let k_short = ecb_encrypt(&file_raw_key[..16], &folder_key);
        let k_valid = ecb_encrypt(&file_raw_key, &folder_key);
        let multi_k = format!("ownerA:{k_wrong}/ownerB:{k_short}/shareRoot:{k_valid}");

        let (dec_key, attrs) =
            decrypt_mega_folder_node(&multi_k, &attr_b64, &folder_key, true).unwrap();
        assert_eq!(dec_key.as_slice(), &file_raw_key);
        assert_eq!(attrs["n"], "multi_k_ok.zip");

        // Short 16B key alone must be rejected for files
        assert!(
            decrypt_mega_folder_node(&format!("ownerB:{k_short}"), &attr_b64, &folder_key, true)
                .is_none()
        );
    }

    #[tokio::test]
    async fn single_stream_206_exhaustion_returns_err_and_unique_target_preserves_existing() {
        use tempfile::tempdir;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let payload_uniq = b"NEW-MEGA-CONTENT";
        let aes_seed = [0x33u8; 16];
        let iv_seed = [0x44u8; 8];
        let mac_uniq = compute_mega_file_mac(payload_uniq, &aes_seed, &iv_seed);
        let raw_key = make_mega_raw_key(&aes_seed, &iv_seed, &mac_uniq);
        let (aes_key, iv_nonce, _) = split_file_key(&raw_key).unwrap();
        let key_b64 = mega_b64encode(&raw_key);

        // 1. Server that always returns mismatched Content-Range 206 -> MUST return Err, never Ok!
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let resp = "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 999-1999/2000\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let dir = tempdir().unwrap();
        let err = stream_mega_file(MegaDownloadOptions {
            download_id: "m_206".into(),
            url: format!("https://mega.nz/file/Test206#{key_b64}"),
            resolved_url: format!("http://127.0.0.1:{port}/blob"),
            save_dir: dir.path().to_path_buf(),
            filename: "m206.bin".into(),
            expected_size: 2000,
            max_chunks: 1,
            route: RouteSpec::direct(),
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
            api_url_override: Some(format!("http://127.0.0.1:{port}/cs")),
            persisted_downloaded_bytes: None,
        })
        .await
        .unwrap_err();
        assert!(
            matches!(err, NetError::Other(ref m) if m.contains("206")),
            "expected 206 exhaustion Err, got: {err:?}"
        );

        // 2. Existing file is preserved via unique_target_filename instead of overwritten!
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port2 = listener2.local_addr().unwrap().port();
        let mut enc = make_ctr_keystream(&aes_key, &iv_nonce, 0);
        let ct = Arc::new(enc.decrypt_copy(b"NEW-MEGA-CONTENT"));
        let ct_srv = ct.clone();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener2.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    ct_srv.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&ct_srv).await;
            }
        });
        fs::write(dir.path().join("exist.bin"), b"ORIGINAL").unwrap();
        let out = stream_mega_file(MegaDownloadOptions {
            download_id: "m_uniq".into(),
            url: format!("https://mega.nz/file/TestUniq#{key_b64}"),
            resolved_url: format!("http://127.0.0.1:{port2}/blob"),
            save_dir: dir.path().to_path_buf(),
            filename: "exist.bin".into(),
            expected_size: ct.len() as u64,
            max_chunks: 1,
            route: RouteSpec::direct(),
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
            api_url_override: Some(format!("http://127.0.0.1:{port2}/cs")),
            persisted_downloaded_bytes: None,
        })
        .await
        .unwrap();
        assert_eq!(fs::read(dir.path().join("exist.bin")).unwrap(), b"ORIGINAL");
        assert_eq!(out.filename, "exist (1).bin");
        assert_eq!(fs::read(&out.final_path).unwrap(), b"NEW-MEGA-CONTENT");
    }

    #[test]
    fn remote_mega_dl_url_rejects_internal_ssrf_urls() {
        assert!(!is_loopback_url(MEGA_API_URL));
        assert!(!is_valid_remote_http_url(
            "http://169.254.169.254/latest/meta-data/"
        ));
        assert!(!is_valid_remote_http_url("http://127.0.0.1:8080/secret"));
        assert!(!is_valid_remote_http_url("file:///etc/passwd"));
        assert!(is_valid_remote_http_url(
            "https://gfs208n123.userstorage.mega.co.nz/dl/abc"
        ));
    }

    #[test]
    fn mega_worker_clamp_handles_4gib_without_32bit_truncation() {
        assert_eq!(clamp_mega_workers(6, 0), 0);
        assert_eq!(clamp_mega_workers(6, 1), 1);
        assert_eq!(clamp_mega_workers(6, 3), 3);
        assert_eq!(clamp_mega_workers(0, 100), 1);
        assert_eq!(clamp_mega_workers(6, 4_294_967_296u64), 6);
        assert_eq!(clamp_mega_workers(6, u64::MAX), 6);
    }

    #[tokio::test]
    async fn mega_single_stream_rejects_non_200_206_statuses_and_preserves_part_file() {
        use tempfile::tempdir;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let raw_key = [0x44u8; 32];
        let key_b64 = mega_b64encode(&raw_key);

        for (status_code, status_line) in [
            (
                204u16,
                "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
            ),
            (
                302u16,
                "HTTP/1.1 302 Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ),
            (
                304u16,
                "HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n",
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock.write_all(status_line.as_bytes()).await;
                }
            });

            let dir = tempdir().unwrap();
            let fname = format!("mega_{status_code}.bin");
            let part = dir.path().join(format!("{fname}.aetherpart"));
            let sentinel = b"MEGA-RESUMED-PREFIX-DO-NOT-DESTROY";
            fs::write(&part, sentinel).unwrap();

            let err = stream_mega_file(MegaDownloadOptions {
                download_id: format!("m_{status_code}"),
                url: format!("https://mega.nz/file/Test{status_code}#{key_b64}"),
                resolved_url: format!("http://127.0.0.1:{port}/blob"),
                save_dir: dir.path().to_path_buf(),
                filename: fname.clone(),
                expected_size: 4096,
                max_chunks: 1,
                route: RouteSpec::direct(),
                limiter: Arc::new(TokenBucketLimiter::new(0)),
                pause_token: Arc::new(AtomicBool::new(false)),
                cancel_token: Arc::new(AtomicBool::new(false)),
                pause_notify: None,
                cancel_notify: None,
                on_progress: None,
                on_metadata: None,
                on_encryption_detected: None,
                api_url_override: Some(format!("http://127.0.0.1:{port}/cs")),
                persisted_downloaded_bytes: None,
            })
            .await
            .unwrap_err();

            assert!(
                matches!(err, NetError::Other(ref m) if m.contains(&status_code.to_string())),
                "MEGA single-stream must reject HTTP {status_code}, got: {err:?}"
            );
            assert!(
                !dir.path().join(&fname).exists(),
                "final file must not be created on HTTP {status_code}"
            );
            assert_eq!(
                fs::read(&part).unwrap(),
                sentinel,
                "existing MEGA .aetherpart must not be truncated or unlinked on HTTP {status_code}"
            );
        }
    }

    #[tokio::test]
    async fn mega_early_complete_preserves_existing_target_and_honors_cancel_pause() {
        use tempfile::tempdir;

        let part_bytes = b"ALREADY-COMPLETE-MEGA-PART-BYTES";
        let aes_seed = [0x55u8; 16];
        let iv_seed = [0x66u8; 8];
        let mac_early = compute_mega_file_mac(part_bytes, &aes_seed, &iv_seed);
        let raw_key = make_mega_raw_key(&aes_seed, &iv_seed, &mac_early);
        let key_b64 = mega_b64encode(&raw_key);
        let dir = tempdir().unwrap();

        let existing_target = dir.path().join("done.bin");
        let existing_part = dir.path().join("done.bin.aetherpart");
        fs::write(&existing_target, b"PREEXISTING-MEGA-DEST").unwrap();
        fs::write(&existing_part, part_bytes).unwrap();

        // Cancelled token must abort before promoting
        let err_cancel = stream_mega_file(MegaDownloadOptions {
            download_id: "m_early_cancel".into(),
            url: format!("https://mega.nz/file/TestEarly#{key_b64}"),
            resolved_url: "http://127.0.0.1:9/unused".into(),
            save_dir: dir.path().to_path_buf(),
            filename: "done.bin".into(),
            expected_size: part_bytes.len() as u64,
            max_chunks: 1,
            route: RouteSpec::direct(),
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(true)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
            api_url_override: Some("http://127.0.0.1:9/cs".into()),
            persisted_downloaded_bytes: None,
        })
        .await
        .unwrap_err();
        assert!(matches!(err_cancel, NetError::Cancelled));
        assert!(existing_part.exists());
        assert_eq!(
            fs::read(&existing_target).unwrap(),
            b"PREEXISTING-MEGA-DEST"
        );

        // Paused token must abort before promoting
        let err_pause = stream_mega_file(MegaDownloadOptions {
            download_id: "m_early_pause".into(),
            url: format!("https://mega.nz/file/TestEarly#{key_b64}"),
            resolved_url: "http://127.0.0.1:9/unused".into(),
            save_dir: dir.path().to_path_buf(),
            filename: "done.bin".into(),
            expected_size: part_bytes.len() as u64,
            max_chunks: 1,
            route: RouteSpec::direct(),
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(true)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
            api_url_override: Some("http://127.0.0.1:9/cs".into()),
            persisted_downloaded_bytes: None,
        })
        .await
        .unwrap_err();
        assert!(matches!(err_pause, NetError::Paused));
        assert!(existing_part.exists());
        assert_eq!(
            fs::read(&existing_target).unwrap(),
            b"PREEXISTING-MEGA-DEST"
        );

        // Normal early-complete promotion must pick unique `(1)` name instead of overwriting `done.bin`
        // Write matching source fingerprint sidecar so `.aetherpart` is authenticated for this MEGA source.
        let sidecar = mega_part_sidecar_path(&existing_part);
        let raw_k = mega_b64decode(&key_b64).unwrap();
        fs::write(
            &sidecar,
            mega_part_source_fingerprint("TestEarly", "", &raw_k).as_bytes(),
        )
        .unwrap();
        let out = stream_mega_file(MegaDownloadOptions {
            download_id: "m_early_ok".into(),
            url: format!("https://mega.nz/file/TestEarly#{key_b64}"),
            resolved_url: "http://127.0.0.1:9/unused".into(),
            save_dir: dir.path().to_path_buf(),
            filename: "done.bin".into(),
            expected_size: part_bytes.len() as u64,
            max_chunks: 1,
            route: RouteSpec::direct(),
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
            api_url_override: Some("http://127.0.0.1:9/cs".into()),
            persisted_downloaded_bytes: None,
        })
        .await
        .unwrap();

        assert_eq!(
            fs::read(&existing_target).unwrap(),
            b"PREEXISTING-MEGA-DEST"
        );
        assert_eq!(out.filename, "done (1).bin");
        assert_eq!(out.final_path, dir.path().join("done (1).bin"));
        assert_eq!(fs::read(&out.final_path).unwrap(), part_bytes);
    }

    async fn read_http_head(sock: &mut tokio::net::TcpStream) -> String {
        use tokio::io::AsyncReadExt;

        let mut buf = Vec::with_capacity(1024);
        let mut tmp = [0u8; 512];
        while buf.len() < 8192 {
            match sock.read(&mut tmp).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[tokio::test]
    async fn mega_http_407_with_proxy_maps_to_proxy_transport() {
        use std::sync::atomic::AtomicUsize;
        use tempfile::tempdir;
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let api_post_hits = Arc::new(AtomicUsize::new(0));
        let ranged_get_hits = Arc::new(AtomicUsize::new(0));
        let unranged_get_hits = Arc::new(AtomicUsize::new(0));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = listener.local_addr().unwrap().port();
        let api_c = api_post_hits.clone();
        let ranged_c = ranged_get_hits.clone();
        let unranged_c = unranged_get_hits.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let api_c = api_c.clone();
                let ranged_c = ranged_c.clone();
                let unranged_c = unranged_c.clone();
                tokio::spawn(async move {
                    let req = read_http_head(&mut sock).await;
                    let low = req.to_ascii_lowercase();
                    if low.starts_with("post ") {
                        api_c.fetch_add(1, Ordering::Relaxed);
                    } else if low.contains("\r\nrange:") {
                        ranged_c.fetch_add(1, Ordering::Relaxed);
                    } else if low.starts_with("get ") {
                        unranged_c.fetch_add(1, Ordering::Relaxed);
                    }
                    let resp = "HTTP/1.1 407 Proxy Authentication Required\r\n\
                                Proxy-Authenticate: Basic realm=\"test\"\r\n\
                                Content-Length: 0\r\n\
                                Connection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let raw_key = [0x66u8; 32];
        let key_b64 = mega_b64encode(&raw_key);
        let mut proxy_route = RouteSpec::direct();
        proxy_route.is_direct = false;
        proxy_route.proxy_url = Some(format!("http://127.0.0.1:{proxy_port}"));

        // 1. `mega_api_call` (via `fetch_mega_file_download`) maps proxied HTTP 407 -> ProxyTransport
        let api_err = fetch_mega_file_download(
            "Test407Api",
            &raw_key,
            "",
            &proxy_route,
            Some("http://g.api.mega.co.nz/cs"),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(api_err, NetError::ProxyTransport(ref m) if m.contains("407")),
            "expected ProxyTransport(407) from mega_api_call, got: {api_err:?}"
        );
        assert_eq!(api_post_hits.load(Ordering::Relaxed), 1);

        // 2. `run_mega_single_stream` maps proxied HTTP 407 -> ProxyTransport without retrying
        api_post_hits.store(0, Ordering::Relaxed);
        ranged_get_hits.store(0, Ordering::Relaxed);
        unranged_get_hits.store(0, Ordering::Relaxed);
        let dir = tempdir().unwrap();
        let single_err = stream_mega_file(MegaDownloadOptions {
            download_id: "m_407_single".into(),
            url: format!("https://mega.nz/file/Test407S#{key_b64}"),
            resolved_url: "http://gfs.userstorage.mega.co.nz/dl/test407_single".into(),
            save_dir: dir.path().to_path_buf(),
            filename: "m407_single.bin".into(),
            expected_size: 4096,
            max_chunks: 1,
            route: proxy_route.clone(),
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
            api_url_override: Some("http://g.api.mega.co.nz/cs".into()),
            persisted_downloaded_bytes: None,
        })
        .await
        .unwrap_err();
        assert!(
            matches!(single_err, NetError::ProxyTransport(ref m) if m.contains("407")),
            "expected ProxyTransport(407) from run_mega_single_stream, got: {single_err:?}"
        );
        assert_eq!(unranged_get_hits.load(Ordering::Relaxed), 1);
        assert_eq!(api_post_hits.load(Ordering::Relaxed), 0);

        // 3. `run_mega_parallel` maps proxied HTTP 407 -> ProxyTransport, and `stream_mega_file`
        //    fast-fails immediately WITHOUT API refresh or single-stream fallback!
        api_post_hits.store(0, Ordering::Relaxed);
        ranged_get_hits.store(0, Ordering::Relaxed);
        unranged_get_hits.store(0, Ordering::Relaxed);
        let parallel_err = stream_mega_file(MegaDownloadOptions {
            download_id: "m_407_parallel".into(),
            url: format!("https://mega.nz/file/Test407P#{key_b64}"),
            resolved_url: "http://gfs.userstorage.mega.co.nz/dl/test407_parallel".into(),
            save_dir: dir.path().to_path_buf(),
            filename: "m407_parallel.bin".into(),
            expected_size: MEGA_MULTI_CHUNK_THRESHOLD,
            max_chunks: 2,
            route: proxy_route,
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
            api_url_override: Some("http://g.api.mega.co.nz/cs".into()),
            persisted_downloaded_bytes: None,
        })
        .await
        .unwrap_err();
        assert!(
            matches!(parallel_err, NetError::ProxyTransport(ref m) if m.contains("407")),
            "expected ProxyTransport(407) from run_mega_parallel, got: {parallel_err:?}"
        );
        let parallel_hits = ranged_get_hits.load(Ordering::Relaxed);
        assert!(
            (1..=2).contains(&parallel_hits),
            "expected 1..=2 ranged parallel requests without retries, got {parallel_hits}"
        );
        assert_eq!(
            api_post_hits.load(Ordering::Relaxed),
            0,
            "ProxyTransport must fast-fail without calling MEGA API refresh"
        );
        assert_eq!(
            unranged_get_hits.load(Ordering::Relaxed),
            0,
            "ProxyTransport must fast-fail without falling back to single-stream"
        );
        let part_len = fs::metadata(dir.path().join("m407_parallel.bin.aetherpart"))
            .map(|m| m.len())
            .unwrap_or(0);
        assert_eq!(
            part_len, 0,
            "parallel 407 abort must truncate part file to contiguous prefix"
        );

        // 4. Direct (non-proxy) HTTP 407 must NOT falsely classify as ProxyTransport
        let direct_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let direct_port = direct_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = direct_listener.accept().await {
                let _ = read_http_head(&mut sock).await;
                let resp = "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        let direct_err = stream_mega_file(MegaDownloadOptions {
            download_id: "m_407_direct".into(),
            url: format!("https://mega.nz/file/Test407D#{key_b64}"),
            resolved_url: format!("http://127.0.0.1:{direct_port}/blob"),
            save_dir: dir.path().to_path_buf(),
            filename: "m407_direct.bin".into(),
            expected_size: 4096,
            max_chunks: 1,
            route: RouteSpec::direct(),
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
            api_url_override: Some(format!("http://127.0.0.1:{direct_port}/cs")),
            persisted_downloaded_bytes: None,
        })
        .await
        .unwrap_err();
        assert!(
            matches!(direct_err, NetError::Other(ref m) if m.contains("407")),
            "direct HTTP 407 without proxy must map to NetError::Other, got: {direct_err:?}"
        );
    }

    #[tokio::test]
    async fn mega_parallel_prioritizes_fatal_errors_ahead_of_downshift() {
        use std::sync::atomic::AtomicUsize;
        use tempfile::tempdir;
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use tokio::sync::Barrier;

        // 1. Pure unit checks: every fatal/policy error beats BOTH `downshift_ev` and `NetError::Other`
        type ErrPred = fn(&NetError) -> bool;
        let cases: Vec<(&str, NetError, ErrPred)> = vec![
            (
                "MegaQuotaExceeded",
                NetError::MegaQuotaExceeded {
                    wait_seconds: 120.0,
                    exact: true,
                },
                |e| matches!(e, NetError::MegaQuotaExceeded { .. }),
            ),
            (
                "InsufficientDiskSpace",
                NetError::InsufficientDiskSpace("disk full".into()),
                |e| matches!(e, NetError::InsufficientDiskSpace(_)),
            ),
            (
                "ProxyRequired",
                NetError::ProxyRequired("always-proxy policy".into()),
                |e| matches!(e, NetError::ProxyRequired(_)),
            ),
            (
                "PermanentHttp",
                NetError::permanent_http(403, "SSRF blocked"),
                |e| matches!(e, NetError::PermanentHttp { status: 403, .. }),
            ),
            (
                "MegaPermanent",
                NetError::MegaPermanent("file deleted".into()),
                |e| matches!(e, NetError::MegaPermanent(_)),
            ),
            (
                "ProxyTransport",
                NetError::ProxyTransport("HTTP 407 Proxy Authentication Required".into()),
                |e| matches!(e, NetError::ProxyTransport(_)),
            ),
        ];
        for (label, err, pred) in cases {
            assert!(
                should_fast_fail_mega_parallel(&err),
                "{label} must fast-fail in stream_mega_file without single-stream fallback"
            );
            let mut errs = vec![NetError::Other("transient socket reset".into()), err];
            let res = resolve_mega_parallel_exit(&mut errs, false, false, true)
                .expect("expected early exit");
            match res {
                Err(chosen) => assert!(
                    pred(&chosen),
                    "{label} must beat downshift_ev and NetError::Other, got: {chosen:?}"
                ),
                Ok(v) => panic!("{label} must not be masked by downshift (got Ok({v}))"),
            }
        }
        assert!(
            !should_fast_fail_mega_parallel(&NetError::Other("transient".into())),
            "generic NetError::Other must remain eligible for API refresh + single-stream fallback"
        );

        // Priority ordering among all 6 fatal variants:
        // MegaQuotaExceeded > InsufficientDiskSpace > ProxyRequired > PermanentHttp > MegaPermanent > ProxyTransport
        let mut ranked = vec![
            NetError::Other("transient".into()),
            NetError::ProxyTransport("407".into()),
            NetError::MegaPermanent("deleted".into()),
            NetError::permanent_http(403, "blocked"),
            NetError::ProxyRequired("policy".into()),
            NetError::InsufficientDiskSpace("enospc".into()),
            NetError::MegaQuotaExceeded {
                wait_seconds: 60.0,
                exact: true,
            },
        ];
        assert!(matches!(
            prioritize_mega_parallel_error(&mut ranked),
            Some(NetError::MegaQuotaExceeded { .. })
        ));
        assert!(matches!(
            prioritize_mega_parallel_error(&mut ranked),
            Some(NetError::InsufficientDiskSpace(_))
        ));
        assert!(matches!(
            prioritize_mega_parallel_error(&mut ranked),
            Some(NetError::ProxyRequired(_))
        ));
        assert!(matches!(
            prioritize_mega_parallel_error(&mut ranked),
            Some(NetError::PermanentHttp { .. })
        ));
        assert!(matches!(
            prioritize_mega_parallel_error(&mut ranked),
            Some(NetError::MegaPermanent(_))
        ));
        assert!(matches!(
            prioritize_mega_parallel_error(&mut ranked),
            Some(NetError::ProxyTransport(_))
        ));
        assert!(prioritize_mega_parallel_error(&mut ranked).is_none());

        // Cancel beats fatal errors; clean downshift wins when only transient Other exists; pause beats downshift
        let mut cancel_errs = vec![NetError::InsufficientDiskSpace("full".into())];
        assert!(matches!(
            resolve_mega_parallel_exit(&mut cancel_errs, true, false, true),
            Some(Err(NetError::Cancelled))
        ));
        let mut downshift_errs = vec![NetError::Other("sibling peer reset".into())];
        assert!(matches!(
            resolve_mega_parallel_exit(&mut downshift_errs, false, false, true),
            Some(Ok(false))
        ));
        let mut pause_errs = vec![NetError::Other("transient".into())];
        assert!(matches!(
            resolve_mega_parallel_exit(&mut pause_errs, false, true, true),
            Some(Err(NetError::Paused))
        ));

        // 2. End-to-end async `stream_mega_file`: worker 0 gets HTTP 200 (`downshift_ev = true`)
        //    while worker 1 hits an SSRF-blocked redirect (`NetError::PermanentHttp { status: 403 }`).
        //    `run_mega_parallel` must return PermanentHttp ahead of downshift, AND `stream_mega_file`
        //    must return it immediately WITHOUT calling MEGA API refresh or single-stream fallback!
        let api_hits = Arc::new(AtomicUsize::new(0));
        let single_hits = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(Barrier::new(2));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let api_c = api_hits.clone();
        let single_c = single_hits.clone();
        let bar_c = barrier.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let api_c = api_c.clone();
                let single_c = single_c.clone();
                let bar_c = bar_c.clone();
                tokio::spawn(async move {
                    let req = read_http_head(&mut sock).await;
                    let low = req.to_ascii_lowercase();
                    if low.starts_with("post ") || low.contains(" /cs") {
                        api_c.fetch_add(1, Ordering::Relaxed);
                        let resp = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                        return;
                    }
                    if !low.contains("\r\nrange:") {
                        single_c.fetch_add(1, Ordering::Relaxed);
                        let resp = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                        return;
                    }
                    // Synchronize both parallel workers so downshift (200) and SSRF 302 both complete
                    bar_c.wait().await;
                    if low.contains("range: bytes=0-") {
                        let resp =
                            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else {
                        let resp = "HTTP/1.1 302 Found\r\n\
                                    Location: file:///etc/passwd\r\n\
                                    Content-Length: 0\r\n\
                                    Connection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let raw_key = [0x77u8; 32];
        let key_b64 = mega_b64encode(&raw_key);
        let dir = tempdir().unwrap();
        let err = stream_mega_file(MegaDownloadOptions {
            download_id: "m_prio_perm".into(),
            url: format!("https://mega.nz/file/TestPrio#{key_b64}"),
            resolved_url: format!("http://127.0.0.1:{port}/blob"),
            save_dir: dir.path().to_path_buf(),
            filename: "mprio.bin".into(),
            expected_size: MEGA_MULTI_CHUNK_THRESHOLD,
            max_chunks: 2,
            route: RouteSpec::direct(),
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
            api_url_override: Some(format!("http://127.0.0.1:{port}/cs")),
            persisted_downloaded_bytes: None,
        })
        .await
        .unwrap_err();
        assert!(
            matches!(err, NetError::PermanentHttp { status: 403, .. }),
            "expected PermanentHttp(403) ahead of downshift_ev, got: {err:?}"
        );
        assert_eq!(
            api_hits.load(Ordering::Relaxed),
            0,
            "PermanentHttp must fast-fail in stream_mega_file without MEGA API refresh"
        );
        assert_eq!(
            single_hits.load(Ordering::Relaxed),
            0,
            "PermanentHttp must fast-fail in stream_mega_file without single-stream fallback"
        );
        let part_len = fs::metadata(dir.path().join("mprio.bin.aetherpart"))
            .map(|m| m.len())
            .unwrap_or(0);
        assert_eq!(
            part_len, 0,
            "PermanentHttp early exit must truncate part file to contiguous prefix"
        );

        // 3. End-to-end async `stream_mega_file` via proxy: worker 0 gets HTTP 200 (`downshift_ev`)
        //    while worker 1 gets HTTP 407 (`ProxyTransport`) -> ProxyTransport beats downshift_ev!
        let p_api_hits = Arc::new(AtomicUsize::new(0));
        let p_single_hits = Arc::new(AtomicUsize::new(0));
        let p_barrier = Arc::new(Barrier::new(2));
        let p_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p_port = p_listener.local_addr().unwrap().port();
        let pa = p_api_hits.clone();
        let ps = p_single_hits.clone();
        let pb = p_barrier.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = p_listener.accept().await {
                let pa = pa.clone();
                let ps = ps.clone();
                let pb = pb.clone();
                tokio::spawn(async move {
                    let req = read_http_head(&mut sock).await;
                    let low = req.to_ascii_lowercase();
                    if low.starts_with("post ") {
                        pa.fetch_add(1, Ordering::Relaxed);
                        let resp = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                        return;
                    }
                    if !low.contains("\r\nrange:") {
                        ps.fetch_add(1, Ordering::Relaxed);
                        let resp = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                        return;
                    }
                    pb.wait().await;
                    if low.contains("range: bytes=0-") {
                        let resp =
                            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else {
                        let resp = "HTTP/1.1 407 Proxy Authentication Required\r\n\
                                    Proxy-Authenticate: Basic realm=\"test\"\r\n\
                                    Content-Length: 0\r\n\
                                    Connection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });
        let mut proxy_route = RouteSpec::direct();
        proxy_route.is_direct = false;
        proxy_route.proxy_url = Some(format!("http://127.0.0.1:{p_port}"));
        let err_proxy = stream_mega_file(MegaDownloadOptions {
            download_id: "m_prio_407".into(),
            url: format!("https://mega.nz/file/TestPrio407#{key_b64}"),
            resolved_url: "http://gfs.userstorage.mega.co.nz/dl/prio_407".into(),
            save_dir: dir.path().to_path_buf(),
            filename: "mprio407.bin".into(),
            expected_size: MEGA_MULTI_CHUNK_THRESHOLD,
            max_chunks: 2,
            route: proxy_route,
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
            api_url_override: Some("http://g.api.mega.co.nz/cs".into()),
            persisted_downloaded_bytes: None,
        })
        .await
        .unwrap_err();
        assert!(
            matches!(err_proxy, NetError::ProxyTransport(ref m) if m.contains("407")),
            "expected ProxyTransport(407) ahead of downshift_ev, got: {err_proxy:?}"
        );
        assert_eq!(p_api_hits.load(Ordering::Relaxed), 0);
        assert_eq!(p_single_hits.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn stream_mega_file_url_refresh_propagates_fatal_quota_permanent_and_proxy_errors() {
        use std::sync::atomic::AtomicUsize;
        use tempfile::tempdir;
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let raw_key = [0x88u8; 32];
        let key_b64 = mega_b64encode(&raw_key);
        let dir = tempdir().unwrap();

        // Direct mock server: ranged GET returns 403 (so run_mega_parallel returns non-fast-fail Other
        // and stream_mega_file invokes fetch_mega_file_download URL refresh); POST /cs returns the
        // configured API response per path.
        let api_hits = Arc::new(AtomicUsize::new(0));
        let single_hits = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let api_c = api_hits.clone();
        let single_c = single_hits.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let api_c = api_c.clone();
                let single_c = single_c.clone();
                tokio::spawn(async move {
                    let req = read_http_head(&mut sock).await;
                    let low = req.to_ascii_lowercase();
                    if low.starts_with("post ") {
                        api_c.fetch_add(1, Ordering::Relaxed);
                        let body = if low.contains("/cs_quota") {
                            "[-17]"
                        } else if low.contains("/cs_perm") {
                            "[-9]"
                        } else {
                            "[-3]"
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        return;
                    }
                    if low.contains("\r\nrange:") {
                        let resp = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else {
                        single_c.fetch_add(1, Ordering::Relaxed);
                        let resp = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        // 1. Refresh returning MEGA API -17 -> propagates MegaQuotaExceeded without single-stream fallback
        api_hits.store(0, Ordering::Relaxed);
        single_hits.store(0, Ordering::Relaxed);
        let err_quota = stream_mega_file(MegaDownloadOptions {
            download_id: "m_ref_quota".into(),
            url: format!("https://mega.nz/file/RefQuota1#{key_b64}"),
            resolved_url: format!("http://127.0.0.1:{port}/stale_blob"),
            save_dir: dir.path().to_path_buf(),
            filename: "mref_quota.bin".into(),
            expected_size: MEGA_MULTI_CHUNK_THRESHOLD,
            max_chunks: 2,
            route: RouteSpec::direct(),
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
            api_url_override: Some(format!("http://127.0.0.1:{port}/cs_quota")),
            persisted_downloaded_bytes: None,
        })
        .await
        .unwrap_err();
        assert!(
            matches!(err_quota, NetError::MegaQuotaExceeded { .. }),
            "expected MegaQuotaExceeded from URL refresh, got: {err_quota:?}"
        );
        assert_eq!(api_hits.load(Ordering::Relaxed), 1);
        assert_eq!(
            single_hits.load(Ordering::Relaxed),
            0,
            "MegaQuotaExceeded on refresh must NOT fall through to single-stream on stale URL"
        );

        // 2. Refresh returning MEGA API -9 -> propagates MegaPermanent without single-stream fallback
        api_hits.store(0, Ordering::Relaxed);
        single_hits.store(0, Ordering::Relaxed);
        let err_perm = stream_mega_file(MegaDownloadOptions {
            download_id: "m_ref_perm".into(),
            url: format!("https://mega.nz/file/RefPerm01#{key_b64}"),
            resolved_url: format!("http://127.0.0.1:{port}/stale_blob"),
            save_dir: dir.path().to_path_buf(),
            filename: "mref_perm.bin".into(),
            expected_size: MEGA_MULTI_CHUNK_THRESHOLD,
            max_chunks: 2,
            route: RouteSpec::direct(),
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
            api_url_override: Some(format!("http://127.0.0.1:{port}/cs_perm")),
            persisted_downloaded_bytes: None,
        })
        .await
        .unwrap_err();
        assert!(
            matches!(err_perm, NetError::MegaPermanent(_)),
            "expected MegaPermanent from URL refresh, got: {err_perm:?}"
        );
        assert_eq!(api_hits.load(Ordering::Relaxed), 1);
        assert_eq!(
            single_hits.load(Ordering::Relaxed),
            0,
            "MegaPermanent on refresh must NOT fall through to single-stream on stale URL"
        );

        // 3. Refresh returning proxied HTTP 407 -> propagates ProxyTransport without single-stream fallback
        let p_api_hits = Arc::new(AtomicUsize::new(0));
        let p_single_hits = Arc::new(AtomicUsize::new(0));
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let pa = p_api_hits.clone();
        let ps = p_single_hits.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = proxy_listener.accept().await {
                let pa = pa.clone();
                let ps = ps.clone();
                tokio::spawn(async move {
                    let req = read_http_head(&mut sock).await;
                    let low = req.to_ascii_lowercase();
                    if low.starts_with("post ") {
                        pa.fetch_add(1, Ordering::Relaxed);
                        let resp = "HTTP/1.1 407 Proxy Authentication Required\r\n\
                                    Proxy-Authenticate: Basic realm=\"test\"\r\n\
                                    Content-Length: 0\r\n\
                                    Connection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if low.contains("\r\nrange:") {
                        let resp = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else {
                        ps.fetch_add(1, Ordering::Relaxed);
                        let resp = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let mut proxy_route = RouteSpec::direct();
        proxy_route.is_direct = false;
        proxy_route.proxy_url = Some(format!("http://127.0.0.1:{proxy_port}"));

        let err_proxy = stream_mega_file(MegaDownloadOptions {
            download_id: "m_ref_407".into(),
            url: format!("https://mega.nz/file/RefPrx407#{key_b64}"),
            resolved_url: "http://gfs.userstorage.mega.co.nz/dl/stale_ref_407".into(),
            save_dir: dir.path().to_path_buf(),
            filename: "mref_407.bin".into(),
            expected_size: MEGA_MULTI_CHUNK_THRESHOLD,
            max_chunks: 2,
            route: proxy_route,
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
            api_url_override: Some("http://g.api.mega.co.nz/cs".into()),
            persisted_downloaded_bytes: None,
        })
        .await
        .unwrap_err();
        assert!(
            matches!(err_proxy, NetError::ProxyTransport(ref m) if m.contains("407")),
            "expected ProxyTransport(407) from URL refresh, got: {err_proxy:?}"
        );
        assert_eq!(p_api_hits.load(Ordering::Relaxed), 1);
        assert_eq!(
            p_single_hits.load(Ordering::Relaxed),
            0,
            "ProxyTransport on refresh must NOT fall through to single-stream on stale URL"
        );

        // 4. Transient refresh error (MEGA API -3) still falls through to single-stream fallback
        api_hits.store(0, Ordering::Relaxed);
        single_hits.store(0, Ordering::Relaxed);
        let err_transient = stream_mega_file(MegaDownloadOptions {
            download_id: "m_ref_transient".into(),
            url: format!("https://mega.nz/file/RefTrans1#{key_b64}"),
            resolved_url: format!("http://127.0.0.1:{port}/stale_blob"),
            save_dir: dir.path().to_path_buf(),
            filename: "mref_transient.bin".into(),
            expected_size: MEGA_MULTI_CHUNK_THRESHOLD,
            max_chunks: 2,
            route: RouteSpec::direct(),
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
            api_url_override: Some(format!("http://127.0.0.1:{port}/cs_transient")),
            persisted_downloaded_bytes: None,
        })
        .await
        .unwrap_err();
        assert!(
            matches!(err_transient, NetError::Other(_)),
            "expected NetError::Other after single-stream fallback on transient refresh error, got: {err_transient:?}"
        );
        assert_eq!(api_hits.load(Ordering::Relaxed), 1);
        assert!(
            single_hits.load(Ordering::Relaxed) >= 1,
            "transient refresh error must still fall through to single-stream"
        );
    }

    #[tokio::test]
    async fn stream_mega_file_single_stream_refreshes_expired_cached_url_and_propagates_fatal_refresh_errors()
     {
        use std::sync::atomic::AtomicUsize;
        use tempfile::tempdir;
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        // 64 KiB (< MEGA_MULTI_CHUNK_THRESHOLD = 2 MiB) so stream_mega_file takes single-stream directly
        let plaintext: Vec<u8> = (0..(64 * 1024u32))
            .map(|i| ((i.wrapping_mul(41) ^ 0x55) & 0xFF) as u8)
            .collect();
        let aes_seed: [u8; 16] = [
            0x24, 0x27, 0x66, 0x61, 0x20, 0x23, 0xe2, 0xec, 0x2c, 0x2f, 0x6e, 0x69, 0x28, 0x2b,
            0xea, 0xe5,
        ];
        let iv_seed: [u8; 8] = [0x05, 0x15, 0x25, 0x35, 0x45, 0x55, 0x65, 0x75];
        let expected_mac = compute_mega_file_mac(&plaintext, &aes_seed, &iv_seed);
        let raw_key = make_mega_raw_key(&aes_seed, &iv_seed, &expected_mac);
        let (aes_key, iv_nonce, _) = split_file_key(&raw_key).unwrap();
        let key_b64 = mega_b64encode(&raw_key);

        // Encrypt attribute JSON for mock MEGA API response
        let mut attr_plain = b"MEGA{\"n\":\"small_refresh.bin\"}".to_vec();
        while !attr_plain.len().is_multiple_of(16) {
            attr_plain.push(0);
        }
        let mut attr_ct = attr_plain.clone();
        let mut cbc_enc = cbc::Encryptor::<Aes128>::new((&aes_key).into(), (&[0u8; 16]).into());
        for chunk in attr_ct.as_chunks_mut::<16>().0 {
            let mut blk = aes::Block::default();
            blk.copy_from_slice(chunk);
            cbc_enc.encrypt_block(&mut blk);
            chunk.copy_from_slice(&blk);
        }
        let attr_b64 = mega_b64encode(&attr_ct);

        let mut enc_ctr = make_ctr_keystream(&aes_key, &iv_nonce, 0);
        let ciphertext = Arc::new(enc_ctr.decrypt_copy(&plaintext));

        let api_hits = Arc::new(AtomicUsize::new(0));
        let stale_hits = Arc::new(AtomicUsize::new(0));
        let fresh_hits = Arc::new(AtomicUsize::new(0));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let api_c = api_hits.clone();
        let stale_c = stale_hits.clone();
        let fresh_c = fresh_hits.clone();
        let ct_srv = ciphertext.clone();
        let attr_srv = attr_b64.clone();
        let total_len = plaintext.len();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let api_c = api_c.clone();
                let stale_c = stale_c.clone();
                let fresh_c = fresh_c.clone();
                let ct_srv = ct_srv.clone();
                let attr_srv = attr_srv.clone();
                tokio::spawn(async move {
                    let req = read_http_head(&mut sock).await;
                    let low = req.to_ascii_lowercase();
                    if low.starts_with("post ") {
                        api_c.fetch_add(1, Ordering::SeqCst);
                        let body = if low.contains("/cs_ok") {
                            format!(
                                "[{{\"g\":\"http://127.0.0.1:{port}/fresh_blob\",\"at\":\"{attr_srv}\",\"s\":{total_len}}}]"
                            )
                        } else if low.contains("/cs_stale_fresh") {
                            format!(
                                "[{{\"g\":\"http://127.0.0.1:{port}/stale_blob\",\"at\":\"{attr_srv}\",\"s\":{total_len}}}]"
                            )
                        } else if low.contains("/cs_quota") {
                            "[-17]".into()
                        } else if low.contains("/cs_perm") {
                            "[-9]".into()
                        } else {
                            "[-3]".into()
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if low.contains("/stale_blob") {
                        stale_c.fetch_add(1, Ordering::SeqCst);
                        let resp = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if low.contains("/fresh_blob") {
                        fresh_c.fetch_add(1, Ordering::SeqCst);
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            ct_srv.len()
                        );
                        if sock.write_all(hdr.as_bytes()).await.is_ok() {
                            let _ = sock.write_all(&ct_srv).await;
                        }
                    } else {
                        let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let dir = tempdir().unwrap();

        // 1. Small (< 2 MiB) MEGA download with expired cached resolved_url (403) refreshes once and completes byte-exact
        let out = stream_mega_file(MegaDownloadOptions {
            download_id: "m_ss_ref_ok".into(),
            url: format!("https://mega.nz/file/SsRefOk1#{key_b64}"),
            resolved_url: format!("http://127.0.0.1:{port}/stale_blob"),
            save_dir: dir.path().to_path_buf(),
            filename: "small_refresh.bin".into(),
            expected_size: plaintext.len() as u64,
            max_chunks: 4,
            route: RouteSpec::direct(),
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
            api_url_override: Some(format!("http://127.0.0.1:{port}/cs_ok")),
            persisted_downloaded_bytes: None,
        })
        .await
        .expect("single-stream MEGA download should refresh expired cached URL and succeed");
        assert!(!out.used_parallel);
        assert_eq!(out.downloaded_bytes, plaintext.len() as u64);
        assert_eq!(fs::read(&out.final_path).unwrap(), plaintext);
        assert_eq!(stale_hits.load(Ordering::SeqCst), 1);
        assert_eq!(api_hits.load(Ordering::SeqCst), 1);
        assert_eq!(fresh_hits.load(Ordering::SeqCst), 1);

        // 2. Refresh returning -17 propagates MegaQuotaExceeded
        api_hits.store(0, Ordering::SeqCst);
        let err_q = stream_mega_file(MegaDownloadOptions {
            download_id: "m_ss_ref_17".into(),
            url: format!("https://mega.nz/file/SsRef17a#{key_b64}"),
            resolved_url: format!("http://127.0.0.1:{port}/stale_blob"),
            save_dir: dir.path().to_path_buf(),
            filename: "small_q.bin".into(),
            expected_size: plaintext.len() as u64,
            max_chunks: 1,
            route: RouteSpec::direct(),
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
            api_url_override: Some(format!("http://127.0.0.1:{port}/cs_quota")),
            persisted_downloaded_bytes: None,
        })
        .await
        .unwrap_err();
        assert!(
            matches!(err_q, NetError::MegaQuotaExceeded { .. }),
            "expected MegaQuotaExceeded on single-stream refresh -17, got: {err_q:?}"
        );
        assert_eq!(api_hits.load(Ordering::SeqCst), 1);

        // 3. Refresh returning -9 propagates MegaPermanent
        api_hits.store(0, Ordering::SeqCst);
        let err_p = stream_mega_file(MegaDownloadOptions {
            download_id: "m_ss_ref_9".into(),
            url: format!("https://mega.nz/file/SsRef09a#{key_b64}"),
            resolved_url: format!("http://127.0.0.1:{port}/stale_blob"),
            save_dir: dir.path().to_path_buf(),
            filename: "small_p.bin".into(),
            expected_size: plaintext.len() as u64,
            max_chunks: 1,
            route: RouteSpec::direct(),
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
            api_url_override: Some(format!("http://127.0.0.1:{port}/cs_perm")),
            persisted_downloaded_bytes: None,
        })
        .await
        .unwrap_err();
        assert!(
            matches!(err_p, NetError::MegaPermanent(_)),
            "expected MegaPermanent on single-stream refresh -9, got: {err_p:?}"
        );
        assert_eq!(api_hits.load(Ordering::SeqCst), 1);

        // 4. Transient refresh error (-3) returns the original single-stream HTTP 403 error
        api_hits.store(0, Ordering::SeqCst);
        let err_t = stream_mega_file(MegaDownloadOptions {
            download_id: "m_ss_ref_trans".into(),
            url: format!("https://mega.nz/file/SsRefTr1#{key_b64}"),
            resolved_url: format!("http://127.0.0.1:{port}/stale_blob"),
            save_dir: dir.path().to_path_buf(),
            filename: "small_t.bin".into(),
            expected_size: plaintext.len() as u64,
            max_chunks: 1,
            route: RouteSpec::direct(),
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
            api_url_override: Some(format!("http://127.0.0.1:{port}/cs_transient")),
            persisted_downloaded_bytes: None,
        })
        .await
        .unwrap_err();
        assert!(
            matches!(err_t, NetError::Other(ref m) if m.contains("403")),
            "expected original HTTP 403 error on transient refresh failure, got: {err_t:?}"
        );
        assert_eq!(api_hits.load(Ordering::SeqCst), 1);

        // 5. Already-fresh startup URL (resolved_url empty) does NOT trigger a redundant second API refresh
        api_hits.store(0, Ordering::SeqCst);
        let err_fresh = stream_mega_file(MegaDownloadOptions {
            download_id: "m_ss_already_fresh".into(),
            url: format!("https://mega.nz/file/SsFresh1#{key_b64}"),
            resolved_url: String::new(),
            save_dir: dir.path().to_path_buf(),
            filename: String::new(),
            expected_size: 0,
            max_chunks: 1,
            route: RouteSpec::direct(),
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
            api_url_override: Some(format!("http://127.0.0.1:{port}/cs_stale_fresh")),
            persisted_downloaded_bytes: None,
        })
        .await
        .unwrap_err();
        assert!(
            matches!(err_fresh, NetError::Other(ref m) if m.contains("403")),
            "expected HTTP 403 without second refresh, got: {err_fresh:?}"
        );
        assert_eq!(
            api_hits.load(Ordering::SeqCst),
            1,
            "startup-fetched URL must not trigger a second MEGA API refresh"
        );

        // 6. Proxied HTTP 407 on single-stream refresh propagates ProxyTransport
        let p_api_hits = Arc::new(AtomicUsize::new(0));
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let pa = p_api_hits.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = proxy_listener.accept().await {
                let pa = pa.clone();
                tokio::spawn(async move {
                    let req = read_http_head(&mut sock).await;
                    let low = req.to_ascii_lowercase();
                    if low.starts_with("post ") {
                        pa.fetch_add(1, Ordering::SeqCst);
                        let resp = "HTTP/1.1 407 Proxy Authentication Required\r\n\
                                    Proxy-Authenticate: Basic realm=\"test\"\r\n\
                                    Content-Length: 0\r\n\
                                    Connection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else {
                        let resp = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });
        let mut proxy_route = RouteSpec::direct();
        proxy_route.is_direct = false;
        proxy_route.proxy_url = Some(format!("http://127.0.0.1:{proxy_port}"));
        let err_407 = stream_mega_file(MegaDownloadOptions {
            download_id: "m_ss_ref_407".into(),
            url: format!("https://mega.nz/file/SsRef407#{key_b64}"),
            resolved_url: "http://gfs.userstorage.mega.co.nz/dl/stale_small_407".into(),
            save_dir: dir.path().to_path_buf(),
            filename: "small_407.bin".into(),
            expected_size: plaintext.len() as u64,
            max_chunks: 1,
            route: proxy_route,
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
            api_url_override: Some("http://g.api.mega.co.nz/cs".into()),
            persisted_downloaded_bytes: None,
        })
        .await
        .unwrap_err();
        assert!(
            matches!(err_407, NetError::ProxyTransport(ref m) if m.contains("407")),
            "expected ProxyTransport(407) on single-stream refresh 407, got: {err_407:?}"
        );
        assert_eq!(p_api_hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn mega_single_stream_pause_during_send_preserves_existing_part() {
        use tempfile::tempdir;
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use tokio::sync::Notify;

        let raw_key: [u8; 32] = [
            0x31, 0x42, 0x53, 0x64, 0x75, 0x86, 0x97, 0xa8, 0xb9, 0xca, 0xdb, 0xec, 0xfd, 0x0e,
            0x1f, 0x20, 0x09, 0x19, 0x29, 0x39, 0x49, 0x59, 0x69, 0x79, 0x89, 0x99, 0xa9, 0xb9,
            0xc9, 0xd9, 0xe9, 0xf9,
        ];
        let key_b64 = mega_b64encode(&raw_key);
        let expected_size = 64 * 1024u64;
        let sentinel = b"EXISTING-MEGA-PART-SENTINEL-DO-NOT-TRUNCATE".to_vec();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let req_seen = Arc::new(Notify::new());
        let allow_reply = Arc::new(Notify::new());
        let drop_conn = Arc::new(AtomicBool::new(false));
        let req_seen_srv = Arc::clone(&req_seen);
        let allow_reply_srv = Arc::clone(&allow_reply);
        let drop_conn_srv = Arc::clone(&drop_conn);

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let req_seen_c = Arc::clone(&req_seen_srv);
                let allow_reply_c = Arc::clone(&allow_reply_srv);
                let drop_conn_c = Arc::clone(&drop_conn_srv);
                tokio::spawn(async move {
                    let _ = read_http_head(&mut sock).await;
                    req_seen_c.notify_one();
                    allow_reply_c.notified().await;
                    if drop_conn_c.load(Ordering::Acquire) {
                        drop(sock);
                        return;
                    }
                    // Respond with HTTP 200 OK (ignoring Range) which would truncate .aetherpart
                    // if the post-send stop check were missing!
                    let body = vec![0x5Au8; expected_size as usize];
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    if sock.write_all(hdr.as_bytes()).await.is_ok() {
                        let _ = sock.write_all(&body).await;
                    }
                });
            }
        });

        // 1. Delayed HTTP 200 OK arriving after pause_token is set:
        //    must return Err(NetError::Paused) and preserve pre-existing .aetherpart untouched!
        {
            drop_conn.store(false, Ordering::Release);
            let dir = tempdir().unwrap();
            let part = dir.path().join("mega_pause.bin.aetherpart");
            fs::write(&part, &sentinel).unwrap();

            let pause_tok = Arc::new(AtomicBool::new(false));
            let pause_w = Arc::clone(&pause_tok);
            let req_seen_w = Arc::clone(&req_seen);
            let allow_reply_w = Arc::clone(&allow_reply);
            let pauser = tokio::spawn(async move {
                req_seen_w.notified().await;
                pause_w.store(true, Ordering::Release);
                allow_reply_w.notify_one();
            });

            let err = stream_mega_file(MegaDownloadOptions {
                download_id: "m_ss_pause_200".into(),
                url: format!("https://mega.nz/file/SsPause1#{key_b64}"),
                resolved_url: format!("http://127.0.0.1:{port}/blob"),
                save_dir: dir.path().to_path_buf(),
                filename: "mega_pause.bin".into(),
                expected_size,
                max_chunks: 1,
                route: RouteSpec::direct(),
                limiter: Arc::new(TokenBucketLimiter::new(0)),
                pause_token: pause_tok,
                cancel_token: Arc::new(AtomicBool::new(false)),
                pause_notify: None,
                cancel_notify: None,
                on_progress: None,
                on_metadata: None,
                on_encryption_detected: None,
                api_url_override: Some(format!("http://127.0.0.1:{port}/cs")),
                persisted_downloaded_bytes: None,
            })
            .await
            .unwrap_err();
            pauser.await.unwrap();

            assert!(
                matches!(err, NetError::Paused),
                "expected NetError::Paused when paused during MEGA single-stream send, got: {err:?}"
            );
            assert_eq!(
                fs::read(&part).unwrap(),
                sentinel,
                "pre-existing MEGA .aetherpart bytes must remain untouched when paused during send"
            );
            assert!(!dir.path().join("mega_pause.bin").exists());
        }

        // 2. Transient connection drop after pause_token is set:
        //    must map to Err(NetError::Paused) and preserve pre-existing .aetherpart untouched!
        {
            drop_conn.store(true, Ordering::Release);
            let dir = tempdir().unwrap();
            let part = dir.path().join("mega_pause_err.bin.aetherpart");
            fs::write(&part, &sentinel).unwrap();

            let pause_tok = Arc::new(AtomicBool::new(false));
            let pause_w = Arc::clone(&pause_tok);
            let req_seen_w = Arc::clone(&req_seen);
            let allow_reply_w = Arc::clone(&allow_reply);
            let pauser = tokio::spawn(async move {
                req_seen_w.notified().await;
                pause_w.store(true, Ordering::Release);
                allow_reply_w.notify_one();
            });

            let err = stream_mega_file(MegaDownloadOptions {
                download_id: "m_ss_pause_err".into(),
                url: format!("https://mega.nz/file/SsPause2#{key_b64}"),
                resolved_url: format!("http://127.0.0.1:{port}/blob"),
                save_dir: dir.path().to_path_buf(),
                filename: "mega_pause_err.bin".into(),
                expected_size,
                max_chunks: 1,
                route: RouteSpec::direct(),
                limiter: Arc::new(TokenBucketLimiter::new(0)),
                pause_token: pause_tok,
                cancel_token: Arc::new(AtomicBool::new(false)),
                pause_notify: None,
                cancel_notify: None,
                on_progress: None,
                on_metadata: None,
                on_encryption_detected: None,
                api_url_override: Some(format!("http://127.0.0.1:{port}/cs")),
                persisted_downloaded_bytes: None,
            })
            .await
            .unwrap_err();
            pauser.await.unwrap();

            assert!(
                matches!(err, NetError::Paused),
                "expected NetError::Paused on transient send error after MEGA pause, got: {err:?}"
            );
            assert_eq!(fs::read(&part).unwrap(), sentinel);
        }
    }

    #[tokio::test]
    async fn mega_parallel_expired_gfs_url_refreshes_and_retries_parallel_with_tail_encryption_check()
     {
        use aether_core::fs_io::compute_file_sha256;
        use sha2::{Digest, Sha256};
        use tempfile::tempdir;
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        // Build a 2.1 MiB synthetic 7z payload whose AES coder ID sits in the tail 64 KiB!
        let total_len = 2_100_000usize;
        let mut plain = vec![0x5Au8; total_len];
        let next_hdr_offset = (total_len - 32 - 16) as u64;
        let next_hdr_size = 16u64;
        plain[0..6].copy_from_slice(b"7z\xbc\xaf\x27\x1c");
        plain[12..20].copy_from_slice(&next_hdr_offset.to_le_bytes());
        plain[20..28].copy_from_slice(&next_hdr_size.to_le_bytes());
        let tail_hdr_pos = 32 + next_hdr_offset as usize;
        plain[tail_hdr_pos] = 0x17; // EncodedHeader in tail
        plain[tail_hdr_pos + 2] = 0x24; // coder flags (id_size = 4)
        plain[tail_hdr_pos + 3..tail_hdr_pos + 7].copy_from_slice(&[0x06, 0xF1, 0x07, 0x01]);
        let expected_sha = hex::encode(Sha256::digest(&plain));

        let aes_seed = [0x44u8; 16];
        let iv_seed = [0x77u8; 8];
        let mac_par = compute_mega_file_mac(&plain, &aes_seed, &iv_seed);
        let raw_key = make_mega_raw_key(&aes_seed, &iv_seed, &mac_par);
        let (aes_key, iv_nonce, _) = split_file_key(&raw_key).unwrap();
        let key_b64 = mega_b64encode(&raw_key);

        let mut attr_plain = b"MEGA{\"n\":\"enc_tail.7z\"}".to_vec();
        while !attr_plain.len().is_multiple_of(16) {
            attr_plain.push(0);
        }
        let mut attr_ct = attr_plain.clone();
        let mut cbc_enc = cbc::Encryptor::<Aes128>::new((&aes_key).into(), (&[0u8; 16]).into());
        for chunk in attr_ct.as_chunks_mut::<16>().0 {
            let mut blk = aes::Block::default();
            blk.copy_from_slice(chunk);
            cbc_enc.encrypt_block(&mut blk);
            chunk.copy_from_slice(&blk);
        }
        let attr_b64 = mega_b64encode(&attr_ct);

        let mut enc = make_ctr_keystream(&aes_key, &iv_nonce, 0);
        let ct = Arc::new(enc.decrypt_copy(&plain));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let ct_srv = Arc::clone(&ct);
        let attr_srv = attr_b64.clone();
        let distinct_fresh_peers = Arc::new(Mutex::new(HashSet::<std::net::SocketAddr>::new()));
        let peers_srv = Arc::clone(&distinct_fresh_peers);

        tokio::spawn(async move {
            while let Ok((mut sock, peer)) = listener.accept().await {
                let ct = Arc::clone(&ct_srv);
                let attr_b64 = attr_srv.clone();
                let peers_srv = Arc::clone(&peers_srv);
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut sock);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let path = req_line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .to_string();
                    let mut hdrs = HashMap::new();
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0
                            || line == "\r\n"
                            || line == "\n"
                        {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':') {
                            hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                        }
                    }
                    let clen: usize = hdrs
                        .get("content-length")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    if clen > 0 {
                        let mut body = vec![0u8; clen];
                        let _ = reader.read_exact(&mut body).await;
                    }
                    drop(reader);

                    if path.starts_with("/cs") {
                        let body = format!(
                            r#"[{{"g":"http://127.0.0.1:{port}/fresh_blob","s":{},"at":"{attr_b64}"}}]"#,
                            ct.len()
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        return;
                    }
                    if path == "/expired_blob" {
                        let _ = sock
                            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }
                    if path == "/fresh_blob" {
                        peers_srv.lock().insert(peer);
                        if let Some(rv) = hdrs.get("range")
                            && let Some(spec) = rv.strip_prefix("bytes=")
                        {
                            let (s_s, e_s) = spec.split_once('-').unwrap_or((spec, ""));
                            let start: usize = s_s.parse().unwrap_or(0);
                            let end: usize = e_s.parse().unwrap_or(ct.len() - 1).min(ct.len() - 1);
                            let slice = &ct[start..=end];
                            let resp = format!(
                                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                ct.len(),
                                slice.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.write_all(slice).await;
                            return;
                        }
                    }
                    let _ = sock
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                });
            }
        });

        let dir = tempdir().unwrap();
        let enc_cb_fired = Arc::new(AtomicBool::new(false));
        let enc_cb_flag = Arc::clone(&enc_cb_fired);

        let out = stream_mega_file(MegaDownloadOptions {
            download_id: "m_refresh_par".into(),
            url: format!("https://mega.nz/file/RefreshPar1#{key_b64}"),
            resolved_url: format!("http://127.0.0.1:{port}/expired_blob"),
            save_dir: dir.path().to_path_buf(),
            filename: "enc_tail.7z".into(),
            expected_size: total_len as u64,
            max_chunks: 4,
            route: RouteSpec::direct(),
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: Some(Arc::new(move |_| {
                enc_cb_flag.store(true, Ordering::SeqCst);
            })),
            api_url_override: Some(format!("http://127.0.0.1:{port}/cs")),
            persisted_downloaded_bytes: None,
        })
        .await
        .unwrap();

        assert!(
            out.used_parallel,
            "expired cached MEGA gfs URL must refresh and retry parallel mode before falling back"
        );
        assert!(
            out.password_protected,
            "tail-64 KiB 7z AES header must be detected"
        );
        assert!(enc_cb_fired.load(Ordering::SeqCst));
        assert_eq!(compute_file_sha256(&out.final_path).unwrap(), expected_sha);
        assert!(
            distinct_fresh_peers.lock().len() >= 2,
            "parallel MEGA workers must use independent TCP sockets"
        );
    }

    #[tokio::test]
    async fn mega_cancel_notify_wakes_immediately_on_hung_server() {
        use tempfile::tempdir;
        use tokio::net::TcpListener;

        let raw_key: [u8; 32] = [0x55u8; 32];
        let key_b64 = mega_b64encode(&raw_key);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Notify::new());
        let seen_srv = Arc::clone(&seen);
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                seen_srv.notify_waiters();
                held.push(sock);
            }
        });

        let dir = tempdir().unwrap();
        let cancel_tok = Arc::new(AtomicBool::new(false));
        let cancel_notify = Arc::new(Notify::new());
        let ct_bg = Arc::clone(&cancel_tok);
        let cn_bg = Arc::clone(&cancel_notify);
        let seen_bg = Arc::clone(&seen);

        let started = Instant::now();
        tokio::spawn(async move {
            seen_bg.notified().await;
            ct_bg.store(true, Ordering::Release);
            cn_bg.notify_waiters();
        });

        let err = stream_mega_file(MegaDownloadOptions {
            download_id: "m_hung".into(),
            url: format!("https://mega.nz/file/HungTest1#{key_b64}"),
            resolved_url: format!("http://127.0.0.1:{port}/hung"),
            save_dir: dir.path().to_path_buf(),
            filename: "hung.bin".into(),
            expected_size: 1024,
            max_chunks: 1,
            route: RouteSpec::direct(),
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: cancel_tok,
            pause_notify: None,
            cancel_notify: Some(cancel_notify),
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
            api_url_override: Some(format!("http://127.0.0.1:{port}/cs")),
            persisted_downloaded_bytes: None,
        })
        .await
        .unwrap_err();

        assert!(matches!(err, NetError::Cancelled));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "MEGA cancel_notify must wake immediately without stalling, took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn mega_part_resume_rejects_mismatched_source_for_same_filename_and_size() {
        use aes::Aes128;
        use cipher::{KeyIvInit, StreamCipher};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        type Aes128Ctr = ctr::Ctr128BE<Aes128>;

        let size = 64 * 1024usize;
        let plain_a = vec![0xAAu8; size];
        let plain_b: Vec<u8> = (0..size).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
        let aes_b_seed = [0x42u8; 16];
        let iv_b_seed = [0x24u8; 8];
        let mac_b = compute_mega_file_mac(&plain_b, &aes_b_seed, &iv_b_seed);
        let key_b_raw = make_mega_raw_key(&aes_b_seed, &iv_b_seed, &mac_b);
        let (aes_b, iv_b, _) = split_file_key(&key_b_raw).unwrap();
        let mut enc_b = plain_b.clone();
        let mut iv16 = [0u8; 16];
        iv16[..8].copy_from_slice(&iv_b);
        Aes128Ctr::new(&aes_b.into(), &iv16.into()).apply_keystream(&mut enc_b);

        let key_b_b64 = mega_b64encode(&key_b_raw);
        let dir = tempfile::tempdir().unwrap();

        // Seed a stale `.aetherpart` containing bytes from file A (same name & half size) with file A's sidecar
        let target = dir.path().join("same.bin");
        let part = aether_core::fs_io::part_path(&target);
        fs::write(&part, &plain_a[..size / 2]).unwrap();
        let sidecar = mega_part_sidecar_path(&part);
        let fp_a = mega_part_source_fingerprint("FILE_AAA", "", &[0x11u8; 32]);
        fs::write(&sidecar, fp_a.as_bytes()).unwrap();

        // Mock server serves file B's encrypted payload
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let enc_b_arc = Arc::new(enc_b);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let body = Arc::clone(&enc_b_arc);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                });
            }
        });

        let out = stream_mega_file(MegaDownloadOptions {
            download_id: "mega-src-mismatch".into(),
            url: format!("https://mega.nz/file/FILE_BBB#{key_b_b64}"),
            resolved_url: format!("http://127.0.0.1:{port}/dl/b"),
            save_dir: dir.path().to_path_buf(),
            filename: "same.bin".into(),
            expected_size: size as u64,
            max_chunks: 1,
            route: RouteSpec::direct(),
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
            api_url_override: Some("http://127.0.0.1:9/cs".into()),
            persisted_downloaded_bytes: None,
        })
        .await
        .unwrap();

        assert_eq!(
            fs::read(&out.final_path).unwrap(),
            plain_b,
            "mismatched-source .aetherpart MUST NOT be spliced into file B"
        );
        assert_eq!(
            fs::read(&part).unwrap(),
            &plain_a[..size / 2],
            "file A's unrelated paused .aetherpart must remain untouched"
        );
        let b_sidecar = mega_part_sidecar_path(&aether_core::fs_io::part_path(&out.final_path));
        assert!(
            !b_sidecar.exists(),
            "file B's MEGA source sidecar should be cleaned up on promotion"
        );
    }

    #[tokio::test]
    async fn mega_state_prealloc_crash_recovery_re_downloads_and_cleans_sidecar_and_enforces_proxy()
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let size = 32 * 1024usize;
        let plain: Vec<u8> = (0..size).map(|i| ((i * 37 + 11) & 0xFF) as u8).collect();
        let aes_seed = [0x63u8; 16];
        let iv_seed = [0x36u8; 8];
        let mac_ok = compute_mega_file_mac(&plain, &aes_seed, &iv_seed);
        let raw_key = make_mega_raw_key(&aes_seed, &iv_seed, &mac_ok);
        let (aes_k, iv_n, _) = split_file_key(&raw_key).unwrap();
        let mut enc = plain.clone();
        make_ctr_keystream(&aes_k, &iv_n, 0).apply_keystream(&mut enc);
        let key_b64 = mega_b64encode(&raw_key);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let enc_arc = Arc::new(enc);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let body = Arc::clone(&enc_arc);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("crash_recover.bin");
        let part = aether_core::fs_io::part_path(&target);
        let sidecar = mega_part_sidecar_path(&part);
        let fp = mega_part_source_fingerprint("CRASH_ID", "", &raw_key);

        // 1. Simulate unclean SIGKILL crash right after parallel preallocation:
        //    `.aetherpart` has full `size` bytes of zeros AND `.megasrc` says `state=prealloc`!
        fs::write(&part, vec![0u8; size]).unwrap();
        write_mega_sidecar_atomic(&sidecar, &fp, "prealloc", 0);

        let out = stream_mega_file(MegaDownloadOptions {
            download_id: "mega-crash-prealloc".into(),
            url: format!("https://mega.nz/file/CRASH_ID#{key_b64}"),
            resolved_url: format!("http://127.0.0.1:{port}/dl/crash"),
            save_dir: dir.path().to_path_buf(),
            filename: "crash_recover.bin".into(),
            expected_size: size as u64,
            max_chunks: 1,
            route: RouteSpec::direct(),
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
            api_url_override: Some("http://127.0.0.1:9/cs".into()),
            persisted_downloaded_bytes: None,
        })
        .await
        .unwrap();

        assert_eq!(
            fs::read(&out.final_path).unwrap(),
            plain,
            "state=prealloc MUST trigger crash recovery instead of promoting zero-filled file"
        );
        assert!(!sidecar.exists(), "sidecar must be unlinked on completion");

        // 2. Cancelled transfer MUST clean up `.megasrc` (BUG-6)
        let dir2 = tempfile::tempdir().unwrap();
        let err_c = stream_mega_file(MegaDownloadOptions {
            download_id: "mega-cancel-cleanup".into(),
            url: format!("https://mega.nz/file/CANCEL_ID#{key_b64}"),
            resolved_url: format!("http://127.0.0.1:{port}/dl/cancel"),
            save_dir: dir2.path().to_path_buf(),
            filename: "cancelled.bin".into(),
            expected_size: size as u64,
            max_chunks: 1,
            route: RouteSpec::direct(),
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(true)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
            api_url_override: Some("http://127.0.0.1:9/cs".into()),
            persisted_downloaded_bytes: None,
        })
        .await
        .unwrap_err();
        assert!(matches!(err_c, NetError::Cancelled));
        let leaked_sidecars: Vec<_> = fs::read_dir(dir2.path())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".megasrc"))
            .collect();
        assert!(
            leaked_sidecars.is_empty(),
            "Cancelled MEGA transfer must not leak .megasrc sidecar: {:?}",
            leaked_sidecars
        );

        // 3. Non-direct route with missing proxy_url MUST fail closed with ProxyRequired (SEC-5)
        let mut missing_proxy_route = RouteSpec::direct();
        missing_proxy_route.is_direct = false;
        missing_proxy_route.proxy_url = None;
        let err_px = stream_mega_file(MegaDownloadOptions {
            download_id: "mega-proxy-failclosed".into(),
            url: format!("https://mega.nz/file/PROXY_ID#{key_b64}"),
            resolved_url: "https://gfs.mega.co.nz/dl/1".into(),
            save_dir: dir2.path().to_path_buf(),
            filename: "proxied.bin".into(),
            expected_size: size as u64,
            max_chunks: 1,
            route: missing_proxy_route,
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
            api_url_override: None,
            persisted_downloaded_bytes: None,
        })
        .await
        .unwrap_err();
        assert!(
            matches!(err_px, NetError::ProxyRequired(_)),
            "expected ProxyRequired when non-direct route lacks proxy_url, got: {err_px:?}"
        );
    }

    #[tokio::test]
    async fn mega_cbc_mac_accepts_valid_multi_chunk_payload_and_rejects_one_bit_tamper() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Verify MegaMacHasher streaming equivalence across multiple chunk boundaries
        //    (128K + 256K + 384K + partial block = 800,013 bytes) regardless of feed chunk size!
        let aes_key: [u8; 16] = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];
        let iv_nonce: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18];
        let big_plain: Vec<u8> = (0..800_013usize)
            .map(|i| ((i.wrapping_mul(131) ^ (i >> 3)) & 0xFF) as u8)
            .collect();
        let mac_oneshot = compute_mega_file_mac(&big_plain, &aes_key, &iv_nonce);
        let mut streamed = MegaMacHasher::new(&aes_key, &iv_nonce);
        for slice in big_plain.chunks(4093) {
            streamed.update(slice);
        }
        assert_eq!(streamed.finalize(), mac_oneshot);
        // Empty payload -> [0u8; 8]
        assert_eq!(compute_mega_file_mac(&[], &aes_key, &iv_nonce), [0u8; 8]);
        // Flipping 1 bit in plaintext MUST change condensed 64-bit MAC
        let mut flipped = big_plain.clone();
        flipped[500_000] ^= 0x01;
        assert_ne!(
            compute_mega_file_mac(&flipped, &aes_key, &iv_nonce),
            mac_oneshot
        );

        // 2. End-to-end `stream_mega_file` accepts valid ciphertext AND rejects 1-bit tampered
        //    ciphertext with `NetError::MegaPermanent` while unlinking `.aetherpart` & `.megasrc`!
        let plain: Vec<u8> = (0..200_005usize)
            .map(|i| ((i.wrapping_mul(29) + 17) & 0xFF) as u8)
            .collect();
        let expected_mac = compute_mega_file_mac(&plain, &aes_key, &iv_nonce);
        let raw_key = make_mega_raw_key(&aes_key, &iv_nonce, &expected_mac);
        let key_b64 = mega_b64encode(&raw_key);

        let mut ct_valid = plain.clone();
        make_ctr_keystream(&aes_key, &iv_nonce, 0).apply_keystream(&mut ct_valid);
        let mut ct_tampered = ct_valid.clone();
        ct_tampered[131_072 + 17] ^= 0x01; // 1-bit flip inside chunk 1 (past 128 KiB boundary!)

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let ct_valid_srv = Arc::new(ct_valid);
        let ct_tampered_srv = Arc::new(ct_tampered);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let cv = Arc::clone(&ct_valid_srv);
                let ct = Arc::clone(&ct_tampered_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.contains("/tampered") { &ct } else { &cv };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(body).await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let ok = stream_mega_file(MegaDownloadOptions {
            download_id: "mac-valid".into(),
            url: format!("https://mega.nz/file/MacOk001#{key_b64}"),
            resolved_url: format!("http://127.0.0.1:{port}/valid"),
            save_dir: dir.path().to_path_buf(),
            filename: "mac_ok.bin".into(),
            expected_size: plain.len() as u64,
            max_chunks: 1,
            route: RouteSpec::direct(),
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
            api_url_override: Some("http://127.0.0.1:9/cs".into()),
            persisted_downloaded_bytes: None,
        })
        .await
        .expect("valid MEGA CBC-MAC must succeed");
        assert_eq!(fs::read(&ok.final_path).unwrap(), plain);

        let dir_bad = tempfile::tempdir().unwrap();
        let err = stream_mega_file(MegaDownloadOptions {
            download_id: "mac-tampered".into(),
            url: format!("https://mega.nz/file/MacBad01#{key_b64}"),
            resolved_url: format!("http://127.0.0.1:{port}/tampered"),
            save_dir: dir_bad.path().to_path_buf(),
            filename: "mac_bad.bin".into(),
            expected_size: plain.len() as u64,
            max_chunks: 1,
            route: RouteSpec::direct(),
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
            api_url_override: Some("http://127.0.0.1:9/cs".into()),
            persisted_downloaded_bytes: None,
        })
        .await
        .expect_err("1-bit tampered MEGA ciphertext MUST fail closed");
        assert!(
            matches!(err, NetError::MegaPermanent(ref m) if m.contains("CBC-MAC")),
            "expected MegaPermanent CBC-MAC mismatch, got: {err:?}"
        );
        assert!(!dir_bad.path().join("mac_bad.bin").exists());
        assert!(!dir_bad.path().join("mac_bad.bin.aetherpart").exists());
        assert!(
            !dir_bad
                .path()
                .join("mac_bad.bin.aetherpart.megasrc")
                .exists()
        );
    }

    #[test]
    fn truncate_mega_part_to_prefix_fails_closed_and_keeps_prealloc_sidecar_on_set_len_error() {
        let dir = tempfile::tempdir().unwrap();
        let part = dir.path().join("trunc_fail.bin.aetherpart");
        let sidecar = mega_part_sidecar_path(&part);
        let fp = "deadbeef";
        fs::write(&part, vec![0u8; 4096]).unwrap();
        write_mega_sidecar_atomic(&sidecar, fp, "prealloc", 0);

        // Open read-only so `file.set_len(1024)` deterministically returns an I/O error (EBADF/EINVAL)!
        let ro_file = File::open(&part).unwrap();
        let err = truncate_mega_part_to_prefix(&ro_file, &sidecar, fp, 1024)
            .expect_err("set_len failure on read-only handle MUST propagate Err");
        assert!(
            err.to_string().contains("truncate MEGA part file"),
            "got: {err}"
        );

        let sc_raw = fs::read_to_string(&sidecar).unwrap();
        let sc = parse_mega_sidecar(&sc_raw).unwrap();
        assert!(
            sc.is_prealloc,
            "sidecar MUST remain state=prealloc when set_len fails: {sc_raw}"
        );
        assert_eq!(sc.contiguous_bytes, Some(1024));

        // Writable file succeeds and transitions sidecar to `state=contiguous`
        let rw_file = OpenOptions::new().write(true).open(&part).unwrap();
        truncate_mega_part_to_prefix(&rw_file, &sidecar, fp, 1024).unwrap();
        assert_eq!(fs::metadata(&part).unwrap().len(), 1024);
        let sc2 = parse_mega_sidecar(&fs::read_to_string(&sidecar).unwrap()).unwrap();
        assert!(!sc2.is_prealloc);
        assert_eq!(sc2.contiguous_bytes, Some(1024));
    }

    #[tokio::test]
    async fn mega_rate_limit_429_and_code_minus_4_classify_as_quota_cooldown_and_cap_api_body() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        // 1. MEGA API code -4 (`ERATELIMIT`) -> NetError::QuotaCooldown
        let err_m4 = check_mega_api_code(-4).expect_err("code -4 must fail");
        assert!(
            matches!(err_m4, NetError::QuotaCooldown { .. }),
            "expected QuotaCooldown for MEGA API -4, got: {err_m4:?}"
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let req = read_http_head(&mut sock).await;
                    if req.contains("/cs_429") {
                        let resp = "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 45\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if req.contains("/cs_big_clen") {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            MAX_MEGA_API_BODY_BYTES + 1024
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if req.contains("/cs_big_chunked") {
                        let _ = sock
                            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
                            .await;
                        let chunk = vec![b' '; 256 * 1024];
                        let chunk_hdr = format!("{:x}\r\n", chunk.len());
                        // Send > 16 MiB (66 * 256 KiB = 16.5 MiB)
                        for _ in 0..66 {
                            if sock.write_all(chunk_hdr.as_bytes()).await.is_err()
                                || sock.write_all(&chunk).await.is_err()
                                || sock.write_all(b"\r\n").await.is_err()
                            {
                                break;
                            }
                        }
                        let _ = sock.write_all(b"0\r\n\r\n").await;
                    } else if req.contains("/dl_429") {
                        let resp = "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 75\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let raw_key = [0x12u8; 32];
        let key_b64 = mega_b64encode(&raw_key);

        // 2. HTTP 429 from MEGA API -> QuotaCooldown(45s, exact=true)
        let err_api_429 = fetch_mega_file_download(
            "RateId01",
            &raw_key,
            "",
            &RouteSpec::direct(),
            Some(&format!("http://127.0.0.1:{port}/cs_429")),
        )
        .await
        .expect_err("HTTP 429 from MEGA API must return QuotaCooldown");
        assert!(
            matches!(
                err_api_429,
                NetError::QuotaCooldown {
                    wait_seconds,
                    exact: true,
                    ..
                } if (wait_seconds - 45.0).abs() < 0.01
            ),
            "expected QuotaCooldown(45s, exact=true), got: {err_api_429:?}"
        );

        // 3. HTTP 429 from MEGA single-stream -> QuotaCooldown(75s, exact=true)
        let dir = tempfile::tempdir().unwrap();
        let err_dl_429 = stream_mega_file(MegaDownloadOptions {
            download_id: "mega-429-stream".into(),
            url: format!("https://mega.nz/file/RateDl01#{key_b64}"),
            resolved_url: format!("http://127.0.0.1:{port}/dl_429"),
            save_dir: dir.path().to_path_buf(),
            filename: "rl.bin".into(),
            expected_size: 4096,
            max_chunks: 1,
            route: RouteSpec::direct(),
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
            on_encryption_detected: None,
            api_url_override: Some(format!("http://127.0.0.1:{port}/cs_429")),
            persisted_downloaded_bytes: None,
        })
        .await
        .expect_err("HTTP 429 from MEGA stream must return QuotaCooldown");
        assert!(
            matches!(
                err_dl_429,
                NetError::QuotaCooldown {
                    wait_seconds,
                    exact: true,
                    ..
                } if (wait_seconds - 75.0).abs() < 0.01
            ),
            "expected QuotaCooldown(75s, exact=true), got: {err_dl_429:?}"
        );

        // 4. Oversized MEGA API response (both Content-Length and chunked) rejected at 16 MiB cap
        for ep in ["/cs_big_clen", "/cs_big_chunked"] {
            let err_big = mega_api_call(
                &json!([{"a": "g"}]),
                &[],
                &RouteSpec::direct(),
                &format!("http://127.0.0.1:{port}{ep}"),
            )
            .await
            .expect_err("oversized MEGA API response must fail closed");
            assert!(
                err_big.to_string().contains("maximum size limit"),
                "unexpected oversized API error on {ep}: {err_big}"
            );
        }
    }

    #[tokio::test]
    async fn mega_mac_hasher_matches_part_verifier_across_chunk_boundaries() {
        let dir = tempfile::tempdir().unwrap();
        let part = dir.path().join("mac_test.aetherpart");
        let sidecar = dir.path().join("mac_test.aetherpart.chunks.json");
        let aes_key = [0x42u8; 16];
        let iv_nonce = [0x99u8; 8];
        // Cross 128 KiB + 256 KiB chunk boundaries with a non-16-byte-aligned tail (400_005 bytes)
        let payload: Vec<u8> = (0..400_005usize)
            .map(|i| ((i * 73 + 17) % 251) as u8)
            .collect();
        std::fs::write(&part, &payload).unwrap();

        // Feed in irregular prime-sized slices to exercise cross-block & cross-chunk buffering
        let mut hasher = MegaMacHasher::new(&aes_key, &iv_nonce);
        let mut off = 0usize;
        for step in [7usize, 31, 4099, 65_521, 131_071, 199_300] {
            let end = (off + step).min(payload.len());
            hasher.update(&payload[off..end]);
            off = end;
        }
        if off < payload.len() {
            hasher.update(&payload[off..]);
        }
        let inline_mac = hasher.finalize();

        // Verify against on-disk verifier: exact match passes, 1-bit flip fails and unlinks
        let cancel = Arc::new(AtomicBool::new(false));
        verify_mega_part_mac_async(&part, &sidecar, &aes_key, &iv_nonce, &inline_mac, &cancel)
            .await
            .expect("inline MegaMacHasher must match verify_mega_part_mac_async byte-for-byte");

        let mut bad_mac = inline_mac;
        bad_mac[7] ^= 0x01;
        let err =
            verify_mega_part_mac_async(&part, &sidecar, &aes_key, &iv_nonce, &bad_mac, &cancel)
                .await
                .expect_err("1-bit MAC flip must fail verification");
        assert!(err.to_string().contains("CBC-MAC mismatch"));
        assert!(
            !part.exists(),
            "corrupt part file must be unlinked on MAC failure"
        );
    }
}
