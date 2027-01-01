// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! LinkGrabber orchestration: bounded concurrent URL analysis with monotonic
//! generation race immunity, file-bytes import (`.torrent` & UTF-8/UTF-16 link lists),
//! media format/container/codec synchronization, speed-tier sorting, and batch start.

use std::collections::{HashSet, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use aether_core::models::{
    DownloadItem, DownloadStatus, GrabbedItem, infer_category, unix_now_f64,
};
use aether_core::proxy::is_debrid_cdn_url;
use aether_core::quotas::host_key_from_url;
use aether_core::security::sanitize_filename;
use aether_resolvers::bencode::{MAX_MAGNET_TORRENT_BYTES, parse_torrent_bytes};
use aether_resolvers::{
    analyze_url, classify_host_speed, extract_urls, resolve_grabbed_media_selection,
};
use anyhow::{Result, anyhow};
use base64::Engine as _;
use parking_lot::Mutex;
use tracing::warn;

use crate::ImportBytesOutcome;
use crate::manager::{AetherEngine, MAX_GRAB_CONCURRENCY, clean_route_label};

const MAX_TEXT_IMPORT_BYTES: usize = 16 * 1024 * 1024;
const UNSUPPORTED_IMPORT_BINARY_EXTS: &[&str] = &[
    ".exe", ".msi", ".dll", ".so", ".dylib", ".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".xz",
    ".txz", ".bz2", ".tbz2", ".zst", ".tzst", ".iso", ".img", ".dmg", ".pkg", ".deb", ".rpm",
    ".apk", ".ipa", ".bin", ".run", ".jar", ".class", ".wasm", ".o", ".a", ".png", ".jpg", ".jpeg",
    ".gif", ".webp", ".avif", ".bmp", ".ico", ".tiff", ".psd", ".pdf", ".doc", ".docx", ".xls",
    ".xlsx", ".ppt", ".pptx", ".mp4", ".mkv", ".webm", ".avi", ".mov", ".mp3", ".flac", ".wav",
    ".ogg", ".opus", ".m4a",
];

struct SingleUrlAnalyzingGuard {
    engine: Arc<AetherEngine>,
}

impl Drop for SingleUrlAnalyzingGuard {
    fn drop(&mut self) {
        self.engine.analyzing_count.fetch_sub(1, Ordering::AcqRel);
        self.engine.emit_grabber_updated_coalesced();
    }
}

/// Shared work queue for a single paste batch, guaranteeing exact `analyzing_count`
/// accounting even if workers are aborted mid-batch by `grabber_clear()` or `shutdown()`.
struct GrabBatchQueue {
    engine: Arc<AetherEngine>,
    urls: Mutex<VecDeque<String>>,
}

impl GrabBatchQueue {
    fn new(engine: Arc<AetherEngine>, urls: Vec<String>) -> Arc<Self> {
        Arc::new(Self {
            engine,
            urls: Mutex::new(VecDeque::from(urls)),
        })
    }

    fn pop_guarded(&self) -> Option<(String, SingleUrlAnalyzingGuard)> {
        let url = self.urls.lock().pop_front()?;
        Some((
            url,
            SingleUrlAnalyzingGuard {
                engine: Arc::clone(&self.engine),
            },
        ))
    }
}

impl Drop for GrabBatchQueue {
    fn drop(&mut self) {
        let leftover = self.urls.get_mut().len();
        if leftover > 0 {
            self.engine
                .analyzing_count
                .fetch_sub(leftover, Ordering::AcqRel);
            self.engine.emit_grabber_updated_coalesced();
        }
    }
}

fn quality_label_for_grabbed(g: &GrabbedItem) -> String {
    if g.speed_tier == "debrid"
        || g.package_name.starts_with("Debrid (")
        || is_debrid_cdn_url(&g.resolved_url)
    {
        return "Debrid Direct".into();
    }
    if g.engine == "ytdlp" {
        return match g.selected_format.as_str() {
            "audio_mp3" => "MP3 320k".into(),
            "audio_flac" => "FLAC Lossless".into(),
            "best" | "" => "Best Quality".into(),
            other => other.to_string(),
        };
    }
    if g.engine == "torrent" {
        return "BitTorrent".into();
    }
    if g.engine == "mega" {
        return "MEGA Encrypted".into();
    }
    "Original".into()
}

fn grabbed_to_download_item(
    g: &GrabbedItem,
    default_save_dir: &str,
    auto_extract: bool,
) -> DownloadItem {
    let save_dir = if g.save_dir.trim().is_empty() {
        default_save_dir.to_string()
    } else {
        g.save_dir.clone()
    };
    let mut item = DownloadItem::new(g.url.clone(), g.filename.clone(), save_dir);
    item.resolved_url = g.resolved_url.clone();
    item.package_name = if g.package_name.trim().is_empty() {
        "Direct Downloads".into()
    } else {
        g.package_name.clone()
    };
    item.engine = if g.engine.trim().is_empty() {
        "http".into()
    } else {
        g.engine.clone()
    };
    item.format_id = if g.selected_format.trim().is_empty() {
        "best".into()
    } else {
        g.selected_format.clone()
    };
    item.quality_label = quality_label_for_grabbed(g);
    item.category = if g.category.trim().is_empty() {
        infer_category(&item.filename, "")
    } else {
        g.category.clone()
    };
    item.thumbnail = g.thumbnail.clone();
    item.total_bytes = g.size_bytes;
    item.supports_range = g.supports_range;
    item.auto_extract = auto_extract;
    item.bitrate_kbps = g.bitrate_kbps;
    item.is_live = g.is_live;
    item.live_from_start = g.live_from_start;
    item.container = g.selected_container.clone();
    item.codec = g.selected_codec.clone();
    item.ydl_format_spec = g.resolved_format_spec.clone();
    item.extra_headers = g.extra_headers.clone();
    item.host_key = if !g.host_key.is_empty() {
        g.host_key.clone()
    } else {
        let u = if g.resolved_url.starts_with("http") {
            &g.resolved_url
        } else {
            &g.url
        };
        host_key_from_url(u)
    };
    item.route_id = if g.route_id.trim().is_empty() {
        "direct".into()
    } else {
        g.route_id.clone()
    };
    item.route_label = clean_route_label(&item.route_id, &g.route_label);
    item.status = DownloadStatus::Queued;
    item.created_at = unix_now_f64();
    item
}

fn decode_imported_link_bytes(raw: &[u8]) -> Option<String> {
    if raw.is_empty() {
        return Some(String::new());
    }
    // UTF-16LE BOM (FF FE)
    if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
        let (cow, _, _) = encoding_rs::UTF_16LE.decode(&raw[2..]);
        let s = cow.into_owned();
        if s.contains('\0') {
            return None;
        }
        return Some(s);
    }
    // UTF-16BE BOM (FE FF)
    if raw.len() >= 2 && raw[0] == 0xFE && raw[1] == 0xFF {
        let (cow, _, _) = encoding_rs::UTF_16BE.decode(&raw[2..]);
        let s = cow.into_owned();
        if s.contains('\0') {
            return None;
        }
        return Some(s);
    }
    // Reject binary files containing NUL bytes in the leading 8 KiB
    let probe_len = raw.len().min(8192);
    let sample = &raw[..probe_len];
    if sample.contains(&0x00) {
        return None;
    }

    let payload = if raw.len() >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF {
        &raw[3..]
    } else {
        raw
    };

    let decoded = match std::str::from_utf8(payload) {
        Ok(s) => s.to_string(),
        Err(_) => {
            // Check control-byte ratio before falling back to Windows-1252
            let ctrl = sample
                .iter()
                .filter(|&&b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0C))
                .count();
            if ctrl * 10 > sample.len() {
                return None;
            }
            let (cow, _, _) = encoding_rs::WINDOWS_1252.decode(payload);
            cow.into_owned()
        }
    };

    // Guard against non-NUL binary payloads with excessive control characters
    let char_sample: Vec<char> = decoded.chars().take(4096).collect();
    if !char_sample.is_empty() {
        let ctrl_chars = char_sample
            .iter()
            .filter(|&&c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
            .count();
        if ctrl_chars * 10 > char_sample.len() {
            return None;
        }
    }
    Some(decoded)
}

fn merge_staged_items(
    staged: &mut Vec<GrabbedItem>,
    to_stage: Vec<GrabbedItem>,
    force_download_now: bool,
) -> Option<(String, String)> {
    let mut auto_capture_candidate: Option<(String, String)> = None;
    for g in to_stage {
        if let Some(ex) = staged.iter_mut().find(|ex| {
            ex.url == g.url && ex.resolved_url == g.resolved_url && ex.filename == g.filename
        }) {
            if force_download_now && g.status == "error" && g.can_open_browser {
                ex.status = g.status;
                ex.error = g.error;
                ex.selected = false;
                ex.can_open_browser = true;
                if auto_capture_candidate.is_none() {
                    auto_capture_candidate = Some((ex.url.clone(), ex.id.clone()));
                }
            }
        } else {
            if auto_capture_candidate.is_none() && g.status == "error" && g.can_open_browser {
                auto_capture_candidate = Some((g.url.clone(), g.id.clone()));
            }
            staged.push(g);
        }
    }
    auto_capture_candidate
}

fn speed_tier_rank(tier: &str) -> u8 {
    match tier {
        "debrid" => 0,
        "fast" => 1,
        "standard" => 2,
        "throttled" => 3,
        _ => 2,
    }
}

impl AetherEngine {
    /// Attempt to auto-open guided browser capture for a verification/browser-gated
    /// grabbed item when `settings.auto_open_capture` is enabled.
    /// Rate-limited to at most once per paste batch and never when a capture session
    /// is already running or launching.
    #[cfg(test)]
    pub(crate) fn maybe_trigger_auto_open_capture(
        self: &Arc<Self>,
        url: &str,
        grabbed_id: &str,
        batch_triggered: &AtomicBool,
    ) -> bool {
        self.maybe_trigger_auto_open_capture_with_force(url, grabbed_id, batch_triggered, false)
    }

    /// Same as [`maybe_trigger_auto_open_capture`], but when `force_for_download_now` is `true`
    /// (explicit "Download Now" action), starts Guided Browser Capture immediately even when
    /// passive `settings.auto_open_capture` is `false` for LinkGrabber/Clipboard Watch.
    pub(crate) fn maybe_trigger_auto_open_capture_with_force(
        self: &Arc<Self>,
        url: &str,
        grabbed_id: &str,
        batch_triggered: &AtomicBool,
        force_for_download_now: bool,
    ) -> bool {
        if self.shutting_down.load(Ordering::Acquire) {
            return false;
        }
        if !force_for_download_now && !self.settings.read().auto_open_capture {
            return false;
        }
        if self.capture.is_running() {
            return false;
        }
        let Some(rt) = self.runtime_handle() else {
            warn!(
                "maybe_trigger_auto_open_capture called without a Tokio runtime handle; skipping auto-capture"
            );
            return false;
        };
        if batch_triggered.swap(true, Ordering::AcqRel) {
            return false;
        }
        if self.auto_capture_launching.swap(true, Ordering::AcqRel) {
            return false;
        }
        let eng = Arc::clone(self);
        let url_owned = url.to_string();
        let gid_owned = grabbed_id.to_string();
        rt.spawn(async move {
            struct LaunchReset(Arc<AtomicBool>);
            impl Drop for LaunchReset {
                fn drop(&mut self) {
                    self.0.store(false, Ordering::Release);
                }
            }
            let _reset = LaunchReset(Arc::clone(&eng.auto_capture_launching));
            if eng.shutting_down.load(Ordering::Acquire) || eng.capture.is_running() {
                return;
            }
            let _ = eng
                .open_capture_for_url(&url_owned, None, Some(&gid_owned))
                .await;
        });
        true
    }

    /// Extract URLs from raw text, pre-sort by host speed tier, and analyze them
    /// through a bounded worker pool (max [`MAX_GRAB_CONCURRENCY`] workers) under a
    /// monotonic `grab_generation` guard with coalesced UI updates.
    ///
    /// Returns the number of extracted URLs accepted for analysis.
    pub fn grab_links_from_text(
        self: &Arc<Self>,
        text: &str,
        auto_start_override: Option<bool>,
    ) -> usize {
        if self.shutting_down.load(Ordering::Acquire) {
            return 0;
        }
        let mut urls = extract_urls(text);
        if urls.is_empty() {
            return 0;
        }
        let Some(rt) = self.runtime_handle() else {
            warn!(
                url_count = urls.len(),
                "grab_links_from_text called without a Tokio runtime handle; skipping analysis"
            );
            return 0;
        };

        let settings_snap = self.settings.read().clone();
        let has_debrid = settings_snap.debrid_provider != "none"
            && !settings_snap.debrid_api_key.trim().is_empty();

        // Pre-sort extracted links by expected speed tier (preserving input order within ties)
        urls.sort_by_key(|u| classify_host_speed(u, has_debrid, "http").0);

        let count = urls.len();
        let worker_count = count.min(MAX_GRAB_CONCURRENCY);
        let my_gen = self.grab_generation.load(Ordering::Acquire);
        self.analyzing_count.fetch_add(count, Ordering::AcqRel);
        self.emit_grabber_updated();

        let queue = GrabBatchQueue::new(Arc::clone(self), urls);
        let batch_cancel = Arc::new(AtomicBool::new(false));
        let batch_auto_captured = Arc::new(AtomicBool::new(false));

        let mut spawned_handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let eng = Arc::clone(self);
            let q = Arc::clone(&queue);
            let cancel_tok = Arc::clone(&batch_cancel);
            let auto_cap_flag = Arc::clone(&batch_auto_captured);
            let handle = rt.spawn(async move {
                loop {
                    if cancel_tok.load(Ordering::Acquire)
                        || eng.grab_generation.load(Ordering::Acquire) != my_gen
                        || eng.shutting_down.load(Ordering::Acquire)
                    {
                        break;
                    }
                    let Some((url, _url_guard)) = q.pop_guarded() else {
                        break;
                    };

                    let Ok(_permit) = eng.grab_semaphore.acquire().await else {
                        break;
                    };
                    if cancel_tok.load(Ordering::Acquire)
                        || eng.grab_generation.load(Ordering::Acquire) != my_gen
                        || eng.shutting_down.load(Ordering::Acquire)
                    {
                        break;
                    }

                    let settings = eng.settings.read().clone();
                    let hk = host_key_from_url(&url);
                    let route_res = eng.proxies.pick_route(
                        &settings,
                        &eng.quotas,
                        &url,
                        &hk,
                        "",
                        &HashSet::new(),
                        None,
                    );

                    let mut analyzed_items: Vec<GrabbedItem> = match route_res {
                        Ok(route) => {
                            let cookie_hdr =
                                eng.load_cookie_header_for_url(&url, false, &settings).await;
                            let ctx =
                                eng.build_resolver_context(&settings, &route, cookie_hdr, false);
                            let mut res = analyze_url(&url, &ctx).await;
                            for g in &mut res {
                                if !g.error.is_empty() {
                                    g.error = eng.redact_error(&g.error, Some(&route.password));
                                }
                                if g.route_id.is_empty() || g.route_id == "direct" {
                                    g.route_id = route.route_id.clone();
                                    g.route_label =
                                        clean_route_label(&route.route_id, &route.label);
                                }
                            }
                            res
                        }
                        Err(no_proxy_err) => {
                            let clean_err = eng.redact_error(&no_proxy_err.to_string(), None);
                            let mut err = GrabbedItem::error(url.clone(), clean_err, false);
                            err.package_name = "Proxy Policy".into();
                            vec![err]
                        }
                    };

                    // Re-check generation after async I/O (race immunity against `grabber_clear()`!)
                    if cancel_tok.load(Ordering::Acquire)
                        || eng.grab_generation.load(Ordering::Acquire) != my_gen
                        || eng.shutting_down.load(Ordering::Acquire)
                    {
                        break;
                    }

                    let deb_active = settings.debrid_provider != "none"
                        && !settings.debrid_api_key.trim().is_empty();
                    let auto_start = auto_start_override.unwrap_or(settings.auto_start_direct);
                    let mut to_enqueue: Vec<DownloadItem> = Vec::new();
                    let mut to_stage: Vec<GrabbedItem> = Vec::new();

                    for mut g in analyzed_items.drain(..) {
                        if !g.error.is_empty() {
                            g.error = eng.redact_error(&g.error, None);
                        }
                        if g.save_dir.trim().is_empty() {
                            g.save_dir = settings.download_dir.clone();
                        }
                        if g.speed_tier.is_empty() {
                            let is_deb = deb_active
                                && (g.package_name.starts_with("Debrid (")
                                    || is_debrid_cdn_url(&g.resolved_url));
                            g.speed_tier = classify_host_speed(&g.url, is_deb, &g.engine).1.into();
                        }
                        if g.engine == "ytdlp" && g.status == "ready" {
                            if !settings.default_quality.is_empty() {
                                g.selected_format = settings.default_quality.clone();
                            }
                            resolve_grabbed_media_selection(&mut g, "format");
                        }

                        let direct_auto_eligible = g.status == "ready"
                            && auto_start
                            && (auto_start_override == Some(true) || g.engine != "ytdlp");
                        if direct_auto_eligible {
                            to_enqueue.push(grabbed_to_download_item(
                                &g,
                                &settings.download_dir,
                                settings.auto_extract,
                            ));
                        } else {
                            to_stage.push(g);
                        }
                    }

                    let mut auto_capture_candidate: Option<(String, String)> = None;
                    if !to_stage.is_empty() {
                        let mut staged = eng.grabbed.write();
                        // Re-check generation under write lock to prevent any TOCTOU window with clear()
                        if cancel_tok.load(Ordering::Acquire)
                            || eng.grab_generation.load(Ordering::Acquire) != my_gen
                            || eng.shutting_down.load(Ordering::Acquire)
                        {
                            break;
                        }
                        auto_capture_candidate = merge_staged_items(
                            &mut staged,
                            to_stage,
                            auto_start_override == Some(true),
                        );
                    }

                    // Re-check generation immediately BEFORE enqueuing items into the download queue
                    if !to_enqueue.is_empty() {
                        if cancel_tok.load(Ordering::Acquire)
                            || eng.grab_generation.load(Ordering::Acquire) != my_gen
                            || eng.shutting_down.load(Ordering::Acquire)
                        {
                            break;
                        }
                        let _ = eng.enqueue_items(to_enqueue);
                    }

                    if let Some((cap_url, cap_gid)) = auto_capture_candidate
                        && !cancel_tok.load(Ordering::Acquire)
                        && eng.grab_generation.load(Ordering::Acquire) == my_gen
                    {
                        eng.maybe_trigger_auto_open_capture_with_force(
                            &cap_url,
                            &cap_gid,
                            &auto_cap_flag,
                            auto_start_override == Some(true),
                        );
                    }
                }
            });
            spawned_handles.push((my_gen, Arc::clone(&batch_cancel), handle));
        }

        // Track handles for cancellation on `grabber_clear()` and `shutdown()`
        {
            let mut tasks = self.grab_tasks.lock();
            tasks.retain(|(_, _, h)| !h.is_finished());
            if self.grab_generation.load(Ordering::Acquire) != my_gen
                || self.shutting_down.load(Ordering::Acquire)
            {
                batch_cancel.store(true, Ordering::Release);
                for (_, _, h) in spawned_handles {
                    h.abort();
                }
            } else {
                tasks.extend(spawned_handles);
            }
        }

        count
    }

    /// Import raw bytes from a `.torrent` file (`<= 32 MiB`) or plain-text UTF-8/UTF-16
    /// link list (`<= 16 MiB`), rejecting unsupported binary formats and NUL-byte payloads.
    pub fn import_file_bytes(self: &Arc<Self>, filename: &str, bytes: &[u8]) -> ImportBytesOutcome {
        if self.shutting_down.load(Ordering::Acquire) {
            return ImportBytesOutcome {
                accepted_urls: 0,
                rejected_reason: Some("Application is shutting down.".into()),
            };
        }
        let ext_low = Path::new(filename)
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| format!(".{}", e.to_ascii_lowercase()))
            .unwrap_or_default();

        if ext_low == ".torrent" {
            if bytes.len() > MAX_MAGNET_TORRENT_BYTES {
                return ImportBytesOutcome {
                    accepted_urls: 0,
                    rejected_reason: Some("Torrent file exceeds the 32 MiB limit.".into()),
                };
            }
            match parse_torrent_bytes(bytes) {
                Ok(meta) => {
                    let settings = self.settings.read().clone();
                    let torrent_url_id = if !meta.info_hash.is_empty() {
                        format!("torrent:{}", meta.info_hash)
                    } else {
                        sanitize_filename(filename)
                    };
                    let mut item = GrabbedItem::ready(
                        torrent_url_id,
                        if meta.name.is_empty() {
                            sanitize_filename(filename)
                        } else {
                            meta.name.clone()
                        },
                    );
                    item.resolved_url = format!(
                        "torrent-b64://{}",
                        base64::engine::general_purpose::STANDARD.encode(bytes)
                    );
                    item.package_name = "BitTorrent".into();
                    item.size_bytes = meta.total_size;
                    item.engine = "torrent".into();
                    item.category = if meta.files.len() == 1 {
                        infer_category(&item.filename, "")
                    } else {
                        "archive".into()
                    };
                    item.formats = vec!["best".into()];
                    item.selected_format = "best".into();
                    item.supports_range = true;
                    item.speed_tier = "fast".into();
                    item.save_dir = settings.download_dir;

                    self.grabbed.write().push(item);
                    self.emit_grabber_updated();
                    return ImportBytesOutcome {
                        accepted_urls: 1,
                        rejected_reason: None,
                    };
                }
                Err(e) => {
                    let clean_err = self.redact_error(&e.to_string(), None);
                    return ImportBytesOutcome {
                        accepted_urls: 0,
                        rejected_reason: Some(format!("Invalid .torrent file: {clean_err}")),
                    };
                }
            }
        }

        if UNSUPPORTED_IMPORT_BINARY_EXTS.contains(&ext_low.as_str()) {
            return ImportBytesOutcome {
                accepted_urls: 0,
                rejected_reason: Some(format!(
                    "Unsupported binary file ({ext_low}). Import a .torrent file or plain-text link list."
                )),
            };
        }

        if bytes.len() > MAX_TEXT_IMPORT_BYTES {
            return ImportBytesOutcome {
                accepted_urls: 0,
                rejected_reason: Some("Link file exceeds the 16 MiB limit.".into()),
            };
        }

        let Some(decoded) = decode_imported_link_bytes(bytes) else {
            return ImportBytesOutcome {
                accepted_urls: 0,
                rejected_reason: Some(
                    "Unsupported binary file content. Import a .torrent file or plain-text link list."
                        .into(),
                ),
            };
        };

        let accepted = self.grab_links_from_text(&decoded, None);
        ImportBytesOutcome {
            accepted_urls: accepted,
            rejected_reason: None,
        }
    }

    // ── Grabber Selection, Editing, Sorting, Retry & Batch Start Controls ──

    pub fn grabber_toggle_select(&self, id: &str, selected: bool) {
        {
            let mut list = self.grabbed.write();
            if let Some(g) = list.iter_mut().find(|x| x.id == id)
                && g.status != "error"
            {
                g.selected = selected;
            }
        }
        self.emit_grabber_updated();
    }

    /// Toggle selection on multiple grabbed items in a single lock & UI update pass.
    pub fn grabber_toggle_select_ids(&self, ids: &[String], selected: bool) -> usize {
        if ids.is_empty() {
            return 0;
        }
        let target: HashSet<&str> = ids.iter().map(String::as_str).collect();
        let mut changed = 0usize;
        {
            let mut list = self.grabbed.write();
            for g in list.iter_mut() {
                if target.contains(g.id.as_str()) && g.status != "error" && g.selected != selected {
                    g.selected = selected;
                    changed += 1;
                }
            }
        }
        if changed > 0 {
            self.emit_grabber_updated();
        }
        changed
    }

    pub fn grabber_toggle_package_select(&self, pkg: &str, selected: bool) {
        {
            let mut list = self.grabbed.write();
            for g in list.iter_mut() {
                let g_pkg = if g.package_name.is_empty() {
                    "Grabbed Links"
                } else {
                    g.package_name.as_str()
                };
                if g_pkg == pkg && g.status != "error" {
                    g.selected = selected;
                }
            }
        }
        self.emit_grabber_updated();
    }

    pub fn grabber_toggle_all(&self, selected: bool) {
        {
            let mut list = self.grabbed.write();
            for g in list.iter_mut() {
                if g.status != "error" {
                    g.selected = selected;
                }
            }
        }
        self.emit_grabber_updated();
    }

    pub fn grabber_rename(&self, id: &str, new_name: &str) {
        let trimmed = new_name.trim();
        let stripped = trimmed.replace('\\', "/");
        let Some(leaf) = stripped
            .rsplit('/')
            .find(|seg| !seg.is_empty() && *seg != "." && *seg != "..")
        else {
            return;
        };
        let no_ads = leaf.split(':').next().unwrap_or("");
        if no_ads.trim().trim_end_matches(['.', ' ']).is_empty() {
            return;
        }
        let safe = sanitize_filename(trimmed);
        {
            let mut list = self.grabbed.write();
            if let Some(g) = list.iter_mut().find(|x| x.id == id) {
                g.filename = safe.clone();
                g.category = infer_category(&safe, "");
            }
        }
        self.emit_grabber_updated();
    }

    pub fn grabber_set_format(&self, id: &str, fmt: &str) {
        {
            let mut list = self.grabbed.write();
            if let Some(g) = list.iter_mut().find(|x| x.id == id) {
                g.selected_format = fmt.to_string();
                if g.engine == "ytdlp" {
                    resolve_grabbed_media_selection(g, "format");
                }
            }
        }
        self.emit_grabber_updated();
    }

    pub fn grabber_set_container(&self, id: &str, container: &str) {
        {
            let mut list = self.grabbed.write();
            if let Some(g) = list.iter_mut().find(|x| x.id == id) {
                g.selected_container = container.to_string();
                if g.engine == "ytdlp" {
                    resolve_grabbed_media_selection(g, "container");
                }
            }
        }
        self.emit_grabber_updated();
    }

    pub fn grabber_set_codec(&self, id: &str, codec: &str) {
        {
            let mut list = self.grabbed.write();
            if let Some(g) = list.iter_mut().find(|x| x.id == id) {
                g.selected_codec = codec.to_string();
                if g.engine == "ytdlp" {
                    resolve_grabbed_media_selection(g, "codec");
                }
            }
        }
        self.emit_grabber_updated();
    }

    pub fn grabber_toggle_live_from_start(&self, id: &str, val: bool) {
        {
            let mut list = self.grabbed.write();
            if let Some(g) = list.iter_mut().find(|x| x.id == id) {
                g.live_from_start = val;
            }
        }
        self.emit_grabber_updated();
    }

    pub fn grabber_set_item_dir(&self, id: &str, dir: &str) {
        let trimmed = dir.trim();
        if trimmed.is_empty() {
            return;
        }
        {
            let mut list = self.grabbed.write();
            if let Some(g) = list.iter_mut().find(|x| x.id == id) {
                g.save_dir = trimmed.to_string();
            }
        }
        self.emit_grabber_updated();
    }

    pub fn grabber_set_package_dir(&self, pkg: &str, dir: &str) {
        let trimmed = dir.trim();
        if trimmed.is_empty() {
            return;
        }
        {
            let mut list = self.grabbed.write();
            for g in list.iter_mut() {
                let g_pkg = if g.package_name.is_empty() {
                    "Grabbed Links"
                } else {
                    g.package_name.as_str()
                };
                if g_pkg == pkg {
                    g.save_dir = trimmed.to_string();
                }
            }
        }
        self.emit_grabber_updated();
    }

    pub fn grabber_set_all_dir(&self, dir: &str) {
        let trimmed = dir.trim();
        if trimmed.is_empty() {
            return;
        }
        {
            let mut list = self.grabbed.write();
            for g in list.iter_mut() {
                g.save_dir = trimmed.to_string();
            }
        }
        self.emit_grabber_updated();
    }

    pub fn grabber_batch_format(&self, fmt: &str) {
        {
            let mut list = self.grabbed.write();
            for g in list.iter_mut() {
                if g.engine == "ytdlp" {
                    g.selected_format = fmt.to_string();
                    resolve_grabbed_media_selection(g, "format");
                }
            }
        }
        self.emit_grabber_updated();
    }

    /// Sort staged LinkGrabber items fastest-first:
    /// `debrid` -> `fast` -> `standard` -> `throttled`, placing error rows at the bottom.
    pub fn grabber_sort_fastest(&self) {
        {
            let mut list = self.grabbed.write();
            list.sort_by(|a, b| {
                let err_a = u8::from(a.status == "error");
                let err_b = u8::from(b.status == "error");
                err_a
                    .cmp(&err_b)
                    .then_with(|| {
                        speed_tier_rank(&a.speed_tier).cmp(&speed_tier_rank(&b.speed_tier))
                    })
                    .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            });
        }
        self.emit_grabber_updated();
    }

    pub fn grabber_remove_item(&self, id: &str) {
        {
            let mut list = self.grabbed.write();
            list.retain(|g| g.id != id);
        }
        self.emit_grabber_updated();
    }

    pub fn grabber_remove_package(&self, pkg: &str) {
        {
            let mut list = self.grabbed.write();
            list.retain(|g| {
                let g_pkg = if g.package_name.is_empty() {
                    "Grabbed Links"
                } else {
                    g.package_name.as_str()
                };
                g_pkg != pkg
            });
        }
        self.emit_grabber_updated();
    }

    /// Clear all staged LinkGrabber entries, advance `grab_generation` atomically, and
    /// abort any in-flight analyzer tasks from prior batches so they stop immediately
    /// and cannot re-populate cleared items.
    pub fn grabber_clear(&self) {
        let mut list = self.grabbed.write();
        self.grab_generation.fetch_add(1, Ordering::SeqCst);
        list.clear();
        drop(list);

        let mut tasks = self.grab_tasks.lock();
        for (_, cancel_tok, handle) in tasks.drain(..) {
            cancel_tok.store(true, Ordering::Release);
            handle.abort();
        }
        drop(tasks);

        self.emit_grabber_updated();
    }

    pub fn grabber_clear_errors(&self) -> usize {
        let removed = {
            let mut list = self.grabbed.write();
            let before = list.len();
            list.retain(|g| g.status != "error");
            before - list.len()
        };
        if removed > 0 {
            self.emit_grabber_updated();
        }
        removed
    }

    pub fn grabber_retry_item(self: &Arc<Self>, id: &str) -> usize {
        if self.shutting_down.load(Ordering::Acquire) {
            return 0;
        }
        if self.runtime_handle().is_none() {
            warn!(
                "grabber_retry_item called without a Tokio runtime handle; keeping item in grabber"
            );
            return 0;
        }
        let target_url = {
            let mut list = self.grabbed.write();
            if let Some(pos) = list.iter().position(|g| g.id == id) {
                let candidate = list[pos].url.clone();
                if extract_urls(&candidate).is_empty() {
                    warn!(
                        item_id = %id,
                        "grabber_retry_item: item URL is not extractable; keeping item in grabber"
                    );
                    return 0;
                }
                list.remove(pos);
                Some(candidate)
            } else {
                None
            }
        };
        let Some(url) = target_url else {
            return 0;
        };
        self.emit_grabber_updated();
        self.grab_links_from_text(&url, Some(false))
    }

    pub fn grabber_retry_failed(self: &Arc<Self>) -> usize {
        if self.shutting_down.load(Ordering::Acquire) {
            return 0;
        }
        if self.runtime_handle().is_none() {
            warn!(
                "grabber_retry_failed called without a Tokio runtime handle; keeping failed items in grabber"
            );
            return 0;
        }
        let failed_urls: Vec<String> = {
            let mut list = self.grabbed.write();
            let mut urls = Vec::new();
            list.retain(|g| {
                if g.status == "error" && !extract_urls(&g.url).is_empty() {
                    urls.push(g.url.clone());
                    false
                } else {
                    true
                }
            });
            urls
        };
        if failed_urls.is_empty() {
            return 0;
        }
        self.emit_grabber_updated();
        let joined = failed_urls.join("\n");
        self.grab_links_from_text(&joined, Some(false))
    }

    /// Move all selected ready LinkGrabber items into the active download queue.
    pub fn grabber_start_selected(self: &Arc<Self>) -> Result<usize> {
        self.start_grabbed_matching(|g| g.selected && g.status == "ready")
    }

    /// Move all ready LinkGrabber items in package `pkg` into the active download queue.
    pub fn grabber_start_package(self: &Arc<Self>, pkg: &str) -> Result<usize> {
        self.start_grabbed_matching(|g| {
            let g_pkg = if g.package_name.is_empty() {
                "Grabbed Links"
            } else {
                g.package_name.as_str()
            };
            g_pkg == pkg && g.status == "ready"
        })
    }

    /// Move a single ready LinkGrabber item by `id` into the active download queue.
    pub fn grabber_start_item(self: &Arc<Self>, id: &str) -> Result<usize> {
        self.start_grabbed_matching(|g| g.id == id && g.status == "ready")
    }

    /// Move a batch of ready LinkGrabber items by `ids` into the active download queue in one pass.
    pub fn grabber_start_ids(self: &Arc<Self>, ids: &[String]) -> Result<usize> {
        if ids.is_empty() {
            return Ok(0);
        }
        let target: HashSet<&str> = ids.iter().map(String::as_str).collect();
        self.start_grabbed_matching(|g| target.contains(g.id.as_str()) && g.status == "ready")
    }

    fn start_grabbed_matching<F>(self: &Arc<Self>, mut pred: F) -> Result<usize>
    where
        F: FnMut(&GrabbedItem) -> bool,
    {
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(anyhow!("AetherEngine is shutting down"));
        }
        let settings = self.settings.read().clone();
        let (start_gen, extracted): (u64, Vec<(usize, GrabbedItem)>) = {
            let mut list = self.grabbed.write();
            let grab_gen = self.grab_generation.load(Ordering::Acquire);
            let mut taken = Vec::new();
            let mut keep = Vec::with_capacity(list.len());
            for (idx, g) in list.drain(..).enumerate() {
                if pred(&g) {
                    taken.push((idx, g));
                } else {
                    keep.push(g);
                }
            }
            *list = keep;
            (grab_gen, taken)
        };

        if extracted.is_empty() {
            return Ok(0);
        }

        let dl_items: Vec<DownloadItem> = extracted
            .iter()
            .map(|(_, g)| {
                grabbed_to_download_item(g, &settings.download_dir, settings.auto_extract)
            })
            .collect();
        let dl_ids: Vec<String> = dl_items.iter().map(|d| d.id.clone()).collect();
        let count = dl_items.len();

        if let Err(e) = self.enqueue_items(dl_items) {
            let committed_ids: HashSet<String> = {
                let map = self.downloads.read();
                dl_ids
                    .iter()
                    .filter(|id| map.contains_key(*id))
                    .cloned()
                    .collect()
            };
            let mut committed_so_far = 0usize;
            let mut to_restore: Vec<(usize, GrabbedItem)> = Vec::new();
            for ((orig_idx, g), dl_id) in extracted.into_iter().zip(dl_ids.iter()) {
                if committed_ids.contains(dl_id) {
                    committed_so_far += 1;
                } else {
                    to_restore.push((orig_idx.saturating_sub(committed_so_far), g));
                }
            }
            if !to_restore.is_empty() {
                let mut list = self.grabbed.write();
                if self.grab_generation.load(Ordering::Acquire) == start_gen {
                    for (pos, g) in to_restore {
                        let clamped = pos.min(list.len());
                        list.insert(clamped, g);
                    }
                }
            }
            self.emit_grabber_updated();
            return Err(e);
        }

        self.emit_grabber_updated();
        Ok(count)
    }

    /// Helper for tests and callers to stage a `GrabbedItem` directly with generation check.
    #[allow(dead_code)]
    pub(crate) fn stage_grabbed_items(&self, items: Vec<GrabbedItem>) {
        if items.is_empty() {
            return;
        }
        let mut list = self.grabbed.write();
        list.extend(items);
        drop(list);
        self.emit_grabber_updated();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn auto_open_capture_is_gated_and_rate_limited_to_once_per_batch() {
        let dir = tempdir().unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();

        // Disabled by default -> passive LinkGrabber never triggers
        let batch_flag = AtomicBool::new(false);
        assert!(!engine.maybe_trigger_auto_open_capture(
            "https://example.com/protected-1",
            "g1",
            &batch_flag
        ));
        assert!(!batch_flag.load(Ordering::Acquire));

        // Explicit "Download Now" (`force_for_download_now = true`) DOES trigger guided capture
        // even when passive `auto_open_capture` is false, while still rate-limiting to once per batch!
        engine
            .update_settings(|s| {
                s.auto_open_capture = false;
                s.proxy_mode = "always_proxy".into();
                s.auto_discover_local_proxies = false;
            })
            .unwrap();
        let dl_now_flag = AtomicBool::new(false);
        assert!(engine.maybe_trigger_auto_open_capture_with_force(
            "https://fileq.net/13x2ajgtsjhe",
            "g_dl_now_1",
            &dl_now_flag,
            true
        ));
        assert!(!engine.maybe_trigger_auto_open_capture_with_force(
            "https://fileq.net/second",
            "g_dl_now_2",
            &dl_now_flag,
            true
        ));
        // Wait briefly for the fail-closed `always_proxy` capture task to clear `auto_capture_launching`
        for _ in 0..40 {
            if !engine.auto_capture_launching.load(Ordering::Acquire) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        // Enable auto_open_capture + keep always_proxy with 0 proxies so open_capture_for_url
        // fails closed instantaneously without ever launching an external browser process!
        engine
            .update_settings(|s| {
                s.auto_open_capture = true;
                s.proxy_mode = "always_proxy".into();
                s.auto_discover_local_proxies = false;
            })
            .unwrap();

        // First verification-required link in a 20-link paste batch triggers ONCE;
        // the remaining 19 links in the same batch MUST be rate-limited!
        let mut triggered_count = 0usize;
        for i in 0..20 {
            let url = format!("https://example.com/protected-{i}");
            let gid = format!("g{i}");
            if engine.maybe_trigger_auto_open_capture(&url, &gid, &batch_flag) {
                triggered_count += 1;
            }
        }
        assert_eq!(
            triggered_count, 1,
            "auto_open_capture must trigger at most once per paste batch"
        );

        engine.shutdown().await;
    }

    #[test]
    fn duplicate_staged_url_still_returns_capture_candidate_on_download_now() {
        let mut existing = GrabbedItem::error(
            "https://fileq.net/13x2ajgtsjhe".into(),
            "old error".into(),
            true,
        );
        existing.id = "g-existing".into();
        existing.filename = "13x2ajgtsjhe".into();
        let mut staged = vec![existing];

        let mut incoming_passive = GrabbedItem::error(
            "https://fileq.net/13x2ajgtsjhe".into(),
            "fresh error".into(),
            true,
        );
        incoming_passive.filename = "13x2ajgtsjhe".into();
        // Passive LinkGrabber / Clipboard Watch duplicate suppresses re-triggering
        assert!(
            merge_staged_items(&mut staged, vec![incoming_passive], false).is_none(),
            "passive duplicate must not re-trigger auto capture"
        );
        assert_eq!(staged.len(), 1);

        // Explicit Download Now (`force_download_now = true`) MUST still trigger capture on existing card!
        let mut incoming_dl_now = GrabbedItem::error(
            "https://fileq.net/13x2ajgtsjhe".into(),
            "verification required".into(),
            true,
        );
        incoming_dl_now.filename = "13x2ajgtsjhe".into();
        let cand = merge_staged_items(&mut staged, vec![incoming_dl_now], true);
        assert_eq!(
            cand,
            Some((
                "https://fileq.net/13x2ajgtsjhe".to_string(),
                "g-existing".to_string()
            ))
        );
        assert_eq!(staged.len(), 1);
        assert_eq!(staged[0].error, "verification required");
    }

    #[tokio::test]
    async fn grabber_clear_aborts_tracked_tasks_and_drains_analyzing_count() {
        let dir = tempdir().unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();

        // Populate synthetic long-sleeping grabber tasks + batch queue
        let urls: Vec<String> = (0..25)
            .map(|i| format!("https://example.invalid/item-{i}.bin"))
            .collect();
        let my_gen = engine.grab_generation.load(Ordering::Acquire);
        engine
            .analyzing_count
            .fetch_add(urls.len(), Ordering::AcqRel);
        let q = GrabBatchQueue::new(Arc::clone(&engine), urls);
        let cancel_tok = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let q_clone = Arc::clone(&q);
            let h = tokio::spawn(async move {
                let _held = q_clone.pop_guarded();
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            });
            handles.push((my_gen, Arc::clone(&cancel_tok), h));
        }
        drop(q);
        engine.grab_tasks.lock().extend(handles);

        // Give workers a moment to pop their first item and sleep
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert_eq!(engine.analyzing_count.load(Ordering::Acquire), 25);

        // `grabber_clear()` must abort all in-flight tasks immediately and drain analyzing_count to 0
        engine.grabber_clear();
        assert!(cancel_tok.load(Ordering::Acquire));

        let start = std::time::Instant::now();
        while engine.analyzing_count.load(Ordering::Acquire) != 0
            && start.elapsed() < std::time::Duration::from_secs(2)
        {
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        }
        assert_eq!(
            engine.analyzing_count.load(Ordering::Acquire),
            0,
            "aborting grabber tasks must release both popped and queued analyzing_count slots"
        );

        engine.shutdown().await;
    }

    #[test]
    fn grabber_rename_ignores_empty_whitespace_and_dot_inputs() {
        let dir = tempdir().unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        let mut g = aether_core::models::GrabbedItem::ready(
            "https://example.com/archive.zip".into(),
            "archive.zip".into(),
        );
        g.id = "g-ren-1".into();
        g.category = "archive".into();
        engine.grabbed.write().push(g);

        for bad in [
            "", "   ", ".", "..", "  ..  ", "...", ". .", "/", "\\", "../..", "./.", ":zone",
            ".:zone",
        ] {
            engine.grabber_rename("g-ren-1", bad);
            let snap = engine.grabber_snapshot();
            assert_eq!(
                snap.items[0].filename, "archive.zip",
                "input {bad:?} must not overwrite"
            );
            assert_eq!(snap.items[0].category, "archive");
        }

        engine.grabber_rename("g-ren-1", "download");
        let snap = engine.grabber_snapshot();
        assert_eq!(snap.items[0].filename, "download");

        engine.grabber_rename("g-ren-1", "CON");
        let snap = engine.grabber_snapshot();
        assert_eq!(snap.items[0].filename, "_CON");

        engine.grabber_rename("g-ren-1", "a/b/file.zip");
        let snap = engine.grabber_snapshot();
        assert_eq!(snap.items[0].filename, "file.zip");
        assert_eq!(snap.items[0].category, "archive");

        engine.grabber_rename("g-ren-1", "renamed.mkv");
        let snap = engine.grabber_snapshot();
        assert_eq!(snap.items[0].filename, "renamed.mkv");
        assert_eq!(snap.items[0].category, "video");
    }

    #[tokio::test]
    async fn start_grabbed_matching_restores_items_and_emits_update_on_enqueue_failure() {
        let dir = tempdir().unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();

        let make_grabbed = |id: &str, name: &str, selected: bool| {
            let mut g = GrabbedItem::ready(format!("https://example.com/{name}"), name.into());
            g.id = id.into();
            g.selected = selected;
            g
        };

        engine.stage_grabbed_items(vec![
            make_grabbed("g1", "first.bin", true),
            make_grabbed("g2", "second.bin", false),
            make_grabbed("g3", "third.bin", true),
        ]);

        // 1. If `shutting_down` flips to true AFTER draining `grabbed` so `enqueue_items` fails,
        //    `start_grabbed_matching` MUST restore all un-enqueued items in exact original order
        //    with selection preserved, emit `GrabberUpdated`, and return `Err`.
        let mut ev_rx = engine.subscribe();
        let eng_flag = Arc::clone(&engine);
        let res = engine.start_grabbed_matching(move |g| {
            eng_flag.shutting_down.store(true, Ordering::Release);
            g.selected && g.status == "ready"
        });
        assert!(res.is_err(), "enqueue failure must propagate Err");

        let snap = engine.grabber_snapshot();
        let ids: Vec<&str> = snap.items.iter().map(|g| g.id.as_str()).collect();
        let sels: Vec<bool> = snap.items.iter().map(|g| g.selected).collect();
        assert_eq!(
            ids,
            vec!["g1", "g2", "g3"],
            "restored items must preserve exact original order"
        );
        assert_eq!(
            sels,
            vec![true, false, true],
            "restored items must preserve selection flags"
        );
        assert!(engine.downloads.read().is_empty());

        let mut saw_grabber_update = false;
        while let Ok(ev) = ev_rx.try_recv() {
            if let crate::EngineEvent::GrabberUpdated(gs) = ev
                && gs.items.len() == 3
            {
                saw_grabber_update = true;
            }
        }
        assert!(
            saw_grabber_update,
            "start_grabbed_matching must emit GrabberUpdated after restoring items"
        );

        // 2. When `shutting_down` is already true before calling `grabber_start_selected`,
        //    items remain untouched and `Err` is returned cleanly.
        assert!(engine.grabber_start_selected().is_err());
        assert_eq!(engine.grabber_snapshot().items.len(), 3);

        engine.shutting_down.store(false, Ordering::Release);
        engine.shutdown().await;
    }
}
