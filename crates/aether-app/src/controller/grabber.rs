// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! LinkGrabber staging view controller, visible-scoped batch actions, Shift+Click range
//! selection, and SSRF/proxy-safe async video thumbnail fetching with 64-entry LRU cache.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aether_core::models::GrabbedItem;
use aether_core::security::is_valid_remote_http_url;
use aether_net::client::{
    get_or_build_http_client, send_with_redirects_guarded, HttpClientConfig,
};
use futures::StreamExt;
use slint::{ComponentHandle, Image, Model, ModelRc, Rgba8Pixel, SharedPixelBuffer, SharedString, VecModel};
use tracing::debug;

use super::downloads::prune_keyboard_focus;
use super::{
    compute_shift_range, new_file_dialog, sync_grabbed_rows_in_place, ConfirmKey, CtxTarget,
    UiController, GRABBER_MODEL,
};
use crate::models_bridge::{
    build_context_menu_for_grabber_item, build_context_menu_for_package, format_bytes,
    grabbed_items_to_rows,
};
use crate::AppWindow;

pub(super) const THUMB_CACHE_CAPACITY: usize = 64;
pub(super) const THUMB_MAX_CONCURRENT: usize = 6;
pub(super) const THUMB_FAILED_TTL: Duration = Duration::from_secs(60);
const THUMB_FAILED_CAP: usize = 256;
const THUMB_MAX_BYTES: usize = 512 * 1024;
const THUMB_TIMEOUT_SECS: u64 = 5;
const THUMB_MAX_DECODED_W: u32 = 176;
const THUMB_MAX_DECODED_H: u32 = 128;
const THUMB_MAX_DECODED_DIM: u32 = 4096;
const THUMB_MAX_ALLOC_BYTES: u64 = 32 * 1024 * 1024;

/// Decide whether a thumbnail URL can be scheduled for fetch right now, reserving it in
/// `inflight` if allowed. Expired failure entries are pruned so retries succeed after TTL.
pub(super) fn try_reserve_thumbnail_fetch(
    inflight: &mut HashSet<String>,
    failed: &mut HashMap<String, Instant>,
    url: &str,
    now: Instant,
) -> bool {
    if inflight.contains(url) {
        return false;
    }
    if let Some(&failed_at) = failed.get(url) {
        if now.saturating_duration_since(failed_at) < THUMB_FAILED_TTL {
            return false;
        }
        failed.remove(url);
    }
    inflight.insert(url.to_string());
    true
}

/// Complete a thumbnail fetch reservation, clearing `inflight` and either clearing any stale
/// failure record (on success) or recording a bounded TTL failure entry (on failure).
pub(super) fn complete_thumbnail_fetch(
    inflight: &mut HashSet<String>,
    failed: &mut HashMap<String, Instant>,
    url: &str,
    succeeded: bool,
    now: Instant,
) {
    inflight.remove(url);
    if succeeded {
        failed.remove(url);
        return;
    }
    failed.retain(|_, ts| now.saturating_duration_since(*ts) < THUMB_FAILED_TTL);
    if failed.len() >= THUMB_FAILED_CAP
        && let Some(oldest_key) = failed
            .iter()
            .min_by_key(|(_, ts)| *ts)
            .map(|(k, _)| k.clone())
    {
        failed.remove(&oldest_key);
    }
    failed.insert(url.to_string(), now);
}

/// Decode a remote thumbnail (PNG, JPEG, or WebP) with strict dimension and allocation limits
/// to block decompression bombs, then downscale to LinkGrabber preview dimensions.
pub(super) fn decode_thumbnail_rgba(bytes: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes))
        .with_guessed_format()
        .ok()?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(THUMB_MAX_DECODED_DIM);
    limits.max_image_height = Some(THUMB_MAX_DECODED_DIM);
    limits.max_alloc = Some(THUMB_MAX_ALLOC_BYTES);
    reader.limits(limits);
    let img = reader.decode().ok()?;
    let rgba = if img.width() > THUMB_MAX_DECODED_W || img.height() > THUMB_MAX_DECODED_H {
        img.thumbnail(THUMB_MAX_DECODED_W, THUMB_MAX_DECODED_H)
            .to_rgba8()
    } else {
        img.to_rgba8()
    };
    let (w, h) = rgba.dimensions();
    if w == 0 || h == 0 {
        return None;
    }
    Some((w, h, rgba.into_raw()))
}

/// RAII guard ensuring `thumb_inflight` is ALWAYS cleaned up on early return, panic, or task drop.
struct ThumbInflightGuard {
    ctrl: Arc<UiController>,
    url: String,
    succeeded: bool,
}

impl Drop for ThumbInflightGuard {
    fn drop(&mut self) {
        let mut st = self.ctrl.state.lock();
        let st_ref = &mut *st;
        complete_thumbnail_fetch(
            &mut st_ref.thumb_inflight,
            &mut st_ref.thumb_failed,
            &self.url,
            self.succeeded,
            Instant::now(),
        );
    }
}

/// Bounded LRU cache storing decoded thumbnail values keyed by remote image URL.
pub(super) struct LruCache<V> {
    capacity: usize,
    order: VecDeque<String>,
    entries: HashMap<String, V>,
}

impl<V: Clone> LruCache<V> {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            order: VecDeque::with_capacity(capacity.max(1)),
            entries: HashMap::with_capacity(capacity.max(1)),
        }
    }

    #[cfg(test)]
    pub(super) fn contains(&self, key: &str) -> bool {
        self.entries.contains_key(key)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn get(&mut self, key: &str) -> Option<V> {
        let val = self.entries.get(key).cloned()?;
        self.order.retain(|k| k != key);
        self.order.push_back(key.to_string());
        Some(val)
    }

    pub(super) fn insert(&mut self, key: String, val: V) {
        if self.entries.contains_key(&key) {
            self.order.retain(|k| k != &key);
        } else if self.entries.len() >= self.capacity
            && let Some(oldest) = self.order.pop_front()
        {
            self.entries.remove(&oldest);
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, val);
    }

    pub(super) fn snapshot_for_keys<'a, I>(&mut self, keys: I) -> HashMap<String, V>
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut out = HashMap::new();
        for k in keys {
            if let Some(v) = self.entries.get(k).cloned() {
                self.order.retain(|x| x != k);
                self.order.push_back(k.to_string());
                out.insert(k.to_string(), v);
            }
        }
        out
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }
}

thread_local! {
    /// UI-thread LRU cache holding up to 64 decoded `slint::Image` thumbnails for LinkGrabber.
    static THUMB_CACHE: RefCell<LruCache<Image>> = RefCell::new(LruCache::new(THUMB_CACHE_CAPACITY));
}

/// Match predicate consistent with `models_bridge::grabbed_items_to_rows`.
pub(super) fn grabber_item_matches_search(g: &GrabbedItem, query_lower: &str) -> bool {
    if query_lower.is_empty() {
        return true;
    }
    g.filename.to_ascii_lowercase().contains(query_lower)
        || g.package_name.to_ascii_lowercase().contains(query_lower)
        || g.url.to_ascii_lowercase().contains(query_lower)
        || g.uploader.to_ascii_lowercase().contains(query_lower)
        || g.engine.to_ascii_lowercase().contains(query_lower)
        || g.error.to_ascii_lowercase().contains(query_lower)
}

/// Deduplicate remote thumbnail URLs from visible/scoped LinkGrabber items (skipping
/// search-filtered items and items inside collapsed multi-item packages) and cap the result
/// to at most `max_urls` (`THUMB_CACHE_CAPACITY`) unique URLs.
/// This guarantees the active thumbnail working set never exceeds the LRU cache capacity,
/// eliminating infinite eviction-refetch thrashing loops on 65+ video playlists.
pub(super) fn select_thumbnail_urls_bounded(
    items: &[GrabbedItem],
    search_low: &str,
    collapsed_pkgs: &HashSet<String>,
    max_urls: usize,
) -> Vec<String> {
    if max_urls == 0 {
        return Vec::new();
    }
    let visible: Vec<&GrabbedItem> = items
        .iter()
        .filter(|g| grabber_item_matches_search(g, search_low))
        .collect();

    // Count items per package among visible rows so single-item packages are never treated as collapsed
    let mut pkg_counts: HashMap<&str, usize> = HashMap::new();
    for g in &visible {
        let pkg = if g.package_name.trim().is_empty() {
            "Grabbed Links"
        } else {
            g.package_name.as_str()
        };
        *pkg_counts.entry(pkg).or_insert(0) += 1;
    }

    let mut seen: HashSet<&str> = HashSet::with_capacity(max_urls.min(visible.len()));
    let mut out: Vec<String> = Vec::with_capacity(max_urls.min(visible.len()));
    for g in visible {
        let pkg = if g.package_name.trim().is_empty() {
            "Grabbed Links"
        } else {
            g.package_name.as_str()
        };
        if pkg_counts.get(pkg).copied().unwrap_or(0) >= 2 && collapsed_pkgs.contains(pkg) {
            continue;
        }
        let u = g.thumbnail.trim();
        if u.is_empty() || !seen.insert(u) {
            continue;
        }
        out.push(u.to_string());
        if out.len() >= max_urls {
            break;
        }
    }
    out
}

/// Return IDs of visible ready items (and whether all visible ready items are selected)
/// for the current search filter.
pub(super) fn visible_grabber_ready_ids(items: &[GrabbedItem], search: &str) -> (Vec<String>, bool) {
    let q = search.trim().to_ascii_lowercase();
    let visible_ready: Vec<&GrabbedItem> = items
        .iter()
        .filter(|g| g.status == "ready" && grabber_item_matches_search(g, &q))
        .collect();
    let all_selected = !visible_ready.is_empty() && visible_ready.iter().all(|g| g.selected);
    let ids = visible_ready.into_iter().map(|g| g.id.clone()).collect();
    (ids, all_selected)
}

/// Return IDs of visible ready + selected items for scoped "Start Visible".
pub(super) fn visible_grabber_selected_ready_ids(
    items: &[GrabbedItem],
    search: &str,
) -> Vec<String> {
    let q = search.trim().to_ascii_lowercase();
    items
        .iter()
        .filter(|g| g.status == "ready" && g.selected && grabber_item_matches_search(g, &q))
        .map(|g| g.id.clone())
        .collect()
}

impl UiController {
    pub(super) fn refresh_grabber_disk_warning(&self, window: &AppWindow) {
        let tr = self.translator();
        let (selected_bytes, disk_free) = {
            let st = self.state.lock();
            let q = st.grab_search.trim().to_ascii_lowercase();
            let bytes: u64 = st
                .last_grabber
                .items
                .iter()
                .filter(|g| {
                    g.status == "ready" && g.selected && grabber_item_matches_search(g, &q)
                })
                .fold(0u64, |acc, g| acc.saturating_add(g.size_bytes));
            (bytes, st.last_snapshot.disk_free_bytes)
        };
        let exceeds_disk = disk_free > 0 && selected_bytes > disk_free;
        let disk_warning = if exceeds_disk {
            tr.fmt_or(
                "grabber.disk_exceeds",
                "Exceeds {free} free",
                &[("free", &format_bytes(disk_free))],
            )
        } else {
            String::new()
        };
        window.set_grabber_exceeds_disk(exceeds_disk);
        window.set_grabber_disk_warning(SharedString::from(disk_warning));
    }

    pub(super) fn refresh_grabber_view(self: &Arc<Self>, window: &AppWindow) {
        let settings = self.engine.get_settings();
        let tr = self.translator();
        let (grab, collapsed, search, mut kb_focus_id, disk_free) = {
            let mut st = self.state.lock();
            if !st.collapsed_pkgs.is_empty() {
                let st_ref = &mut *st;
                let active_pkgs: HashSet<&str> = st_ref
                    .last_grabber
                    .items
                    .iter()
                    .map(|g| {
                        if g.package_name.trim().is_empty() {
                            "Grabbed Links"
                        } else {
                            g.package_name.as_str()
                        }
                    })
                    .collect();
                st_ref
                    .collapsed_pkgs
                    .retain(|k| active_pkgs.contains(k.as_str()));
            }
            (
                st.last_grabber.clone(),
                st.collapsed_pkgs.clone(),
                st.grab_search.clone(),
                st.grabber_kb_focus_id.clone(),
                st.last_snapshot.disk_free_bytes,
            )
        };

        let search_trimmed = search.trim();
        let search_low = search_trimmed.to_ascii_lowercase();

        // Deduplicate & cap visible thumbnail URLs to THUMB_CACHE_CAPACITY so >64 staged items
        // never thrash the 64-entry LRU cache in an infinite eviction-refetch loop.
        let needed_urls = select_thumbnail_urls_bounded(
            &grab.items,
            &search_low,
            &collapsed,
            THUMB_CACHE_CAPACITY,
        );

        let cached_thumbs = THUMB_CACHE.with(|cell| {
            let mut cache = cell.borrow_mut();
            cache.snapshot_for_keys(needed_urls.iter().map(String::as_str))
        });

        for thumb_url in &needed_urls {
            if !cached_thumbs.contains_key(thumb_url) {
                self.schedule_thumbnail_fetch(thumb_url.clone());
            }
        }

        let total_items = grab.items.len();

        // Scope ready/error/selected counts & size summary to visible items when search filter is active
        let scoped_items: Vec<&GrabbedItem> = grab
            .items
            .iter()
            .filter(|g| grabber_item_matches_search(g, &search_low))
            .collect();
        let ready_count = scoped_items.iter().filter(|g| g.status == "ready").count();
        let error_count = scoped_items.iter().filter(|g| g.status == "error").count();
        let selected_items: Vec<&GrabbedItem> = scoped_items
            .iter()
            .copied()
            .filter(|g| g.status == "ready" && g.selected)
            .collect();
        let selected_count = selected_items.len();
        let selected_bytes: u64 = selected_items
            .iter()
            .fold(0u64, |acc, g| acc.saturating_add(g.size_bytes));
        let all_selected = ready_count > 0 && selected_count == ready_count;

        let exceeds_disk = disk_free > 0 && selected_bytes > disk_free;
        let disk_warning = if exceeds_disk {
            tr.fmt_or(
                "grabber.disk_exceeds",
                "Exceeds {free} free",
                &[("free", &format_bytes(disk_free))],
            )
        } else {
            String::new()
        };

        let rows = grabbed_items_to_rows(
            &grab.items,
            &collapsed,
            &search,
            &settings.download_dir,
            &cached_thumbs,
            kb_focus_id.as_deref(),
            tr,
        );
        if kb_focus_id.is_some() {
            let visible_grabber_ids: HashSet<&str> = rows
                .iter()
                .filter(|r| !r.is_pkg_header)
                .map(|r| r.id.as_str())
                .collect();
            if prune_keyboard_focus(&mut kb_focus_id, &visible_grabber_ids) {
                let mut st = self.state.lock();
                prune_keyboard_focus(&mut st.grabber_kb_focus_id, &visible_grabber_ids);
            }
        }

        let selected_size_str = if selected_bytes > 0 {
            format_bytes(selected_bytes)
        } else {
            String::new()
        };
        let batch_summary = {
            let base = tr.fmt_or(
                "grabber.batch_summary",
                "{sel} of {total} ready selected",
                &[
                    ("sel", &selected_count.to_string()),
                    ("total", &ready_count.to_string()),
                ],
            );
            if selected_size_str.is_empty() {
                base
            } else {
                format!("{base} • {selected_size_str}")
            }
        };
        let grab_analyzing_chip = if grab.analyzing_count > 0 {
            tr.fmt_or(
                "grabber.analyzing_count",
                "Analyzing {count} link(s)…",
                &[("count", &grab.analyzing_count.to_string())],
            )
        } else {
            String::new()
        };
        let grab_analyzing_title = if grab.analyzing_count > 0 {
            tr.fmt_or(
                "grabber.analyzing_empty_title",
                "Analyzing {count} Link(s)…",
                &[("count", &grab.analyzing_count.to_string())],
            )
        } else {
            String::new()
        };
        let no_match_desc = if !search_trimmed.is_empty() && rows.is_empty() && total_items > 0 {
            tr.fmt_or(
                "grabber.no_match_desc",
                "No staged links match {query}.",
                &[("query", search_trimmed)],
            )
        } else {
            String::new()
        };

        let f_gid = window.get_focused_grabber_item_id();
        let still_present = !f_gid.is_empty()
            && rows
                .iter()
                .any(|r| !r.is_pkg_header && r.id.as_str() == f_gid.as_str());
        let mut moved_by_reorder = false;
        let grabber_model = GRABBER_MODEL.with(|cell| cell.borrow().clone());
        if let Some(model) = grabber_model {
            let old_idx = if !f_gid.is_empty() {
                (0..model.row_count()).find(|&i| {
                    model
                        .row_data(i)
                        .is_some_and(|r| !r.is_pkg_header && r.id.as_str() == f_gid.as_str())
                })
            } else {
                None
            };
            let slot_changed = old_idx.is_some_and(|i| {
                rows.get(i)
                    .map(|r| !r.is_pkg_header && r.id.as_str() == f_gid.as_str())
                    != Some(true)
            });
            let reordered = sync_grabbed_rows_in_place(&model, rows);
            moved_by_reorder = reordered && slot_changed;
        } else {
            let model = Rc::new(VecModel::from(rows));
            window.set_grabbed_items(ModelRc::from(model.clone()));
            GRABBER_MODEL.with(|cell| {
                *cell.borrow_mut() = Some(model);
            });
        }
        if !f_gid.is_empty() && (!still_present || moved_by_reorder) {
            window.set_focused_grabber_item_id(SharedString::from(""));
            window.invoke_restore_key_focus_from_grabber_item();
        }
        window.set_grabber_count(total_items as i32);
        window.set_grabber_total_count(total_items as i32);
        window.set_grabber_ready_count(ready_count as i32);
        window.set_grabber_selected_count(selected_count as i32);
        window.set_grabber_error_count(error_count as i32);
        window.set_grabber_all_selected(all_selected);
        window.set_grabber_filter_active(!search_trimmed.is_empty());
        window.set_grabber_selected_size_text(SharedString::from(selected_size_str));
        window.set_grabber_summary_text(SharedString::from(batch_summary));
        window.set_grabber_analyzing_chip(SharedString::from(grab_analyzing_chip));
        window.set_grabber_analyzing_title(SharedString::from(grab_analyzing_title));
        window.set_grabber_no_match_desc(SharedString::from(no_match_desc));
        window.set_grabber_exceeds_disk(exceeds_disk);
        window.set_grabber_disk_warning(SharedString::from(disk_warning));

        window.set_analyzing_count(grab.analyzing_count as i32);
        let analyzing_text = if grab.analyzing_count > 0 {
            tr.fmt_or(
                "omnibar.probing_count",
                "Probing {count}…",
                &[("count", &grab.analyzing_count.to_string())],
            )
        } else {
            String::new()
        };
        window.set_analyzing_text(SharedString::from(analyzing_text));
    }

    /// Asynchronously fetch & decode a remote thumbnail image off the UI thread:
    /// - Strictly SSRF-guarded (`is_valid_remote_http_url` + `send_with_redirects_guarded`)
    /// - Strictly proxy-aware (`pick_route` fails closed under `always_proxy` if no healthy proxy)
    /// - Bounded concurrency via 6-permit semaphore, bounded body `<= 512 KiB`, 5s timeout
    /// - Decoded (PNG/JPEG/WebP) with explicit `image::Limits` in `spawn_blocking`, stored in the
    ///   64-entry UI-thread LRU cache, and cleaned up via RAII `Drop` guard so evicted cached
    ///   thumbnails can always be re-fetched cleanly.
    fn schedule_thumbnail_fetch(self: &Arc<Self>, url: String) {
        if !is_valid_remote_http_url(&url) {
            return;
        }
        {
            let mut st = self.state.lock();
            let st_ref = &mut *st;
            if !try_reserve_thumbnail_fetch(
                &mut st_ref.thumb_inflight,
                &mut st_ref.thumb_failed,
                &url,
                Instant::now(),
            ) {
                return;
            }
        }

        let ctrl = Arc::clone(self);
        self.rt.spawn(async move {
            let mut guard = ThumbInflightGuard {
                ctrl: Arc::clone(&ctrl),
                url: url.clone(),
                succeeded: false,
            };

            let Ok(_permit) = Arc::clone(&ctrl.thumb_sem).acquire_owned().await else {
                return;
            };

            let settings = ctrl.engine.get_settings();
            let route = match ctrl.engine.proxies.pick_route(
                &settings,
                &ctrl.engine.quotas,
                &url,
                "",
                "",
                &HashSet::new(),
                None,
            ) {
                Ok(r) => r,
                Err(e) => {
                    debug!("Skipping thumbnail fetch for {url} (route policy): {e}");
                    return;
                }
            };

            let mut cfg = HttpClientConfig::for_target(
                &url,
                route.proxy_url.as_deref(),
                route.local_address.as_deref(),
            );
            cfg.connect_timeout = Duration::from_secs(THUMB_TIMEOUT_SECS);
            cfg.read_timeout = Some(Duration::from_secs(THUMB_TIMEOUT_SECS));
            cfg.timeout = Some(Duration::from_secs(THUMB_TIMEOUT_SECS));
            cfg.identity_encoding = false;
            cfg.trust_env_proxy = false;

            let Ok(client) = get_or_build_http_client(&cfg) else {
                return;
            };

            let mut headers = HashMap::new();
            headers.insert(
                "Accept".to_string(),
                "image/webp,image/jpeg,image/png,image/*;q=0.8".to_string(),
            );

            let Ok(rr) = send_with_redirects_guarded(
                &client,
                http::Method::GET,
                &url,
                &headers,
                true,
                route.proxy_url.as_deref(),
                None,
                None,
            )
            .await
            else {
                return;
            };

            if !rr.response.status().is_success() {
                return;
            }
            if rr
                .response
                .content_length()
                .is_some_and(|len| len > THUMB_MAX_BYTES as u64)
            {
                return;
            }

            let mut bytes = Vec::with_capacity(32 * 1024);
            let mut stream = rr.response.bytes_stream();
            while let Some(chunk_res) = stream.next().await {
                let Ok(chunk) = chunk_res else {
                    return;
                };
                if bytes.len().saturating_add(chunk.len()) > THUMB_MAX_BYTES {
                    return;
                }
                bytes.extend_from_slice(&chunk);
            }
            if bytes.is_empty() {
                return;
            }

            let decoded = tokio::task::spawn_blocking(move || decode_thumbnail_rgba(&bytes))
                .await
                .ok()
                .flatten();

            let Some((w, h, raw_rgba)) = decoded else {
                return;
            };

            let c2 = Arc::clone(&ctrl);
            let url_key = url.clone();
            let _ = slint::invoke_from_event_loop(move || {
                let buf = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(&raw_rgba, w, h);
                let slint_img = Image::from_rgba8(buf);
                THUMB_CACHE.with(|cell| {
                    cell.borrow_mut().insert(url_key, slint_img);
                });
                guard.succeeded = true;
                drop(guard);
                if c2.window_visible.load(Ordering::Acquire)
                    && let Some(win) = c2.window_weak.upgrade()
                {
                    c2.refresh_grabber_view(&win);
                }
            });
        });
    }

    pub(super) fn wire_grabber(self: &Arc<Self>, window: &AppWindow) {
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_search_changed(move |q| {
            ctrl.state.lock().grab_search = q.to_string();
            if let Some(w) = weak.upgrade() {
                ctrl.refresh_grabber_view(&w);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_apply_batch_quality(move |q| {
            let mapped = match q.as_str() {
                "mp3" => "audio_mp3",
                "flac" => "audio_flac",
                other => other,
            };
            ctrl.engine.grabber_batch_format(mapped);
            if let Some(w) = weak.upgrade() {
                w.set_grabber_batch_quality(q);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_sort_fastest_first(move || {
            ctrl.engine.grabber_sort_fastest();
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_set_folder_for_all(move || {
            let tr = ctrl.translator();
            let title = tr.t_or(
                "dialog.select_all_staged_dir",
                "Select Download Folder for All Staged Links",
            );
            let win_opt = weak.upgrade();
            let dlg = new_file_dialog(win_opt.as_ref(), title);
            let c = Arc::clone(&ctrl);
            ctrl.rt.spawn(async move {
                if let Some(dir) = dlg.pick_folder().await {
                    let p = dir.path().to_string_lossy().into_owned();
                    c.engine.grabber_set_all_dir(&p);
                }
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_retry_failed(move || {
            ctrl.engine.grabber_retry_failed();
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_clear_errors(move || {
            ctrl.engine.grabber_clear_errors();
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        // Scope Select All / Deselect All to visible filtered items when a search query is active
        let ctrl = Arc::clone(self);
        window.on_grabber_toggle_select_all(move || {
            let (search, visible_ids, all_sel) = {
                let st = ctrl.state.lock();
                let (ids, all_vis_sel) =
                    visible_grabber_ready_ids(&st.last_grabber.items, &st.grab_search);
                (st.grab_search.trim().to_string(), ids, all_vis_sel)
            };
            if search.is_empty() {
                ctrl.engine.grabber_toggle_all(!all_sel);
            } else {
                let target_val = !all_sel;
                for id in visible_ids {
                    ctrl.engine.grabber_toggle_select(&id, target_val);
                }
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_clear_all(move || {
            let total = ctrl.state.lock().last_grabber.items.len();
            if total > 1 && !ctrl.state.lock().is_armed(ConfirmKey::ClearGrabber, None) {
                ctrl.arm_confirmation(ConfirmKey::ClearGrabber, None);
                if let Some(w) = weak.upgrade() {
                    ctrl.sync_armed_flags(&w);
                }
            } else {
                {
                    let mut st = ctrl.state.lock();
                    st.disarm(ConfirmKey::ClearGrabber);
                    st.collapsed_pkgs.clear();
                    st.grabber_anchor_id = None;
                    st.grabber_kb_focus_id = None;
                    st.thumb_failed.clear();
                }
                ctrl.engine.grabber_clear();
                if let Some(w) = weak.upgrade() {
                    ctrl.sync_armed_flags(&w);
                    w.invoke_restore_key_focus();
                }
            }
        });

        // Scope Start Selected to visible filtered items when a search query is active
        // Runs off the Slint UI thread via FIFO DB worker so SQLite/.torrent commits never stutter UI.
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_start_selected(move || {
            let (search, visible_sel_ids) = {
                let st = ctrl.state.lock();
                let ids =
                    visible_grabber_selected_ready_ids(&st.last_grabber.items, &st.grab_search);
                (st.grab_search.trim().to_string(), ids)
            };
            let c = Arc::clone(&ctrl);
            let w_weak = weak.clone();
            ctrl.run_bg_db(move |eng| {
                let result = if search.is_empty() {
                    eng.grabber_start_selected()
                } else {
                    let mut total_started = 0usize;
                    let mut first_err = None;
                    for id in visible_sel_ids {
                        match eng.grabber_start_item(&id) {
                            Ok(n) => total_started += n,
                            Err(e) => {
                                first_err = Some(e);
                                break;
                            }
                        }
                    }
                    if let Some(e) = first_err {
                        if total_started > 0 {
                            Ok(total_started)
                        } else {
                            Err(e)
                        }
                    } else {
                        Ok(total_started)
                    }
                };

                match result {
                    Ok(started) => {
                        let c2 = Arc::clone(&c);
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(w) = w_weak.upgrade() {
                                if started > 0 {
                                    c2.switch_view(&w, "downloads");
                                } else {
                                    w.invoke_restore_key_focus();
                                }
                            }
                        });
                    }
                    Err(e) => {
                        let tr = c.translator();
                        c.push_toast(
                            "error",
                            tr.t_or("toast.start_downloads_failed", "Failed to Start Downloads"),
                            e.to_string(),
                            false,
                            "",
                            "",
                        );
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(w) = w_weak.upgrade() {
                                w.invoke_restore_key_focus();
                            }
                        });
                    }
                }
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_toggle_package_collapse(move |pkg| {
            {
                let mut st = ctrl.state.lock();
                let p = pkg.to_string();
                if !st.collapsed_pkgs.remove(&p) {
                    st.collapsed_pkgs.insert(p);
                }
            }
            if let Some(w) = weak.upgrade() {
                ctrl.refresh_grabber_view(&w);
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        window.on_grabber_toggle_package_select(move |pkg, val| {
            ctrl.engine.grabber_toggle_package_select(pkg.as_str(), val);
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_start_package(move |pkg| {
            let pkg_str = pkg.to_string();
            let c = Arc::clone(&ctrl);
            let w_weak = weak.clone();
            ctrl.run_bg_db(move |eng| match eng.grabber_start_package(&pkg_str) {
                Ok(started) => {
                    let c2 = Arc::clone(&c);
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(w) = w_weak.upgrade() {
                            if started > 0 {
                                c2.switch_view(&w, "downloads");
                            } else {
                                w.invoke_restore_key_focus();
                            }
                        }
                    });
                }
                Err(e) => {
                    let tr = c.translator();
                    c.push_toast(
                        "error",
                        tr.t_or("toast.start_downloads_failed", "Failed to Start Downloads"),
                        e.to_string(),
                        false,
                        "",
                        "",
                    );
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(w) = w_weak.upgrade() {
                            w.invoke_restore_key_focus();
                        }
                    });
                }
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_set_package_folder(move |pkg| {
            let pkg_str = pkg.to_string();
            let tr = ctrl.translator();
            let title = tr.fmt_or(
                "dialog.select_package_dir",
                "Select Folder for Package: {name}",
                &[("name", &pkg_str)],
            );
            let win_opt = weak.upgrade();
            let dlg = new_file_dialog(win_opt.as_ref(), title);
            let c = Arc::clone(&ctrl);
            ctrl.rt.spawn(async move {
                if let Some(dir) = dlg.pick_folder().await {
                    let p = dir.path().to_string_lossy().into_owned();
                    c.engine.grabber_set_package_dir(&pkg_str, &p);
                }
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_remove_package(move |pkg| {
            ctrl.engine.grabber_remove_package(pkg.as_str());
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_package_context_menu(move |pkg, x, y| {
            if let Some(w) = weak.upgrade() {
                let items = ctrl.state.lock().last_grabber.items.clone();
                let tr = ctrl.translator();
                let menu = build_context_menu_for_package(pkg.as_str(), &items, tr);
                ctrl.state.lock().ctx_target = Some(CtxTarget::GrabberPackage(pkg.to_string()));
                w.invoke_close_titlebar_menus();
                w.set_telemetry_popover(SharedString::from("none"));
                w.set_context_menu_items(ModelRc::new(VecModel::from(menu)));
                w.set_context_menu_x(x);
                w.set_context_menu_y(y);
                w.set_context_menu_open(true);
                w.invoke_restore_key_focus();
            }
        });

        // Support Shift+Click contiguous range checkbox toggling
        let ctrl = Arc::clone(self);
        window.on_grabber_toggle_item_select(move |id, val, shift| {
            let id_str = id.to_string();
            if shift {
                let ordered = Self::visible_grabber_item_ids_from_model();
                let anchor = {
                    let mut st = ctrl.state.lock();
                    st.grabber_kb_focus_id = Some(id_str.clone());
                    let a = st.grabber_anchor_id.clone();
                    if a.is_none() {
                        st.grabber_anchor_id = Some(id_str.clone());
                    }
                    a
                };
                let range = compute_shift_range(&ordered, anchor.as_deref(), &id_str);
                if range.is_empty() {
                    ctrl.engine.grabber_toggle_select(&id_str, val);
                } else {
                    for item_id in range {
                        ctrl.engine.grabber_toggle_select(&item_id, val);
                    }
                }
            } else {
                {
                    let mut st = ctrl.state.lock();
                    st.grabber_anchor_id = Some(id_str.clone());
                    st.grabber_kb_focus_id = Some(id_str.clone());
                }
                ctrl.engine.grabber_toggle_select(&id_str, val);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_rename_item(move |id, name| {
            ctrl.engine.grabber_rename(id.as_str(), name.as_str());
            let snap = ctrl.engine.grabber_snapshot();
            ctrl.state.lock().last_grabber = snap;
            if let Some(w) = weak.upgrade() {
                ctrl.refresh_grabber_view(&w);
            }
        });

        let ctrl = Arc::clone(self);
        window.on_grabber_select_format(move |id, fmt| {
            ctrl.engine.grabber_set_format(id.as_str(), fmt.as_str());
        });

        let ctrl = Arc::clone(self);
        window.on_grabber_select_container(move |id, cont| {
            ctrl.engine.grabber_set_container(id.as_str(), cont.as_str());
        });

        let ctrl = Arc::clone(self);
        window.on_grabber_select_codec(move |id, codec| {
            ctrl.engine.grabber_set_codec(id.as_str(), codec.as_str());
        });

        let ctrl = Arc::clone(self);
        window.on_grabber_toggle_live_from_start(move |id, val| {
            ctrl.engine.grabber_toggle_live_from_start(id.as_str(), val);
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_start_item(move |id| {
            let id_str = id.to_string();
            let c = Arc::clone(&ctrl);
            let w_weak = weak.clone();
            ctrl.run_bg_db(move |eng| match eng.grabber_start_item(&id_str) {
                Ok(started) => {
                    let c2 = Arc::clone(&c);
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(w) = w_weak.upgrade() {
                            if started > 0 {
                                c2.switch_view(&w, "downloads");
                            } else {
                                w.invoke_restore_key_focus();
                            }
                        }
                    });
                }
                Err(e) => {
                    let tr = c.translator();
                    c.push_toast(
                        "error",
                        tr.t_or("toast.start_downloads_failed", "Failed to Start Downloads"),
                        e.to_string(),
                        false,
                        "",
                        "",
                    );
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(w) = w_weak.upgrade() {
                            w.invoke_restore_key_focus();
                        }
                    });
                }
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_set_item_folder(move |id| {
            let id_str = id.to_string();
            let tr = ctrl.translator();
            let title = tr.t_or("dialog.select_item_dir", "Select Download Folder");
            let win_opt = weak.upgrade();
            let dlg = new_file_dialog(win_opt.as_ref(), title);
            let c = Arc::clone(&ctrl);
            ctrl.rt.spawn(async move {
                if let Some(dir) = dlg.pick_folder().await {
                    let p = dir.path().to_string_lossy().into_owned();
                    c.engine.grabber_set_item_dir(&id_str, &p);
                }
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_remove_item(move |id| {
            ctrl.engine.grabber_remove_item(id.as_str());
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_retry_item(move |id| {
            ctrl.engine.grabber_retry_item(id.as_str());
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_verify_in_app(move |id| {
            let id_str = id.to_string();
            let url_opt = ctrl
                .state
                .lock()
                .last_grabber
                .items
                .iter()
                .find(|g| g.id == id_str)
                .map(|g| g.url.clone());
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
            if let Some(url) = url_opt {
                let eng = Arc::clone(&ctrl.engine);
                ctrl.rt.spawn(async move {
                    let _ = eng.open_capture_for_url(&url, None, Some(&id_str)).await;
                });
            }
        });

        let ctrl = Arc::clone(self);
        window.on_grabber_open_in_browser(move |id| {
            let url_opt = ctrl
                .state
                .lock()
                .last_grabber
                .items
                .iter()
                .find(|g| g.id == id.as_str())
                .map(|g| g.url.clone());
            if let Some(url) = url_opt {
                ctrl.open_external_url_async(url);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_item_context_menu(move |id, x, y| {
            let item_opt = ctrl
                .state
                .lock()
                .last_grabber
                .items
                .iter()
                .find(|g| g.id == id.as_str())
                .cloned();
            if let (Some(item), Some(w)) = (item_opt, weak.upgrade()) {
                let tr = ctrl.translator();
                let menu = build_context_menu_for_grabber_item(&item, tr);
                ctrl.state.lock().ctx_target = Some(CtxTarget::GrabberItem(item.id));
                w.invoke_close_titlebar_menus();
                w.set_telemetry_popover(SharedString::from("none"));
                w.set_context_menu_items(ModelRc::new(VecModel::from(menu)));
                w.set_context_menu_x(x);
                w.set_context_menu_y(y);
                w.set_context_menu_open(true);
                w.invoke_restore_key_focus();
            }
        });
    }
}
