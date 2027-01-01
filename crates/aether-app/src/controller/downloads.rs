// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Downloads Queue, Completed History, Transfer Inspector, Multi-Selection,
//! Queue Reordering, List Keyboard Navigation, and SHA-256 Verification callbacks.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

use aether_core::models::{DownloadItem, DownloadStatus, unix_now_f64};
use aether_core::platform::{open_path, reveal_in_file_manager};
use aether_core::security::sanitize_filename;
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};

use super::{
    ConfirmKey, CtxTarget, DOWNLOADS_MODEL, FOCUS_DOWNLOADS_MODEL, GRABBER_MODEL, HISTORY_MODEL,
    Sha256JobSnapshot, UiController, compute_sha_verify_state, compute_shift_range,
    resolve_sha256_completion_ui, sync_download_rows_in_place,
};
use crate::models_bridge::{
    build_context_menu_for_download, download_item_to_row, format_bytes, format_duration_short,
};
use crate::{AppWindow, GrabberStore, OverlayStore};

/// Pure helper computing updated multi-selection state for `Ctrl+Click` / `Shift+Click`.
pub(super) fn apply_multi_select_click(
    selected: &mut HashSet<String>,
    ordered_ids: &[String],
    anchor: &mut Option<String>,
    clicked_id: &str,
    ctrl: bool,
    shift: bool,
) {
    if shift {
        let range = compute_shift_range(ordered_ids, anchor.as_deref(), clicked_id);
        if !ctrl {
            selected.clear();
        }
        for id in range {
            selected.insert(id);
        }
        if anchor.is_none() {
            *anchor = Some(clicked_id.to_string());
        }
    } else if ctrl {
        if !selected.remove(clicked_id) {
            selected.insert(clicked_id.to_string());
        }
        *anchor = Some(clicked_id.to_string());
    } else {
        selected.clear();
        *anchor = Some(clicked_id.to_string());
    }
}

/// Pure helper computing the next keyboard-focused row ID for `Up` / `Down` navigation.
pub(super) fn step_keyboard_focus(
    ordered_ids: &[String],
    current: Option<&str>,
    direction: &str,
) -> Option<String> {
    if ordered_ids.is_empty() {
        return None;
    }
    let idx = current.and_then(|c| ordered_ids.iter().position(|id| id == c));
    let next_idx = match (idx, direction) {
        (Some(i), "up") => i.saturating_sub(1),
        (Some(i), "down") => (i + 1).min(ordered_ids.len() - 1),
        (None, "up") => ordered_ids.len() - 1,
        (None, _) => 0,
        (Some(i), _) => i,
    };
    ordered_ids.get(next_idx).cloned()
}

/// Pure helper advancing LinkGrabber keyboard focus and maintaining `grabber_anchor_id`:
/// - Plain `Up`/`Down` updates both focus and anchor to the new row.
/// - `Shift+Up`/`Shift+Down` seeds `anchor` from previous focus when unset, then moves focus.
pub(super) fn step_grabber_keyboard_nav(
    ordered: &[String],
    kb_focus: &mut Option<String>,
    anchor: &mut Option<String>,
    direction: &str,
    shift: bool,
) -> Option<String> {
    let prev = kb_focus.clone();
    let next = step_keyboard_focus(ordered, prev.as_deref(), direction);
    if let Some(ref next_id) = next {
        if shift {
            if anchor.is_none() {
                *anchor = prev.or_else(|| Some(next_id.clone()));
            }
        } else {
            *anchor = Some(next_id.clone());
        }
        *kb_focus = Some(next_id.clone());
    }
    next
}

/// Prune multi-selection IDs against the active view's currently visible filtered IDs so hidden
/// or filtered-out items can never be silently paused, resumed, or deleted.
pub(super) fn prune_multi_selection(
    selected: &mut HashSet<String>,
    visible_ids: &HashSet<&str>,
) -> bool {
    let before = selected.len();
    selected.retain(|id| visible_ids.contains(id.as_str()));
    selected.len() != before
}

/// Prune keyboard focus ID to `None` whenever it is no longer present in the visible list.
/// Returns `true` if stale focus was cleared.
pub(super) fn prune_keyboard_focus(
    kb_focus: &mut Option<String>,
    visible_ids: &HashSet<&str>,
) -> bool {
    if kb_focus
        .as_deref()
        .is_some_and(|id| !visible_ids.contains(id))
    {
        *kb_focus = None;
        true
    } else {
        false
    }
}

/// Return the keyboard-focused ID only when it is still present in the visible `ordered` list.
pub(super) fn visible_keyboard_focus_id(
    kb_focus: Option<String>,
    ordered: &[String],
) -> Option<String> {
    kb_focus.filter(|id| ordered.iter().any(|x| x == id))
}

/// Sort filtered download rows cleanly.
/// - `"active"` groups by status rank (`Downloading`..`Completed`), sorting `Queued` items by
///   `(priority DESC, created_at ASC, id ASC)` to match `queue_ranks` and the scheduler.
/// - Default `"queue"` preserves `priority DESC` first (matching `move_download_up`/`down`/`top`),
///   and orders `Queued` rows by `(priority DESC, created_at ASC, id ASC)` via a strictly
///   transitive total order so `Queued #1, #2, #3` always render in true queue order.
pub(super) fn sort_downloads_filtered(items: &mut [&DownloadItem], dl_sort: &str) {
    match dl_sort {
        "active" => {
            let rank_of = |s: DownloadStatus| match s {
                DownloadStatus::Downloading => 0u8,
                DownloadStatus::Extracting => 1,
                DownloadStatus::Seeding => 2,
                DownloadStatus::Queued => 3,
                DownloadStatus::Paused => 4,
                DownloadStatus::Failed => 5,
                DownloadStatus::Completed => 6,
            };
            items.sort_by(|a, b| {
                rank_of(a.status)
                    .cmp(&rank_of(b.status))
                    .then_with(|| b.priority.cmp(&a.priority))
                    .then_with(|| {
                        if a.status == DownloadStatus::Queued {
                            a.created_at.total_cmp(&b.created_at)
                        } else {
                            b.created_at.total_cmp(&a.created_at)
                        }
                    })
                    .then_with(|| a.id.cmp(&b.id))
            });
        }
        "newest" => {
            items.sort_by(|a, b| {
                b.created_at
                    .total_cmp(&a.created_at)
                    .then_with(|| a.id.cmp(&b.id))
            });
        }
        "name" => {
            items.sort_by(|a, b| {
                a.filename
                    .to_ascii_lowercase()
                    .cmp(&b.filename.to_ascii_lowercase())
                    .then_with(|| a.id.cmp(&b.id))
            });
        }
        "size" => {
            items.sort_by(|a, b| {
                b.total_bytes
                    .cmp(&a.total_bytes)
                    .then_with(|| a.id.cmp(&b.id))
            });
        }
        _ => {
            let queue_bucket = |s: DownloadStatus| match s {
                DownloadStatus::Downloading
                | DownloadStatus::Extracting
                | DownloadStatus::Seeding => 0u8,
                DownloadStatus::Queued => 1,
                DownloadStatus::Paused | DownloadStatus::Failed | DownloadStatus::Completed => 2,
            };
            items.sort_by(|a, b| {
                b.priority
                    .cmp(&a.priority)
                    .then_with(|| queue_bucket(a.status).cmp(&queue_bucket(b.status)))
                    .then_with(|| {
                        if a.status == DownloadStatus::Queued {
                            a.created_at.total_cmp(&b.created_at)
                        } else {
                            b.created_at.total_cmp(&a.created_at)
                        }
                    })
                    .then_with(|| a.id.cmp(&b.id))
            });
        }
    }
}

impl UiController {
    pub(super) fn visible_download_ids_for_view(view: &str) -> Vec<String> {
        let cell = if view == "history" {
            &HISTORY_MODEL
        } else {
            &DOWNLOADS_MODEL
        };
        cell.with(|c| {
            let Some(ref model) = *c.borrow() else {
                return Vec::new();
            };
            (0..model.row_count())
                .filter_map(|i| model.row_data(i).map(|r| r.id.to_string()))
                .collect()
        })
    }

    pub(super) fn visible_grabber_item_ids_from_model() -> Vec<String> {
        GRABBER_MODEL.with(|c| {
            let Some(ref model) = *c.borrow() else {
                return Vec::new();
            };
            (0..model.row_count())
                .filter_map(|i| {
                    model
                        .row_data(i)
                        .filter(|r| !r.is_pkg_header)
                        .map(|r| r.id.to_string())
                })
                .collect()
        })
    }

    pub(super) fn refresh_downloads_and_history(&self, window: &AppWindow) {
        let tr = self.translator();
        let now = unix_now_f64();

        let (
            downloads_all,
            total_speed,
            active_view,
            active_cat,
            dl_filter,
            dl_search,
            dl_sort,
            hist_search,
            hist_sort,
            inspected_id,
            mut multi_selected,
            mut kb_focus_id,
            confirm_cancel_id,
            expected_sha,
            inspected_sha_computing,
            last_hist_comp_cnt,
        ) = {
            let mut st = self.state.lock();
            // Prune deleted IDs from multi_selected_dl_ids
            if !st.multi_selected_dl_ids.is_empty() {
                let valid_ids: HashSet<String> = st
                    .last_snapshot
                    .downloads
                    .iter()
                    .map(|d| d.id.clone())
                    .collect();
                st.multi_selected_dl_ids.retain(|id| valid_ids.contains(id));
            }
            (
                st.last_snapshot.downloads.clone(),
                st.last_snapshot.total_speed_bps,
                st.active_view.clone(),
                st.active_category.clone(),
                st.dl_status_filter.clone(),
                st.dl_search.clone(),
                st.dl_sort.clone(),
                st.hist_search.clone(),
                st.hist_sort.clone(),
                st.inspected_id.clone(),
                st.multi_selected_dl_ids.clone(),
                st.dl_kb_focus_id.clone(),
                st.armed_target(ConfirmKey::ActiveCancel),
                st.expected_sha256.clone(),
                st.is_inspected_sha_computing(),
                st.last_history_completed_count,
            )
        };

        // Category label for active chip
        let cat_label = match active_cat.as_str() {
            "video" => tr.t_or("cat.video", "Video"),
            "audio" => tr.t_or("cat.audio", "Audio"),
            "archive" => tr.t_or("cat.archive", "Archives"),
            "software" => tr.t_or("cat.software", "Software"),
            "document" => tr.t_or("cat.document", "Docs"),
            "image" => tr.t_or("cat.image", "Images"),
            "other" => tr.t_or("cat.other", "Other"),
            _ => String::new(),
        };
        window.set_active_category_label(SharedString::from(cat_label));

        // Sidebar category counts (reflects History when viewing Completed, else full queue)
        let cat_source: Vec<&DownloadItem> = if active_view == "history" {
            downloads_all
                .iter()
                .filter(|d| d.status == DownloadStatus::Completed)
                .collect()
        } else {
            downloads_all.iter().collect()
        };
        let mut c_video = 0i32;
        let mut c_audio = 0i32;
        let mut c_archive = 0i32;
        let mut c_software = 0i32;
        let mut c_document = 0i32;
        let mut c_image = 0i32;
        let mut c_other = 0i32;
        for d in &cat_source {
            match d.category.as_str() {
                "video" => c_video += 1,
                "audio" => c_audio += 1,
                "archive" => c_archive += 1,
                "software" => c_software += 1,
                "document" => c_document += 1,
                "image" => c_image += 1,
                _ => c_other += 1,
            }
        }
        window.set_cat_all_count(cat_source.len() as i32);
        window.set_cat_video_count(c_video);
        window.set_cat_audio_count(c_audio);
        window.set_cat_archive_count(c_archive);
        window.set_cat_software_count(c_software);
        window.set_cat_document_count(c_document);
        window.set_cat_image_count(c_image);
        window.set_cat_other_count(c_other);

        // Compute queue ranks for Queued items (priority DESC, created_at ASC, id ASC)
        let mut queued_order: Vec<(&str, i32, f64)> = downloads_all
            .iter()
            .filter(|d| d.status == DownloadStatus::Queued)
            .map(|d| (d.id.as_str(), d.priority, d.created_at))
            .collect();
        queued_order.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| a.2.total_cmp(&b.2))
                .then_with(|| a.0.cmp(b.0))
        });
        let queue_ranks: HashMap<&str, usize> = queued_order
            .into_iter()
            .enumerate()
            .map(|(idx, (id, _, _))| (id, idx + 1))
            .collect();

        // Status counts across downloads
        let mut active_cnt = 0i32;
        let mut queued_cnt = 0i32;
        let mut paused_cnt = 0i32;
        let mut completed_cnt = 0i32;
        let mut failed_cnt = 0i32;
        let mut remaining_bytes: u64 = 0;

        for d in &downloads_all {
            match d.status {
                DownloadStatus::Downloading
                | DownloadStatus::Extracting
                | DownloadStatus::Seeding => {
                    active_cnt += 1;
                    if d.status == DownloadStatus::Downloading && d.total_bytes > d.downloaded_bytes
                    {
                        remaining_bytes =
                            remaining_bytes.saturating_add(d.total_bytes - d.downloaded_bytes);
                    }
                }
                DownloadStatus::Queued => {
                    queued_cnt += 1;
                    if d.total_bytes > d.downloaded_bytes {
                        remaining_bytes =
                            remaining_bytes.saturating_add(d.total_bytes - d.downloaded_bytes);
                    }
                }
                DownloadStatus::Paused => paused_cnt += 1,
                DownloadStatus::Completed => completed_cnt += 1,
                DownloadStatus::Failed => failed_cnt += 1,
            }
        }

        window.set_downloads_count(downloads_all.len() as i32);
        window.set_total_downloads_count(downloads_all.len() as i32);
        window.set_total_history_count(completed_cnt);
        window.set_active_count(active_cnt);
        window.set_queued_count(queued_cnt);
        window.set_paused_count(paused_cnt);
        window.set_completed_count(completed_cnt);
        window.set_failed_count(failed_cnt);

        let queue_summary = if remaining_bytes > 0 {
            let sz = format_bytes(remaining_bytes);
            if total_speed > 10.0 {
                let eta_s = (remaining_bytes as f64 / total_speed).ceil() as u64;
                tr.fmt_or(
                    "dl.queue_summary",
                    "Remaining: {size} • ~{eta}",
                    &[("size", &sz), ("eta", &format_duration_short(eta_s))],
                )
            } else {
                tr.fmt_or(
                    "dl.queue_summary_no_eta",
                    "Remaining: {size}",
                    &[("size", &sz)],
                )
            }
        } else {
            String::new()
        };
        window.set_queue_summary_text(SharedString::from(queue_summary));

        // Filter & sort Downloads view
        let dl_q = dl_search.trim().to_ascii_lowercase();
        let mut dl_filtered: Vec<&DownloadItem> = downloads_all
            .iter()
            .filter(|d| {
                let status_ok = match dl_filter.as_str() {
                    "active" => d.status.is_active(),
                    "queued" => d.status == DownloadStatus::Queued,
                    "paused" => d.status == DownloadStatus::Paused,
                    "completed" => d.status == DownloadStatus::Completed,
                    "failed" => d.status == DownloadStatus::Failed,
                    _ => true,
                };
                if !status_ok {
                    return false;
                }
                if active_cat != "all" && d.category != active_cat {
                    return false;
                }
                if !dl_q.is_empty() {
                    let hay_match = d.filename.to_ascii_lowercase().contains(&dl_q)
                        || d.package_name.to_ascii_lowercase().contains(&dl_q)
                        || d.url.to_ascii_lowercase().contains(&dl_q)
                        || d.engine.to_ascii_lowercase().contains(&dl_q)
                        || d.error.to_ascii_lowercase().contains(&dl_q);
                    if !hay_match {
                        return false;
                    }
                }
                true
            })
            .collect();

        sort_downloads_filtered(&mut dl_filtered, &dl_sort);

        // Lazy HISTORY_MODEL rebuild: only filter/sort when viewing History or completed count changed!
        let completed_usize = completed_cnt as usize;
        let should_sync_history =
            active_view == "history" || last_hist_comp_cnt != Some(completed_usize);

        let hist_filtered_opt: Option<Vec<&DownloadItem>> = if should_sync_history {
            let hist_q = hist_search.trim().to_ascii_lowercase();
            let mut hist_filtered: Vec<&DownloadItem> = downloads_all
                .iter()
                .filter(|d| {
                    if d.status != DownloadStatus::Completed {
                        return false;
                    }
                    if active_cat != "all" && d.category != active_cat {
                        return false;
                    }
                    if !hist_q.is_empty()
                        && !d.filename.to_ascii_lowercase().contains(&hist_q)
                        && !d.package_name.to_ascii_lowercase().contains(&hist_q)
                        && !d.url.to_ascii_lowercase().contains(&hist_q)
                    {
                        return false;
                    }
                    true
                })
                .collect();

            match hist_sort.as_str() {
                "name" => hist_filtered.sort_by(|a, b| {
                    a.filename
                        .to_ascii_lowercase()
                        .cmp(&b.filename.to_ascii_lowercase())
                        .then_with(|| a.id.cmp(&b.id))
                }),
                "size" => hist_filtered.sort_by(|a, b| {
                    b.total_bytes
                        .cmp(&a.total_bytes)
                        .then_with(|| a.id.cmp(&b.id))
                }),
                _ => hist_filtered.sort_by(|a, b| {
                    let ta = a.completed_at.unwrap_or(a.created_at);
                    let tb = b.completed_at.unwrap_or(b.created_at);
                    tb.total_cmp(&ta).then_with(|| a.id.cmp(&b.id))
                }),
            }
            Some(hist_filtered)
        } else {
            None
        };

        // Prune multi-selection and keyboard focus against the active view's visible filtered IDs
        // BEFORE computing batch bar counts/labels or rendering rows so hidden or filtered rows
        // can NEVER be acted on silently.
        if !multi_selected.is_empty() || kb_focus_id.is_some() {
            let visible_ids: HashSet<&str> = if active_view == "history" {
                hist_filtered_opt
                    .as_ref()
                    .map(|v| v.iter().map(|d| d.id.as_str()).collect())
                    .unwrap_or_default()
            } else {
                dl_filtered.iter().map(|d| d.id.as_str()).collect()
            };
            let multi_changed = !multi_selected.is_empty()
                && prune_multi_selection(&mut multi_selected, &visible_ids);
            let focus_changed = prune_keyboard_focus(&mut kb_focus_id, &visible_ids);
            if multi_changed || focus_changed {
                let mut st = self.state.lock();
                if multi_changed {
                    prune_multi_selection(&mut st.multi_selected_dl_ids, &visible_ids);
                }
                if focus_changed {
                    prune_keyboard_focus(&mut st.dl_kb_focus_id, &visible_ids);
                }
            }
        }

        // Update contextual multi-select batch bar counts & labels AFTER filtering/pruning
        let multi_cnt = multi_selected.len() as i32;
        let multi_label = if multi_cnt > 0 {
            tr.fmt_or(
                "dl.selected_count",
                "{count} selected",
                &[("count", &multi_cnt.to_string())],
            )
        } else {
            String::new()
        };
        if active_view == "history" {
            window.set_downloads_multi_selected_count(0);
            window.set_downloads_multi_selected_label(SharedString::default());
            window.set_history_multi_selected_count(multi_cnt);
            window.set_history_multi_selected_label(SharedString::from(&multi_label));
        } else {
            window.set_downloads_multi_selected_count(multi_cnt);
            window.set_downloads_multi_selected_label(SharedString::from(&multi_label));
            window.set_history_multi_selected_count(0);
            window.set_history_multi_selected_label(SharedString::default());
        }

        if window.get_focus_mode() {
            let focus_rows: Vec<_> = downloads_all
                .iter()
                .filter(|d| {
                    d.status == DownloadStatus::Downloading || d.status == DownloadStatus::Seeding
                })
                .take(4)
                .map(|d| {
                    download_item_to_row(
                        d,
                        None,
                        false,
                        false,
                        None,
                        queue_ranks.get(d.id.as_str()).copied(),
                        now,
                        tr,
                    )
                })
                .collect();
            let focus_model = FOCUS_DOWNLOADS_MODEL.with(|cell| cell.borrow().clone());
            if let Some(model) = focus_model {
                sync_download_rows_in_place(&model, focus_rows);
            } else {
                let model = Rc::new(VecModel::from(focus_rows));
                window.set_focus_active_downloads(ModelRc::from(model.clone()));
                FOCUS_DOWNLOADS_MODEL.with(|cell| {
                    *cell.borrow_mut() = Some(model);
                });
            }
        }

        if active_view == "downloads" {
            let dl_rows: Vec<_> = dl_filtered
                .iter()
                .map(|d| {
                    download_item_to_row(
                        d,
                        inspected_id.as_deref(),
                        multi_selected.contains(&d.id),
                        kb_focus_id.as_deref() == Some(d.id.as_str()),
                        confirm_cancel_id.as_deref(),
                        queue_ranks.get(d.id.as_str()).copied(),
                        now,
                        tr,
                    )
                })
                .collect();

            let f_id = window.get_focused_card_error_id();
            let mut old_idx: Option<usize> = None;
            let mut reordered = false;
            let dl_model = DOWNLOADS_MODEL.with(|cell| cell.borrow().clone());
            if let Some(model) = dl_model {
                if !f_id.is_empty() {
                    old_idx = (0..model.row_count()).find(|&i| {
                        model
                            .row_data(i)
                            .is_some_and(|r| r.id.as_str() == f_id.as_str())
                    });
                }
                reordered = sync_download_rows_in_place(&model, dl_rows);
            } else {
                let model = Rc::new(VecModel::from(dl_rows));
                window.set_downloads(ModelRc::from(model.clone()));
                DOWNLOADS_MODEL.with(|cell| {
                    *cell.borrow_mut() = Some(model);
                });
            }

            if !f_id.is_empty() {
                let error_still_visible = dl_filtered
                    .iter()
                    .any(|d| d.id == f_id.as_str() && !d.error.is_empty());
                let moved_by_reorder = reordered
                    && old_idx.is_some_and(|i| {
                        dl_filtered.get(i).map(|d| d.id.as_str()) != Some(f_id.as_str())
                    });
                if !error_still_visible || moved_by_reorder {
                    window.set_focused_card_error_id(SharedString::from(""));
                    window.invoke_restore_key_focus_from_card_error();
                }
            }
        }

        if let Some(hist_filtered) = hist_filtered_opt {
            let hist_rows: Vec<_> = hist_filtered
                .iter()
                .map(|d| {
                    download_item_to_row(
                        d,
                        inspected_id.as_deref(),
                        active_view == "history" && multi_selected.contains(&d.id),
                        active_view == "history" && kb_focus_id.as_deref() == Some(d.id.as_str()),
                        None,
                        None,
                        now,
                        tr,
                    )
                })
                .collect();
            HISTORY_MODEL.with(|cell| {
                if let Some(ref model) = *cell.borrow() {
                    sync_download_rows_in_place(model, hist_rows);
                } else {
                    let model = Rc::new(VecModel::from(hist_rows));
                    window.set_history_items(ModelRc::from(model.clone()));
                    *cell.borrow_mut() = Some(model);
                }
            });

            let mut st = self.state.lock();
            st.last_history_completed_count = Some(completed_usize);
        }

        // Sync Transfer Inspector panel if an item is selected
        if let Some(ref sel_id) = inspected_id {
            if let Some(item) = downloads_all.iter().find(|d| d.id == *sel_id) {
                let row = download_item_to_row(
                    item,
                    Some(sel_id.as_str()),
                    multi_selected.contains(&item.id),
                    kb_focus_id.as_deref() == Some(item.id.as_str()),
                    confirm_cancel_id.as_deref(),
                    queue_ranks.get(item.id.as_str()).copied(),
                    now,
                    tr,
                );
                window.set_inspected_item(row);
                let sha_state = compute_sha_verify_state(&item.sha256, &expected_sha);
                window.set_inspector_sha_verify_state(SharedString::from(sha_state));
                window.set_inspector_sha_computing(inspected_sha_computing);
            } else {
                {
                    let mut st = self.state.lock();
                    st.invalidate_sha_job(sel_id);
                    st.inspected_id = None;
                    st.expected_sha256.clear();
                    st.disarm(ConfirmKey::InspectorDelete);
                }
                window.set_inspector_open(false);
                window.set_inspector_sha_computing(false);
                window.set_inspector_expected_sha256(SharedString::default());
                window.set_inspector_sha_verify_state(SharedString::default());
                window.set_inspector_delete_armed(false);
                window.invoke_restore_key_focus_if_idle();
            }
        }
    }

    pub(super) fn wire_downloads_and_history(self: &Arc<Self>, window: &AppWindow) {
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_downloads_status_filter(move |f| {
            {
                let mut st = ctrl.state.lock();
                st.dl_status_filter = f.to_string();
                st.multi_selected_dl_ids.clear();
            }
            if let Some(w) = weak.upgrade() {
                w.set_downloads_status_filter(f);
                ctrl.refresh_downloads_and_history(&w);
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_downloads_search_changed(move |q| {
            ctrl.state.lock().dl_search = q.to_string();
            if let Some(w) = weak.upgrade() {
                ctrl.refresh_downloads_and_history(&w);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_downloads_sort_mode(move |m| {
            ctrl.state.lock().dl_sort = m.to_string();
            if let Some(w) = weak.upgrade() {
                w.set_downloads_sort_mode(m);
                ctrl.refresh_downloads_and_history(&w);
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_retry_failed_downloads(move || {
            let (ids, inspected_computing) = {
                let mut st = ctrl.state.lock();
                let ids: Vec<String> = st
                    .last_snapshot
                    .downloads
                    .iter()
                    .filter(|d| d.status == DownloadStatus::Failed)
                    .map(|d| d.id.clone())
                    .collect();
                for id in &ids {
                    st.invalidate_sha_job(id);
                }
                (ids, st.is_inspected_sha_computing())
            };
            if let Some(w) = weak.upgrade() {
                w.set_inspector_sha_computing(inspected_computing);
                w.invoke_restore_key_focus();
            }
            if !ids.is_empty() {
                ctrl.run_bg_db(move |eng| {
                    eng.resume_downloads(&ids);
                });
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_reset_download_filters(move || {
            {
                let mut st = ctrl.state.lock();
                st.dl_status_filter = "all".into();
                st.active_category = "all".into();
                st.dl_search.clear();
                st.multi_selected_dl_ids.clear();
            }
            if let Some(w) = weak.upgrade() {
                w.set_downloads_status_filter(SharedString::from("all"));
                w.set_active_category(SharedString::from("all"));
                w.set_downloads_search_query(SharedString::default());
                ctrl.refresh_downloads_and_history(&w);
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_select_download_modified(move |id, is_ctrl, is_shift| {
            let id_str = id.to_string();
            let Some(w) = weak.upgrade() else {
                return;
            };
            if !is_ctrl && !is_shift {
                {
                    let mut st = ctrl.state.lock();
                    st.multi_selected_dl_ids.clear();
                    st.dl_anchor_id = Some(id_str.clone());
                    st.dl_kb_focus_id = Some(id_str.clone());
                }
                ctrl.toggle_inspect_download(&w, &id_str);
                return;
            }
            let active_view = ctrl.state.lock().active_view.clone();
            let ordered = Self::visible_download_ids_for_view(&active_view);
            {
                let mut st = ctrl.state.lock();
                if st.dl_anchor_id.is_none() {
                    st.dl_anchor_id = st.inspected_id.clone();
                }
                let mut anchor = st.dl_anchor_id.clone();
                apply_multi_select_click(
                    &mut st.multi_selected_dl_ids,
                    &ordered,
                    &mut anchor,
                    &id_str,
                    is_ctrl,
                    is_shift,
                );
                st.dl_anchor_id = anchor;
                st.dl_kb_focus_id = Some(id_str);
            }
            ctrl.refresh_downloads_and_history(&w);
            w.invoke_restore_key_focus();
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_batch_pause_selected(move || {
            let active_view = ctrl.state.lock().active_view.clone();
            let visible: HashSet<String> = Self::visible_download_ids_for_view(&active_view)
                .into_iter()
                .collect();
            let ids: Vec<String> = {
                let mut st = ctrl.state.lock();
                st.multi_selected_dl_ids
                    .drain()
                    .filter(|id| visible.contains(id))
                    .collect()
            };
            if let Some(w) = weak.upgrade() {
                ctrl.refresh_downloads_and_history(&w);
                w.invoke_restore_key_focus();
            }
            if !ids.is_empty() {
                let c = Arc::clone(&ctrl);
                ctrl.run_bg_db(move |eng| {
                    let paused = eng.pause_downloads(&ids);
                    if paused > 0 {
                        let tr = c.translator();
                        c.push_toast(
                            "info",
                            tr.t_or("dl.batch_pause", "Pause Selected"),
                            tr.fmt_or(
                                "toast.paused_transfers",
                                "Paused {count} transfer(s).",
                                &[("count", &paused.to_string())],
                            ),
                            false,
                            "",
                            "",
                        );
                    }
                });
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_batch_resume_selected(move || {
            let active_view = ctrl.state.lock().active_view.clone();
            let visible: HashSet<String> = Self::visible_download_ids_for_view(&active_view)
                .into_iter()
                .collect();
            let ids: Vec<String> = {
                let mut st = ctrl.state.lock();
                st.multi_selected_dl_ids
                    .drain()
                    .filter(|id| visible.contains(id))
                    .collect()
            };
            if let Some(w) = weak.upgrade() {
                ctrl.refresh_downloads_and_history(&w);
                w.invoke_restore_key_focus();
            }
            if !ids.is_empty() {
                let c = Arc::clone(&ctrl);
                ctrl.run_bg_db(move |eng| {
                    let resumed = eng.resume_downloads(&ids);
                    if resumed > 0 {
                        let tr = c.translator();
                        c.push_toast(
                            "info",
                            tr.t_or("dl.batch_resume", "Resume Selected"),
                            tr.fmt_or(
                                "toast.queued_transfers",
                                "Queued {count} transfer(s).",
                                &[("count", &resumed.to_string())],
                            ),
                            false,
                            "",
                            "",
                        );
                    }
                });
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_batch_remove_selected(move || {
            let active_view = ctrl.state.lock().active_view.clone();
            let visible: HashSet<String> = Self::visible_download_ids_for_view(&active_view)
                .into_iter()
                .collect();
            let (has_active_selected, already_armed, sel_count) = {
                let st = ctrl.state.lock();
                let candidate_ids: Vec<&str> = st
                    .multi_selected_dl_ids
                    .iter()
                    .filter(|id| visible.contains(*id))
                    .map(String::as_str)
                    .collect();
                let has_act = st.last_snapshot.downloads.iter().any(|d| {
                    d.status.is_active() && candidate_ids.contains(&d.id.as_str())
                });
                (
                    has_act,
                    st.is_armed(ConfirmKey::BatchRemove, None),
                    candidate_ids.len(),
                )
            };
            if has_active_selected && !already_armed {
                ctrl.arm_confirmation(ConfirmKey::BatchRemove, None);
                let tr = ctrl.translator();
                ctrl.push_toast(
                    "warning",
                    tr.t_or("dl.batch_remove", "Remove Selected"),
                    tr.fmt_or(
                        "dl.confirm_batch_remove_active",
                        "Selection includes active transfers — click Remove again within 4s to confirm ({count} items).",
                        &[("count", &sel_count.to_string())],
                    ),
                    false,
                    "",
                    "",
                );
                return;
            }
            let (ids, close_insp) = {
                let mut st = ctrl.state.lock();
                st.disarm(ConfirmKey::BatchRemove);
                let ids: Vec<String> = st
                    .multi_selected_dl_ids
                    .drain()
                    .filter(|id| visible.contains(id))
                    .collect();
                let mut close_insp = false;
                for id in &ids {
                    st.invalidate_sha_job(id);
                    if st.inspected_id.as_deref() == Some(id.as_str()) {
                        st.inspected_id = None;
                        st.expected_sha256.clear();
                        st.disarm(ConfirmKey::InspectorDelete);
                        close_insp = true;
                    }
                }
                (ids, close_insp)
            };
            if let Some(w) = weak.upgrade() {
                if close_insp {
                    w.set_inspector_open(false);
                    w.set_inspector_sha_computing(false);
                    w.set_inspector_expected_sha256(SharedString::default());
                    w.set_inspector_sha_verify_state(SharedString::default());
                    w.set_inspector_delete_armed(false);
                }
                ctrl.refresh_downloads_and_history(&w);
                w.invoke_restore_key_focus();
            }
            if !ids.is_empty() {
                let eng = Arc::clone(&ctrl.engine);
                ctrl.rt.spawn(async move {
                    eng.remove_downloads(&ids, false).await;
                });
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_clear_multi_selection(move || {
            ctrl.state.lock().multi_selected_dl_ids.clear();
            if let Some(w) = weak.upgrade() {
                ctrl.refresh_downloads_and_history(&w);
                w.invoke_restore_key_focus();
            }
        });

        // Keyboard navigation across Downloads, History, and LinkGrabber lists
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_list_key_nav(move |action, shift| {
            let Some(w) = weak.upgrade() else {
                return;
            };
            ctrl.handle_list_key_nav(&w, action.as_str(), shift);
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_pause_download(move |id| {
            let id_str = id.to_string();
            ctrl.run_bg_db(move |eng| {
                eng.pause_download(&id_str);
            });
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_resume_download(move |id| {
            let id_str = id.to_string();
            ctrl.run_bg_db(move |eng| {
                eng.resume_download(&id_str);
            });
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_retry_download(move |id| {
            let id_str = id.to_string();
            let inspected_computing = {
                let mut st = ctrl.state.lock();
                st.invalidate_sha_job(&id_str);
                st.is_inspected_sha_computing()
            };
            ctrl.run_bg_db(move |eng| {
                eng.retry_download(&id_str);
            });
            if let Some(w) = weak.upgrade() {
                w.set_inspector_sha_computing(inspected_computing);
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_stop_seeding(move |id| {
            let id_str = id.to_string();
            ctrl.run_bg_db(move |eng| {
                eng.stop_seeding(&id_str);
            });
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_cancel_download(move |id, skip_confirm| {
            let id_str = id.to_string();
            let is_active = ctrl
                .state
                .lock()
                .last_snapshot
                .downloads
                .iter()
                .find(|d| d.id == id_str)
                .map(|d| d.status.is_active())
                .unwrap_or(false);

            if is_active
                && !skip_confirm
                && !ctrl
                    .state
                    .lock()
                    .is_armed(ConfirmKey::ActiveCancel, Some(&id_str))
            {
                ctrl.arm_confirmation(ConfirmKey::ActiveCancel, Some(id_str));
                if let Some(w) = weak.upgrade() {
                    ctrl.refresh_downloads_and_history(&w);
                    w.invoke_restore_key_focus();
                }
                return;
            }

            let was_inspected = {
                let mut st = ctrl.state.lock();
                st.disarm(ConfirmKey::ActiveCancel);
                st.invalidate_sha_job(&id_str);
                st.multi_selected_dl_ids.remove(&id_str);
                if st.inspected_id.as_deref() == Some(&id_str) {
                    st.inspected_id = None;
                    st.expected_sha256.clear();
                    st.disarm(ConfirmKey::InspectorDelete);
                    true
                } else {
                    false
                }
            };
            if let Some(w) = weak.upgrade() {
                if was_inspected {
                    w.set_inspector_open(false);
                    w.set_inspector_sha_computing(false);
                    w.set_inspector_expected_sha256(SharedString::default());
                    w.set_inspector_sha_verify_state(SharedString::default());
                    w.set_inspector_delete_armed(false);
                }
                w.invoke_restore_key_focus();
            }
            let eng = Arc::clone(&ctrl.engine);
            ctrl.rt.spawn(async move {
                eng.remove_download(&id_str, false).await;
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_move_download_to_top(move |id| {
            let id_str = id.to_string();
            ctrl.run_bg_db(move |eng| {
                eng.move_to_top(&id_str);
            });
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_move_download_up(move |id| {
            let id_str = id.to_string();
            ctrl.run_bg_db(move |eng| {
                eng.move_download_up(&id_str);
            });
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_move_download_down(move |id| {
            let id_str = id.to_string();
            ctrl.run_bg_db(move |eng| {
                eng.move_download_down(&id_str);
            });
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_force_start_download(move |id| {
            let id_str = id.to_string();
            ctrl.run_bg_db(move |eng| {
                eng.force_start_download(&id_str);
            });
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        window.on_open_download_file(move |id| {
            if let Some(path) = ctrl.download_target_path(id.as_str()) {
                let c = Arc::clone(&ctrl);
                ctrl.rt.spawn_blocking(move || {
                    if !open_path(&path) {
                        let tr = c.translator();
                        let p = path.display().to_string();
                        c.push_toast(
                            "warning",
                            tr.t_or("common.unavailable", "Unavailable"),
                            tr.fmt_or(
                                "toast.folder_unavailable",
                                "Could not open {path}",
                                &[("path", &p)],
                            ),
                            false,
                            "",
                            "",
                        );
                    }
                });
            }
        });

        let ctrl = Arc::clone(self);
        window.on_open_download_extracted(move |id| {
            let dir_opt = ctrl
                .state
                .lock()
                .last_snapshot
                .downloads
                .iter()
                .find(|d| d.id == id.as_str())
                .map(|d| d.extracted_dir.clone())
                .filter(|s| !s.trim().is_empty());
            if let Some(dir) = dir_opt {
                let c = Arc::clone(&ctrl);
                ctrl.rt.spawn_blocking(move || {
                    if !open_path(&PathBuf::from(&dir)) {
                        let tr = c.translator();
                        c.push_toast(
                            "warning",
                            tr.t_or("common.unavailable", "Unavailable"),
                            tr.fmt_or(
                                "toast.folder_unavailable",
                                "Could not open {path}",
                                &[("path", &dir)],
                            ),
                            false,
                            "",
                            "",
                        );
                    }
                });
            }
        });

        let ctrl = Arc::clone(self);
        window.on_open_download_folder(move |id| {
            if let Some(path) = ctrl.download_target_path(id.as_str()) {
                ctrl.rt.spawn_blocking(move || {
                    let _ = reveal_in_file_manager(&path);
                });
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_verify_download_in_app(move |id| {
            let id_str = id.to_string();
            let url_opt = ctrl
                .state
                .lock()
                .last_snapshot
                .downloads
                .iter()
                .find(|d| d.id == id_str)
                .map(|d| d.url.clone());
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
            if let Some(url) = url_opt {
                let eng = Arc::clone(&ctrl.engine);
                ctrl.rt.spawn(async move {
                    let _ = eng.open_capture_for_url(&url, Some(&id_str), None).await;
                });
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_open_archive_password_modal(move |id| {
            let info = ctrl
                .engine
                .get_download(id.as_str())
                .map(|d| (d.id, d.filename, d.status == DownloadStatus::Completed));
            if let Some(w) = weak.upgrade() {
                let opened = info.is_some_and(|(did, fname, done)| {
                    ctrl.present_archive_password_modal(&w, &did, &fname, done)
                });
                if !opened {
                    // Download was removed before or during modal lookup from an `archive_pw:*`
                    // toast; restore focus cleanly instead of leaving focus on the dismissed toast.
                    w.invoke_restore_key_focus_from_toast();
                }
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_redownload_item(move |id| {
            let id_str = id.to_string();
            let inspected_computing = {
                let mut st = ctrl.state.lock();
                st.invalidate_sha_job(&id_str);
                st.is_inspected_sha_computing()
            };
            if let Some(w) = weak.upgrade() {
                w.set_inspector_sha_computing(inspected_computing);
                w.invoke_restore_key_focus();
            }
            let eng = Arc::clone(&ctrl.engine);
            ctrl.rt.spawn(async move {
                eng.redownload_item(&id_str).await;
            });
        });

        let ctrl = Arc::clone(self);
        window.on_copy_download_url(move |id| {
            let url_opt = ctrl
                .state
                .lock()
                .last_snapshot
                .downloads
                .iter()
                .find(|d| d.id == id.as_str())
                .map(|d| d.url.clone());
            if let Some(url) = url_opt {
                let tr = ctrl.translator();
                ctrl.copy_to_clipboard(url, tr.t_or("toast.url_copied", "URL copied to clipboard"));
            }
        });

        let ctrl = Arc::clone(self);
        window.on_copy_download_path(move |id| {
            if let Some(path) = ctrl.download_target_path(id.as_str()) {
                let tr = ctrl.translator();
                ctrl.copy_to_clipboard(
                    path.to_string_lossy().into_owned(),
                    tr.t_or(
                        "inspector.path_copied",
                        "Destination path copied to clipboard",
                    ),
                );
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_delete_download_file(move |id| {
            let id_str = id.to_string();
            if !ctrl
                .state
                .lock()
                .is_armed(ConfirmKey::InspectorDelete, Some(&id_str))
            {
                ctrl.arm_confirmation(ConfirmKey::InspectorDelete, Some(id_str));
                if let Some(w) = weak.upgrade() {
                    ctrl.sync_armed_flags(&w);
                }
                return;
            }
            {
                let mut st = ctrl.state.lock();
                st.disarm(ConfirmKey::InspectorDelete);
                st.invalidate_sha_job(&id_str);
                st.multi_selected_dl_ids.remove(&id_str);
                st.inspected_id = None;
                st.expected_sha256.clear();
            }
            if let Some(w) = weak.upgrade() {
                w.set_inspector_delete_armed(false);
                w.set_inspector_sha_computing(false);
                w.set_inspector_expected_sha256(SharedString::default());
                w.set_inspector_sha_verify_state(SharedString::default());
                w.set_inspector_open(false);
                w.invoke_restore_key_focus();
            }
            let eng = Arc::clone(&ctrl.engine);
            ctrl.rt.spawn(async move {
                eng.remove_download(&id_str, true).await;
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_compute_sha256(move |id| {
            let id_str = id.to_string();
            let Some(item) = ctrl.engine.get_download(&id_str) else {
                if let Some(w) = weak.upgrade() {
                    let computing = ctrl.state.lock().is_inspected_sha_computing();
                    w.set_inspector_sha_computing(computing);
                }
                return;
            };
            if item.status != DownloadStatus::Completed {
                if let Some(w) = weak.upgrade() {
                    let computing = ctrl.state.lock().is_inspected_sha_computing();
                    w.set_inspector_sha_computing(computing);
                }
                return;
            }
            let orig_snapshot = Sha256JobSnapshot::from_item(&item);
            let (job_id_opt, inspected_computing) = {
                let mut st = ctrl.state.lock();
                let jid = st.begin_sha_job(&id_str);
                (jid, st.is_inspected_sha_computing())
            };
            if let Some(w) = weak.upgrade() {
                w.set_inspector_sha_computing(inspected_computing);
            }
            let Some(job_id) = job_id_opt else {
                return;
            };
            let c = Arc::clone(&ctrl);
            ctrl.rt.spawn(async move {
                let res = c.engine.compute_sha256(&id_str).await;
                let c2 = Arc::clone(&c);
                let _ = slint::invoke_from_event_loop(move || {
                    let (is_current_job, still_selected, inspected_computing, exp) = {
                        let mut st = c2.state.lock();
                        let is_current = st.finish_sha_job(&id_str, job_id);
                        (
                            is_current,
                            st.inspected_id.as_deref() == Some(id_str.as_str()),
                            st.is_inspected_sha_computing(),
                            st.expected_sha256.clone(),
                        )
                    };
                    if let Some(w) = c2.window_weak.upgrade() {
                        w.set_inspector_sha_computing(inspected_computing);
                        let current_item = c2.engine.get_download(&id_str);
                        let (verify_opt, show_error_toast) = resolve_sha256_completion_ui(
                            is_current_job,
                            still_selected,
                            &orig_snapshot,
                            current_item.as_ref(),
                            &exp,
                            res.as_deref().ok(),
                        );
                        if let Some(verify) = verify_opt {
                            w.set_inspector_sha_verify_state(SharedString::from(verify));
                        } else if show_error_toast && let Err(e) = res {
                            let tr = c2.translator();
                            c2.push_toast(
                                "error",
                                tr.t_or("inspector.sha_title", "SHA-256 Integrity Checksum"),
                                e.to_string(),
                                false,
                                "",
                                "",
                            );
                        }
                    }
                });
            });
        });

        let ctrl = Arc::clone(self);
        window.on_copy_sha256(move |id| {
            let sha_opt = ctrl
                .state
                .lock()
                .last_snapshot
                .downloads
                .iter()
                .find(|d| d.id == id.as_str())
                .map(|d| d.sha256.clone())
                .filter(|s| !s.is_empty());
            if let Some(sha) = sha_opt {
                let tr = ctrl.translator();
                ctrl.copy_to_clipboard(
                    sha,
                    tr.t_or("toast.sha_copied", "SHA-256 digest copied to clipboard"),
                );
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_expected_sha256_changed(move |val| {
            let expected = val.to_string();
            let actual_sha = {
                let mut st = ctrl.state.lock();
                st.expected_sha256 = expected.clone();
                st.inspected_id
                    .as_deref()
                    .and_then(|id| st.last_snapshot.downloads.iter().find(|d| d.id == id))
                    .map(|d| d.sha256.clone())
                    .unwrap_or_default()
            };
            if let Some(w) = weak.upgrade() {
                let verify = compute_sha_verify_state(&actual_sha, &expected);
                w.set_inspector_sha_verify_state(SharedString::from(verify));
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_open_download_context_menu(move |id, x, y| {
            let (item_opt, is_history) = {
                let st = ctrl.state.lock();
                let is_hist = st.active_view == "history";
                let found = st
                    .last_snapshot
                    .downloads
                    .iter()
                    .find(|d| d.id == id.as_str())
                    .cloned();
                (found, is_hist)
            };
            if let (Some(item), Some(w)) = (item_opt, weak.upgrade()) {
                let tr = ctrl.translator();
                let menu = build_context_menu_for_download(&item, is_history, tr);
                ctrl.state.lock().ctx_target = Some(CtxTarget::Download {
                    id: item.id,
                    is_history,
                });
                w.invoke_close_titlebar_menus();
                let os = w.global::<OverlayStore>();
                os.set_telemetry_popover(SharedString::from("none"));
                os.set_context_menu_items(ModelRc::new(VecModel::from(menu)));
                os.set_context_menu_x(x);
                os.set_context_menu_y(y);
                os.set_context_menu_open(true);
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_history_search_changed(move |q| {
            ctrl.state.lock().hist_search = q.to_string();
            if let Some(w) = weak.upgrade() {
                ctrl.refresh_downloads_and_history(&w);
                ctrl.refresh_universe_stars(&w);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_history_sort_mode(move |m| {
            ctrl.state.lock().hist_sort = m.to_string();
            if let Some(w) = weak.upgrade() {
                w.set_history_sort_mode(m);
                ctrl.refresh_downloads_and_history(&w);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_clear_history(move || {
            if !ctrl.state.lock().is_armed(ConfirmKey::ClearHistory, None) {
                ctrl.arm_confirmation(ConfirmKey::ClearHistory, None);
                if let Some(w) = weak.upgrade() {
                    ctrl.sync_armed_flags(&w);
                }
            } else {
                let inspected_computing = {
                    let mut st = ctrl.state.lock();
                    st.disarm(ConfirmKey::ClearHistory);
                    st.invalidate_all_sha_jobs();
                    st.is_inspected_sha_computing()
                };
                ctrl.run_bg_db(|eng| {
                    let _ = eng.clear_completed();
                });
                if let Some(w) = weak.upgrade() {
                    w.set_inspector_sha_computing(inspected_computing);
                    ctrl.sync_armed_flags(&w);
                    w.invoke_restore_key_focus();
                }
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_remove_history_item(move |id| {
            let id_str = id.to_string();
            let was_inspected = {
                let mut st = ctrl.state.lock();
                st.invalidate_sha_job(&id_str);
                st.multi_selected_dl_ids.remove(&id_str);
                if st.inspected_id.as_deref() == Some(id_str.as_str()) {
                    st.inspected_id = None;
                    st.expected_sha256.clear();
                    st.disarm(ConfirmKey::InspectorDelete);
                    true
                } else {
                    false
                }
            };
            if let Some(w) = weak.upgrade() {
                if was_inspected {
                    w.set_inspector_open(false);
                    w.set_inspector_sha_computing(false);
                    w.set_inspector_expected_sha256(SharedString::default());
                    w.set_inspector_sha_verify_state(SharedString::default());
                    w.set_inspector_delete_armed(false);
                }
                w.invoke_restore_key_focus();
            }
            let eng = Arc::clone(&ctrl.engine);
            ctrl.rt.spawn(async move {
                eng.remove_download(&id_str, false).await;
            });
        });
    }

    fn toggle_inspect_download(&self, window: &AppWindow, id_str: &str) {
        let currently_open = window.get_inspector_open();
        let same = self.state.lock().inspected_id.as_deref() == Some(id_str);
        if currently_open && same {
            {
                let mut st = self.state.lock();
                st.inspected_id = None;
                st.expected_sha256.clear();
                st.disarm(ConfirmKey::InspectorDelete);
            }
            window.set_inspector_open(false);
            window.set_inspector_sha_computing(false);
            window.set_inspector_expected_sha256(SharedString::default());
            window.set_inspector_sha_verify_state(SharedString::default());
            window.set_inspector_delete_armed(false);
        } else {
            let is_computing = {
                let mut st = self.state.lock();
                let computing = st.is_sha_computing(id_str);
                st.inspected_id = Some(id_str.to_string());
                st.expected_sha256.clear();
                st.disarm(ConfirmKey::InspectorDelete);
                computing
            };
            window.set_inspector_expected_sha256(SharedString::default());
            window.set_inspector_sha_verify_state(SharedString::default());
            window.set_inspector_sha_computing(is_computing);
            window.set_inspector_delete_armed(false);
            window.set_inspector_open(true);
        }
        self.refresh_downloads_and_history(window);
        window.invoke_restore_key_focus();
    }

    fn handle_list_key_nav(self: &Arc<Self>, window: &AppWindow, action: &str, shift: bool) {
        let active_view = self.state.lock().active_view.clone();
        if active_view == "grabber" {
            let ordered = Self::visible_grabber_item_ids_from_model();
            let gs = window.global::<GrabberStore>();
            match action {
                "select_all" => {
                    gs.invoke_toggle_select_all();
                }
                "up" | "down" => {
                    let (prev_focus, next, anchor_after) = {
                        let mut st = self.state.lock();
                        let prev = st.grabber_kb_focus_id.clone();
                        let mut kb = prev.clone();
                        let mut anc = st.grabber_anchor_id.clone();
                        let nxt =
                            step_grabber_keyboard_nav(&ordered, &mut kb, &mut anc, action, shift);
                        st.grabber_kb_focus_id = kb;
                        st.grabber_anchor_id = anc.clone();
                        (prev, nxt, anc)
                    };
                    if let Some(id) = next
                        && shift
                    {
                        let new_range = compute_shift_range(&ordered, anchor_after.as_deref(), &id);
                        if let Some(prev_id) = prev_focus.as_deref() {
                            let prev_range =
                                compute_shift_range(&ordered, anchor_after.as_deref(), prev_id);
                            let new_set: HashSet<&str> =
                                new_range.iter().map(String::as_str).collect();
                            let shrink: Vec<String> = prev_range
                                .into_iter()
                                .filter(|p| !new_set.contains(p.as_str()))
                                .collect();
                            if !shrink.is_empty() {
                                self.engine.grabber_toggle_select_ids(&shrink, false);
                            }
                        }
                        if new_range.is_empty() {
                            self.engine.grabber_toggle_select(&id, true);
                        } else {
                            self.engine.grabber_toggle_select_ids(&new_range, true);
                        }
                    }
                    self.refresh_grabber_view(window);
                }
                "space" => {
                    let focused_opt = visible_keyboard_focus_id(
                        self.state.lock().grabber_kb_focus_id.clone(),
                        &ordered,
                    );
                    if let Some(id) = focused_opt {
                        let cur = self
                            .state
                            .lock()
                            .last_grabber
                            .items
                            .iter()
                            .find(|g| g.id == id)
                            .map(|g| g.selected)
                            .unwrap_or(false);
                        gs.invoke_toggle_item_select(SharedString::from(id), !cur, shift);
                    }
                }
                "enter" => {
                    let focused_opt = visible_keyboard_focus_id(
                        self.state.lock().grabber_kb_focus_id.clone(),
                        &ordered,
                    );
                    if let Some(id) = focused_opt {
                        gs.invoke_start_item(SharedString::from(id));
                    }
                }
                "delete" => {
                    let focused_opt = visible_keyboard_focus_id(
                        self.state.lock().grabber_kb_focus_id.clone(),
                        &ordered,
                    );
                    if let Some(id) = focused_opt {
                        gs.invoke_remove_item(SharedString::from(id));
                    }
                }
                _ => {}
            }
            return;
        }

        if active_view == "downloads" || active_view == "history" {
            let ordered = Self::visible_download_ids_for_view(&active_view);
            match action {
                "select_all" => {
                    {
                        let mut st = self.state.lock();
                        st.multi_selected_dl_ids.clear();
                        for id in &ordered {
                            st.multi_selected_dl_ids.insert(id.clone());
                        }
                    }
                    self.refresh_downloads_and_history(window);
                }
                "up" | "down" => {
                    {
                        let mut st = self.state.lock();
                        let prev = st
                            .dl_kb_focus_id
                            .clone()
                            .or_else(|| st.inspected_id.clone());
                        if let Some(next_id) =
                            step_keyboard_focus(&ordered, prev.as_deref(), action)
                        {
                            if shift {
                                if st.dl_anchor_id.is_none() {
                                    st.dl_anchor_id = prev.or_else(|| Some(next_id.clone()));
                                }
                                let range = compute_shift_range(
                                    &ordered,
                                    st.dl_anchor_id.as_deref(),
                                    &next_id,
                                );
                                st.multi_selected_dl_ids.clear();
                                for id in range {
                                    st.multi_selected_dl_ids.insert(id);
                                }
                            } else {
                                st.dl_anchor_id = Some(next_id.clone());
                            }
                            st.dl_kb_focus_id = Some(next_id);
                        }
                    }
                    self.refresh_downloads_and_history(window);
                }
                "space" => {
                    let focused_opt = visible_keyboard_focus_id(
                        self.state.lock().dl_kb_focus_id.clone(),
                        &ordered,
                    );
                    if let Some(id) = focused_opt {
                        {
                            let mut st = self.state.lock();
                            if !st.multi_selected_dl_ids.remove(&id) {
                                st.multi_selected_dl_ids.insert(id.clone());
                            }
                            st.dl_anchor_id = Some(id);
                        }
                        self.refresh_downloads_and_history(window);
                    }
                }
                "enter" => {
                    let focused_opt = visible_keyboard_focus_id(
                        self.state.lock().dl_kb_focus_id.clone(),
                        &ordered,
                    );
                    if let Some(id) = focused_opt {
                        self.toggle_inspect_download(window, &id);
                    }
                }
                "delete" => {
                    let has_multi = !self.state.lock().multi_selected_dl_ids.is_empty();
                    if has_multi {
                        window.invoke_batch_remove_selected();
                    } else {
                        let focused_opt = visible_keyboard_focus_id(
                            self.state.lock().dl_kb_focus_id.clone(),
                            &ordered,
                        );
                        if let Some(id) = focused_opt {
                            if active_view == "history" {
                                window.invoke_remove_history_item(SharedString::from(id));
                            } else {
                                window.invoke_cancel_download(SharedString::from(id), false);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    pub(super) fn download_target_path(&self, id: &str) -> Option<PathBuf> {
        let st = self.state.lock();
        st.last_snapshot
            .downloads
            .iter()
            .find(|d| d.id == id)
            .map(|d| PathBuf::from(&d.save_dir).join(sanitize_filename(&d.filename)))
    }
}
