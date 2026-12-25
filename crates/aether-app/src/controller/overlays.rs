// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Overlays, Command Palette, Modals (Batch, Capture, Updater, Engines, Archive Password,
//! About/Legal), Context Menu dispatch, and Toast click/dismiss handlers.

use std::sync::{Arc, OnceLock};

use aether_capture::validate_capture_target_url;
use aether_core::RELEASES_URL;
use aether_engine::{AetherEngine, UpdateProgressCallback};
use aether_resolvers::analyzer::expand_url_pattern;
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

use super::{resolve_pw_modal_state, ConfirmKey, CtxTarget, UiController};
use crate::models_bridge::{
    build_command_palette_items, build_shortcuts_rows, engine_status_to_row, format_bytes,
    preview_batch_pattern, update_item_to_row, BATCH_PATTERN_MAX_ITEMS,
};
use crate::AppWindow;

impl UiController {
    pub(super) fn present_archive_password_modal(
        &self,
        window: &AppWindow,
        download_id: &str,
        filename: &str,
        is_completed: bool,
    ) {
        let Some(item) = self.engine.get_download(download_id) else {
            return;
        };
        let display_filename = if !item.filename.is_empty() {
            item.filename.as_str()
        } else {
            filename
        };
        let tr = self.translator();
        let (effective_completed, is_extracting, can_pause) =
            resolve_pw_modal_state(Some(item.status), is_completed);
        let desc = if effective_completed {
            tr.fmt_or(
                "modal.pw.desc_completed",
                "{file} is password-protected. Enter the password to extract it now.",
                &[("file", display_filename)],
            )
        } else if is_extracting {
            tr.fmt_or(
                "modal.pw.desc_extracting",
                "{file} is currently extracting. Enter its password to save and retry extraction if needed.",
                &[("file", display_filename)],
            )
        } else {
            tr.fmt_or(
                "modal.pw.desc_downloading",
                "{file} is password-protected. It is downloading in the background — enter its password now so AetherDL auto-extracts it when done.",
                &[("file", display_filename)],
            )
        };
        window.invoke_close_titlebar_menus();
        window.set_context_menu_open(false);
        window.set_telemetry_popover(SharedString::from("none"));
        window.set_pw_modal_download_id(SharedString::from(download_id));
        window.set_pw_modal_filename(SharedString::from(display_filename));
        window.set_pw_modal_desc(SharedString::from(desc));
        window.set_pw_modal_is_completed(effective_completed);
        window.set_pw_modal_can_pause(can_pause);
        window.set_pw_modal_input(SharedString::default());
        window.set_active_modal(SharedString::from("archive-password"));
    }

    pub(super) fn open_modal_by_name(self: &Arc<Self>, window: &AppWindow, modal: &str) {
        window.invoke_close_titlebar_menus();
        window.set_context_menu_open(false);
        window.set_telemetry_popover(SharedString::from("none"));
        let tr = self.translator();
        match modal {
            "shortcuts" => {
                window.set_shortcuts_list(ModelRc::new(VecModel::from(build_shortcuts_rows(tr))));
                window.set_active_modal(SharedString::from("shortcuts"));
                window.invoke_restore_key_focus();
            }
            "batch" => {
                let pat = window.get_batch_pattern().to_string();
                let (prev, total, hint) = preview_batch_pattern(&pat, tr);
                let prev_ss: Vec<SharedString> = prev.into_iter().map(SharedString::from).collect();
                window.set_batch_preview(ModelRc::new(VecModel::from(prev_ss)));
                window.set_batch_total_count(total as i32);
                window.set_batch_hint(SharedString::from(hint));
                // Do NOT call restore_key_focus here: AutoFocusTextInput focuses primary input!
                window.set_active_modal(SharedString::from("batch"));
            }
            "capture" => {
                let default_label = tr.t_or("modal.capture.default_browser", "Verification Browser");
                let desc = tr.fmt_or(
                    "modal.capture.desc",
                    "Open any filehost, Cloudflare Turnstile page, or member download link using {browser}. Complete any human check and click Download — AetherDL intercepts the transfer automatically:",
                    &[("browser", &default_label)],
                );
                window.set_capture_modal_browser_label(SharedString::from(&default_label));
                window.set_capture_modal_desc(SharedString::from(desc));
                window.set_capture_modal_hint(SharedString::default());
                // Do NOT call restore_key_focus here: AutoFocusTextInput focuses URL input!
                window.set_active_modal(SharedString::from("capture"));

                // Offload browser binary detection off the UI thread
                let ctrl = Arc::clone(self);
                self.rt.spawn(async move {
                    let eng = Arc::clone(&ctrl.engine);
                    let detected = tokio::task::spawn_blocking(move || {
                        let det = eng.detect_capture_browsers();
                        if det.active_browser.is_empty() {
                            return None;
                        }
                        det.browsers
                            .iter()
                            .find(|b| b.available && (b.active || b.id == det.active_browser))
                            .map(|b| b.name.clone())
                            .or(Some(det.active_browser))
                    })
                    .await
                    .ok()
                    .flatten();
                    if let Some(label) = detected {
                        let tr2 = ctrl.translator();
                        let desc2 = tr2.fmt_or(
                            "modal.capture.desc",
                            "Open any filehost, Cloudflare Turnstile page, or member download link using {browser}. Complete any human check and click Download — AetherDL intercepts the transfer automatically:",
                            &[("browser", &label)],
                        );
                        let weak = ctrl.window_weak.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(w) = weak.upgrade() {
                                w.set_capture_modal_browser_label(SharedString::from(label));
                                w.set_capture_modal_desc(SharedString::from(desc2));
                            }
                        });
                    }
                });
            }
            "engines" => {
                window.set_active_modal(SharedString::from("engines"));
                window.invoke_restore_key_focus();
                let ctrl = Arc::clone(self);
                self.rt.spawn(async move {
                    let eng = Arc::clone(&ctrl.engine);
                    let rows = tokio::task::spawn_blocking(move || eng.get_engines())
                        .await
                        .unwrap_or_default();
                    let ui_rows: Vec<_> = rows.iter().map(engine_status_to_row).collect();
                    let weak = ctrl.window_weak.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(w) = weak.upgrade() {
                            w.set_engine_rows(ModelRc::new(VecModel::from(ui_rows)));
                        }
                    });
                });
            }
            "updater" => {
                window.set_active_modal(SharedString::from("updater"));
                window.invoke_restore_key_focus();
                if !window.get_updater_busy() {
                    self.trigger_update_check(window);
                }
            }
            "about" => {
                window.set_legal_doc_mode(SharedString::default());
                window.set_active_modal(SharedString::from("about"));
                window.invoke_restore_key_focus();
            }
            other => {
                window.set_active_modal(SharedString::from(other));
                window.invoke_restore_key_focus();
            }
        }
    }

    pub(super) fn trigger_update_check(self: &Arc<Self>, window: &AppWindow) {
        if window.get_updater_busy() || window.get_updater_checking() {
            return;
        }
        let tr = self.translator();
        window.set_updater_checking(true);
        window.set_updater_status_text(SharedString::from(
            tr.t_or("updater.checking_btn", "Checking…"),
        ));
        let ctrl = Arc::clone(self);
        self.rt.spawn(async move {
            let report = ctrl.engine.check_updates().await;
            let tr2 = ctrl.translator();
            let ui_rows: Vec<_> = report
                .items
                .iter()
                .map(|u| update_item_to_row(u, tr2))
                .collect();
            let eng_rows: Vec<_> = report.engines.iter().map(engine_status_to_row).collect();
            {
                let mut st = ctrl.state.lock();
                st.latest_app_update_tag = if report.app_update_available
                    && !report.latest_app_version.trim().is_empty()
                {
                    Some(report.latest_app_version.clone())
                } else {
                    None
                };
            }
            let avail_cnt = report.items.iter().filter(|i| i.update_available).count();
            let status_txt = if !report.error.is_empty() {
                report.error.clone()
            } else if avail_cnt > 0 {
                tr2.fmt_or(
                    "updater.updates_avail",
                    "{count} package update(s) available",
                    &[("count", &avail_cnt.to_string())],
                )
            } else {
                tr2.t_or(
                    "updater.all_up_to_date",
                    "All managed packages are up to date",
                )
            };
            let weak = ctrl.window_weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(w) = weak.upgrade() {
                    w.set_updater_checking(false);
                    if !w.get_updater_busy() {
                        w.set_updater_status_text(SharedString::from(&status_txt));
                    }
                    w.set_updater_summary_text(SharedString::from(&status_txt));
                    w.set_update_rows(ModelRc::new(VecModel::from(ui_rows)));
                    w.set_engine_rows(ModelRc::new(VecModel::from(eng_rows)));
                }
            });
        });
    }

    pub(super) fn wire_overlays_and_modals(self: &Arc<Self>, window: &AppWindow) {
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_command_query_changed(move |q| {
            if let Some(w) = weak.upgrade() {
                let s = ctrl.engine.get_settings();
                let tr = ctrl.translator();
                let active_view = ctrl.state.lock().active_view.clone();
                let cmds = build_command_palette_items(q.as_str(), &s, &active_view, tr);
                w.set_command_items(ModelRc::new(VecModel::from(cmds)));
                w.set_command_selected_index(0);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_run_command(move |cmd_id| {
            if let Some(w) = weak.upgrade() {
                ctrl.execute_command(&w, cmd_id.as_str());
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_batch_pattern_changed(move |pat| {
            if let Some(w) = weak.upgrade() {
                let tr = ctrl.translator();
                let (prev, total, hint) = preview_batch_pattern(pat.as_str(), tr);
                let prev_ss: Vec<SharedString> = prev.into_iter().map(SharedString::from).collect();
                w.set_batch_preview(ModelRc::new(VecModel::from(prev_ss)));
                w.set_batch_total_count(total as i32);
                w.set_batch_hint(SharedString::from(hint));
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_batch_send_grabber(move |pat| {
            let expanded = expand_url_pattern(pat.trim(), BATCH_PATTERN_MAX_ITEMS);
            let joined = expanded.join("\n");
            let count = ctrl.engine.grab_links_from_text(&joined, Some(false));
            if count > 0
                && let Some(w) = weak.upgrade()
            {
                w.set_batch_pattern(SharedString::default());
                ctrl.switch_view(&w, "grabber");
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_batch_download_now(move |pat| {
            let expanded = expand_url_pattern(pat.trim(), BATCH_PATTERN_MAX_ITEMS);
            let joined = expanded.join("\n");
            let count = ctrl.engine.add_direct_urls(&joined, true);
            if count > 0
                && let Some(w) = weak.upgrade()
            {
                w.set_batch_pattern(SharedString::default());
                ctrl.switch_view(&w, "downloads");
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_capture_modal_submit(move |url| {
            let trimmed = url.trim().to_string();
            let tr = ctrl.translator();
            if trimmed.is_empty() {
                if let Some(w) = weak.upgrade() {
                    w.set_capture_modal_hint(SharedString::from(tr.t_or(
                        "modal.capture.empty_url",
                        "Enter an http:// or https:// URL to open in Capture Browser.",
                    )));
                }
                return;
            }
            if let Err(e) = validate_capture_target_url(&trimmed, &trimmed) {
                if let Some(w) = weak.upgrade() {
                    w.set_capture_modal_hint(SharedString::from(e.to_string()));
                }
                return;
            }
            if let Some(w) = weak.upgrade() {
                w.set_capture_modal_hint(SharedString::default());
                w.set_capture_modal_url(SharedString::default());
                w.set_active_modal(SharedString::from("none"));
                w.invoke_restore_key_focus();
            }
            let eng = Arc::clone(&ctrl.engine);
            ctrl.rt.spawn(async move {
                let _ = eng.open_capture_for_url(&trimmed, None, None).await;
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_updater_check_again(move || {
            if let Some(w) = weak.upgrade() {
                ctrl.trigger_update_check(&w);
            }
        });

        // Real Updater Actions:
        // - "yt-dlp" -> `engine.run_ytdlp_update()`
        // - "AetherDL" -> `engine.download_and_verify_app_update()` + `launch_verified_updater()`
        // - other tools -> open GitHub Releases off UI thread
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_updater_install_item(move |name| {
            let item_name = name.to_string();
            let low = item_name.to_ascii_lowercase();
            let tr = ctrl.translator();

            if low == "yt-dlp" {
                if let Some(w) = weak.upgrade() {
                    w.set_updater_busy(true);
                    w.set_updater_status_text(SharedString::from(tr.fmt_or(
                        "toast.updater_started",
                        "Updating {name}…",
                        &[("name", "yt-dlp")],
                    )));
                }
                ctrl.push_toast(
                    "info",
                    tr.t_or("updater.title", "Package & Engine Updater"),
                    tr.fmt_or("toast.updater_started", "Updating {name}…", &[("name", "yt-dlp")]),
                    false,
                    "",
                    "",
                );
                let c = Arc::clone(&ctrl);
                ctrl.rt.spawn(async move {
                    let res = c.engine.run_ytdlp_update().await;
                    let tr2 = c.translator();
                    let c2 = Arc::clone(&c);
                    match res {
                        Ok(out) => {
                            let msg = if out.trim().is_empty() {
                                tr2.t_or("updater.ytdlp_updated", "yt-dlp updated successfully.")
                            } else {
                                out
                            };
                            c.push_toast(
                                "success",
                                tr2.t_or("updater.title", "Package & Engine Updater"),
                                msg,
                                false,
                                "",
                                "",
                            );
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(w) = c2.window_weak.upgrade() {
                                    w.set_updater_busy(false);
                                    c2.trigger_update_check(&w);
                                }
                            });
                        }
                        Err(err) => {
                            c.push_toast(
                                "error",
                                tr2.t_or("updater.title", "Package & Engine Updater"),
                                err.clone(),
                                false,
                                "",
                                "",
                            );
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(w) = c2.window_weak.upgrade() {
                                    w.set_updater_busy(false);
                                    w.set_updater_status_text(SharedString::from(err));
                                }
                            });
                        }
                    }
                });
                return;
            }

            if low == "aetherdl" {
                let tag_opt = ctrl.state.lock().latest_app_update_tag.clone();
                let Some(tag) = tag_opt else {
                    ctrl.open_external_url_async(RELEASES_URL);
                    return;
                };
                if let Some(w) = weak.upgrade() {
                    w.set_updater_busy(true);
                    w.set_updater_status_text(SharedString::from(tr.t_or(
                        "updater.app_download_started",
                        "Downloading AetherDL update…",
                    )));
                }
                ctrl.push_toast(
                    "info",
                    tr.t_or("updater.title", "Package & Engine Updater"),
                    tr.t_or("updater.app_download_started", "Downloading AetherDL update…"),
                    false,
                    "",
                    "",
                );

                let c = Arc::clone(&ctrl);
                let weak_prog = ctrl.window_weak.clone();
                let dl_prefix = tr.t_or("updater.app_download_started", "Downloading AetherDL update…");
                let last_pct = Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX));
                let progress_cb: UpdateProgressCallback = Arc::new(move |done, total| {
                    let bucket = done
                        .saturating_mul(100)
                        .checked_div(total)
                        .unwrap_or(done / (256 * 1024));
                    if last_pct.swap(bucket, std::sync::atomic::Ordering::Relaxed) == bucket {
                        return;
                    }
                    let text = if total > 0 {
                        format!(
                            "{dl_prefix} {}% ({} / {})",
                            bucket.min(100),
                            format_bytes(done),
                            format_bytes(total)
                        )
                    } else {
                        format!("{dl_prefix} {}", format_bytes(done))
                    };
                    let wp = weak_prog.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(w) = wp.upgrade() {
                            w.set_updater_status_text(SharedString::from(text));
                        }
                    });
                });

                ctrl.rt.spawn(async move {
                    let dl_res = c
                        .engine
                        .download_and_verify_app_update(&tag, Some(progress_cb))
                        .await;
                    let tr2 = c.translator();
                    match dl_res {
                        Ok(verified_path) => {
                            let verified_msg = tr2.t_or(
                                "updater.app_verified_launching",
                                "SHA-256 verified — launching updater…",
                            );
                            c.push_toast(
                                "success",
                                tr2.t_or("updater.title", "Package & Engine Updater"),
                                &verified_msg,
                                false,
                                "",
                                "",
                            );
                            let wp = c.window_weak.clone();
                            let vm2 = verified_msg.clone();
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(w) = wp.upgrade() {
                                    w.set_updater_status_text(SharedString::from(vm2));
                                }
                            });

                            let launch_res = tokio::task::spawn_blocking(move || {
                                AetherEngine::launch_verified_updater(&verified_path)
                            })
                            .await
                            .unwrap_or_else(|e| Err(format!("Updater launch task panicked: {e}")));

                            match launch_res {
                                Ok(()) => {
                                    c.request_quit();
                                }
                                Err(err) => {
                                    c.push_toast(
                                        "error",
                                        tr2.t_or("updater.title", "Package & Engine Updater"),
                                        err.clone(),
                                        false,
                                        "",
                                        "",
                                    );
                                    let wp2 = c.window_weak.clone();
                                    let _ = slint::invoke_from_event_loop(move || {
                                        if let Some(w) = wp2.upgrade() {
                                            w.set_updater_busy(false);
                                            w.set_updater_status_text(SharedString::from(err));
                                        }
                                    });
                                }
                            }
                        }
                        Err(err) => {
                            c.push_toast(
                                "error",
                                tr2.t_or("updater.title", "Package & Engine Updater"),
                                err.clone(),
                                false,
                                "",
                                "",
                            );
                            let wp2 = c.window_weak.clone();
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(w) = wp2.upgrade() {
                                    w.set_updater_busy(false);
                                    w.set_updater_status_text(SharedString::from(err));
                                }
                            });
                        }
                    }
                });
                return;
            }

            ctrl.open_external_url_async(RELEASES_URL);
        });

        let ctrl = Arc::clone(self);
        window.on_updater_open_releases(move || {
            ctrl.open_external_url_async(RELEASES_URL);
        });

        let ctrl = Arc::clone(self);
        window.on_pw_modal_submit(move |id, pw, save_to_list| {
            let id_str = id.to_string();
            let pw_str = pw.to_string();
            let c = Arc::clone(&ctrl);
            ctrl.rt.spawn(async move {
                let outcome = c
                    .engine
                    .set_archive_password(&id_str, &pw_str, save_to_list)
                    .await;
                if outcome.settings_updated {
                    let ns = c.engine.get_settings();
                    let c2 = Arc::clone(&c);
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(w) = c2.window_weak.upgrade() {
                            c2.sync_settings_to_window(&w, &ns, false);
                        }
                    });
                }
                let tr = c.translator();
                if let Some(err) = outcome.error {
                    c.push_toast(
                        "error",
                        tr.t_or("modal.pw.title", "Password-Protected Archive"),
                        err,
                        false,
                        "",
                        "",
                    );
                } else if outcome.extracting {
                    c.push_toast(
                        "info",
                        tr.t_or("dl.status.extracting", "Extracting"),
                        tr.t_or("modal.pw.extract_now", "Extract Now"),
                        false,
                        "",
                        "",
                    );
                } else {
                    c.push_toast(
                        "success",
                        tr.t_or("toast.password_saved", "Password Saved"),
                        tr.t_or(
                            "toast.password_saved_msg",
                            "Password will be used automatically when extraction begins.",
                        ),
                        false,
                        "",
                        "",
                    );
                }
            });
        });

        let ctrl = Arc::clone(self);
        window.on_pw_modal_pause(move |id| {
            let id_str = id.to_string();
            ctrl.run_bg_db(move |eng| {
                eng.pause_download(&id_str);
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_about_open_legal(move |doc| {
            static LICENSE_CACHE: OnceLock<String> = OnceLock::new();
            static NOTICE_CACHE: OnceLock<String> = OnceLock::new();

            let tr = ctrl.translator();
            let doc_mode = doc.to_string();
            let (doc_name, title, cache) = match doc.as_str() {
                "notice" => (
                    "NOTICE",
                    tr.t_or(
                        "legal.notice_title",
                        "Legal Notice & Additional Terms (GPL-3.0 §7)",
                    ),
                    &NOTICE_CACHE,
                ),
                _ => (
                    "LICENSE",
                    tr.t_or("legal.gpl_title", "GNU General Public License v3.0"),
                    &LICENSE_CACHE,
                ),
            };
            if let Some(cached) = cache.get() {
                if let Some(w) = weak.upgrade() {
                    w.set_legal_doc_title(SharedString::from(&title));
                    w.set_legal_doc_text(SharedString::from(cached.as_str()));
                }
                return;
            }
            if let Some(w) = weak.upgrade() {
                w.set_legal_doc_title(SharedString::from(&title));
                w.set_legal_doc_text(SharedString::from("Loading…"));
            }
            let eng = Arc::clone(&ctrl.engine);
            let w_weak = weak.clone();
            ctrl.rt.spawn(async move {
                let text = tokio::task::spawn_blocking(move || eng.get_legal_doc(doc_name))
                    .await
                    .unwrap_or_else(|e| Err(format!("Failed to load {doc_name}: {e}")));
                let display = match text {
                    Ok(body) => {
                        let _ = cache.set(body.clone());
                        body
                    }
                    Err(e) => format!("Unable to load {doc_name}: {e}"),
                };
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = w_weak.upgrade()
                        && w.get_legal_doc_mode().as_str() == doc_mode
                    {
                        w.set_legal_doc_title(SharedString::from(&title));
                        w.set_legal_doc_text(SharedString::from(&display));
                    }
                });
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_context_menu_action(move |action| {
            let target = ctrl.state.lock().ctx_target.clone();
            if let (Some(tgt), Some(w)) = (target, weak.upgrade()) {
                ctrl.handle_context_menu_action(&w, tgt, action.as_str());
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_toast_clicked(move |id| {
            let route_opt = {
                let mut st = ctrl.state.lock();
                let found = st
                    .toasts
                    .iter()
                    .find(|t| t.id == id.as_str())
                    .map(|t| t.action_route.clone());
                st.toasts.retain(|t| t.id != id.as_str());
                found
            };
            if let Some(w) = weak.upgrade() {
                ctrl.refresh_toasts(&w);
                if let Some(route) = route_opt {
                    if route == "grabber"
                        || route == "downloads"
                        || route == "quotas"
                        || route == "settings"
                    {
                        ctrl.switch_view(&w, &route);
                    } else if route == "reveal_capture" {
                        let eng = Arc::clone(&ctrl.engine);
                        ctrl.rt.spawn(async move {
                            eng.capture_reveal_browser().await;
                        });
                    } else if let Some(dl_id) = route.strip_prefix("archive_pw:") {
                        w.invoke_open_archive_password_modal(SharedString::from(dl_id));
                    }
                }
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_toast_dismissed(move |id| {
            ctrl.state.lock().toasts.retain(|t| t.id != id.as_str());
            if let Some(w) = weak.upgrade() {
                ctrl.refresh_toasts(&w);
            }
        });
    }

    pub(super) fn execute_command(self: &Arc<Self>, window: &AppWindow, cmd_id: &str) {
        match cmd_id {
            "nav.downloads" => self.switch_view(window, "downloads"),
            "nav.grabber" => self.switch_view(window, "grabber"),
            "nav.history" => self.switch_view(window, "history"),
            "nav.quotas" => self.switch_view(window, "quotas"),
            "nav.settings" => self.switch_view(window, "settings"),

            "tx.paste_grab" => self.perform_paste_and_grab(),
            "tx.add_links" => {
                if self.state.lock().active_view != "downloads"
                    && self.state.lock().active_view != "grabber"
                {
                    self.switch_view(window, "downloads");
                }
                window.invoke_focus_omnibar();
            }
            "tx.import" => self.perform_import_dialog(),
            "tx.batch" => self.open_modal_by_name(window, "batch"),
            "tx.start_all" => window.invoke_start_all(),
            "tx.pause_all" => window.invoke_pause_all(),
            "tx.clear_done" => {
                let inspected_computing = {
                    let mut st = self.state.lock();
                    st.invalidate_all_sha_jobs();
                    st.is_inspected_sha_computing()
                };
                self.run_bg_db(|eng| {
                    let _ = eng.clear_completed();
                });
                window.set_inspector_sha_computing(inspected_computing);
            }
            "tx.open_dir" => window.invoke_open_download_dir(),

            "proxy.mode.auto_rotate" => {
                window.invoke_set_proxy_mode(SharedString::from("auto_rotate"));
            }
            "proxy.mode.always_proxy" => {
                window.invoke_set_proxy_mode(SharedString::from("always_proxy"));
            }
            "proxy.mode.off" => {
                window.invoke_set_proxy_mode(SharedString::from("off"));
            }
            "proxy.configure" => {
                window.set_settings_category(SharedString::from("network"));
                self.state.lock().settings_cat = "network".into();
                self.switch_view(window, "settings");
            }
            "proxy.scan_local" => window.invoke_scan_local_proxies(),
            "proxy.test_all" => window.invoke_test_all_proxies(),
            "cap.open" => self.open_modal_by_name(window, "capture"),

            "ui.toggle_theme" => window.invoke_toggle_theme(),
            "ui.toggle_clipboard" => {
                let cur = self.engine.get_settings().clipboard_monitor;
                window.invoke_set_clipboard_monitor(!cur);
            }
            "ui.toggle_speed_graph" => {
                let cur = self.engine.get_settings().show_speed_graph;
                window.invoke_set_show_speed_graph(!cur);
            }
            "ui.engines" => self.open_modal_by_name(window, "engines"),
            "ui.updater" => self.open_modal_by_name(window, "updater"),
            "ui.shortcuts" => self.open_modal_by_name(window, "shortcuts"),

            other if other.starts_with("lang.") => {
                if let Some(code) = other.strip_prefix("lang.") {
                    self.apply_language_change(window, code);
                }
            }
            _ => {}
        }
    }

    pub(super) fn handle_context_menu_action(
        self: &Arc<Self>,
        window: &AppWindow,
        target: CtxTarget,
        action: &str,
    ) {
        match target {
            CtxTarget::Download { id, is_history } => {
                let sid = SharedString::from(&id);
                match action {
                    "pause" => window.invoke_pause_download(sid),
                    "resume" => window.invoke_resume_download(sid),
                    "retry" => window.invoke_retry_download(sid),
                    "stop_seeding" => window.invoke_stop_seeding(sid),
                    "move_top" => window.invoke_move_download_to_top(sid),
                    "move_up" => window.invoke_move_download_up(sid),
                    "move_down" => window.invoke_move_download_down(sid),
                    "force_start" => window.invoke_force_start_download(sid),
                    "open_file" => window.invoke_open_download_file(sid),
                    "open_extracted" => window.invoke_open_download_extracted(sid),
                    "open_folder" => window.invoke_open_download_folder(sid),
                    "verify" => window.invoke_verify_download_in_app(sid),
                    "archive_password" => window.invoke_open_archive_password_modal(sid),
                    "inspect" => {
                        let is_computing = {
                            let mut st = self.state.lock();
                            let computing = st.is_sha_computing(&id);
                            st.inspected_id = Some(id);
                            st.expected_sha256.clear();
                            st.disarm(ConfirmKey::InspectorDelete);
                            computing
                        };
                        window.set_inspector_expected_sha256(SharedString::default());
                        window.set_inspector_sha_verify_state(SharedString::default());
                        window.set_inspector_sha_computing(is_computing);
                        window.set_inspector_delete_armed(false);
                        window.set_inspector_open(true);
                        self.refresh_downloads_and_history(window);
                    }
                    "copy_url" => window.invoke_copy_download_url(sid),
                    "copy_path" => window.invoke_copy_download_path(sid),
                    "redownload" => window.invoke_redownload_item(sid),
                    "remove" => {
                        if is_history {
                            window.invoke_remove_history_item(sid);
                        } else {
                            window.invoke_cancel_download(sid, false);
                        }
                    }
                    _ => {}
                }
            }
            CtxTarget::Stage => match action {
                "stage_paste_grab" => self.perform_paste_and_grab(),
                "stage_paste_instant" => self.perform_paste_and_download_now(),
                "stage_batch" => self.open_modal_by_name(window, "batch"),
                "stage_import" => self.perform_import_dialog(),
                _ => {}
            },
            CtxTarget::GrabberItem(id) => {
                let sid = SharedString::from(&id);
                match action {
                    "grab_toggle_select" => {
                        let cur = self
                            .state
                            .lock()
                            .last_grabber
                            .items
                            .iter()
                            .find(|g| g.id == id)
                            .map(|g| g.selected)
                            .unwrap_or(false);
                        window.invoke_grabber_toggle_item_select(sid, !cur, false);
                    }
                    "grab_start" => window.invoke_grabber_start_item(sid),
                    "grab_set_folder" => window.invoke_grabber_set_item_folder(sid),
                    "grab_retry" => window.invoke_grabber_retry_item(sid),
                    "grab_verify" => window.invoke_grabber_verify_in_app(sid),
                    "grab_open_browser" => window.invoke_grabber_open_in_browser(sid),
                    "grab_copy_url" => {
                        let url_opt = self
                            .state
                            .lock()
                            .last_grabber
                            .items
                            .iter()
                            .find(|g| g.id == id)
                            .map(|g| g.url.clone());
                        if let Some(url) = url_opt {
                            let tr = self.translator();
                            self.copy_to_clipboard(
                                url,
                                tr.t_or("toast.url_copied", "URL copied to clipboard"),
                            );
                        }
                    }
                    "grab_remove" => window.invoke_grabber_remove_item(sid),
                    _ => {}
                }
            }
            CtxTarget::GrabberPackage(pkg) => {
                let spkg = SharedString::from(&pkg);
                match action {
                    "pkg_start" => window.invoke_grabber_start_package(spkg),
                    "pkg_set_folder" => window.invoke_grabber_set_package_folder(spkg),
                    "pkg_select_all" => window.invoke_grabber_toggle_package_select(spkg, true),
                    "pkg_deselect_all" => window.invoke_grabber_toggle_package_select(spkg, false),
                    "pkg_remove" => window.invoke_grabber_remove_package(spkg),
                    _ => {}
                }
            }
        }
    }
}
