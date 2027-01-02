// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Settings callbacks (Appearance, Tray, Storage/Extraction, Speed, Archive Passwords,
//! Proxies & Reconnect, Browser Capture & Cookies, Media, BitTorrent, and Debrid).
//! All SQLite settings writes run off the Slint UI thread via the serialized FIFO DB worker.

use std::path::PathBuf;
use std::sync::Arc;

use slint::{ComponentHandle, SharedString};

use super::{ConfirmKey, UiController, new_file_dialog};
use crate::models_bridge::{compute_settings_search_matches, merge_archive_passwords};
use crate::{AppWindow, SettingsStore};

/// Validate unsigned integer settings inputs using the exact same `trimmed.parse::<u64>()`
/// rules as the Rust setters (accepting `01`, `+1`, and surrounding whitespace while rejecting
/// decimals, scientific notation, negatives, and out-of-range values).
/// Upper-bound sentinels for `max_val`:
/// - `-1`: unbounded `u64::MAX`
/// - `-2`: `u32::MAX` (for `u32`-backed fields such as `torrent_seed_time_mins`)
/// - `>= 0`: explicit inclusive upper bound
pub(super) fn is_valid_settings_uint(
    raw: &str,
    min_val: i32,
    max_val: i32,
    allow_empty: bool,
) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return allow_empty;
    }
    let Ok(val) = trimmed.parse::<u64>() else {
        return false;
    };
    let min_u = min_val.max(0) as u64;
    if val < min_u {
        return false;
    }
    match max_val {
        -1 => true,
        -2 => val <= u32::MAX as u64,
        m if m >= 0 => val <= m as u64,
        _ => false,
    }
}

pub(super) const TORRENT_MAX_PEERS_MIN: u32 = 10;
pub(super) const TORRENT_MAX_PEERS_MAX: u32 = 500;
pub(super) const TORRENT_LISTEN_PORT_MIN: u16 = 1024;
pub(super) const TORRENT_LISTEN_PORT_MAX: u16 = 65535;

pub(super) fn parse_torrent_max_peers(raw: &str) -> Option<u32> {
    raw.trim()
        .parse::<u32>()
        .ok()
        .filter(|v| (TORRENT_MAX_PEERS_MIN..=TORRENT_MAX_PEERS_MAX).contains(v))
}

pub(super) fn parse_torrent_listen_port(raw: &str) -> Option<u16> {
    raw.trim()
        .parse::<u16>()
        .ok()
        .filter(|v| (TORRENT_LISTEN_PORT_MIN..=TORRENT_LISTEN_PORT_MAX).contains(v))
}

impl UiController {
    pub(super) fn wire_settings(self: &Arc<Self>, window: &AppWindow) {
        let ss = window.global::<SettingsStore>();

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        ss.on_category_changed(move |c| {
            ctrl.state.lock().settings_cat = c.to_string();
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        ss.on_search_changed(move |q| {
            ctrl.state.lock().settings_search = q.to_string();
            let tr = ctrl.translator();
            let m = compute_settings_search_matches(q.as_str(), tr);
            if let Some(w) = weak.upgrade() {
                let ss = w.global::<SettingsStore>();
                ss.set_match_appearance(m.appearance);
                ss.set_match_storage(m.storage);
                ss.set_match_speed(m.speed);
                ss.set_match_passwords(m.passwords);
                ss.set_match_proxies(m.proxies);
                ss.set_match_browser(m.browser);
                ss.set_match_media(m.media);
                ss.set_match_torrent(m.torrent);
                ss.set_match_debrid(m.debrid);
                ss.set_match_updater(m.updater);
            }
        });

        // ── Appearance & Tray ─────────────────────────────────────────────
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        ss.on_set_language(move |lang| {
            if let Some(w) = weak.upgrade() {
                ctrl.apply_language_change(&w, lang.as_str());
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        ss.on_set_theme(move |theme| {
            if let Some(w) = weak.upgrade() {
                ctrl.apply_theme_change(&w, theme.as_str());
            }
        });

        let ctrl = Arc::clone(self);
        ss.on_set_accent_variant(move |accent| {
            let val = accent.to_string();
            ctrl.motion.lock().wake();
            ctrl.wake_motion_timer();
            ctrl.update_settings_async(
                move |s| s.accent_variant = val,
                |c, w, ns| {
                    c.apply_theme_to_window(w, &ns);
                    c.sync_settings_to_window(w, &ns, false);
                    c.refresh_telemetry_and_sparkline(w);
                    w.window().request_redraw();
                },
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_set_high_contrast(move |hc| {
            ctrl.motion.lock().wake();
            ctrl.wake_motion_timer();
            ctrl.update_settings_async(
                move |s| s.high_contrast = hc,
                |c, w, ns| {
                    c.apply_theme_to_window(w, &ns);
                    c.sync_settings_to_window(w, &ns, false);
                    c.refresh_telemetry_and_sparkline(w);
                    w.window().request_redraw();
                },
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_set_glow_intensity(move |g| {
            let val = g.to_string();
            ctrl.motion.lock().wake();
            ctrl.wake_motion_timer();
            ctrl.update_settings_async(
                move |s| s.glow_intensity = val,
                |c, w, ns| {
                    c.apply_theme_to_window(w, &ns);
                    c.sync_settings_to_window(w, &ns, false);
                    c.refresh_telemetry_and_sparkline(w);
                    w.window().request_redraw();
                },
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_set_card_density(move |d| {
            let val = d.to_string();
            ctrl.update_settings_async(
                move |s| s.card_density = val,
                |c, w, ns| {
                    c.apply_theme_to_window(w, &ns);
                    c.sync_settings_to_window(w, &ns, false);
                },
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_set_notifications(move |v| {
            ctrl.update_settings_async(
                move |s| s.notifications = v,
                |c, w, ns| c.sync_settings_to_window(w, &ns, false),
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_set_show_speed_graph(move |v| {
            ctrl.update_settings_async(
                move |s| s.show_speed_graph = v,
                |c, w, ns| {
                    c.sync_settings_to_window(w, &ns, false);
                    c.refresh_telemetry_and_sparkline(w);
                },
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_set_close_to_tray(move |v| {
            ctrl.update_settings_async(
                move |s| s.close_to_tray = v,
                |c, w, ns| c.sync_settings_to_window(w, &ns, false),
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_set_minimize_to_tray(move |v| {
            ctrl.update_settings_async(
                move |s| s.minimize_to_tray = v,
                |c, w, ns| c.sync_settings_to_window(w, &ns, false),
            );
        });

        // ── Storage & Extraction ──────────────────────────────────────────
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        ss.on_browse_download_dir(move || {
            let tr = ctrl.translator();
            let title = tr.t_or(
                "dialog.select_download_dir",
                "Choose Default Download Directory",
            );
            let cur = PathBuf::from(ctrl.engine.get_settings().download_dir);
            let win_opt = weak.upgrade();
            let mut dlg = new_file_dialog(win_opt.as_ref(), title);
            if cur.is_dir() {
                dlg = dlg.set_directory(&cur);
            }
            let c = Arc::clone(&ctrl);
            ctrl.rt.spawn(async move {
                if let Some(dir) = dlg.pick_folder().await {
                    let p = dir.path().to_string_lossy().into_owned();
                    c.update_settings_async(
                        move |s| s.download_dir = p,
                        |c2, w, ns| {
                            c2.sync_settings_to_window(w, &ns, false);
                            c2.refresh_telemetry_and_sparkline(w);
                        },
                    );
                }
            });
        });

        // Preserve spaces while typing and never overwrite SettingsStore.settings mid-typing!
        let ctrl = Arc::clone(self);
        ss.on_set_download_dir(move |d| {
            if d.is_empty() {
                return;
            }
            let val = d.to_string();
            let c = Arc::clone(&ctrl);
            ctrl.run_bg_db(move |eng| {
                if let Err(err) = eng.update_settings(|s| s.download_dir = val) {
                    tracing::warn!("Failed to persist download directory: {err}");
                    let fallback = eng.get_settings();
                    let tr = c.translator();
                    c.push_toast(
                        "error",
                        tr.t_or("nav.settings", "Settings"),
                        tr.fmt_or(
                            "settings.save_failed",
                            "Failed to save settings: {error}",
                            &[("error", &err.to_string())],
                        ),
                        false,
                        "",
                        "",
                    );
                    let c2 = Arc::clone(&c);
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(w) = c2.window_weak.upgrade() {
                            c2.sync_settings_to_window(&w, &fallback, true);
                        }
                    });
                }
            });
        });

        let ctrl = Arc::clone(self);
        ss.on_set_auto_extract(move |v| {
            ctrl.update_settings_async(
                move |s| s.auto_extract = v,
                |c, w, ns| c.sync_settings_to_window(w, &ns, false),
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_set_delete_archive_after_extract(move |v| {
            ctrl.update_settings_async(
                move |s| s.delete_archive_after_extract = v,
                |c, w, ns| c.sync_settings_to_window(w, &ns, false),
            );
        });

        // ── Speed & Multi-Chunk ───────────────────────────────────────────
        let ctrl = Arc::clone(self);
        ss.on_set_max_concurrent(move |n| {
            let clamped = n.clamp(1, 10) as u32;
            ctrl.update_settings_async(
                move |s| s.max_concurrent = clamped,
                |c, w, ns| {
                    c.sync_settings_to_window(w, &ns, false);
                    c.refresh_telemetry_and_sparkline(w);
                },
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_set_chunks_per_download(move |n| {
            let clamped = n.clamp(1, 32) as u32;
            ctrl.update_settings_async(
                move |s| s.chunks_per_download = clamped,
                |c, w, ns| c.sync_settings_to_window(w, &ns, false),
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_set_speed_limit_kbps(move |k| {
            let val = k.max(0) as u64;
            ctrl.update_settings_async(
                move |s| s.speed_limit_kbps = val,
                |c, w, ns| {
                    w.global::<SettingsStore>()
                        .set_speed_limit_input(SharedString::from(ns.speed_limit_kbps.to_string()));
                    c.sync_settings_to_window(w, &ns, false);
                    c.refresh_telemetry_and_sparkline(w);
                },
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_set_speed_limit_text(move |txt| {
            let trimmed = txt.trim();
            let parsed = if trimmed.is_empty() {
                Some(0u64)
            } else {
                trimmed.parse::<u64>().ok()
            };
            if let Some(val) = parsed {
                ctrl.update_settings_async(
                    move |s| s.speed_limit_kbps = val,
                    |c, w, ns| {
                        let ss = w.global::<SettingsStore>();
                        let mut slint_s = ss.get_settings();
                        slint_s.speed_limit_kbps = ns.speed_limit_kbps.min(i32::MAX as u64) as i32;
                        ss.set_settings(slint_s);
                        c.refresh_telemetry_and_sparkline(w);
                    },
                );
            }
        });

        ss.on_is_invalid_uint(|txt, min_v, max_v, allow_empty| {
            !is_valid_settings_uint(txt.as_str(), min_v, max_v, allow_empty)
        });

        let ctrl = Arc::clone(self);
        ss.on_set_quota_auto_resume(move |v| {
            ctrl.update_settings_async(
                move |s| s.quota_auto_resume = v,
                |c, w, ns| c.sync_settings_to_window(w, &ns, false),
            );
        });

        // ── Archive Passwords ─────────────────────────────────────────────
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        ss.on_add_archive_password(move |pw| {
            if pw.trim().is_empty() {
                return;
            }
            let raw = pw.to_string();
            ctrl.update_settings_async(
                move |s| {
                    merge_archive_passwords(&mut s.archive_passwords, &raw);
                },
                |c, w, ns| c.sync_settings_to_window(w, &ns, false),
            );
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        ss.on_remove_archive_password(move |pw| {
            let target = pw.to_string();
            ctrl.update_settings_async(
                move |s| s.archive_passwords.retain(|x| x != &target),
                |c, w, ns| c.sync_settings_to_window(w, &ns, false),
            );
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        ss.on_clear_archive_passwords(move || {
            if !ctrl.state.lock().is_armed(ConfirmKey::ClearPasswords, None) {
                ctrl.arm_confirmation(ConfirmKey::ClearPasswords, None);
                if let Some(w) = weak.upgrade() {
                    ctrl.sync_armed_flags(&w);
                }
            } else {
                ctrl.state.lock().disarm(ConfirmKey::ClearPasswords);
                ctrl.update_settings_async(
                    |s| s.archive_passwords.clear(),
                    |c, w, ns| {
                        c.sync_armed_flags(w);
                        c.sync_settings_to_window(w, &ns, false);
                    },
                );
                if let Some(w) = weak.upgrade() {
                    w.invoke_restore_key_focus();
                }
            }
        });

        // ── Proxies & IP Rotation ─────────────────────────────────────────
        let ctrl = Arc::clone(self);
        ss.on_set_proxy_mode(move |m| {
            let val = m.to_string();
            ctrl.update_settings_async(
                move |s| s.proxy_mode = val,
                |c, w, ns| {
                    c.sync_settings_to_window(w, &ns, false);
                    c.refresh_proxies_view(w);
                    c.refresh_telemetry_and_sparkline(w);
                },
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_add_proxy_preset(move |preset| {
            let mapped = match preset.as_str() {
                "tor" => "tor_local",
                "socks5" => "socks5_local",
                "mullvad" => "mullvad_wg",
                "clash" => "clash_local",
                "v2ray" => "v2ray_local",
                "warp" => "warp_local",
                other => other,
            }
            .to_string();
            let c = Arc::clone(&ctrl);
            ctrl.run_bg_db(move |eng| {
                let tr = c.translator();
                match eng.add_proxy_preset(&mapped) {
                    Ok(Some(added)) => {
                        c.push_toast(
                            "success",
                            tr.t_or("toast.proxy_added", "Proxy Added"),
                            format!("{} ({})", added.display_label(), added.redacted_url()),
                            false,
                            "",
                            "",
                        );
                    }
                    Ok(None) => {
                        c.push_toast(
                            "info",
                            tr.t_or("proxy.card_title", "Proxies & IP Rotation"),
                            tr.t_or(
                                "toast.proxy_already_present",
                                "This preset proxy is already in your pool.",
                            ),
                            false,
                            "",
                            "",
                        );
                    }
                    Err(e) => {
                        c.push_toast(
                            "error",
                            tr.t_or("proxy.card_title", "Proxies & IP Rotation"),
                            e.to_string(),
                            false,
                            "",
                            "",
                        );
                    }
                }
            });
        });

        let ctrl = Arc::clone(self);
        ss.on_add_bulk_proxies(move |bulk| {
            let raw = bulk.to_string();
            let c = Arc::clone(&ctrl);
            ctrl.run_bg_db(move |eng| {
                let tr = c.translator();
                match eng.add_proxies_from_text(&raw) {
                    Ok(added) if !added.is_empty() => {
                        c.push_toast(
                            "success",
                            tr.t_or("toast.proxy_added", "Proxy Added"),
                            tr.fmt_or(
                                "toast.proxy_added_msg",
                                "Added {count} proxy endpoint(s) to pool.",
                                &[("count", &added.len().to_string())],
                            ),
                            false,
                            "",
                            "",
                        );
                    }
                    Ok(_) => {
                        c.push_toast(
                            "warning",
                            tr.t_or("proxy.card_title", "Proxies & IP Rotation"),
                            tr.fmt_or(
                                "toast.proxy_added_msg",
                                "Added {count} proxy endpoint(s) to pool.",
                                &[("count", "0")],
                            ),
                            false,
                            "",
                            "",
                        );
                    }
                    Err(e) => {
                        c.push_toast(
                            "error",
                            tr.t_or("proxy.card_title", "Proxies & IP Rotation"),
                            e.to_string(),
                            false,
                            "",
                            "",
                        );
                    }
                }
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        ss.on_scan_local_proxies(move || {
            if let Some(w) = weak.upgrade() {
                w.global::<SettingsStore>().set_proxy_scanning(true);
                w.invoke_restore_key_focus();
            }
            let c = Arc::clone(&ctrl);
            ctrl.rt.spawn(async move {
                let found = c.engine.scan_local_proxies().await;
                let c2 = Arc::clone(&c);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = c2.window_weak.upgrade() {
                        w.global::<SettingsStore>().set_proxy_scanning(false);
                    }
                });
                let tr = c.translator();
                if found.is_empty() {
                    c.push_toast(
                        "info",
                        tr.t_or("toast.proxy_scan_done", "Local Proxy Scan Complete"),
                        tr.t_or(
                            "toast.proxy_scan_none_msg",
                            "No new active local SOCKS5/HTTP listeners found.",
                        ),
                        false,
                        "",
                        "",
                    );
                } else {
                    c.push_toast(
                        "success",
                        tr.t_or("toast.proxy_scan_done", "Local Proxy Scan Complete"),
                        tr.fmt_or(
                            "toast.proxy_scan_found_msg",
                            "Discovered {count} local proxy listener(s).",
                            &[("count", &found.len().to_string())],
                        ),
                        false,
                        "",
                        "",
                    );
                }
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        ss.on_test_all_proxies(move || {
            {
                let mut st = ctrl.state.lock();
                let ids: Vec<String> = st.last_proxies.iter().map(|p| p.id.clone()).collect();
                for id in ids {
                    st.testing_proxy_ids.insert(id);
                }
            }
            if let Some(w) = weak.upgrade() {
                w.global::<SettingsStore>().set_proxy_testing_all(true);
                ctrl.refresh_proxies_view(&w);
                w.invoke_restore_key_focus();
            }
            let c = Arc::clone(&ctrl);
            ctrl.rt.spawn(async move {
                let results = c.engine.test_all_proxies().await;
                let ok_cnt = results.iter().filter(|r| r.ok).count();
                let total = results.len();
                c.state.lock().testing_proxy_ids.clear();
                let c2 = Arc::clone(&c);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = c2.window_weak.upgrade() {
                        w.global::<SettingsStore>().set_proxy_testing_all(false);
                        c2.refresh_proxies_view(&w);
                    }
                });
                let tr = c.translator();
                c.push_toast(
                    if ok_cnt > 0 { "success" } else { "warning" },
                    tr.t_or("toast.proxy_test_done", "Proxy Health Check Complete"),
                    tr.fmt_or(
                        "toast.proxy_test_done_msg",
                        "{ok} / {total} proxy endpoint(s) reachable.",
                        &[("ok", &ok_cnt.to_string()), ("total", &total.to_string())],
                    ),
                    false,
                    "",
                    "",
                );
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        ss.on_clear_all_proxies(move || {
            if !ctrl.state.lock().is_armed(ConfirmKey::ClearProxies, None) {
                ctrl.arm_confirmation(ConfirmKey::ClearProxies, None);
                if let Some(w) = weak.upgrade() {
                    ctrl.sync_armed_flags(&w);
                }
            } else {
                ctrl.state.lock().disarm(ConfirmKey::ClearProxies);
                ctrl.run_bg_db(|eng| {
                    let _ = eng.clear_all_proxies();
                });
                if let Some(w) = weak.upgrade() {
                    ctrl.sync_armed_flags(&w);
                    w.invoke_restore_key_focus();
                }
            }
        });

        let ctrl = Arc::clone(self);
        ss.on_toggle_proxy_enabled(move |id, enabled| {
            let pid = id.to_string();
            ctrl.run_bg_db(move |eng| {
                let _ = eng.toggle_proxy(&pid, enabled);
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        ss.on_test_single_proxy(move |id| {
            let id_str = id.to_string();
            ctrl.state.lock().testing_proxy_ids.insert(id_str.clone());
            if let Some(w) = weak.upgrade() {
                ctrl.refresh_proxies_view(&w);
            }
            let c = Arc::clone(&ctrl);
            ctrl.rt.spawn(async move {
                let res = c.engine.test_single_proxy(&id_str).await;
                c.state.lock().testing_proxy_ids.remove(&id_str);
                let c2 = Arc::clone(&c);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = c2.window_weak.upgrade() {
                        c2.refresh_proxies_view(&w);
                    }
                });
                let tr = c.translator();
                if res.ok {
                    let lat = res
                        .latency_ms
                        .map(|ms| format!(" ({ms} ms)"))
                        .unwrap_or_default();
                    c.push_toast(
                        "success",
                        tr.t_or("toast.proxy_test_done", "Proxy Health Check Complete"),
                        format!("{}{lat}", res.ip),
                        false,
                        "",
                        "",
                    );
                } else {
                    c.push_toast(
                        "error",
                        tr.t_or("proxy.row.error", "Unreachable"),
                        res.error,
                        false,
                        "",
                        "",
                    );
                }
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        ss.on_remove_proxy(move |id| {
            let pid = id.to_string();
            ctrl.run_bg_db(move |eng| {
                let _ = eng.remove_proxy(&pid);
            });
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        ss.on_set_proxy_bypass_debrid(move |v| {
            ctrl.update_settings_async(
                move |s| s.proxy_bypass_debrid = v,
                |c, w, ns| c.sync_settings_to_window(w, &ns, false),
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_set_proxy_capture_affinity(move |v| {
            ctrl.update_settings_async(
                move |s| s.proxy_capture_affinity = v,
                |c, w, ns| c.sync_settings_to_window(w, &ns, false),
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_set_capture_auto_advance(move |v| {
            ctrl.update_settings_async(
                move |s| s.capture_auto_advance = v,
                |c, w, ns| c.sync_settings_to_window(w, &ns, false),
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_set_dual_stack_failover(move |v| {
            ctrl.update_settings_async(
                move |s| s.dual_stack_failover = v,
                |c, w, ns| c.sync_settings_to_window(w, &ns, false),
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_set_auto_discover_proxies(move |v| {
            ctrl.update_settings_async(
                move |s| s.auto_discover_local_proxies = v,
                |c, w, ns| c.sync_settings_to_window(w, &ns, false),
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_set_proxy_hosts_filter(move |f| {
            let val = f.to_string();
            ctrl.run_bg_db(move |eng| {
                let _ = eng.update_settings(|s| s.proxy_hosts_filter = val);
            });
        });

        let ctrl = Arc::clone(self);
        ss.on_set_reconnect_enabled(move |v| {
            ctrl.update_settings_async(
                move |s| s.reconnect_enabled = v,
                |c, w, ns| c.sync_settings_to_window(w, &ns, false),
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_set_reconnect_wait_active(move |v| {
            ctrl.update_settings_async(
                move |s| s.reconnect_wait_for_active = v,
                |c, w, ns| c.sync_settings_to_window(w, &ns, false),
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_set_reconnect_command(move |cmd| {
            let val = cmd.to_string();
            ctrl.run_bg_db(move |eng| {
                let _ = eng.update_settings(|s| s.reconnect_command = val);
            });
        });

        let ctrl = Arc::clone(self);
        ss.on_test_reconnect_command(move || {
            let c = Arc::clone(&ctrl);
            let tr = ctrl.translator();
            ctrl.push_toast(
                "info",
                tr.t_or("proxy.reconnect.test_btn", "Test Reconnect"),
                tr.t_or(
                    "proxy.reconnect.enable",
                    "Enable VPN / Router Reconnect Fallback Command",
                ),
                false,
                "",
                "",
            );
            ctrl.rt.spawn(async move {
                c.flush_db_worker().await;
                let res = c.engine.test_reconnect().await;
                let tr2 = c.translator();
                if res.ok {
                    c.push_toast(
                        "success",
                        tr2.t_or("toast.reconnect_ok", "Reconnect Succeeded"),
                        res.message,
                        false,
                        "",
                        "",
                    );
                } else {
                    c.push_toast(
                        "error",
                        tr2.t_or("toast.reconnect_failed", "Reconnect Failed"),
                        res.message,
                        false,
                        "",
                        "",
                    );
                }
            });
        });

        // ── Browser Capture & Cookies ─────────────────────────────────────
        let ctrl = Arc::clone(self);
        ss.on_set_auto_open_capture(move |v| {
            ctrl.update_settings_async(
                move |s| s.auto_open_capture = v,
                |c, w, ns| c.sync_settings_to_window(w, &ns, false),
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_set_capture_browser(move |b| {
            let val = b.to_string();
            ctrl.update_settings_async(
                move |s| s.capture_browser = val,
                |c, w, ns| {
                    c.sync_settings_to_window(w, &ns, false);
                    c.refresh_capture_browser_status(w);
                },
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_clear_capture_session(move || {
            let c = Arc::clone(&ctrl);
            ctrl.rt.spawn(async move {
                let tr = c.translator();
                match c.engine.capture_clear_session().await {
                    Ok(()) => {
                        c.push_toast(
                            "success",
                            tr.t_or("settings.browser.clear_session", "Clear Session"),
                            tr.t_or(
                                "toast.session_cleared",
                                "Cleared persistent capture cookies and browser profile.",
                            ),
                            false,
                            "",
                            "",
                        );
                    }
                    Err(e) => {
                        c.push_toast(
                            "error",
                            tr.t_or("settings.browser.clear_session", "Clear Session"),
                            e.to_string(),
                            false,
                            "",
                            "",
                        );
                    }
                }
            });
        });

        let ctrl = Arc::clone(self);
        ss.on_set_cookies_browser(move |b| {
            let val = b.to_string();
            let was_file = ctrl.engine.get_settings().cookies_browser == "file";
            let hid_file_input = was_file && val != "file";
            ctrl.update_settings_async(
                move |s| s.cookies_browser = val,
                move |c, w, ns| {
                    w.global::<SettingsStore>()
                        .set_cookies_status_text(SharedString::default());
                    c.sync_settings_to_window(w, &ns, false);
                    if hid_file_input {
                        w.invoke_restore_key_focus();
                    }
                },
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_set_cookies_file(move |p| {
            let val = p.to_string();
            ctrl.run_bg_db(move |eng| {
                let _ = eng.update_settings(|s| s.cookies_file = val);
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        ss.on_browse_cookies_file(move || {
            let tr = ctrl.translator();
            let title = tr.t_or(
                "dialog.select_cookies_title",
                "Select Netscape cookies.txt File",
            );
            let win_opt = weak.upgrade();
            let dlg = new_file_dialog(win_opt.as_ref(), title).add_filter("Cookies", &["txt"]);
            let c = Arc::clone(&ctrl);
            ctrl.rt.spawn(async move {
                if let Some(file) = dlg.pick_file().await {
                    let p = file.path().to_string_lossy().into_owned();
                    c.update_settings_async(
                        move |s| {
                            s.cookies_browser = "file".into();
                            s.cookies_file = p;
                        },
                        |c2, w, ns| c2.sync_settings_to_window(w, &ns, false),
                    );
                }
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        ss.on_test_cookies(move || {
            if let Some(w) = weak.upgrade() {
                w.global::<SettingsStore>().set_cookies_testing(true);
                w.invoke_restore_key_focus();
            }
            let c = Arc::clone(&ctrl);
            ctrl.rt.spawn(async move {
                c.flush_db_worker().await;
                let res = c.engine.test_cookies().await;
                let weak2 = c.window_weak.clone();
                let msg = res.message.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = weak2.upgrade() {
                        let ss = w.global::<SettingsStore>();
                        ss.set_cookies_testing(false);
                        ss.set_cookies_status_text(SharedString::from(&msg));
                    }
                });
                let tr = c.translator();
                c.push_toast(
                    if res.ok { "success" } else { "warning" },
                    tr.t_or("settings.browser.test_cookies", "Test Cookies"),
                    res.message,
                    false,
                    "",
                    "",
                );
            });
        });

        // ── LinkGrabber & Media ───────────────────────────────────────────
        let ctrl = Arc::clone(self);
        ss.on_set_clipboard_monitor(move |v| {
            // Notify clipboard actor immediately so enable re-seeds and disable sleeps at 0 wakeups!
            ctrl.clipboard.set_enabled(v);
            ctrl.update_settings_async(
                move |s| s.clipboard_monitor = v,
                |c, w, ns| c.sync_settings_to_window(w, &ns, false),
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_set_deep_page_scan(move |v| {
            ctrl.update_settings_async(
                move |s| s.deep_page_scan = v,
                |c, w, ns| c.sync_settings_to_window(w, &ns, false),
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_set_auto_start_direct(move |v| {
            ctrl.update_settings_async(
                move |s| s.auto_start_direct = v,
                |c, w, ns| c.sync_settings_to_window(w, &ns, false),
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_set_default_quality(move |q| {
            let mapped = match q.as_str() {
                "mp3" => "audio_mp3",
                "flac" => "audio_flac",
                other => other,
            }
            .to_string();
            ctrl.update_settings_async(
                move |s| s.default_quality = mapped,
                |c, w, ns| c.sync_settings_to_window(w, &ns, false),
            );
        });

        // ── BitTorrent ────────────────────────────────────────────────────
        let ctrl = Arc::clone(self);
        ss.on_set_torrent_engine(move |e| {
            let mapped = match e.as_str() {
                "librqbit" | "libtorrent" => "native",
                "aria2" => "aria2c",
                other => other,
            }
            .to_string();
            ctrl.update_settings_async(
                move |s| s.torrent_engine = mapped,
                |c, w, ns| {
                    c.sync_settings_to_window(w, &ns, false);
                    c.refresh_torrent_status(w);
                },
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_set_torrent_upload_limit_text(move |txt| {
            let trimmed = txt.trim();
            let val = if trimmed.is_empty() {
                Some(0u64)
            } else {
                trimmed.parse::<u64>().ok()
            };
            if let Some(v) = val {
                ctrl.update_settings_async(
                    move |s| s.torrent_upload_limit_kbps = v,
                    move |c, w, ns| {
                        let ss = w.global::<SettingsStore>();
                        if v > ns.torrent_upload_limit_kbps {
                            ss.set_torrent_upload_input(SharedString::from(
                                ns.torrent_upload_limit_kbps.to_string(),
                            ));
                        }
                        c.sync_settings_to_window(w, &ns, false);
                    },
                );
            }
        });

        let ctrl = Arc::clone(self);
        ss.on_set_torrent_seed_ratio(move |r| {
            let ratio = if r.as_str() == "unlimited" {
                999.0
            } else {
                r.trim().parse::<f64>().unwrap_or(0.0).max(0.0)
            };
            ctrl.update_settings_async(
                move |s| s.torrent_seed_ratio = ratio,
                |c, w, ns| c.sync_settings_to_window(w, &ns, false),
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_set_torrent_seed_time_text(move |txt| {
            let trimmed = txt.trim();
            let val = if trimmed.is_empty() {
                Some(0u32)
            } else {
                trimmed.parse::<u32>().ok()
            };
            if let Some(v) = val {
                ctrl.update_settings_async(
                    move |s| s.torrent_seed_time_mins = v,
                    move |c, w, ns| {
                        let ss = w.global::<SettingsStore>();
                        if v > ns.torrent_seed_time_mins {
                            ss.set_torrent_seed_time_input(SharedString::from(
                                ns.torrent_seed_time_mins.to_string(),
                            ));
                        }
                        c.sync_settings_to_window(w, &ns, false);
                    },
                );
            }
        });

        let ctrl = Arc::clone(self);
        ss.on_set_torrent_max_peers_text(move |txt| {
            if let Some(v) = parse_torrent_max_peers(txt.as_str()) {
                ctrl.update_settings_async(
                    move |s| s.torrent_max_peers = v,
                    move |c, w, ns| {
                        c.sync_settings_to_window(w, &ns, false);
                    },
                );
            }
        });

        let ctrl = Arc::clone(self);
        ss.on_set_torrent_listen_port_text(move |txt| {
            if let Some(v) = parse_torrent_listen_port(txt.as_str()) {
                ctrl.update_settings_async(
                    move |s| s.torrent_listen_port = v,
                    move |c, w, ns| {
                        c.sync_settings_to_window(w, &ns, false);
                    },
                );
            }
        });

        let ctrl = Arc::clone(self);
        ss.on_set_torrent_dht(move |v| {
            ctrl.update_settings_async(
                move |s| s.torrent_enable_dht = v,
                |c, w, ns| c.sync_settings_to_window(w, &ns, false),
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_set_torrent_encryption(move |v| {
            ctrl.update_settings_async(
                move |s| s.torrent_require_encryption = v,
                |c, w, ns| c.sync_settings_to_window(w, &ns, false),
            );
        });

        let ctrl = Arc::clone(self);
        ss.on_set_torrent_sequential(move |v| {
            ctrl.update_settings_async(
                move |s| s.torrent_sequential = v,
                |c, w, ns| c.sync_settings_to_window(w, &ns, false),
            );
        });

        // ── Debrid & Multi-Hoster ─────────────────────────────────────────
        let ctrl = Arc::clone(self);
        ss.on_set_debrid_provider(move |p| {
            let val = p.to_string();
            ctrl.update_settings_async(
                move |s| s.debrid_provider = val,
                |c, w, ns| {
                    let ss = w.global::<SettingsStore>();
                    ss.set_debrid_connected(false);
                    ss.set_debrid_status_text(SharedString::default());
                    c.sync_settings_to_window(w, &ns, false);
                    c.refresh_telemetry_and_sparkline(w);
                    if ns.debrid_provider == "none" {
                        w.invoke_restore_key_focus();
                    }
                },
            );
        });

        // Do NOT overwrite SettingsStore.settings mid-typing on Debrid API key!
        let ctrl = Arc::clone(self);
        ss.on_set_debrid_api_key(move |k| {
            let val = k.to_string();
            ctrl.update_settings_async(
                move |s| s.debrid_api_key = val,
                |c, w, _| {
                    let ss = w.global::<SettingsStore>();
                    ss.set_debrid_connected(false);
                    ss.set_debrid_status_text(SharedString::default());
                    c.refresh_telemetry_and_sparkline(w);
                },
            );
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        ss.on_test_debrid_key(move || {
            if let Some(w) = weak.upgrade() {
                w.global::<SettingsStore>().set_debrid_testing(true);
                w.invoke_restore_key_focus();
            }
            let c = Arc::clone(&ctrl);
            ctrl.rt.spawn(async move {
                c.flush_db_worker().await;
                let status = c.engine.test_debrid().await;
                let tr = c.translator();
                let connected = status.ok;
                let msg = if status.ok {
                    if !status.username.is_empty() {
                        tr.fmt_or(
                            "debrid.connected_as",
                            "Connected as {user} ({info})",
                            &[("user", &status.username), ("info", &status.message)],
                        )
                    } else {
                        status.message.clone()
                    }
                } else {
                    status.message.clone()
                };
                let weak2 = c.window_weak.clone();
                let msg2 = msg.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = weak2.upgrade() {
                        let ss = w.global::<SettingsStore>();
                        ss.set_debrid_testing(false);
                        ss.set_debrid_connected(connected);
                        ss.set_debrid_status_text(SharedString::from(&msg2));
                    }
                });
                c.push_toast(
                    if connected { "success" } else { "error" },
                    if connected {
                        tr.t_or("settings.debrid.connected", "Connected")
                    } else {
                        tr.t_or("settings.debrid.title", "Debrid & Multi-Hoster")
                    },
                    msg,
                    false,
                    "",
                    "",
                );
            });
        });

        let ctrl = Arc::clone(self);
        ss.on_set_premium_multi_chunk(move |v| {
            ctrl.update_settings_async(
                move |s| s.premium_multi_chunk = v,
                |c, w, ns| c.sync_settings_to_window(w, &ns, false),
            );
        });
    }
}
