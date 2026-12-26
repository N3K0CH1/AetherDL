// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Synchronizes all reactive `Tr` Slint properties with `aether-i18n` for instant
//! zero-restart switching across all 12 supported languages.
//!
//! All 500 static & emoji-stripped bindings are code-generated from `i18n_bindings.toml`
//! and `crates/aether-i18n/locales/en.json` inside `build.rs`, guaranteeing compile-time key
//! validation and eliminating manual 1:1 boilerplate. Only the 14 template/composite
//! strings live below.

use aether_i18n::Translator;
use slint::{ComponentHandle, SharedString};

use crate::{AppTray, AppWindow, Tr};

include!(concat!(env!("OUT_DIR"), "/i18n_sync_generated.rs"));

/// Push translated tray menu strings into `AppTray`'s own `Tr` global instance.
pub fn apply_tray_translations(tray: &AppTray, tr: Translator) {
    let g = tray.global::<Tr>();
    let s =
        |key: &str, fallback: &str| -> SharedString { SharedString::from(tr.t_or(key, fallback)) };
    let show_app = format!("{} AetherDL", tr.t_or("common.show", "Show"));
    g.set_tray_show(SharedString::from(tr.t_or("tray.show", &show_app)));
    g.set_tray_paste_grab(s("omnibar.paste_grab", "Paste & Grab"));
    g.set_tray_start_all(s("dl.start_all", "Start All"));
    g.set_tray_pause_all(s("dl.pause_all", "Pause All"));
    g.set_tray_quit(s("menu.file.quit", "Quit AetherDL"));
}

/// Push every translated UI string from `aether-i18n` into the Slint `Tr` global.
pub fn apply_translations(window: &AppWindow, tr: Translator) {
    let g = window.global::<Tr>();
    apply_generated_translations(&g, tr);

    // ── Composite / Template-split `Tr` Properties (14 custom bindings) ───
    g.set_app_name(SharedString::from("AetherDL"));

    let via_tmpl = tr.t_or("dl.card.via_route", "Via: {route}");
    let via_prefix = via_tmpl.split("{route}").next().unwrap_or("Via: ");
    g.set_via_prefix(SharedString::from(via_prefix));

    g.set_dl_confirm_clear_done(SharedString::from(tr.fmt_or(
        "dl.confirm_remove_done",
        "Remove {count} from list?",
        &[("count", "0")],
    )));
    g.set_history_confirm_clear(SharedString::from(tr.fmt_or(
        "dl.confirm_remove_done",
        "Remove {count} from list?",
        &[("count", "0")],
    )));
    g.set_grabber_confirm_clear(SharedString::from(tr.fmt_or(
        "grabber.confirm_clear",
        "Confirm Clear ({count})?",
        &[("count", "0")],
    )));
    g.set_proxy_confirm_clear(SharedString::from(tr.fmt_or(
        "proxy.btn_clear_confirm",
        "Clear All ({count})?",
        &[("count", "0")],
    )));

    let chunk_tmpl = tr.t_or("inspector.chunk_num", "Chunk {num}");
    let chunk_prefix = chunk_tmpl.split("{num}").next().unwrap_or("Chunk").trim();
    g.set_inspector_chunk_prefix(SharedString::from(if chunk_prefix.is_empty() {
        "Chunk"
    } else {
        chunk_prefix
    }));

    let chunks_heading = tr
        .t_or("inspector.parallel_chunks", "PARALLEL CHUNK CONNECTIONS")
        .replace(" ({count})", "")
        .replace("({count})", "")
        .trim()
        .to_string();
    g.set_inspector_chunks_title(SharedString::from(chunks_heading));

    let show_app = format!("{} AetherDL", tr.t_or("common.show", "Show"));
    g.set_tray_show(SharedString::from(tr.t_or("tray.show", &show_app)));

    let split_tpl = |key: &str, fallback: &str, marker: &str| -> (SharedString, SharedString) {
        let raw = tr.t_or(key, fallback);
        if let Some((pre, suf)) = raw.split_once(marker) {
            (SharedString::from(pre), SharedString::from(suf))
        } else {
            (
                SharedString::from(format!("{raw} ")),
                SharedString::default(),
            )
        }
    };
    let (paste_pre, paste_suf) = split_tpl("omnibar.paste_host", "Paste {host}", "{host}");
    g.set_omnibar_paste_prefix(paste_pre);
    g.set_omnibar_paste_suffix(paste_suf);

    let (paste_tip_pre, paste_tip_suf) = split_tpl(
        "omnibar.paste_host_tooltip",
        "1-click grab link from clipboard ({host})",
        "{host}",
    );
    g.set_omnibar_paste_tooltip_prefix(paste_tip_pre);
    g.set_omnibar_paste_tooltip_suffix(paste_tip_suf);

    let (route_tip_pre, route_tip_suf) = split_tpl(
        "titlebar.route_tooltip",
        "Privacy & Proxy Route ({route}) — Click to configure",
        "{route}",
    );
    g.set_titlebar_route_tooltip_prefix(route_tip_pre);
    g.set_titlebar_route_tooltip_suffix(route_tip_suf);
}
