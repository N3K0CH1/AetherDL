// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Unit tests for `UiController` projection, diffing, multi-select, keyboard navigation,
//! LRU thumbnail cache, geometry restoration, sparkline dirty-checking, and modal state rules.

use std::collections::HashSet;
use std::rc::Rc;

use aether_core::models::{
    AppSettings, DownloadItem, DownloadStatus, EngineStatusRow, GrabbedItem, ProxySummary,
};
use aether_engine::{EngineSnapshot, GrabberSnapshot};
use aether_i18n::Translator;
use slint::{Model, ModelRc, SharedString, VecModel};

use super::downloads::{
    apply_multi_select_click, prune_keyboard_focus, prune_multi_selection, sort_downloads_filtered,
    step_grabber_keyboard_nav, step_keyboard_focus, visible_keyboard_focus_id,
};
use super::grabber::{
    LruCache, THUMB_CACHE_CAPACITY, THUMB_FAILED_TTL, complete_thumbnail_fetch,
    decode_thumbnail_rgba, grabber_item_matches_search, select_thumbnail_urls_bounded,
    try_reserve_thumbnail_fetch, visible_grabber_ready_ids, visible_grabber_selected_ready_ids,
};
use super::window::{
    GpuRestoreTextures, RestoredGeometry, clamp_restored_geometry, mark_gpu_hidden_for_tray,
    position_visible_on_monitors, prepare_gpu_restore_rebind,
};
use super::{
    DbJob, MAX_ACTIVE_TOASTS, MAX_EPHEMERAL_TOASTS, MotionGpuTexCache, Sha256JobSnapshot,
    SparklineKey, UiState, UiToast, build_universe_stars, check_speed_record_milestone,
    compute_sha_verify_state, compute_shift_range, download_row_eq, enqueue_toast,
    extract_display_host, flush_db_channel, format_torrent_engine_status, grabbed_row_eq,
    quota_row_eq, resolve_pw_modal_state, resolve_sha256_completion_ui,
    sync_download_rows_in_place, sync_grabbed_rows_in_place, sync_quota_rows_in_place,
};
use crate::gpu_renderer::GpuSharedState;
use crate::{ChunkBarData, DownloadRow, GrabbedRow, QuotaRow};

fn mk_toast(id: &str, kind: &str, title: &str, msg: &str, persistent: bool) -> UiToast {
    UiToast {
        id: id.into(),
        kind: kind.into(),
        title: title.into(),
        message: msg.into(),
        persistent,
        action_hint: String::new(),
        action_route: String::new(),
    }
}

fn mk_grabbed(id: &str, filename: &str, formats: &[&str]) -> GrabbedRow {
    let fmts: Vec<SharedString> = formats.iter().map(|s| SharedString::from(*s)).collect();
    GrabbedRow {
        id: SharedString::from(id),
        url: SharedString::from(format!("https://example.com/{filename}")),
        filename: SharedString::from(filename),
        package_name: SharedString::from("Pkg"),
        size_text: SharedString::from("10 MB"),
        engine: SharedString::from("http"),
        category: SharedString::from("archive"),
        status: SharedString::from("ready"),
        error: SharedString::default(),
        selected: true,
        is_kb_focused: false,
        thumbnail: slint::Image::default(),
        has_thumbnail: false,
        is_pkg_header: false,
        pkg_collapsed: false,
        pkg_count: 1,
        pkg_selected_count: 1,
        pkg_size_text: SharedString::default(),
        pkg_summary_text: SharedString::default(),
        speed_tier: SharedString::default(),
        route_label: SharedString::default(),
        is_live: false,
        live_from_start: false,
        meta_text: SharedString::default(),
        custom_dir: SharedString::default(),
        can_open_browser: false,
        formats: ModelRc::new(VecModel::from(fmts)),
        selected_format: SharedString::from("best"),
        containers: ModelRc::default(),
        selected_container: SharedString::default(),
        codecs: ModelRc::default(),
        selected_codec: SharedString::default(),
        has_media_options: !formats.is_empty(),
    }
}

#[test]
fn persistent_toasts_deduplicate_by_kind_and_message() {
    let mut toasts = Vec::new();
    assert!(enqueue_toast(
        &mut toasts,
        mk_toast(
            "1",
            "warning",
            "Archive Locked",
            "file.rar needs password",
            true
        )
    ));
    assert!(!enqueue_toast(
        &mut toasts,
        mk_toast(
            "2",
            "warning",
            "Archive Locked (Updated)",
            "file.rar needs password",
            true
        )
    ));
    assert_eq!(toasts.len(), 1);
    assert_eq!(toasts[0].id, "1");
    assert_eq!(toasts[0].title, "Archive Locked (Updated)");

    assert!(enqueue_toast(
        &mut toasts,
        mk_toast("3", "error", "Error", "file.rar needs password", true)
    ));
    assert_eq!(toasts.len(), 2);
}

#[test]
fn toast_queue_caps_ephemeral_and_total_active_toasts() {
    let mut toasts = Vec::new();
    for i in 0..8 {
        enqueue_toast(
            &mut toasts,
            mk_toast(
                &format!("e{i}"),
                "info",
                "Info",
                &format!("ephem {i}"),
                false,
            ),
        );
    }
    assert_eq!(toasts.len(), MAX_EPHEMERAL_TOASTS);
    assert_eq!(toasts[0].id, "e4");
    assert_eq!(toasts[3].id, "e7");

    for i in 0..4 {
        enqueue_toast(
            &mut toasts,
            mk_toast(
                &format!("p{i}"),
                "warning",
                "Warn",
                &format!("persist {i}"),
                true,
            ),
        );
    }
    assert_eq!(toasts.len(), MAX_ACTIVE_TOASTS);
    assert_eq!(toasts.iter().filter(|t| t.persistent).count(), 4);
    assert_eq!(toasts.iter().filter(|t| !t.persistent).count(), 2);

    for i in 4..10 {
        enqueue_toast(
            &mut toasts,
            mk_toast(
                &format!("p{i}"),
                "warning",
                "Warn",
                &format!("persist {i}"),
                true,
            ),
        );
    }
    assert_eq!(toasts.len(), MAX_ACTIVE_TOASTS);
    assert_eq!(toasts[0].id, "p4");
    assert_eq!(toasts[MAX_ACTIVE_TOASTS - 1].id, "p9");
}

#[test]
fn grabbed_row_eq_compares_nested_model_contents_by_value() {
    let a = mk_grabbed("g1", "video.mkv", &["2160p", "1080p", "720p"]);
    let b = mk_grabbed("g1", "video.mkv", &["2160p", "1080p", "720p"]);
    let c = mk_grabbed("g1", "video.mkv", &["1080p", "720p"]);
    assert!(grabbed_row_eq(&a, &b));
    assert!(!grabbed_row_eq(&a, &c));
}

#[test]
fn sync_grabbed_rows_in_place_handles_update_remove_insert_and_reorder() {
    let model = VecModel::from(vec![
        mk_grabbed("g1", "one.zip", &[]),
        mk_grabbed("g2", "two.mkv", &["1080p", "720p"]),
        mk_grabbed("g3", "three.iso", &[]),
    ]);

    let mut g2_mod = mk_grabbed("g2", "two.mkv", &["1080p", "720p"]);
    g2_mod.selected = false;
    assert!(!sync_grabbed_rows_in_place(
        &model,
        vec![
            mk_grabbed("g1", "one.zip", &[]),
            g2_mod,
            mk_grabbed("g3", "three.iso", &[]),
        ],
    ));
    assert_eq!(model.row_count(), 3);
    assert!(model.row_data(0).unwrap().selected);
    assert!(!model.row_data(1).unwrap().selected);
    assert!(model.row_data(2).unwrap().selected);

    assert!(!sync_grabbed_rows_in_place(
        &model,
        vec![
            mk_grabbed("g2", "two.mkv", &["1080p", "720p"]),
            mk_grabbed("g3", "three.iso", &[]),
            mk_grabbed("g4", "four.tar.gz", &[]),
        ],
    ));
    assert_eq!(model.row_count(), 3);
    assert_eq!(model.row_data(0).unwrap().id.as_str(), "g2");
    assert_eq!(model.row_data(2).unwrap().id.as_str(), "g4");

    assert!(sync_grabbed_rows_in_place(
        &model,
        vec![
            mk_grabbed("g4", "four.tar.gz", &[]),
            mk_grabbed("g2", "two.mkv", &["1080p", "720p"]),
        ],
    ));
    assert_eq!(model.row_count(), 2);
    assert_eq!(model.row_data(0).unwrap().id.as_str(), "g4");
    assert_eq!(model.row_data(1).unwrap().id.as_str(), "g2");
}

#[test]
fn sha_verify_state_handles_case_whitespace_and_empty() {
    assert_eq!(compute_sha_verify_state("", "abc"), "");
    assert_eq!(compute_sha_verify_state("abc", ""), "");
    assert_eq!(compute_sha_verify_state("ABCDEF", "  abcdef \n"), "match");
    assert_eq!(compute_sha_verify_state("abcdef", "123456"), "mismatch");
}

fn sample_torrent_engines() -> Vec<EngineStatusRow> {
    vec![
        EngineStatusRow {
            id: "native".into(),
            name: "Native BitTorrent (librqbit)".into(),
            role: "Built-in".into(),
            available: true,
            version: "librqbit 8.1.1".into(),
            install_hint: "Built-in (always ready)".into(),
        },
        EngineStatusRow {
            id: "qbittorrent".into(),
            name: "qBittorrent (libtorrent-rasterbar)".into(),
            role: "Headless daemon".into(),
            available: false,
            version: "Not installed".into(),
            install_hint: "sudo pacman -S qbittorrent-nox".into(),
        },
        EngineStatusRow {
            id: "transmission".into(),
            name: "Transmission Daemon".into(),
            role: "JSON-RPC daemon".into(),
            available: true,
            version: "4.0.6".into(),
            install_hint: "sudo apt install transmission-daemon".into(),
        },
        EngineStatusRow {
            id: "rtorrent".into(),
            name: "rTorrent (libtorrent-rakshasa)".into(),
            role: "SCGI daemon".into(),
            available: false,
            version: "Not installed".into(),
            install_hint: "sudo apt install rtorrent".into(),
        },
        EngineStatusRow {
            id: "aria2c".into(),
            name: "aria2c RPC".into(),
            role: "aria2c JSON-RPC".into(),
            available: true,
            version: "1.37.0".into(),
            install_hint: "sudo apt install aria2".into(),
        },
    ]
}

#[test]
fn format_torrent_engine_status_matches_selected_and_only_falls_back_in_auto() {
    let tr = Translator::new("en");
    let engines = sample_torrent_engines();

    let (badge, sub, ok) = format_torrent_engine_status("auto", &engines, tr);
    assert!(ok);
    assert_eq!(badge, "Native BitTorrent (librqbit) ready");
    assert!(sub.contains("Native BitTorrent (librqbit)"));
    assert!(sub.contains("3 engine(s) installed"));

    let (badge, sub, ok) = format_torrent_engine_status("qbittorrent", &engines, tr);
    assert!(!ok);
    assert_eq!(badge, "Engine missing");
    assert!(sub.contains("qBittorrent"));
    assert!(sub.contains("Not installed"));
    assert!(sub.contains("qbittorrent-nox"));
    assert!(!sub.contains("librqbit"));

    let (badge, sub, ok) = format_torrent_engine_status("rtorrent", &engines, tr);
    assert!(!ok);
    assert_eq!(badge, "Engine missing");
    assert!(sub.contains("rTorrent"));

    let (badge, sub, ok) = format_torrent_engine_status("transmission", &engines, tr);
    assert!(ok);
    assert_eq!(badge, "Transmission Daemon ready");
    assert!(sub.contains("4.0.6"));

    let (badge, sub, ok) = format_torrent_engine_status("aria2", &engines, tr);
    assert!(ok);
    assert_eq!(badge, "aria2c RPC ready");
    assert!(sub.contains("1.37.0"));

    let (badge, _, ok) = format_torrent_engine_status("librqbit", &engines, tr);
    assert!(ok);
    assert_eq!(badge, "Native BitTorrent (librqbit) ready");

    let none_avail: Vec<EngineStatusRow> = engines
        .iter()
        .cloned()
        .map(|mut e| {
            e.available = false;
            e
        })
        .collect();
    let (badge, sub, ok) = format_torrent_engine_status("auto", &none_avail, tr);
    assert!(!ok);
    assert_eq!(badge, "Engine missing");
    assert!(sub.contains("No BitTorrent engine found"));

    let (badge, sub, ok) = format_torrent_engine_status("deluge", &engines, tr);
    assert!(!ok);
    assert_eq!(badge, "Engine missing");
    assert!(sub.contains("deluge"));

    let tr_de = Translator::new("de");
    let (badge_de, _, ok_de) = format_torrent_engine_status("qbittorrent", &engines, tr_de);
    assert!(!ok_de);
    assert_eq!(badge_de, "Keine Engine");
}

fn mk_download_row(id: &str, progress: f32, chunks: Vec<ChunkBarData>) -> DownloadRow {
    DownloadRow {
        id: SharedString::from(id),
        filename: SharedString::from(format!("{id}.iso")),
        package_name: SharedString::from("Pkg"),
        url: SharedString::from(format!("https://example.com/{id}.iso")),
        save_dir: SharedString::from("/tmp"),
        dest_path: SharedString::from(format!("/tmp/{id}.iso")),
        engine: SharedString::from("http"),
        engine_label: SharedString::from("Multi-Chunk HTTP"),
        quality_label: SharedString::default(),
        category: SharedString::from("software"),
        status: SharedString::from("downloading"),
        status_label: SharedString::from("Downloading"),
        total_text: SharedString::from("1.0 GB"),
        downloaded_text: SharedString::from("500 MB"),
        size_summary: SharedString::from("500 MB / 1.0 GB"),
        speed_text: SharedString::from("40.0 MB/s"),
        eta_text: SharedString::from("ETA 12s"),
        progress,
        percent_text: SharedString::from(format!("{}%", (progress * 100.0) as i32)),
        error: SharedString::default(),
        route_label: SharedString::default(),
        is_live: false,
        password_protected: false,
        has_extracted_dir: false,
        extracted_dir: SharedString::default(),
        can_verify: false,
        quota_countdown_text: SharedString::default(),
        active_chunks: chunks.len() as i32,
        bitrate_text: SharedString::default(),
        torrent_meta: SharedString::default(),
        sha256: SharedString::default(),
        media_profile: SharedString::default(),
        completed_at_text: SharedString::default(),
        chunks: ModelRc::new(VecModel::from(chunks)),
        is_selected: false,
        is_multi_selected: false,
        is_kb_focused: false,
        confirm_cancel: false,
    }
}

fn mk_chunk(id: i32, fill_ratio: f32, percent: i32) -> ChunkBarData {
    ChunkBarData {
        id,
        start_ratio: id as f32 * 0.5,
        width_ratio: 0.5,
        fill_ratio,
        percent,
    }
}

fn mk_quota_row(host: &str, percent_used: f32, is_cooling: bool, badge: &str) -> QuotaRow {
    QuotaRow {
        host: SharedString::from(host),
        label: SharedString::from(host),
        used_text: SharedString::from("1.0 GB"),
        limit_text: SharedString::from("5.0 GB"),
        window_text: SharedString::from("6h"),
        percent_used,
        is_global_cap: false,
        is_cooling,
        status_badge: SharedString::from(badge),
        direct_badge: SharedString::from("Direct: Ready"),
        proxy_badge: SharedString::from("2 proxies ready"),
        reason: SharedString::default(),
        note: SharedString::default(),
        tracked_text: SharedString::from("Tracked: 1.0 GB"),
    }
}

#[test]
fn download_row_eq_compares_fields_floats_and_chunks_by_value() {
    let a = mk_download_row("d1", 0.5, vec![mk_chunk(0, 0.5, 50), mk_chunk(1, 0.25, 25)]);
    let b = mk_download_row("d1", 0.5, vec![mk_chunk(0, 0.5, 50), mk_chunk(1, 0.25, 25)]);
    assert!(download_row_eq(&a, &b));

    let c = mk_download_row(
        "d1",
        0.5,
        vec![mk_chunk(0, 0.55, 55), mk_chunk(1, 0.25, 25)],
    );
    assert!(!download_row_eq(&a, &c));

    let d = mk_download_row("d1", 0.5, vec![mk_chunk(0, 0.5, 50)]);
    assert!(!download_row_eq(&a, &d));

    let e = mk_download_row("d1", 0.6, vec![mk_chunk(0, 0.5, 50), mk_chunk(1, 0.25, 25)]);
    assert!(!download_row_eq(&a, &e));

    let mut f = b.clone();
    f.is_selected = true;
    assert!(!download_row_eq(&a, &f));

    let mut g = b.clone();
    g.is_multi_selected = true;
    assert!(!download_row_eq(&a, &g));

    let nan_a = mk_download_row("d1", f32::NAN, vec![]);
    let nan_b = mk_download_row("d1", f32::NAN, vec![]);
    assert!(download_row_eq(&nan_a, &nan_b));
}

#[test]
fn sync_download_rows_in_place_updates_inserts_removes_reorders_and_preserves_unchanged() {
    let tracked_chunks = Rc::new(VecModel::from(vec![mk_chunk(0, 0.4, 40)]));
    let mut d1_init = mk_download_row("d1", 0.4, vec![]);
    d1_init.chunks = ModelRc::from(tracked_chunks.clone());
    d1_init.active_chunks = 1;

    let model = VecModel::from(vec![
        d1_init,
        mk_download_row("d2", 0.2, vec![mk_chunk(0, 0.2, 20)]),
        mk_download_row("d3", 1.0, vec![]),
    ]);

    let mut d1_same = mk_download_row("d1", 0.4, vec![mk_chunk(0, 0.4, 40)]);
    d1_same.active_chunks = 1;
    assert!(!sync_download_rows_in_place(
        &model,
        vec![
            d1_same,
            mk_download_row("d2", 0.35, vec![mk_chunk(0, 0.35, 35)]),
            mk_download_row("d3", 1.0, vec![]),
        ],
    ));
    assert_eq!(model.row_count(), 3);
    assert!((model.row_data(1).unwrap().progress - 0.35).abs() < 1e-6);
    assert_eq!(
        model
            .row_data(1)
            .unwrap()
            .chunks
            .row_data(0)
            .unwrap()
            .percent,
        35
    );

    tracked_chunks.set_row_data(0, mk_chunk(0, 0.41, 41));
    assert_eq!(
        model
            .row_data(0)
            .unwrap()
            .chunks
            .row_data(0)
            .unwrap()
            .percent,
        41
    );
    tracked_chunks.set_row_data(0, mk_chunk(0, 0.4, 40));

    let mut d1_speed_only = mk_download_row("d1", 0.4, vec![mk_chunk(0, 0.4, 40)]);
    d1_speed_only.active_chunks = 1;
    d1_speed_only.speed_text = SharedString::from("55.0 MB/s");
    assert!(!sync_download_rows_in_place(
        &model,
        vec![
            d1_speed_only,
            mk_download_row("d2", 0.35, vec![mk_chunk(0, 0.35, 35)]),
            mk_download_row("d3", 1.0, vec![]),
        ],
    ));
    assert_eq!(model.row_data(0).unwrap().speed_text.as_str(), "55.0 MB/s");
    tracked_chunks.set_row_data(0, mk_chunk(0, 0.42, 42));
    assert_eq!(
        model
            .row_data(0)
            .unwrap()
            .chunks
            .row_data(0)
            .unwrap()
            .percent,
        42
    );

    assert!(!sync_download_rows_in_place(
        &model,
        vec![
            mk_download_row("d0", 0.1, vec![]),
            mk_download_row("d2", 0.5, vec![mk_chunk(0, 0.5, 50)]),
            mk_download_row("d3", 1.0, vec![]),
            mk_download_row("d4", 0.0, vec![]),
        ],
    ));
    assert_eq!(model.row_count(), 4);
    assert_eq!(model.row_data(0).unwrap().id.as_str(), "d0");
    assert_eq!(model.row_data(3).unwrap().id.as_str(), "d4");

    assert!(sync_download_rows_in_place(
        &model,
        vec![
            mk_download_row("d3", 1.0, vec![]),
            mk_download_row("d0", 0.1, vec![]),
        ],
    ));
    assert_eq!(model.row_count(), 2);
    assert_eq!(model.row_data(0).unwrap().id.as_str(), "d3");
    assert_eq!(model.row_data(1).unwrap().id.as_str(), "d0");
}

#[test]
fn quota_row_eq_compares_all_fields_including_floats() {
    let a = mk_quota_row("mega", 0.5, true, "Resets in 10:00");
    let b = mk_quota_row("mega", 0.5, true, "Resets in 10:00");
    assert!(quota_row_eq(&a, &b));

    let c = mk_quota_row("mega", 0.5, true, "Resets in 09:59");
    assert!(!quota_row_eq(&a, &c));

    let d = mk_quota_row("mega", 0.75, true, "Resets in 10:00");
    assert!(!quota_row_eq(&a, &d));

    let e = mk_quota_row("mega", 0.5, false, "Resets in 10:00");
    assert!(!quota_row_eq(&a, &e));

    let nan_a = mk_quota_row("mega", f32::NAN, false, "Ready");
    let nan_b = mk_quota_row("mega", f32::NAN, false, "Ready");
    assert!(quota_row_eq(&nan_a, &nan_b));
}

#[test]
fn sync_quota_rows_in_place_updates_inserts_removes_and_reorders() {
    let model = VecModel::from(vec![
        mk_quota_row("mega", 1.0, true, "Resets in 10:00"),
        mk_quota_row("1fichier", 0.5, false, "Ready"),
        mk_quota_row("pixeldrain", 0.2, false, "Ready"),
    ]);

    assert!(!sync_quota_rows_in_place(
        &model,
        vec![
            mk_quota_row("mega", 1.0, true, "Resets in 09:59"),
            mk_quota_row("1fichier", 0.5, false, "Ready"),
            mk_quota_row("pixeldrain", 0.2, false, "Ready"),
        ],
    ));
    assert_eq!(
        model.row_data(0).unwrap().status_badge.as_str(),
        "Resets in 09:59"
    );

    assert!(!sync_quota_rows_in_place(
        &model,
        vec![mk_quota_row("mega", 1.0, true, "Resets in 09:58")],
    ));
    assert_eq!(model.row_count(), 1);

    assert!(!sync_quota_rows_in_place(
        &model,
        vec![
            mk_quota_row("gdrive", 0.3, false, "Ready"),
            mk_quota_row("mega", 1.0, true, "Resets in 09:57"),
            mk_quota_row("pixeldrain", 0.2, false, "Ready"),
        ],
    ));
    assert_eq!(model.row_count(), 3);
    assert_eq!(model.row_data(0).unwrap().host.as_str(), "gdrive");

    assert!(sync_quota_rows_in_place(
        &model,
        vec![
            mk_quota_row("pixeldrain", 0.2, false, "Ready"),
            mk_quota_row("gdrive", 0.3, false, "Ready"),
        ],
    ));
    assert_eq!(model.row_count(), 2);
    assert_eq!(model.row_data(0).unwrap().host.as_str(), "pixeldrain");
}

#[test]
fn resolve_sha256_completion_ui_guards_stale_digest_and_suppresses_non_completed_toast() {
    let mut item = DownloadItem::new(
        "https://example.com/file.iso".into(),
        "file.iso".into(),
        "/tmp".into(),
    );
    item.status = DownloadStatus::Completed;
    item.completed_at = Some(1_700_000_001.0);
    item.sha256 = "abcd1234".into();
    let orig = Sha256JobSnapshot::from_item(&item);

    assert_eq!(
        resolve_sha256_completion_ui(true, true, &orig, Some(&item), "ABCD1234", Some("abcd1234")),
        (Some("match"), false)
    );
    assert_eq!(
        resolve_sha256_completion_ui(true, true, &orig, Some(&item), "ffff0000", Some("abcd1234")),
        (Some("mismatch"), false)
    );
    assert_eq!(
        resolve_sha256_completion_ui(
            true,
            false,
            &orig,
            Some(&item),
            "abcd1234",
            Some("abcd1234")
        ),
        (None, false)
    );
    assert_eq!(
        resolve_sha256_completion_ui(
            false,
            true,
            &orig,
            Some(&item),
            "abcd1234",
            Some("abcd1234")
        ),
        (None, false)
    );
    assert_eq!(
        resolve_sha256_completion_ui(false, true, &orig, Some(&item), "abcd1234", None),
        (None, false)
    );

    item.sha256.clear();
    assert_eq!(
        resolve_sha256_completion_ui(true, true, &orig, Some(&item), "abcd1234", Some("abcd1234")),
        (None, false)
    );
    item.completed_at = Some(1_700_000_099.0);
    item.sha256 = "abcd1234".into();
    assert_eq!(
        resolve_sha256_completion_ui(true, true, &orig, Some(&item), "abcd1234", None),
        (None, false)
    );
    item.completed_at = orig.completed_at;
    item.filename = "file_v2.iso".into();
    assert_eq!(
        resolve_sha256_completion_ui(true, true, &orig, Some(&item), "abcd1234", None),
        (None, false)
    );
    item.filename = orig.filename.clone();
    item.save_dir = "/other".into();
    assert_eq!(
        resolve_sha256_completion_ui(true, true, &orig, Some(&item), "abcd1234", None),
        (None, false)
    );
    item.save_dir = orig.save_dir.clone();

    item.status = DownloadStatus::Downloading;
    item.sha256 = "abcd1234".into();
    assert_eq!(
        resolve_sha256_completion_ui(true, true, &orig, Some(&item), "abcd1234", Some("abcd1234")),
        (None, false)
    );
    assert_eq!(
        resolve_sha256_completion_ui(true, true, &orig, None, "abcd1234", None),
        (None, false)
    );
    item.status = DownloadStatus::Completed;
    assert_eq!(
        resolve_sha256_completion_ui(true, true, &orig, Some(&item), "abcd1234", None),
        (None, true)
    );
}

#[test]
fn ui_state_active_sha_jobs_tracks_selection_switching_dedup_and_redownload_invalidation() {
    let mut st = UiState::new(
        "en",
        EngineSnapshot::default(),
        GrabberSnapshot::default(),
        Vec::new(),
        ProxySummary::default(),
    );

    st.inspected_id = Some("item-a".into());
    assert!(!st.is_inspected_sha_computing());
    let job1 = st
        .begin_sha_job("item-a")
        .expect("first SHA job must succeed");
    assert!(st.is_sha_computing("item-a"));
    assert!(st.is_inspected_sha_computing());

    st.inspected_id = Some("item-b".into());
    assert!(!st.is_inspected_sha_computing());
    st.inspected_id = Some("item-a".into());
    assert!(st.is_inspected_sha_computing());
    assert!(st.begin_sha_job("item-a").is_none());

    st.invalidate_sha_job("item-a");
    assert!(!st.is_sha_computing("item-a"));
    assert!(!st.is_inspected_sha_computing());

    let job2 = st
        .begin_sha_job("item-a")
        .expect("second SHA job must succeed");
    assert_ne!(job1, job2);
    assert!(!st.finish_sha_job("item-a", job1));
    assert!(st.is_inspected_sha_computing());
    assert!(st.finish_sha_job("item-a", job2));
    assert!(!st.is_inspected_sha_computing());

    let _job_b = st.begin_sha_job("item-b").unwrap();
    st.inspected_id = Some("item-b".into());
    assert!(st.is_inspected_sha_computing());
    st.invalidate_all_sha_jobs();
    assert!(!st.is_inspected_sha_computing());
}

#[test]
fn resolve_pw_modal_state_covers_all_statuses_and_completed_hint_precedence() {
    assert_eq!(
        resolve_pw_modal_state(Some(DownloadStatus::Completed), true),
        (true, false, false)
    );
    assert_eq!(
        resolve_pw_modal_state(Some(DownloadStatus::Completed), false),
        (true, false, false)
    );
    assert_eq!(
        resolve_pw_modal_state(Some(DownloadStatus::Extracting), true),
        (false, true, false)
    );
    assert_eq!(
        resolve_pw_modal_state(Some(DownloadStatus::Extracting), false),
        (false, true, false)
    );
    assert_eq!(
        resolve_pw_modal_state(Some(DownloadStatus::Downloading), true),
        (false, false, true)
    );
    assert_eq!(
        resolve_pw_modal_state(Some(DownloadStatus::Queued), false),
        (false, false, true)
    );
    assert_eq!(
        resolve_pw_modal_state(Some(DownloadStatus::Seeding), true),
        (false, false, true)
    );
    assert_eq!(
        resolve_pw_modal_state(Some(DownloadStatus::Paused), true),
        (false, false, false)
    );
    assert_eq!(
        resolve_pw_modal_state(Some(DownloadStatus::Failed), true),
        (false, false, false)
    );
    assert_eq!(resolve_pw_modal_state(None, false), (false, false, false));
    assert_eq!(resolve_pw_modal_state(None, true), (true, false, false));
}

// ── New v2.1.0 Tests ───────────────────────────────────────────────────────

#[test]
fn clamp_restored_geometry_enforces_bounds_and_handles_unset_defaults() {
    // Unset 0x0 and not maximized -> None (use Slint default 1280x820)
    assert_eq!(
        clamp_restored_geometry(0, 0, i32::MIN, i32::MIN, false),
        None
    );

    // Maximized even with 0x0 restores maximized state cleanly
    assert_eq!(
        clamp_restored_geometry(0, 0, i32::MIN, i32::MIN, true),
        Some(RestoredGeometry {
            width: 1280,
            height: 820,
            position: None,
            maximized: true,
        })
    );

    // Undersized / oversized values clamp to [860..=7680] x [580..=4320] and [-16384..=16384]
    assert_eq!(
        clamp_restored_geometry(300, 99999, 50_000, -50_000, false),
        Some(RestoredGeometry {
            width: 860,
            height: 4320,
            position: Some((16384, -16384)),
            maximized: false,
        })
    );
    assert_eq!(
        clamp_restored_geometry(760, 520, 100, 100, false),
        Some(RestoredGeometry {
            width: 860,
            height: 580,
            position: Some((100, 100)),
            maximized: false,
        })
    );
}

#[test]
fn lru_cache_evicts_least_recently_used_and_promotes_hits() {
    let mut cache = LruCache::new(3);
    cache.insert("u1".into(), 1);
    cache.insert("u2".into(), 2);
    cache.insert("u3".into(), 3);
    assert_eq!(cache.len(), 3);

    // Touch u1 so u2 becomes least recently used
    assert_eq!(cache.get("u1"), Some(1));
    cache.insert("u4".into(), 4);
    assert_eq!(cache.len(), 3);
    assert!(cache.contains("u1"));
    assert!(!cache.contains("u2"));
    assert!(cache.contains("u3"));
    assert!(cache.contains("u4"));
}

#[test]
fn visible_grabber_helpers_scope_selection_to_active_search() {
    let mut a = GrabbedItem::ready("https://example.com/alpha.mkv".into(), "alpha.mkv".into());
    a.id = "a".into();
    a.selected = true;

    let mut b = GrabbedItem::ready("https://example.com/beta.mkv".into(), "beta.mkv".into());
    b.id = "b".into();
    b.selected = false;

    let mut c = GrabbedItem::ready(
        "https://example.com/alpha_2.mkv".into(),
        "alpha_2.mkv".into(),
    );
    c.id = "c".into();
    c.selected = true;

    let items = vec![a, b, c];

    // Searching "alpha" sees ONLY a & c (both selected -> all_selected == true!)
    let (vis_ids, all_sel) = visible_grabber_ready_ids(&items, "alpha");
    assert_eq!(vis_ids, vec!["a".to_string(), "c".to_string()]);
    assert!(all_sel);

    // Scoped Start Visible only returns visible selected items
    assert_eq!(
        visible_grabber_selected_ready_ids(&items, "alpha"),
        vec!["a".to_string(), "c".to_string()]
    );
    assert!(visible_grabber_selected_ready_ids(&items, "beta").is_empty());

    // Shift+Click range works forward and backward
    let order = vec!["a".into(), "b".into(), "c".into(), "d".into()];
    assert_eq!(
        compute_shift_range(&order, Some("b"), "d"),
        vec!["b".to_string(), "c".to_string(), "d".to_string()]
    );
    assert_eq!(
        compute_shift_range(&order, Some("d"), "b"),
        vec!["b".to_string(), "c".to_string(), "d".to_string()]
    );
}

#[test]
fn multi_select_click_and_keyboard_focus_navigation() {
    let ordered: Vec<String> = vec!["d1".into(), "d2".into(), "d3".into(), "d4".into()];
    let mut selected = HashSet::new();
    let mut anchor = None;

    // Ctrl+Click d1 adds d1 and sets anchor
    apply_multi_select_click(&mut selected, &ordered, &mut anchor, "d1", true, false);
    assert_eq!(selected, HashSet::from(["d1".to_string()]));
    assert_eq!(anchor.as_deref(), Some("d1"));

    // Shift+Click d3 selects contiguous range d1..=d3
    apply_multi_select_click(&mut selected, &ordered, &mut anchor, "d3", false, true);
    assert_eq!(
        selected,
        HashSet::from(["d1".to_string(), "d2".to_string(), "d3".to_string()])
    );

    // Ctrl+Click d2 toggles d2 off while preserving d1 & d3
    apply_multi_select_click(&mut selected, &ordered, &mut anchor, "d2", true, false);
    assert_eq!(
        selected,
        HashSet::from(["d1".to_string(), "d3".to_string()])
    );

    // Plain click clears multi-selection
    apply_multi_select_click(&mut selected, &ordered, &mut anchor, "d4", false, false);
    assert!(selected.is_empty());
    assert_eq!(anchor.as_deref(), Some("d4"));

    // Keyboard Up/Down stepping clamps to ends
    assert_eq!(
        step_keyboard_focus(&ordered, None, "down").as_deref(),
        Some("d1")
    );
    assert_eq!(
        step_keyboard_focus(&ordered, Some("d1"), "down").as_deref(),
        Some("d2")
    );
    assert_eq!(
        step_keyboard_focus(&ordered, Some("d4"), "down").as_deref(),
        Some("d4")
    );
    assert_eq!(
        step_keyboard_focus(&ordered, Some("d2"), "up").as_deref(),
        Some("d1")
    );
    assert_eq!(
        step_keyboard_focus(&ordered, Some("d1"), "up").as_deref(),
        Some("d1")
    );
}

#[test]
fn sparkline_dirty_key_detects_history_theme_glow_accent_and_high_contrast_changes() {
    let k1 = SparklineKey::from_inputs(&[0.0, 1024.0, 2048.0], true, 1.0, 0, false);
    let k2 = SparklineKey::from_inputs(&[0.0, 1024.0, 2048.0], true, 1.0, 0, false);
    let k_light = SparklineKey::from_inputs(&[0.0, 1024.0, 2048.0], false, 1.0, 0, false);
    let k_glow = SparklineKey::from_inputs(&[0.0, 1024.0, 2048.0], true, 0.45, 0, false);
    let k_hist = SparklineKey::from_inputs(&[0.0, 1024.0, 4096.0], true, 1.0, 0, false);
    let k_accent = SparklineKey::from_inputs(&[0.0, 1024.0, 2048.0], true, 1.0, 2, false);
    let k_hc = SparklineKey::from_inputs(&[0.0, 1024.0, 2048.0], true, 1.0, 0, true);

    assert_eq!(k1, k2);
    assert_ne!(k1, k_light);
    assert_ne!(k1, k_glow);
    assert_ne!(k1, k_hist);
    assert_ne!(k1, k_accent);
    assert_ne!(k1, k_hc);
}

#[test]
fn flush_db_channel_waits_for_all_prior_fifo_jobs() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::sync::mpsc;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let dir =
            std::env::temp_dir().join(format!("aether_app_flush_db_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let db_path = dir.join("test.sqlite");
        let engine = aether_engine::AetherEngine::open(&db_path).expect("temp engine");
        let (db_tx, mut db_rx) = mpsc::unbounded_channel::<DbJob>();
        let db_engine = Arc::clone(&engine);
        tokio::spawn(async move {
            while let Some(job) = db_rx.recv().await {
                let eng = Arc::clone(&db_engine);
                let _ = tokio::task::spawn_blocking(move || job(&eng)).await;
            }
        });

        let counter = Arc::new(AtomicUsize::new(0));
        for i in 1..=3 {
            let c = Arc::clone(&counter);
            let _ = db_tx.send(Box::new(move |eng| {
                std::thread::sleep(Duration::from_millis(10));
                if i == 3 {
                    let _ = eng.update_settings(|s| {
                        s.debrid_api_key = "fresh-flushed-token".into();
                    });
                }
                c.store(i, Ordering::Release);
            }));
        }

        flush_db_channel(&db_tx).await;
        assert_eq!(
            counter.load(Ordering::Acquire),
            3,
            "flush_db_channel must not return until every earlier FIFO DB job completes"
        );
        assert_eq!(
            engine.get_settings().debrid_api_key,
            "fresh-flushed-token",
            "Queued settings write must be committed before flush_db_channel returns"
        );
        drop(db_tx);
        engine.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn prune_multi_selection_drops_hidden_filtered_ids() {
    let mut selected = HashSet::from([
        "visible-1".to_string(),
        "hidden-by-search".to_string(),
        "visible-2".to_string(),
    ]);
    let visible = HashSet::from(["visible-1", "visible-2", "visible-3"]);

    assert!(prune_multi_selection(&mut selected, &visible));
    assert_eq!(
        selected,
        HashSet::from(["visible-1".to_string(), "visible-2".to_string()])
    );
    assert!(!prune_multi_selection(&mut selected, &visible));
}

#[test]
fn sort_downloads_filtered_orders_queued_rows_by_priority_desc_created_at_asc() {
    let mk_dl = |id: &str, status: DownloadStatus, prio: i32, created: f64| {
        let mut d = DownloadItem::new(
            format!("https://example.com/{id}.bin"),
            format!("{id}.bin"),
            "/tmp".into(),
        );
        d.id = id.into();
        d.status = status;
        d.priority = prio;
        d.created_at = created;
        d
    };

    let d_done = mk_dl("done", DownloadStatus::Completed, 0, 50.0);
    let d_dl = mk_dl("dl", DownloadStatus::Downloading, 0, 250.0);
    let d_q1 = mk_dl("q1", DownloadStatus::Queued, 0, 100.0);
    let d_q2 = mk_dl("q2", DownloadStatus::Queued, 0, 200.0);
    let d_q3 = mk_dl("q3", DownloadStatus::Queued, 0, 300.0);
    let d_q_hi = mk_dl("q_hi", DownloadStatus::Queued, 5, 400.0);

    // Default "queue" view: priority DESC first (q_hi first), then Downloading, then Queued #1/#2/#3
    // in created_at ASC order, then inactive (Completed).
    let mut queue_list = vec![&d_q3, &d_done, &d_q2, &d_dl, &d_q1, &d_q_hi];
    sort_downloads_filtered(&mut queue_list, "queue");
    let queue_ids: Vec<&str> = queue_list.iter().map(|d| d.id.as_str()).collect();
    assert_eq!(queue_ids, vec!["q_hi", "dl", "q1", "q2", "q3", "done"]);

    // "active" view: Downloading first, then Queued sorted by (priority DESC, created_at ASC), then Completed
    let mut active_list = vec![&d_q3, &d_done, &d_q2, &d_dl, &d_q1, &d_q_hi];
    sort_downloads_filtered(&mut active_list, "active");
    let active_ids: Vec<&str> = active_list.iter().map(|d| d.id.as_str()).collect();
    assert_eq!(active_ids, vec!["dl", "q_hi", "q1", "q2", "q3", "done"]);
}

#[test]
fn step_grabber_keyboard_nav_updates_anchor_and_seeds_on_shift() {
    let ordered: Vec<String> = vec!["g1".into(), "g2".into(), "g3".into(), "g4".into()];
    let mut focus: Option<String> = None;
    let mut anchor: Option<String> = None;

    // Plain Down moves focus and updates anchor to g1
    assert_eq!(
        step_grabber_keyboard_nav(&ordered, &mut focus, &mut anchor, "down", false).as_deref(),
        Some("g1")
    );
    assert_eq!(focus.as_deref(), Some("g1"));
    assert_eq!(anchor.as_deref(), Some("g1"));

    // Plain Down again updates anchor to g2
    assert_eq!(
        step_grabber_keyboard_nav(&ordered, &mut focus, &mut anchor, "down", false).as_deref(),
        Some("g2")
    );
    assert_eq!(anchor.as_deref(), Some("g2"));

    // Clear anchor to simulate shift-nav starting from existing focus without prior click anchor
    anchor = None;
    assert_eq!(
        step_grabber_keyboard_nav(&ordered, &mut focus, &mut anchor, "down", true).as_deref(),
        Some("g3")
    );
    assert_eq!(
        anchor.as_deref(),
        Some("g2"),
        "Shift+Down with unset anchor must seed anchor from previous focus"
    );
    assert_eq!(focus.as_deref(), Some("g3"));

    // Continued Shift+Down extends range while keeping anchor fixed at g2
    assert_eq!(
        step_grabber_keyboard_nav(&ordered, &mut focus, &mut anchor, "down", true).as_deref(),
        Some("g4")
    );
    assert_eq!(anchor.as_deref(), Some("g2"));
    assert_eq!(focus.as_deref(), Some("g4"));
    assert_eq!(
        compute_shift_range(&ordered, anchor.as_deref(), focus.as_deref().unwrap()),
        vec!["g2".to_string(), "g3".to_string(), "g4".to_string()]
    );
}

#[test]
fn grabber_item_matches_search_includes_error_field() {
    let mut err_item = GrabbedItem::ready("https://example.com/locked".into(), "locked.bin".into());
    err_item.status = "error".into();
    err_item.error = "Cloudflare Turnstile challenge required".into();

    assert!(grabber_item_matches_search(&err_item, "turnstile"));
    assert!(!grabber_item_matches_search(&err_item, "unrelated"));
}

#[test]
fn thumbnail_inflight_and_failed_ttl_allow_evicted_refetch_and_retry_after_ttl() {
    use std::collections::HashMap;
    use std::time::Instant;

    let mut inflight = HashSet::new();
    let mut failed = HashMap::new();
    let t0 = Instant::now();
    let url = "https://i.ytimg.com/vi/abc/hqdefault.webp";

    // First reservation succeeds; duplicate inflight is deduplicated
    assert!(try_reserve_thumbnail_fetch(
        &mut inflight,
        &mut failed,
        url,
        t0
    ));
    assert!(!try_reserve_thumbnail_fetch(
        &mut inflight,
        &mut failed,
        url,
        t0
    ));

    // Successful completion clears inflight (and does not mark failed), so LRU-evicted
    // thumbnails can cleanly be re-fetched later!
    complete_thumbnail_fetch(&mut inflight, &mut failed, url, true, t0);
    assert!(inflight.is_empty());
    assert!(failed.is_empty());
    assert!(try_reserve_thumbnail_fetch(
        &mut inflight,
        &mut failed,
        url,
        t0
    ));

    // Failed fetch clears inflight and records TTL backoff
    complete_thumbnail_fetch(&mut inflight, &mut failed, url, false, t0);
    assert!(inflight.is_empty());
    assert!(failed.contains_key(url));
    assert!(!try_reserve_thumbnail_fetch(
        &mut inflight,
        &mut failed,
        url,
        t0
    ));

    // After THUMB_FAILED_TTL elapses, retry is permitted again
    let after_ttl = t0 + THUMB_FAILED_TTL + std::time::Duration::from_secs(1);
    assert!(try_reserve_thumbnail_fetch(
        &mut inflight,
        &mut failed,
        url,
        after_ttl
    ));
}

#[test]
fn decode_thumbnail_rgba_supports_png_webp_and_blocks_oversized_dimensions() {
    // 1. Valid 2x2 PNG via tiny_skia (must not wastefully upscale)
    let mut pixmap = tiny_skia::Pixmap::new(2, 2).unwrap();
    pixmap.fill(tiny_skia::Color::from_rgba8(0x38, 0xbd, 0xf8, 0xff));
    let png_bytes = pixmap.encode_png().unwrap();
    let (w, h, rgba) = decode_thumbnail_rgba(&png_bytes).expect("valid PNG must decode");
    assert_eq!((w, h), (2, 2));
    assert_eq!(rgba.len(), 2 * 2 * 4);

    // 2. Large 320x180 PNG must downscale cleanly to <= 176x128 preserving aspect ratio
    let mut big_pm = tiny_skia::Pixmap::new(320, 180).unwrap();
    big_pm.fill(tiny_skia::Color::from_rgba8(0x81, 0x8c, 0xf8, 0xff));
    let big_png = big_pm.encode_png().unwrap();
    let (bw, bh, brgba) = decode_thumbnail_rgba(&big_png).expect("320x180 PNG must decode");
    assert!(bw <= 176 && bh <= 128 && bw > 0 && bh > 0);
    assert_eq!(brgba.len(), (bw * bh * 4) as usize);

    // 3. Valid minimal 1x1 lossless WebP (VP8L)
    let webp_1x1: &[u8] = &[
        b'R', b'I', b'F', b'F', 26, 0, 0, 0, b'W', b'E', b'B', b'P', b'V', b'P', b'8', b'L', 13, 0,
        0, 0, 0x2f, 0x00, 0x00, 0x00, 0x00, 0x07, 0x10, 0x11, 0x11, 0x88, 0x88, 0xfe, 0x07, 0x00,
    ];
    let (ww, wh, wrgba) = decode_thumbnail_rgba(webp_1x1).expect("valid WebP must decode");
    assert_eq!((ww, wh), (1, 1));
    assert_eq!(wrgba.len(), 4);

    // 4. Oversized 5000x5000 PNG IHDR bomb (> 4096 max_image_width/height) must be rejected!
    let mut bomb_png = png_bytes.clone();
    // IHDR width is at bytes 16..20, height at bytes 20..24 (big-endian u32)
    bomb_png[16..20].copy_from_slice(&5000u32.to_be_bytes());
    bomb_png[20..24].copy_from_slice(&5000u32.to_be_bytes());
    assert!(
        decode_thumbnail_rgba(&bomb_png).is_none(),
        "Oversized image dimensions (>4096px) must be rejected by image::Limits"
    );
}

#[test]
fn format_torrent_engine_status_uses_localized_builtin_when_version_empty() {
    let tr = Translator::new("en");
    let engines = vec![EngineStatusRow {
        id: "native".into(),
        name: "Native BitTorrent (librqbit)".into(),
        role: "Built-in".into(),
        available: true,
        version: String::new(),
        install_hint: String::new(),
    }];
    let (_, sub, ok) = format_torrent_engine_status("native", &engines, tr);
    assert!(ok);
    assert!(sub.contains("built-in"));
}

#[test]
fn extract_display_host_handles_urls_credentials_and_magnets() {
    assert_eq!(
        extract_display_host("https://www.FileQ.net/13x2ajgtsjhe").as_deref(),
        Some("fileq.net")
    );
    assert_eq!(
        extract_display_host("https://user:pass@mega.nz:443/file/abc#key").as_deref(),
        Some("mega.nz")
    );
    assert_eq!(
        extract_display_host("magnet:?xt=urn:btih:abcdef").as_deref(),
        Some("Magnet Link")
    );
    assert_eq!(extract_display_host("not-a-url"), None);
    assert_eq!(extract_display_host("https://localhost/test"), None);
}

#[test]
fn settings_accent_variant_and_high_contrast_round_trip_and_sanitize() {
    let mut s = AppSettings {
        accent_variant: "aurora".into(),
        high_contrast: true,
        ..AppSettings::default()
    };
    let map = s.to_kv_map();
    let restored = AppSettings::from_kv_map(&map);
    assert_eq!(restored.accent_variant, "aurora");
    assert!(restored.high_contrast);

    s.accent_variant = "invalid_palette".into();
    s.sanitize();
    assert_eq!(s.accent_variant, "prism");
}

#[test]
fn grabber_thumbnail_selection_caps_70_items_without_lru_eviction_thrashing() {
    let mut items = Vec::with_capacity(70);
    for i in 0..70usize {
        let mut g = GrabbedItem::ready(
            format!("https://video.example/watch?v={i}"),
            format!("episode_{i:02}.mkv"),
        );
        g.id = format!("g{i}");
        g.package_name = "Big Playlist".into();
        g.thumbnail = format!("https://img.example/thumb_{i:02}.webp");
        items.push(g);
    }

    let collapsed = HashSet::new();
    let urls = select_thumbnail_urls_bounded(&items, "", &collapsed, THUMB_CACHE_CAPACITY);
    assert_eq!(
        urls.len(),
        THUMB_CACHE_CAPACITY,
        "scheduled thumbnail working set must never exceed THUMB_CACHE_CAPACITY"
    );

    // Populate an LRU cache of capacity THUMB_CACHE_CAPACITY with every scheduled URL
    let mut cache = LruCache::new(THUMB_CACHE_CAPACITY);
    for (i, u) in urls.iter().enumerate() {
        cache.insert(u.clone(), i);
    }
    // Re-running selection + snapshot must find 100% cache hits and 0 missing URLs (no thrash!)
    let urls_pass2 = select_thumbnail_urls_bounded(&items, "", &collapsed, THUMB_CACHE_CAPACITY);
    let cached = cache.snapshot_for_keys(urls_pass2.iter().map(String::as_str));
    let missing_count = urls_pass2
        .iter()
        .filter(|u| !cached.contains_key(*u))
        .count();
    assert_eq!(
        missing_count, 0,
        "steady-state >64 playlist must schedule 0 refetches"
    );

    // Searching for item #68 surfaces its thumbnail inside the bounded working set
    let filtered_urls =
        select_thumbnail_urls_bounded(&items, "episode_68", &collapsed, THUMB_CACHE_CAPACITY);
    assert_eq!(
        filtered_urls,
        vec!["https://img.example/thumb_68.webp".to_string()]
    );
}

#[test]
fn position_visible_on_monitors_handles_dwm_overhang_wayland_zero_and_unplugged_monitors() {
    let primary = vec![((0, 0), (1920, 1080))];
    assert!(position_visible_on_monitors((120, 80), 1280, &primary));
    // Windows DWM top border overhang (-7/-8px, up to -24px) must be accepted
    assert!(position_visible_on_monitors((100, -8), 1280, &primary));
    assert!(position_visible_on_monitors((100, -24), 1280, &primary));
    // Titlebar pushed -25px or further above display (only 23px visible < 24px) must be rejected
    assert!(!position_visible_on_monitors((100, -25), 1280, &primary));
    // Unplugged secondary monitor to the right (x=2100) must be rejected
    assert!(!position_visible_on_monitors((2100, 100), 1280, &primary));
    // Only 50px visible horizontally (< 100px) must be rejected
    assert!(!position_visible_on_monitors((1870, 100), 1280, &primary));
    // Wayland / virtual zero-size monitor entries fall back gracefully to valid
    let wayland_zero = vec![((0, 0), (0, 0))];
    assert!(position_visible_on_monitors(
        (2100, 100),
        1280,
        &wayland_zero
    ));
    // Empty monitor list (headless) falls back gracefully
    assert!(position_visible_on_monitors((2100, 100), 1280, &[]));
}

#[test]
fn build_universe_stars_marks_only_single_largest_record_star() {
    let mk_done = |id: &str, size_mb: u64| {
        let mut d = DownloadItem::new(
            format!("https://example.com/{id}.iso"),
            format!("{id}.iso"),
            "/tmp".into(),
        );
        d.id = id.into();
        d.status = DownloadStatus::Completed;
        d.total_bytes = size_mb * 1024 * 1024;
        d.downloaded_bytes = d.total_bytes;
        d
    };
    // Ascending sizes all > 500 MiB — previously all 3 would get `is_record = true`!
    let downloads = vec![mk_done("d1", 600), mk_done("d2", 1200), mk_done("d3", 2400)];
    let (stars, ids, biggest, total, count) = build_universe_stars(&downloads, "", "all", "");
    assert_eq!(count, 3);
    assert_eq!(biggest, 2400 * 1024 * 1024);
    assert_eq!(total, (600 + 1200 + 2400) * 1024 * 1024);
    let record_stars: Vec<&str> = stars
        .iter()
        .zip(ids.iter())
        .filter(|(s, _)| s.is_record)
        .map(|(_, id)| id.as_str())
        .collect();
    assert_eq!(record_stars, vec!["d3"]);

    // Category filter spotlights matching stars and dims non-matching stars
    let mut mixed = downloads.clone();
    mixed[0].category = "video".into();
    mixed[1].category = "archive".into();
    mixed[2].category = "software".into();
    let (cat_stars, _, _, _, _) = build_universe_stars(&mixed, "", "video", "");
    assert!(cat_stars[0].highlighted && !cat_stars[0].dimmed);
    assert!(!cat_stars[1].highlighted && cat_stars[1].dimmed);
    assert!(!cat_stars[2].highlighted && cat_stars[2].dimmed);
}

#[test]
fn stale_keyboard_focus_is_pruned_and_ignored_when_hidden() {
    let visible_vec = vec!["vis-1".to_string(), "vis-2".to_string()];
    let visible_set: HashSet<&str> = visible_vec.iter().map(String::as_str).collect();

    // Visible focus stays intact and passes visible_keyboard_focus_id guard.
    let mut focus = Some("vis-2".to_string());
    assert!(!prune_keyboard_focus(&mut focus, &visible_set));
    assert_eq!(
        visible_keyboard_focus_id(focus.clone(), &visible_vec).as_deref(),
        Some("vis-2")
    );

    // Filtered-out / hidden item is rejected by visible_keyboard_focus_id and pruned to None.
    let mut stale = Some("hidden-by-filter".to_string());
    assert_eq!(visible_keyboard_focus_id(stale.clone(), &visible_vec), None);
    assert!(prune_keyboard_focus(&mut stale, &visible_set));
    assert_eq!(stale, None);
    assert!(!prune_keyboard_focus(&mut stale, &visible_set));
}

#[test]
fn speed_record_milestone_does_not_ratchet_on_smooth_tcp_ramp_up() {
    const MIB: f64 = 1024.0 * 1024.0;

    // 1. Cold start: sub-15 MiB/s establishes baseline without celebrating.
    let mut celebrated = 0.0;
    for mb in [4.0, 8.0, 12.0, 15.0] {
        assert!(!check_speed_record_milestone(&mut celebrated, mb * MIB));
    }
    assert!((celebrated - 15.0 * MIB).abs() < 1.0);

    // 2. Smooth 0.5 MiB/s TCP ramp from 16 MiB/s up to 100 MiB/s MUST trigger celebrations
    //    (each +5% step) instead of silently ratcheting `celebrated` every tick.
    let mut triggers = 0usize;
    let mut speed_mb = 16.0;
    while speed_mb <= 100.0 {
        if check_speed_record_milestone(&mut celebrated, speed_mb * MIB) {
            triggers += 1;
        }
        speed_mb += 0.5;
    }
    assert!(
        triggers >= 20,
        "smooth TCP ramp from 16 -> 100 MiB/s must fire repeated +5% milestones (got {triggers})"
    );
    assert!(celebrated >= 95.0 * MIB);

    // 3. Restarting with a persisted 50 MiB/s record does not celebrate at 50..52 MiB/s,
    //    and DOES celebrate once crossing 52.5 MiB/s via small 0.5 MiB/s increments!
    let mut persisted_rec = 50.0 * MIB;
    assert!(!check_speed_record_milestone(
        &mut persisted_rec,
        50.0 * MIB
    ));
    assert!(!check_speed_record_milestone(
        &mut persisted_rec,
        51.0 * MIB
    ));
    assert!(!check_speed_record_milestone(
        &mut persisted_rec,
        52.0 * MIB
    ));
    assert!(!check_speed_record_milestone(
        &mut persisted_rec,
        52.5 * MIB
    ));
    assert!(
        (persisted_rec - 50.0 * MIB).abs() < 1.0,
        "sub-5% ticks must NOT ratchet persisted baseline"
    );
    assert!(check_speed_record_milestone(&mut persisted_rec, 53.0 * MIB));
    assert!((persisted_rec - 53.0 * MIB).abs() < 1.0);
}

#[test]
fn hide_to_tray_bumps_gl_epoch_and_rebinds_gpu_textures_when_context_stays_alive() {
    // Simulate Windows / X11 / macOS where `window.hide()` keeps the OpenGL context alive
    // (`active_gpu == true`) without firing `RenderingTeardown` or recreating texture IDs.
    let core = (10, 512, 512);
    let wave = (11, 1280, 220);
    let star = (12, 1463, 295);
    let mut g = GpuSharedState {
        active_gpu: true,
        gl_epoch: 1,
        core_tex: Some(core),
        waveform_tex: Some(wave),
        starmap_tex: Some(star),
        bound_starmap_tex_id: star.0,
        ..GpuSharedState::default()
    };
    let mut timer_cache = MotionGpuTexCache {
        gl_epoch: 1,
        core: Some(core),
        waveform: Some(wave),
        starmap: Some(star),
    };

    // 1. `hide_to_tray()` clears `bound_starmap_tex_id` and advances `gl_epoch`.
    mark_gpu_hidden_for_tray(&mut g);
    assert_eq!(g.bound_starmap_tex_id, 0);
    assert_eq!(g.gl_epoch, 2);
    assert!(g.active_gpu);
    assert_eq!(g.core_tex, Some(core));
    assert_eq!(g.waveform_tex, Some(wave));
    assert_eq!(g.starmap_tex, Some(star));

    // 2. `show_and_focus_window()` synchronously rebinds live GPU FBO textures and restores
    //    `bound_starmap_tex_id` even without `RenderingTeardown` / `RenderingSetup`.
    let restored = prepare_gpu_restore_rebind(&mut g)
        .expect("active_gpu == true must return live GPU textures for synchronous rebind");
    assert_eq!(
        restored,
        GpuRestoreTextures {
            core: Some(core),
            waveform: Some(wave),
            starmap: Some(star),
        }
    );
    assert_eq!(g.bound_starmap_tex_id, star.0);

    // 3. The bumped `gl_epoch` also invalidates `start_motion_timer`'s local caches even though
    //    the numeric GL texture handles `(10, 11, 12)` did not change.
    assert!(timer_cache.advance_epoch(g.gl_epoch, g.active_gpu));
    assert_eq!(timer_cache.gl_epoch, 2);
    assert_eq!(timer_cache.core, None);
    assert_eq!(timer_cache.waveform, None);
    assert_eq!(timer_cache.starmap, None);
    // Steady-state tick at the same epoch must not invalidate caches again.
    timer_cache.core = Some(core);
    timer_cache.waveform = Some(wave);
    timer_cache.starmap = Some(star);
    assert!(!timer_cache.advance_epoch(g.gl_epoch, g.active_gpu));
    assert_eq!(timer_cache.core, Some(core));

    // 4. Zero starmap handle must not overwrite `bound_starmap_tex_id` with an invalid handle.
    g.bound_starmap_tex_id = 0;
    g.starmap_tex = Some((0, 0, 0));
    assert!(prepare_gpu_restore_rebind(&mut g).is_some());
    assert_eq!(g.bound_starmap_tex_id, 0);

    // 5. After `RenderingTeardown` (Wayland) or in software fallback (`active_gpu == false`),
    //    `prepare_gpu_restore_rebind` returns `None` so software rendering runs instead.
    g.active_gpu = false;
    g.core_tex = None;
    g.waveform_tex = None;
    g.starmap_tex = None;
    assert_eq!(prepare_gpu_restore_rebind(&mut g), None);
}

#[test]
fn hover_and_unhover_history_star_preserves_universe_search_highlights() {
    let mk_done = |id: &str, filename: &str| {
        let mut d = DownloadItem::new(
            format!("https://example.com/{filename}"),
            filename.into(),
            "/tmp".into(),
        );
        d.id = id.into();
        d.status = DownloadStatus::Completed;
        d.total_bytes = 10 * 1024 * 1024;
        d.downloaded_bytes = d.total_bytes;
        d
    };
    let snap = EngineSnapshot {
        downloads: vec![
            mk_done("d1", "alpha_episode_01.mkv"),
            mk_done("d2", "alpha_episode_02.mkv"),
            mk_done("d3", "beta_archive.zip"),
        ],
        ..EngineSnapshot::default()
    };
    let mut st = UiState::new(
        "en",
        snap,
        GrabberSnapshot::default(),
        Vec::new(),
        ProxySummary::default(),
    );
    st.hist_search = "alpha".into();

    // Baseline search active: both search-matched stars highlighted, non-match dimmed.
    let stars0 = st.compute_universe_stars();
    assert_eq!(stars0.len(), 3);
    assert!(stars0[0].highlighted && !stars0[0].dimmed);
    assert!(stars0[1].highlighted && !stars0[1].dimmed);
    assert!(!stars0[2].highlighted && stars0[2].dimmed);

    // Hovering one search-matched card ("d1") MUST keep the other search-matched star ("d2")
    // highlighted too!
    assert!(st.set_hovered_history_star("d1"));
    assert!(!st.set_hovered_history_star("d1"));
    let stars_hover_match = st.compute_universe_stars();
    assert!(stars_hover_match[0].highlighted && !stars_hover_match[0].dimmed);
    assert!(stars_hover_match[1].highlighted && !stars_hover_match[1].dimmed);
    assert!(!stars_hover_match[2].highlighted && stars_hover_match[2].dimmed);

    // Hovering a non-matching card ("d3") highlights "d3" while preserving highlights on "d1" & "d2".
    assert!(st.set_hovered_history_star("d3"));
    let stars_hover_other = st.compute_universe_stars();
    assert!(stars_hover_other[0].highlighted && !stars_hover_other[0].dimmed);
    assert!(stars_hover_other[1].highlighted && !stars_hover_other[1].dimmed);
    assert!(stars_hover_other[2].highlighted && stars_hover_other[2].dimmed);

    // Unhovering ("") MUST preserve highlights on all search-matched stars ("d1" & "d2")!
    assert!(st.set_hovered_history_star(""));
    assert!(!st.set_hovered_history_star(""));
    let stars_unhover = st.compute_universe_stars();
    assert!(stars_unhover[0].highlighted && !stars_unhover[0].dimmed);
    assert!(stars_unhover[1].highlighted && !stars_unhover[1].dimmed);
    assert!(!stars_unhover[2].highlighted && stars_unhover[2].dimmed);

    // Clearing search restores hover-only highlighting.
    st.hist_search.clear();
    let stars_cleared = st.compute_universe_stars();
    assert!(stars_cleared.iter().all(|s| !s.highlighted && !s.dimmed));
    assert!(st.set_hovered_history_star("d2"));
    let stars_hover_only = st.compute_universe_stars();
    assert!(!stars_hover_only[0].highlighted);
    assert!(stars_hover_only[1].highlighted);
    assert!(!stars_hover_only[2].highlighted);
}

#[test]
fn should_stop_motion_timer_parks_at_zero_hz_only_when_truly_settled() {
    use super::UiController;
    // Truly idle, no rebind, no dirty frame, no pending record banner, no missing GPU FBOs -> stop.
    assert!(UiController::should_stop_motion_timer(
        true, false, false, false, false
    ));
    // Any active animation, rebind, dirty static scene, pending record banner, or unbound GPU FBO keeps running.
    assert!(!UiController::should_stop_motion_timer(
        false, false, false, false, false
    ));
    assert!(!UiController::should_stop_motion_timer(
        true, true, false, false, false
    ));
    assert!(!UiController::should_stop_motion_timer(
        true, false, true, false, false
    ));
    assert!(!UiController::should_stop_motion_timer(
        true, false, false, true, false
    ));
    assert!(!UiController::should_stop_motion_timer(
        true, false, false, false, true
    ));
}

#[test]
fn is_valid_settings_uint_accepts_backend_integer_spellings_and_rejects_invalid() {
    use super::settings::is_valid_settings_uint;

    // Unbounded non-negative fields that allow empty (speed limit, torrent upload, seed time)
    for ok in ["", "   ", "0", "01", "+1", " 250 ", "9999999999"] {
        assert!(
            is_valid_settings_uint(ok, 0, -1, true),
            "expected '{ok}' to be accepted by unbounded uint validator"
        );
    }
    for bad in ["-1", "1.5", "1.0", "1e3", "abc", "12px", "+"] {
        assert!(
            !is_valid_settings_uint(bad, 0, -1, true),
            "expected '{bad}' to be rejected by unbounded uint validator"
        );
    }

    // Bounded required fields (max_peers 10..=500, listen_port 1024..=65535)
    assert!(is_valid_settings_uint("010", 10, 500, false));
    assert!(is_valid_settings_uint("+200", 10, 500, false));
    assert!(!is_valid_settings_uint("", 10, 500, false));
    assert!(!is_valid_settings_uint("9", 10, 500, false));
    assert!(!is_valid_settings_uint("501", 10, 500, false));

    assert!(is_valid_settings_uint("06881", 1024, 65535, false));
    assert!(is_valid_settings_uint("+65535", 1024, 65535, false));
    assert!(!is_valid_settings_uint("1023", 1024, 65535, false));
    assert!(!is_valid_settings_uint("65536", 1024, 65535, false));

    // u32-bounded optional field (torrent_seed_time_mins: sentinel max_val == -2)
    assert!(is_valid_settings_uint("", 0, -2, true));
    assert!(is_valid_settings_uint("01", 0, -2, true));
    assert!(is_valid_settings_uint("+1", 0, -2, true));
    assert!(is_valid_settings_uint("4294967295", 0, -2, true));
    assert!(!is_valid_settings_uint("4294967296", 0, -2, true));
}

#[test]
fn toast_route_handles_focus_distinguishes_nav_and_modal_routes_from_passive_toasts() {
    use super::overlays::toast_route_handles_focus;

    for r in [
        "grabber",
        "downloads",
        "quotas",
        "settings",
        "archive_pw:dl-1",
    ] {
        assert!(
            toast_route_handles_focus(Some(r)),
            "route '{r}' manages focus itself via switch_view or modal"
        );
    }
    for r in [None, Some(""), Some("reveal_capture"), Some("unknown")] {
        assert!(
            !toast_route_handles_focus(r),
            "route '{r:?}' must invoke restore-key-focus-from-toast()"
        );
    }
}

#[test]
fn parse_torrent_max_peers_and_listen_port_reject_out_of_range_values_before_persistence() {
    use super::settings::{parse_torrent_listen_port, parse_torrent_max_peers};

    // Out-of-range values MUST return None so intermediate/invalid edits leave saved settings untouched
    for bad_peers in ["", "0", "1", "9", "501", "9999", "-1", "10.5", "abc"] {
        assert_eq!(
            parse_torrent_max_peers(bad_peers),
            None,
            "max_peers '{bad_peers}' must be rejected before persistence"
        );
    }
    assert_eq!(parse_torrent_max_peers("10"), Some(10));
    assert_eq!(parse_torrent_max_peers("010"), Some(10));
    assert_eq!(parse_torrent_max_peers("+200"), Some(200));
    assert_eq!(parse_torrent_max_peers(" 500 "), Some(500));

    for bad_port in ["", "0", "80", "1023", "65536", "-1", "6881.0", "abc"] {
        assert_eq!(
            parse_torrent_listen_port(bad_port),
            None,
            "listen_port '{bad_port}' must be rejected before persistence"
        );
    }
    assert_eq!(parse_torrent_listen_port("1024"), Some(1024));
    assert_eq!(parse_torrent_listen_port("06881"), Some(6881));
    assert_eq!(parse_torrent_listen_port("+65535"), Some(65535));
}

#[test]
fn software_starmap_dims_preserves_aspect_ratio_when_height_floored() {
    use super::software_starmap_dims;

    // Wide-short viewport >= 64px tall where `w / aspect < 120`: `w` must recompute from floored `h`
    let (w1, h1) = software_starmap_dims(640, 64);
    assert_eq!(h1, 120);
    assert_eq!(w1, 1200);
    assert!(((w1 as f32 / h1 as f32) - 10.0).abs() < 0.05);

    let (w2, h2) = software_starmap_dims(320, 64);
    assert_eq!(h2, 120);
    assert_eq!(w2, 600);
    assert!(((w2 as f32 / h2 as f32) - 5.0).abs() < 0.05);
}

#[test]
fn spring_step_ignores_nan_dt_and_preview_batch_handles_nested_and_6digit_tokens() {
    use crate::models_bridge::preview_batch_pattern;
    use crate::motion::{Spring, SpringPreset};
    use aether_i18n::Translator;

    let mut sp = Spring::new(0.0, SpringPreset::Snappy);
    sp.target = 1.0;
    let v = sp.step(f32::NAN);
    assert!(v.is_finite(), "NaN dt must not poison spring value");
    assert!(sp.velocity.is_finite(), "NaN dt must not poison velocity");
    sp.step(f32::INFINITY);
    assert!(sp.value.is_finite());

    let tr = Translator::new("en");
    let (urls_nested, cnt_nested, _) =
        preview_batch_pattern("https://example.com/[[01-02]].bin", tr);
    assert_eq!(cnt_nested, 2);
    assert_eq!(urls_nested[0], "https://example.com/[01].bin");

    let (urls_6, cnt_6, _) = preview_batch_pattern("https://example.com/p[000001-000004].bin", tr);
    assert_eq!(cnt_6, 4);
    assert_eq!(urls_6[0], "https://example.com/p000001.bin");
    assert_eq!(urls_6[3], "https://example.com/p000004.bin");
}

#[test]
fn preserve_focused_settings_field_keeps_in_progress_text_edits_across_unrelated_syncs() {
    use super::preserve_focused_settings_field;
    use crate::SettingsState;

    let current = SettingsState {
        download_dir: slint::SharedString::from("/home/user/Downloads/in-progress "),
        debrid_api_key: slint::SharedString::from("partial-key"),
        ..SettingsState::default()
    };
    let mut next = SettingsState {
        download_dir: slint::SharedString::from("/home/user/Downloads"),
        debrid_api_key: slint::SharedString::from("saved-key"),
        auto_extract: true,
        ..SettingsState::default()
    };

    preserve_focused_settings_field(&mut next, &current, "download-dir");
    assert_eq!(
        next.download_dir.as_str(),
        "/home/user/Downloads/in-progress "
    );
    assert_eq!(next.debrid_api_key.as_str(), "saved-key");
    assert!(next.auto_extract);
}
