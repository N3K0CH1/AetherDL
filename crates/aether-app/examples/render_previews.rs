// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Headless Slint software-renderer screenshot generator for visual UI/UX verification
//! of AetherDL 2.0 across Dark Obsidian, Light Pearl, LinkGrabber, Command Palette,
//! Host Quotas, and Proxies Settings.

use std::path::PathBuf;
use std::rc::Rc;

slint::include_modules!();
#[path = "../src/sparkline.rs"]
mod sparkline;
#[allow(dead_code)]
#[path = "../src/i18n_sync.rs"]
mod i18n_sync;

use sparkline::render_sparkline;
use slint::platform::software_renderer::{MinimalSoftwareWindow, PremultipliedRgbaColor, RepaintBufferType};
use slint::platform::{Platform, WindowAdapter};
use slint::{ComponentHandle, ModelRc, PhysicalSize, SharedString, VecModel};

struct HeadlessPlatform {
    window: Rc<MinimalSoftwareWindow>,
}

impl Platform for HeadlessPlatform {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        Ok(self.window.clone())
    }
}

fn save_frame(win: &MinimalSoftwareWindow, w: u32, h: u32, out_path: &PathBuf) {
    win.set_size(PhysicalSize::new(w, h));
    slint::platform::update_timers_and_animations();
    let mut pixels = vec![PremultipliedRgbaColor::default(); (w * h) as usize];
    win.request_redraw();
    win.draw_if_needed(|renderer| {
        renderer.render(&mut pixels, w as usize);
    });
    let mut pm = tiny_skia::Pixmap::new(w, h).expect("pixmap");
    let dst = pm.data_mut();
    for (i, px) in pixels.iter().enumerate() {
        let base = i * 4;
        dst[base] = px.red;
        dst[base + 1] = px.green;
        dst[base + 2] = px.blue;
        dst[base + 3] = px.alpha;
    }
    pm.save_png(out_path).expect("save png");
}

fn s(v: &str) -> SharedString {
    SharedString::from(v)
}

fn sample_downloads() -> Vec<DownloadRow> {
    let chunks_4 = ModelRc::new(VecModel::from(vec![
        ChunkBarData { id: 0, start_ratio: 0.0, width_ratio: 0.25, fill_ratio: 0.70, percent: 70 },
        ChunkBarData { id: 1, start_ratio: 0.25, width_ratio: 0.25, fill_ratio: 0.59, percent: 59 },
        ChunkBarData { id: 2, start_ratio: 0.50, width_ratio: 0.25, fill_ratio: 0.53, percent: 53 },
        ChunkBarData { id: 3, start_ratio: 0.75, width_ratio: 0.25, fill_ratio: 0.42, percent: 42 },
    ]));
    let empty_chunks = ModelRc::new(VecModel::from(Vec::<ChunkBarData>::new()));
    vec![
        DownloadRow {
            id: s("dl1"),
            filename: s("ubuntu-24.04.2-desktop-amd64.iso"),
            package_name: s("Linux ISOs"),
            url: s("https://releases.ubuntu.com/24.04.2/ubuntu-24.04.2-desktop-amd64.iso"),
            save_dir: s("/home/alex/Downloads"),
            dest_path: s("/home/alex/Downloads/ubuntu-24.04.2-desktop-amd64.iso"),
            engine: s("http"),
            engine_label: s("Multi-Chunk HTTP"),
            quality_label: s("Direct Multi-Chunk"),
            category: s("software"),
            status: s("downloading"),
            status_label: s("Downloading"),
            total_text: s("5.7 GB"),
            downloaded_text: s("3.9 GB"),
            size_summary: s("3.9 GB / 5.7 GB"),
            speed_text: s("61.8 MB/s"),
            eta_text: s("ETA 30s"),
            progress: 0.68,
            percent_text: s("68%"),
            error: s(""),
            route_label: s(""),
            is_live: false,
            password_protected: false,
            has_extracted_dir: false,
            extracted_dir: s(""),
            can_verify: false,
            quota_countdown_text: s(""),
            active_chunks: 4,
            bitrate_text: s(""),
            torrent_meta: s(""),
            sha256: s(""),
            media_profile: s(""),
            completed_at_text: s(""),
            chunks: chunks_4.clone(),
            is_selected: false,
            confirm_cancel: false,
        },
        DownloadRow {
            id: s("dl2"),
            filename: s("Blender-4.4-Studio-Assets.7z"),
            package_name: s("Studio Assets"),
            url: s("https://mega.nz/file/AbCdEfGh#KeyMaterial"),
            save_dir: s("/home/alex/Downloads"),
            dest_path: s("/home/alex/Downloads/Blender-4.4-Studio-Assets.7z"),
            engine: s("mega"),
            engine_label: s("Native MEGA AES-CTR"),
            quality_label: s("MEGA AES-CTR (4x)"),
            category: s("archive"),
            status: s("downloading"),
            status_label: s("Downloading"),
            total_text: s("3.3 GB"),
            downloaded_text: s("1.8 GB"),
            size_summary: s("1.8 GB / 3.3 GB"),
            speed_text: s("40.5 MB/s"),
            eta_text: s("ETA 36s"),
            progress: 0.56,
            percent_text: s("56%"),
            error: s(""),
            route_label: s("Mullvad DE (Frankfurt)"),
            is_live: false,
            password_protected: false,
            has_extracted_dir: false,
            extracted_dir: s(""),
            can_verify: false,
            quota_countdown_text: s(""),
            active_chunks: 4,
            bitrate_text: s(""),
            torrent_meta: s(""),
            sha256: s(""),
            media_profile: s(""),
            completed_at_text: s(""),
            chunks: chunks_4.clone(),
            is_selected: true,
            confirm_cancel: false,
        },
        DownloadRow {
            id: s("dl3"),
            filename: s("archlinux-2026.12.01-x86_64.iso"),
            package_name: s("BitTorrent Swarm"),
            url: s("magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567"),
            save_dir: s("/home/alex/Downloads"),
            dest_path: s("/home/alex/Downloads/archlinux-2026.12.01-x86_64.iso"),
            engine: s("torrent"),
            engine_label: s("BitTorrent Engine"),
            quality_label: s("librqbit Native"),
            category: s("software"),
            status: s("seeding"),
            status_label: s("Seeding"),
            total_text: s("1.1 GB"),
            downloaded_text: s("1.1 GB"),
            size_summary: s("1.1 GB / 1.1 GB"),
            speed_text: s("↑ 6.2 MB/s"),
            eta_text: s(""),
            progress: 1.0,
            percent_text: s("Seeding"),
            error: s(""),
            route_label: s(""),
            is_live: false,
            password_protected: false,
            has_extracted_dir: false,
            extracted_dir: s(""),
            can_verify: false,
            quota_countdown_text: s(""),
            active_chunks: 0,
            bitrate_text: s(""),
            torrent_meta: s("S: 84 P: 19 • ↑ 6.2 MB/s • Ratio 1.42"),
            sha256: s(""),
            media_profile: s(""),
            completed_at_text: s(""),
            chunks: empty_chunks.clone(),
            is_selected: false,
            confirm_cancel: false,
        },
        DownloadRow {
            id: s("dl4"),
            filename: s("Cosmos_Laundromat_2160p_HDR.mkv"),
            package_name: s("Open Movies"),
            url: s("https://www.youtube.com/watch?v=Y-rmzh0PI3c"),
            save_dir: s("/home/alex/Downloads"),
            dest_path: s("/home/alex/Downloads/Cosmos_Laundromat_2160p_HDR.mkv"),
            engine: s("ytdlp"),
            engine_label: s("yt-dlp Media Engine"),
            quality_label: s("2160p60 HDR"),
            category: s("video"),
            status: s("completed"),
            status_label: s("Completed"),
            total_text: s("2.3 GB"),
            downloaded_text: s("2.3 GB"),
            size_summary: s("2.3 GB / 2.3 GB"),
            speed_text: s(""),
            eta_text: s(""),
            progress: 1.0,
            percent_text: s("100%"),
            error: s(""),
            route_label: s(""),
            is_live: false,
            password_protected: false,
            has_extracted_dir: false,
            extracted_dir: s(""),
            can_verify: false,
            quota_countdown_text: s(""),
            active_chunks: 0,
            bitrate_text: s("18.4 Mbps"),
            torrent_meta: s(""),
            sha256: s("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            media_profile: s("MKV • AV1 • 18.4 Mbps"),
            completed_at_text: s("2026-12-23 12:40"),
            chunks: empty_chunks,
            is_selected: false,
            confirm_cancel: false,
        },
    ]
}

fn main() {
    let out_dir = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("aether-dl-previews"));
    std::fs::create_dir_all(&out_dir).expect("create preview dir");

    let sw = MinimalSoftwareWindow::new(RepaintBufferType::ReusedBuffer);
    slint::platform::set_platform(Box::new(HeadlessPlatform { window: sw.clone() }))
        .expect("set platform");

    let app = AppWindow::new().expect("AppWindow");
    let dls = sample_downloads();
    let inspected = dls[1].clone();

    let spark_samples: Vec<f64> = (0..60)
        .map(|i| {
            let t = i as f64 / 59.0;
            (35.0 + 95.0 * t.powf(0.65) + (i as f64 * 0.45).sin() * 14.0) * 1_048_576.0
        })
        .collect();

    app.set_app_version(s("2.0.0"));
    app.set_speed_text(s("129 MB/s"));
    app.set_active_status_text(s("3 active"));
    app.set_has_active_downloads(true);
    app.set_active_queued_text(s("3 active • 0 queued"));
    app.set_peak_speed_text(s("Peak: 141 MB/s"));
    app.set_downloads_count(3);
    app.set_grabber_count(5);
    app.set_history_count(1);
    app.set_quota_cooldown_count(2);
    app.set_cat_all_count(4);
    app.set_cat_video_count(1);
    app.set_cat_archive_count(1);
    app.set_cat_software_count(2);
    app.set_active_count(3);
    app.set_completed_count(1);
    app.set_total_downloads_count(4);
    app.set_downloads(ModelRc::new(VecModel::from(dls)));
    app.set_inspector_open(true);
    app.set_inspected_item(inspected);
    app.set_telemetry_disk_text(s("Free: 384 GB"));
    app.set_telemetry_slots_text(s("Slots: 3 / 4"));
    app.set_telemetry_limit_text(s("Limit: Unlimited"));
    app.set_telemetry_proxy_text(s("Proxy: Auto (3 ready)"));
    app.set_telemetry_cooldown_text(s("2 host cooldown(s)"));

    let st = SettingsState {
        download_dir: s("/home/alex/Downloads"),
        max_concurrent: 4,
        chunks_per_download: 8,
        clipboard_monitor: true,
        show_speed_graph: true,
        auto_extract: true,
        quota_auto_resume: true,
        proxy_mode: s("auto_rotate"),
        proxy_bypass_debrid: true,
        proxy_capture_affinity: true,
        capture_auto_advance: true,
        dual_stack_failover: true,
        auto_discover_local_proxies: true,
        theme: s("dark"),
        glow_intensity: s("vivid"),
        card_density: s("comfortable"),
        capture_browser: s("auto"),
        cookies_browser: s("none"),
        default_quality: s("best"),
        torrent_engine: s("auto"),
        debrid_provider: s("none"),
        ..SettingsState::default()
    };
    app.set_settings(st);

    // 1. Hero Dark
    app.global::<Theme>().set_dark_mode(true);
    app.global::<Theme>().set_is_downloading(true);
    app.set_sparkline_image(render_sparkline(&spark_samples, true, 1.0));
    save_frame(&sw, 1280, 820, &out_dir.join("01-hero-dark.png"));

    // 2. Hero Light
    app.global::<Theme>().set_dark_mode(false);
    app.set_sparkline_image(render_sparkline(&spark_samples, false, 1.0));
    save_frame(&sw, 1280, 820, &out_dir.join("02-hero-light.png"));

    // 3. LinkGrabber Dark
    app.global::<Theme>().set_dark_mode(true);
    app.set_sparkline_image(render_sparkline(&spark_samples, true, 1.0));
    app.set_inspector_open(false);
    app.set_active_view(s("grabber"));
    app.set_grabber_total_count(3);
    app.set_grabber_ready_count(3);
    app.set_grabber_selected_count(3);
    app.set_grabber_selected_size_text(s("5.2 GB"));
    app.set_grabber_all_selected(true);
    app.set_grabbed_items(ModelRc::new(VecModel::from(vec![
        GrabbedRow {
            id: s("pkg:1"),
            url: s(""),
            filename: s("Blender 4.4 Benchmark Suite"),
            package_name: s("Blender 4.4 Benchmark Suite"),
            size_text: s(""),
            engine: s("http"),
            category: s("archive"),
            status: s("ready"),
            error: s(""),
            selected: true,
            is_pkg_header: true,
            pkg_collapsed: false,
            pkg_count: 2,
            pkg_selected_count: 2,
            pkg_size_text: s("5.2 GB"),
            pkg_summary_text: s("2 files • 5.2 GB"),
            speed_tier: s(""),
            route_label: s(""),
            is_live: false,
            live_from_start: false,
            meta_text: s(""),
            custom_dir: s(""),
            can_open_browser: false,
            formats: ModelRc::default(),
            selected_format: s("best"),
            containers: ModelRc::default(),
            selected_container: s("auto"),
            codecs: ModelRc::default(),
            selected_codec: s("auto"),
            has_media_options: false,
        },
        GrabbedRow {
            id: s("g1"),
            url: s("https://rapidgator.net/file/9c1e2a7b/Blender-4.4-Benchmark-Scenes.part1.rar"),
            filename: s("Blender-4.4-Benchmark-Scenes.part1.rar"),
            package_name: s("Blender 4.4 Benchmark Suite"),
            size_text: s("2.0 GB"),
            engine: s("HTTP"),
            category: s("archive"),
            status: s("ready"),
            error: s(""),
            selected: true,
            is_pkg_header: false,
            pkg_collapsed: false,
            pkg_count: 0,
            pkg_selected_count: 0,
            pkg_size_text: s(""),
            pkg_summary_text: s(""),
            speed_tier: s("debrid"),
            route_label: s(""),
            is_live: false,
            live_from_start: false,
            meta_text: s("Blender 4.4 Benchmark Suite • 2.0 GB"),
            custom_dir: s(""),
            can_open_browser: false,
            formats: ModelRc::default(),
            selected_format: s("best"),
            containers: ModelRc::default(),
            selected_container: s("auto"),
            codecs: ModelRc::default(),
            selected_codec: s("auto"),
            has_media_options: false,
        },
        GrabbedRow {
            id: s("g2"),
            url: s("https://pixeldrain.com/u/bN7kQ2xd"),
            filename: s("Blender-4.4-Benchmark-Scenes.part2.rar"),
            package_name: s("Blender 4.4 Benchmark Suite"),
            size_text: s("3.2 GB"),
            engine: s("HTTP"),
            category: s("archive"),
            status: s("ready"),
            error: s(""),
            selected: true,
            is_pkg_header: false,
            pkg_collapsed: false,
            pkg_count: 0,
            pkg_selected_count: 0,
            pkg_size_text: s(""),
            pkg_summary_text: s(""),
            speed_tier: s("fast"),
            route_label: s("Mullvad NL (Amsterdam)"),
            is_live: false,
            live_from_start: false,
            meta_text: s("Blender 4.4 Benchmark Suite • 3.2 GB"),
            custom_dir: s(""),
            can_open_browser: false,
            formats: ModelRc::default(),
            selected_format: s("best"),
            containers: ModelRc::default(),
            selected_container: s("auto"),
            codecs: ModelRc::default(),
            selected_codec: s("auto"),
            has_media_options: false,
        },
    ])));
    save_frame(&sw, 1280, 820, &out_dir.join("03-linkgrabber-dark.png"));

    // 4. Host Quotas Dark
    app.set_active_view(s("quotas"));
    app.set_quotas_cooling_count(2);
    app.set_quotas_with_usage_count(4);
    app.set_quotas_kpi_cooldowns(s("2"));
    app.set_quotas_kpi_usage(s("12.6 GB"));
    app.set_quotas_kpi_proxies(s("3 / 3"));
    app.set_quotas(ModelRc::new(VecModel::from(vec![
        QuotaRow {
            host: s("mega"),
            label: s("MEGA.nz"),
            used_text: s("5.0 GB / ~5.0 GB (6h) • Est. this device"),
            limit_text: s("5.0 GB"),
            window_text: s("6h"),
            percent_used: 1.0,
            is_global_cap: false,
            is_cooling: true,
            status_badge: s("Resets in 31:56"),
            direct_badge: s("Direct: 31m 56s"),
            proxy_badge: s("3 proxies ready"),
            reason: s("Direct IP transfer quota reached — auto-rotated to Mullvad DE"),
            note: s(""),
            tracked_text: s("Tracked: 5.0 GB"),
        },
        QuotaRow {
            host: s("1fichier"),
            label: s("1Fichier"),
            used_text: s("3.6 GB transferred (1h window) • Est. this device"),
            limit_text: s(""),
            window_text: s("1h"),
            percent_used: 0.72,
            is_global_cap: false,
            is_cooling: true,
            status_badge: s("Resets in 18:41"),
            direct_badge: s("Direct: 18m 41s"),
            proxy_badge: s("2 proxies ready"),
            reason: s("Free-tier slot wait on Direct — active via Mullvad NL & Tor"),
            note: s(""),
            tracked_text: s("Tracked: 3.6 GB"),
        },
        QuotaRow {
            host: s("gdrive"),
            label: s("Google Drive"),
            used_text: s("2.4 GB transferred (24h window)"),
            limit_text: s(""),
            window_text: s("24h"),
            percent_used: 0.35,
            is_global_cap: true,
            is_cooling: false,
            status_badge: s("Ready"),
            direct_badge: s(""),
            proxy_badge: s(""),
            reason: s(""),
            note: s("Per-file global Google quota — IP rotation cannot bypass global file caps."),
            tracked_text: s("Tracked: 2.4 GB"),
        },
        QuotaRow {
            host: s("pixeldrain"),
            label: s("Pixeldrain"),
            used_text: s("2.3 GB / ~6.0 GB (24h) • Est. this device"),
            limit_text: s("6.0 GB"),
            window_text: s("24h"),
            percent_used: 0.38,
            is_global_cap: false,
            is_cooling: false,
            status_badge: s("Ready"),
            direct_badge: s("Direct: Ready"),
            proxy_badge: s("3 proxies ready"),
            reason: s(""),
            note: s("IP-scoped rolling 24-hour free bandwidth allowance."),
            tracked_text: s("Tracked: 2.3 GB"),
        },
    ])));
    save_frame(&sw, 1280, 820, &out_dir.join("04-quotas-dark.png"));

    // 5. Settings (Proxies & Capture) Dark
    app.set_active_view(s("settings"));
    app.set_settings_category(s("network"));
    app.set_proxy_pool_badge(s("3/3 ready"));
    app.set_proxy_pool_badge_tone(s("emerald"));
    app.set_capture_browser_status(s("Active: Chromium (CDP Stealth + Proxy Affinity) • Full Cloudflare Turnstile support"));
    app.set_proxies(ModelRc::new(VecModel::from(vec![
        ProxyRow {
            id: s("p1"),
            label: s("Mullvad DE (Frankfurt)"),
            redacted_url: s("socks5h://10.64.0.1:1080"),
            enabled: true,
            healthy: true,
            quarantined: false,
            testing: false,
            tor_isolate: false,
            auto_discovered: false,
            status_badge: s("185.213.154.72 • 18 ms"),
            last_error: s(""),
        },
        ProxyRow {
            id: s("p2"),
            label: s("Local Tor (9050)"),
            redacted_url: s("socks5h://127.0.0.1:9050"),
            enabled: true,
            healthy: true,
            quarantined: false,
            testing: false,
            tor_isolate: true,
            auto_discovered: true,
            status_badge: s("185.220.101.34 • 114 ms"),
            last_error: s(""),
        },
    ])));
    save_frame(&sw, 1280, 820, &out_dir.join("05-settings-proxies-dark.png"));

    // 6. Command Palette Dark
    app.set_active_view(s("downloads"));
    app.set_command_palette_open(true);
    app.set_command_selected_index(3);
    app.set_command_items(ModelRc::new(VecModel::from(vec![
        CommandRow { id: s("nav.downloads"), group: s("NAVIGATION"), title: s("Downloads"), shortcut: s("Ctrl+1"), active: true, badge: s("") },
        CommandRow { id: s("tx.import"), group: s("TRANSFERS"), title: s("Import Links or .torrent…"), shortcut: s("Ctrl+I"), active: false, badge: s("") },
        CommandRow { id: s("proxy.mode.auto_rotate"), group: s("PROXIES & CAPTURE"), title: s("Auto-Rotate on Quota / Cooldown (Recommended)"), shortcut: s(""), active: true, badge: s("") },
        CommandRow { id: s("proxy.mode.always_proxy"), group: s("PROXIES & CAPTURE"), title: s("Always Use Proxy Pool"), shortcut: s(""), active: false, badge: s("") },
        CommandRow { id: s("proxy.mode.off"), group: s("PROXIES & CAPTURE"), title: s("Off (Direct Only)"), shortcut: s(""), active: false, badge: s("") },
        CommandRow { id: s("ui.toggle_theme"), group: s("INTERFACE & TOOLS"), title: s("Switch Dark / Light Theme"), shortcut: s("Ctrl+T"), active: false, badge: s("Dark") },
        CommandRow { id: s("lang.en"), group: s("LANGUAGE"), title: s("Language: English"), shortcut: s(""), active: true, badge: s("EN") },
        CommandRow { id: s("lang.de"), group: s("LANGUAGE"), title: s("Language: Deutsch (German)"), shortcut: s(""), active: false, badge: s("DE") },
    ])));
    save_frame(&sw, 1280, 820, &out_dir.join("06-command-palette-dark.png"));

    // 7. Narrow Minimum-Width Viewport (860x640) — proves zero clipping/overflow
    app.set_command_palette_open(false);
    app.set_inspector_open(false);
    app.set_active_view(s("downloads"));
    app.global::<Theme>().set_dark_mode(true);
    app.set_sparkline_image(render_sparkline(&spark_samples, true, 1.0));
    save_frame(&sw, 860, 640, &out_dir.join("07-narrow-860px.png"));

    // 8. German Localization Showcase (1280x820 Dark + Inspector)
    i18n_sync::apply_translations(&app, aether_i18n::Translator::new("de"));
    let mut dls_de = sample_downloads();
    dls_de[0].status_label = s("Wird geladen");
    dls_de[0].eta_text = s("Restzeit 30s");
    dls_de[1].status_label = s("Wird geladen");
    dls_de[1].eta_text = s("Restzeit 36s");
    dls_de[2].status_label = s("Seeden");
    dls_de[2].percent_text = s("Seeden");
    dls_de[3].status_label = s("Abgeschlossen");
    let inspected_de = dls_de[1].clone();
    app.set_downloads(ModelRc::new(VecModel::from(dls_de)));
    app.set_active_status_text(s("3 aktiv"));
    app.set_active_queued_text(s("3 aktiv • 0 wartend"));
    app.set_peak_speed_text(s("Spitze: 141 MB/s"));
    app.set_telemetry_disk_text(s("Frei: 384 GB"));
    app.set_telemetry_slots_text(s("Slots: 3 / 4"));
    app.set_telemetry_limit_text(s("Limit: Unbegrenzt"));
    app.set_telemetry_proxy_text(s("Proxy: Auto (3 bereit)"));
    app.set_telemetry_cooldown_text(s("2 Hoster im Cooldown"));
    app.set_inspector_open(true);
    app.set_inspected_item(inspected_de);
    save_frame(&sw, 1280, 820, &out_dir.join("08-i18n-deutsch-dark.png"));

    println!("PREVIEWS_SAVED_OK {}", out_dir.display());
}
