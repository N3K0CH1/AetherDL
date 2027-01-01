// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Headless Slint software-renderer screenshot generator for visual UI/UX verification
//! and `docs/screenshots/*.png` generation of AetherDL across Obsidian Studio,
//! Light Pearl, LinkGrabber (with video thumbnail), Host Quotas, Proxies Settings,
//! Command Palette, and German Localization.

use std::cell::Cell;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::Duration;

use aether_app::{i18n_sync, motion, software_canvas, sparkline, *};

use aether_core::platform::detect_system_monospace_font;
use slint::platform::software_renderer::{
    MinimalSoftwareWindow, PremultipliedRgbaColor, RepaintBufferType,
};
use slint::platform::{Platform, WindowAdapter};
use slint::{
    ComponentHandle, Image, ModelRc, PhysicalSize, Rgba8Pixel, SharedPixelBuffer, SharedString,
    VecModel,
};
use sparkline::render_sparkline;

thread_local! {
    static VIRTUAL_CLOCK: Cell<Duration> = const { Cell::new(Duration::ZERO) };
}

struct HeadlessPlatform {
    window: Rc<MinimalSoftwareWindow>,
}

impl Platform for HeadlessPlatform {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        Ok(self.window.clone())
    }

    fn duration_since_start(&self) -> Duration {
        VIRTUAL_CLOCK.with(Cell::get)
    }
}

fn save_frame(win: &MinimalSoftwareWindow, w: u32, h: u32, out_path: &PathBuf) {
    win.set_size(PhysicalSize::new(w, h));
    slint::platform::update_timers_and_animations();
    // Advance virtual clock across two steps (+300ms each = +600ms total) so every
    // Slint view/theme/drawer/spring animation (<= 320ms) settles deterministically.
    for _ in 0..2 {
        VIRTUAL_CLOCK.with(|c| c.set(c.get() + Duration::from_millis(300)));
        slint::platform::update_timers_and_animations();
    }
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

/// Generate a crisp 88×64 sample video thumbnail (aurora cinema landscape + play badge)
/// for showcasing LinkGrabber's rounded `44×32` HiDPI thumbnail preview.
fn sample_video_thumbnail() -> Image {
    let w = 88u32;
    let h = 64u32;
    let mut buf = SharedPixelBuffer::<Rgba8Pixel>::new(w, h);
    let slice = buf.make_mut_slice();
    for y in 0..h {
        let ny = y as f32 / (h - 1) as f32;
        for x in 0..w {
            let nx = x as f32 / (w - 1) as f32;
            // Rich twilight aurora cinema sky + warm horizon + silhouette hills
            let ridge = 0.66 + 0.08 * (nx * 5.2).sin() + 0.04 * (nx * 11.0).cos();
            let (mut r, mut g, mut b) = if ny > ridge {
                (
                    10.0 + 10.0 * (1.0 - ny),
                    16.0 + 14.0 * (1.0 - ny),
                    32.0 + 22.0 * (1.0 - ny),
                )
            } else {
                let glow = (-((nx - 0.65).powi(2) * 5.0 + (ny - 0.34).powi(2) * 7.0)).exp();
                let r = 14.0 + 42.0 * ny + 180.0 * glow * 0.65;
                let g = 24.0 + 96.0 * (1.0 - ny) * nx + 140.0 * glow;
                let b = 56.0 + 165.0 * (1.0 - ny * 0.5) + 95.0 * glow;
                (r, g, b)
            };

            // Centered subtle translucent play-triangle highlight
            let dx = x as f32 - 44.0;
            let dy = y as f32 - 32.0;
            let dist = (dx * dx + dy * dy).sqrt();
            if dist < 13.5 {
                let in_tri = (-4.5..=7.5).contains(&dx) && dy.abs() <= (7.5 - dx) * 0.62;
                if in_tri {
                    r = 248.0;
                    g = 252.0;
                    b = 255.0;
                } else {
                    r = r * 0.55 + 8.0;
                    g = g * 0.55 + 14.0;
                    b = b * 0.55 + 26.0;
                }
            }

            slice[(y * w + x) as usize] = Rgba8Pixel {
                r: r.clamp(0.0, 255.0) as u8,
                g: g.clamp(0.0, 255.0) as u8,
                b: b.clamp(0.0, 255.0) as u8,
                a: 255,
            };
        }
    }
    Image::from_rgba8(buf)
}

fn sample_downloads() -> Vec<DownloadRow> {
    let chunks_4 = ModelRc::new(VecModel::from(vec![
        ChunkBarData {
            id: 0,
            start_ratio: 0.0,
            width_ratio: 0.25,
            fill_ratio: 0.70,
            percent: 70,
        },
        ChunkBarData {
            id: 1,
            start_ratio: 0.25,
            width_ratio: 0.25,
            fill_ratio: 0.59,
            percent: 59,
        },
        ChunkBarData {
            id: 2,
            start_ratio: 0.50,
            width_ratio: 0.25,
            fill_ratio: 0.53,
            percent: 53,
        },
        ChunkBarData {
            id: 3,
            start_ratio: 0.75,
            width_ratio: 0.25,
            fill_ratio: 0.42,
            percent: 42,
        },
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
            is_multi_selected: false,
            is_kb_focused: false,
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
            is_multi_selected: false,
            is_kb_focused: false,
            confirm_cancel: false,
        },
        DownloadRow {
            id: s("dl2b"),
            filename: s("Godot-4.4-Vulkan-Demo.tar.zst"),
            package_name: s("Game Dev"),
            url: s("https://downloads.godotengine.org/4.4/Godot-4.4-Vulkan-Demo.tar.zst"),
            save_dir: s("/home/alex/Downloads"),
            dest_path: s("/home/alex/Downloads/Godot-4.4-Vulkan-Demo.tar.zst"),
            engine: s("http"),
            engine_label: s("Auto-Rotated Proxy"),
            quality_label: s("Multi-Chunk (2x)"),
            category: s("archive"),
            status: s("downloading"),
            status_label: s("Downloading"),
            total_text: s("1.7 GB"),
            downloaded_text: s("775 MB"),
            size_summary: s("775 MB / 1.7 GB"),
            speed_text: s("27.1 MB/s"),
            eta_text: s("ETA 36s"),
            progress: 0.44,
            percent_text: s("44%"),
            error: s(""),
            route_label: s("Mullvad NL (Amsterdam)"),
            is_live: false,
            password_protected: false,
            has_extracted_dir: false,
            extracted_dir: s(""),
            can_verify: false,
            quota_countdown_text: s(""),
            active_chunks: 2,
            bitrate_text: s(""),
            torrent_meta: s(""),
            sha256: s(""),
            media_profile: s(""),
            completed_at_text: s(""),
            chunks: ModelRc::new(VecModel::from(vec![
                ChunkBarData {
                    id: 0,
                    start_ratio: 0.0,
                    width_ratio: 0.50,
                    fill_ratio: 0.49,
                    percent: 49,
                },
                ChunkBarData {
                    id: 1,
                    start_ratio: 0.50,
                    width_ratio: 0.50,
                    fill_ratio: 0.39,
                    percent: 39,
                },
            ])),
            is_selected: false,
            is_multi_selected: false,
            is_kb_focused: false,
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
            engine_label: s("Native BitTorrent (librqbit)"),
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
            percent_text: s("1.42×"),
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
            // Clean non-duplicated swarm metadata — upload speed is shown in `speed_text`!
            torrent_meta: s("S: 84 P: 19 • Ratio 1.42"),
            sha256: s(""),
            media_profile: s(""),
            completed_at_text: s(""),
            chunks: empty_chunks.clone(),
            is_selected: false,
            is_multi_selected: false,
            is_kb_focused: false,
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
            size_summary: s("2.3 GB"),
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
            is_multi_selected: false,
            is_kb_focused: false,
            confirm_cancel: false,
        },
    ]
}

fn main() {
    let out_dir = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("docs/screenshots"));
    std::fs::create_dir_all(&out_dir).expect("create preview dir");

    let sw = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    slint::platform::set_platform(Box::new(HeadlessPlatform { window: sw.clone() }))
        .expect("set platform");

    let app = AppWindow::new().expect("AppWindow");
    app.global::<Theme>()
        .set_font_mono(detect_system_monospace_font().into());
    i18n_sync::apply_translations(&app, aether_i18n::Translator::new("en"));

    let dls = sample_downloads();
    let inspected = dls[1].clone();

    let spark_samples: Vec<f64> = (0..60)
        .map(|i| {
            let t = i as f64 / 59.0;
            (35.0 + 95.0 * t.powf(0.65) + (i as f64 * 0.45).sin() * 14.0) * 1_048_576.0
        })
        .collect();

    app.set_app_version(s(env!("CARGO_PKG_VERSION")));
    app.set_speed_text(s("129.4 MB/s"));
    app.set_active_status_text(s("4 active"));
    app.set_has_active_downloads(true);
    app.set_active_queued_text(s("4 active • 0 queued"));
    app.set_peak_speed_text(s("Peak: 141 MB/s"));
    app.set_downloads_count(5);
    app.set_grabber_count(3);
    app.set_quota_cooldown_count(2);
    app.set_cat_all_count(5);
    app.set_cat_video_count(1);
    app.set_cat_archive_count(2);
    app.set_cat_software_count(2);
    app.set_active_count(4);
    app.set_completed_count(1);
    app.set_total_downloads_count(5);
    app.set_downloads(ModelRc::new(VecModel::from(dls)));
    app.set_inspector_open(true);
    app.set_inspected_item(inspected);
    app.set_telemetry_disk_text(s("Free: 384 GB"));
    app.set_telemetry_slots_text(s("Slots: 2 / 4"));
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
        delete_archive_after_extract: false,
        close_to_tray: true,
        minimize_to_tray: false,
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
    app.global::<SettingsStore>().set_settings(st);

    let make_core = |dark: bool| {
        let sc = motion::VisualSceneState {
            dark_mode: dark,
            dark_blend: if dark { 1.0 } else { 0.0 },
            speed_norm: 0.62,
            active_downloads: 4,
            time_secs: 2.4,
            ..Default::default()
        };
        software_canvas::render_core_software(&sc, 256)
    };
    let core_dark = make_core(true);
    let core_light = make_core(false);

    // 1. Hero Dark
    app.global::<Theme>().set_dark_mode(true);
    app.global::<Theme>().set_is_downloading(true);
    app.set_core_image(core_dark.clone());
    app.set_sparkline_image(render_sparkline(&spark_samples, true, 1.0));
    save_frame(&sw, 1280, 820, &out_dir.join("hero-dark.png"));

    // 2. Hero Light
    app.global::<Theme>().set_dark_mode(false);
    app.set_core_image(core_light.clone());
    app.set_sparkline_image(render_sparkline(&spark_samples, false, 1.0));
    save_frame(&sw, 1280, 820, &out_dir.join("hero-light.png"));

    // 3. LinkGrabber Dark (with crisp rounded video thumbnail + multi-part archive package)
    app.global::<Theme>().set_dark_mode(true);
    app.set_core_image(core_dark.clone());
    app.set_sparkline_image(render_sparkline(&spark_samples, true, 1.0));
    app.set_inspector_open(false);
    app.set_active_view(s("grabber"));
    let gs = app.global::<GrabberStore>();
    gs.set_total_count(3);
    gs.set_ready_count(3);
    gs.set_selected_count(3);
    gs.set_selected_size_text(s("7.5 GB"));
    gs.set_summary_text(s("3 of 3 ready selected • 7.5 GB"));
    gs.set_all_selected(true);
    gs.set_items(ModelRc::new(VecModel::from(vec![
        GrabbedRow {
            id: s("g0"),
            url: s("https://www.youtube.com/watch?v=Y-rmzh0PI3c"),
            filename: s("Spring_Open_Movie_2160p_HDR.mkv"),
            package_name: s("Blender Studio"),
            size_text: s("2.3 GB"),
            engine: s("ytdlp"),
            category: s("video"),
            status: s("ready"),
            error: s(""),
            selected: true,
            is_kb_focused: false,
            thumbnail: sample_video_thumbnail(),
            has_thumbnail: true,
            is_pkg_header: false,
            pkg_collapsed: false,
            pkg_count: 1,
            pkg_selected_count: 1,
            pkg_size_text: s(""),
            pkg_summary_text: s(""),
            speed_tier: s("fast"),
            route_label: s(""),
            is_live: false,
            live_from_start: false,
            meta_text: s("Blender Studio • 2.3 GB • 7:44 • 60 fps"),
            custom_dir: s(""),
            can_open_browser: false,
            formats: ModelRc::new(VecModel::from(vec![
                s("2160p60 HDR"),
                s("1440p60"),
                s("1080p60"),
                s("Audio FLAC"),
            ])),
            selected_format: s("2160p60 HDR"),
            containers: ModelRc::new(VecModel::from(vec![s("mkv"), s("mp4"), s("webm")])),
            selected_container: s("mkv"),
            codecs: ModelRc::new(VecModel::from(vec![s("av1"), s("vp9"), s("h264")])),
            selected_codec: s("av1"),
            has_media_options: true,
        },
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
            is_kb_focused: false,
            thumbnail: Image::default(),
            has_thumbnail: false,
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
            engine: s("http"),
            category: s("archive"),
            status: s("ready"),
            error: s(""),
            selected: true,
            is_kb_focused: false,
            thumbnail: Image::default(),
            has_thumbnail: false,
            is_pkg_header: false,
            pkg_collapsed: false,
            pkg_count: 2,
            pkg_selected_count: 1,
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
            engine: s("http"),
            category: s("archive"),
            status: s("ready"),
            error: s(""),
            selected: true,
            is_kb_focused: false,
            thumbnail: Image::default(),
            has_thumbnail: false,
            is_pkg_header: false,
            pkg_collapsed: false,
            pkg_count: 2,
            pkg_selected_count: 1,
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
    save_frame(&sw, 1280, 820, &out_dir.join("linkgrabber-dark.png"));

    // 4. Host Quotas Dark
    app.set_active_view(s("quotas"));
    let qs = app.global::<QuotasStore>();
    qs.set_cooling_count(2);
    qs.set_with_usage_count(6);
    qs.set_kpi_cooldowns(s("2"));
    qs.set_kpi_usage(s("14.2 GB"));
    qs.set_kpi_proxies(s("3 / 3"));
    qs.set_quotas(ModelRc::new(VecModel::from(vec![
        QuotaRow {
            host: s("mega"),
            label: s("MEGA.nz"),
            used_text: s("5.0 GB / ~5.0 GB (6h)"),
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
            used_text: s("3.6 GB transferred (1h window)"),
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
            host: s("dropbox"),
            label: s("Dropbox"),
            used_text: s("640 MB transferred (24h window)"),
            limit_text: s(""),
            window_text: s("24h"),
            percent_used: 0.22,
            is_global_cap: true,
            is_cooling: false,
            status_badge: s("Ready"),
            direct_badge: s(""),
            proxy_badge: s(""),
            reason: s(""),
            note: s(
                "Account-wide Dropbox bandwidth limit — IP rotation cannot bypass global caps.",
            ),
            tracked_text: s("Tracked: 640 MB"),
        },
        QuotaRow {
            host: s("pixeldrain"),
            label: s("Pixeldrain"),
            used_text: s("2.3 GB / ~6.0 GB (24h)"),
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
        QuotaRow {
            host: s("gofile"),
            label: s("GoFile"),
            used_text: s("1000 MB transferred (24h window)"),
            limit_text: s(""),
            window_text: s("24h"),
            percent_used: 0.28,
            is_global_cap: false,
            is_cooling: false,
            status_badge: s("Ready"),
            direct_badge: s(""),
            proxy_badge: s(""),
            reason: s(""),
            note: s("High-speed guest downloads with isolated per-proxy session tokens."),
            tracked_text: s("Tracked: 1000 MB"),
        },
    ])));
    save_frame(&sw, 1280, 820, &out_dir.join("quotas-dark.png"));

    // 5. Settings (Proxies & Capture) Dark
    app.set_active_view(s("settings"));
    let ss = app.global::<SettingsStore>();
    ss.set_category(s("network"));
    ss.set_proxy_pool_badge(s("3/3 ready"));
    ss.set_proxy_pool_badge_tone(s("emerald"));
    ss.set_capture_browser_status(s(
        "Active: Chromium (CDP Stealth + Proxy Affinity) • Full Cloudflare Turnstile support",
    ));
    ss.set_proxies(ModelRc::new(VecModel::from(vec![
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
    save_frame(&sw, 1280, 820, &out_dir.join("proxies-dark.png"));

    // 6. Command Palette Dark
    app.set_active_view(s("downloads"));
    let os = app.global::<OverlayStore>();
    os.set_command_palette_open(true);
    os.set_command_selected_index(3);
    os.set_command_items(ModelRc::new(VecModel::from(vec![
        CommandRow {
            id: s("nav.downloads"),
            group: s("NAVIGATION"),
            title: s("Downloads"),
            shortcut: s("Ctrl+1"),
            active: true,
            badge: s(""),
        },
        CommandRow {
            id: s("tx.import"),
            group: s("TRANSFERS"),
            title: s("Import Links or .torrent…"),
            shortcut: s("Ctrl+I"),
            active: false,
            badge: s(""),
        },
        CommandRow {
            id: s("proxy.mode.auto_rotate"),
            group: s("PROXIES & CAPTURE"),
            title: s("Auto-Rotate on Quota / Cooldown (Recommended)"),
            shortcut: s(""),
            active: true,
            badge: s(""),
        },
        CommandRow {
            id: s("proxy.mode.always_proxy"),
            group: s("PROXIES & CAPTURE"),
            title: s("Always Use Proxy Pool"),
            shortcut: s(""),
            active: false,
            badge: s(""),
        },
        CommandRow {
            id: s("proxy.mode.off"),
            group: s("PROXIES & CAPTURE"),
            title: s("Off (Direct Only)"),
            shortcut: s(""),
            active: false,
            badge: s(""),
        },
        CommandRow {
            id: s("ui.toggle_theme"),
            group: s("INTERFACE & TOOLS"),
            title: s("Switch Dark / Light Theme"),
            shortcut: s("Ctrl+T"),
            active: false,
            badge: s("Dark"),
        },
        CommandRow {
            id: s("lang.en"),
            group: s("LANGUAGE"),
            title: s("Language: English"),
            shortcut: s(""),
            active: true,
            badge: s("EN"),
        },
        CommandRow {
            id: s("lang.de"),
            group: s("LANGUAGE"),
            title: s("Language: Deutsch (German)"),
            shortcut: s(""),
            active: false,
            badge: s("DE"),
        },
    ])));
    save_frame(&sw, 1280, 820, &out_dir.join("command-palette-dark.png"));

    // 7. German Localization Showcase (1280x820 Dark + Inspector)
    os.set_command_palette_open(false);
    app.set_active_view(s("downloads"));
    app.global::<Theme>().set_dark_mode(true);
    app.set_core_image(core_dark.clone());
    app.set_sparkline_image(render_sparkline(&spark_samples, true, 1.0));
    i18n_sync::apply_translations(&app, aether_i18n::Translator::new("de"));
    app.set_route_shield_label(s("Direkt"));
    let mut dls_de = sample_downloads();
    dls_de[0].status_label = s("Wird geladen");
    dls_de[0].eta_text = s("Restzeit 30s");
    dls_de[1].status_label = s("Wird geladen");
    dls_de[1].eta_text = s("Restzeit 36s");
    dls_de[2].status_label = s("Wird geladen");
    dls_de[2].eta_text = s("Restzeit 36s");
    dls_de[3].status_label = s("Seeden");
    dls_de[3].percent_text = s("1.42×");
    dls_de[3].torrent_meta = s("S: 84 P: 19 • Verhältnis 1.42");
    dls_de[4].status_label = s("Abgeschlossen");
    let inspected_de = dls_de[1].clone();
    app.set_downloads(ModelRc::new(VecModel::from(dls_de)));
    app.set_active_status_text(s("4 aktiv"));
    app.set_active_queued_text(s("4 aktiv • 0 wartend"));
    app.set_peak_speed_text(s("Spitze: 141 MB/s"));
    app.set_telemetry_disk_text(s("Frei: 384 GB"));
    app.set_telemetry_slots_text(s("Slots: 2 / 4"));
    app.set_telemetry_limit_text(s("Limit: Unbegrenzt"));
    app.set_telemetry_proxy_text(s("Proxy: Auto (3 bereit)"));
    app.set_telemetry_cooldown_text(s("2 Hoster im Cooldown"));
    app.set_inspector_open(true);
    app.set_inspected_item(inspected_de);
    save_frame(&sw, 1280, 820, &out_dir.join("i18n-deutsch-dark.png"));

    // Optional extra Light Pearl frames for design reviews (not part of docs/screenshots)
    if std::env::var_os("AETHER_EXTRA_LIGHT_PREVIEWS").is_some() {
        i18n_sync::apply_translations(&app, aether_i18n::Translator::new("en"));
        app.set_route_shield_label(s("Direct"));
        app.set_core_image(core_light);
        app.set_downloads(ModelRc::new(VecModel::from(sample_downloads())));
        app.set_active_status_text(s("4 active"));
        app.set_active_queued_text(s("4 active • 0 queued"));
        app.set_peak_speed_text(s("Peak: 141 MB/s"));
        app.set_telemetry_disk_text(s("Free: 384 GB"));
        app.set_telemetry_slots_text(s("Slots: 2 / 4"));
        app.set_telemetry_limit_text(s("Limit: Unlimited"));
        app.set_telemetry_proxy_text(s("Proxy: Auto (3 ready)"));
        app.set_telemetry_cooldown_text(s("2 host cooldown(s)"));
        app.global::<Theme>().set_dark_mode(false);
        app.set_sparkline_image(render_sparkline(&spark_samples, false, 1.0));
        app.set_inspector_open(false);
        app.set_active_view(s("quotas"));
        save_frame(&sw, 1280, 820, &out_dir.join("quotas-light.png"));
        app.set_active_view(s("grabber"));
        save_frame(&sw, 1280, 820, &out_dir.join("linkgrabber-light.png"));
        app.set_active_view(s("settings"));
        save_frame(&sw, 1280, 820, &out_dir.join("proxies-light.png"));
        app.set_active_view(s("downloads"));
        save_frame(&sw, 1280, 820, &out_dir.join("downloads-light-wide.png"));
    }

    println!("PREVIEWS_SAVED_OK {}", out_dir.display());
}
