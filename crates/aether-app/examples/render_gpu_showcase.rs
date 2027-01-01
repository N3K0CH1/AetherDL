// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Real dGPU OpenGL/FemtoVG screenshot & 60fps H.264 showcase video capture rig for AetherDL v3.
//!
//! Launches the real `AppWindow` on Slint's `winit` + `femtovg` OpenGL backend, attaches the
//! 3-layer OpenGL pipeline (`BeforeRendering` atmosphere + `BorrowedOpenGLTextureBuilder` FBOs +
//! `AfterRendering` GPU particles), steps a deterministic 60fps `MotionEngine`, captures crisp
//! dGPU PNG screenshots across all key views/states, and pipes 840 live 60fps RGBA frames directly
//! into `ffmpeg` to produce a silky MP4 showcase video.
//!
//! Usage:
//!   DRI_PRIME=pci-0000_03_00_0 cargo run -p aether-app --example render_gpu_showcase -- <out_dir>

use std::cell::RefCell;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::time::Duration;

use aether_app::{gpu_renderer, i18n_sync, motion, *};

use aether_i18n::Translator;
use gpu_renderer::{GpuSharedState, attach_gpu_renderer, borrowed_gl_image};
use i18n_sync::apply_translations;
use motion::{CoreSatellite, MotionEngine, UniverseStar, category_rgb, tokens};
use parking_lot::Mutex;
use slint::{
    ComponentHandle, Image, LogicalSize, Model, ModelRc, Rgba8Pixel, SharedPixelBuffer,
    SharedString, VecModel,
};

fn s(v: &str) -> SharedString {
    SharedString::from(v)
}

fn save_rgba_png(w: u32, h: u32, rgba: &[u8], path: &Path) {
    let mut pm = tiny_skia::Pixmap::new(w, h).expect("pixmap");
    let dst = pm.data_mut();
    // Convert straight RGBA from glReadPixels to premultiplied RGBA for tiny-skia PNG save
    for chunk_idx in 0..(w as usize * h as usize) {
        let i = chunk_idx * 4;
        let a = rgba[i + 3] as u16;
        dst[i] = ((rgba[i] as u16 * a) / 255) as u8;
        dst[i + 1] = ((rgba[i + 1] as u16 * a) / 255) as u8;
        dst[i + 2] = ((rgba[i + 2] as u16 * a) / 255) as u8;
        dst[i + 3] = 255; // Opaque showcase PNG
    }
    pm.save_png(path).expect("save png");
}

fn sample_video_thumbnail() -> Image {
    let (w, h) = (88u32, 64u32);
    let mut buf = SharedPixelBuffer::<Rgba8Pixel>::new(w, h);
    let slice = buf.make_mut_slice();
    for y in 0..h {
        let ny = y as f32 / (h - 1) as f32;
        for x in 0..w {
            let nx = x as f32 / (w - 1) as f32;
            let ridge = 0.65 + 0.08 * (nx * 5.0).sin();
            let (r, g, b) = if ny > ridge {
                (10.0, 14.0, 26.0)
            } else {
                let glow = (-((nx - 0.62).powi(2) * 5.0 + (ny - 0.34).powi(2) * 7.0)).exp();
                (
                    16.0 + 38.0 * ny + 175.0 * glow * 0.6,
                    28.0 + 92.0 * (1.0 - ny) * nx + 145.0 * glow,
                    58.0 + 160.0 * (1.0 - ny * 0.5) + 100.0 * glow,
                )
            };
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

fn make_downloads(
    p1: f32,
    p2: f32,
    p3: f32,
    spd1: f32,
    spd2: f32,
    spd3: f32,
    selected_idx: usize,
) -> Vec<DownloadRow> {
    let mk_chunks = |base: f32| {
        ModelRc::new(VecModel::from(vec![
            ChunkBarData {
                id: 0,
                start_ratio: 0.0,
                width_ratio: 0.25,
                fill_ratio: (base + 0.10).min(1.0),
                percent: ((base + 0.10).min(1.0) * 100.0) as i32,
            },
            ChunkBarData {
                id: 1,
                start_ratio: 0.25,
                width_ratio: 0.25,
                fill_ratio: (base + 0.03).min(1.0),
                percent: ((base + 0.03).min(1.0) * 100.0) as i32,
            },
            ChunkBarData {
                id: 2,
                start_ratio: 0.50,
                width_ratio: 0.25,
                fill_ratio: (base - 0.04).clamp(0.05, 1.0),
                percent: ((base - 0.04).clamp(0.05, 1.0) * 100.0) as i32,
            },
            ChunkBarData {
                id: 3,
                start_ratio: 0.75,
                width_ratio: 0.25,
                fill_ratio: (base - 0.11).clamp(0.05, 1.0),
                percent: ((base - 0.11).clamp(0.05, 1.0) * 100.0) as i32,
            },
        ]))
    };
    let empty_chunks = ModelRc::new(VecModel::from(Vec::<ChunkBarData>::new()));
    vec![
        DownloadRow {
            id: s("dl1"),
            filename: s("ubuntu-26.04-desktop-amd64.iso"),
            package_name: s("Linux Releases"),
            url: s("https://releases.ubuntu.com/26.04/ubuntu-26.04-desktop-amd64.iso"),
            save_dir: s("/home/alex/Downloads"),
            dest_path: s("/home/alex/Downloads/ubuntu-26.04-desktop-amd64.iso"),
            engine: s("http"),
            engine_label: s("Multi-Chunk HTTP (4×)"),
            quality_label: s("Direct 4×"),
            category: s("software"),
            status: s("downloading"),
            status_label: s("Downloading"),
            total_text: s("5.8 GB"),
            downloaded_text: s(&format!("{:.1} GB", 5.8 * p1)),
            size_summary: s(&format!("{:.1} GB / 5.8 GB", 5.8 * p1)),
            speed_text: s(&format!("{spd1:.1} MB/s")),
            eta_text: s("ETA ~24s"),
            progress: p1,
            percent_text: s(&format!("{}%", (p1 * 100.0).round() as i32)),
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
            chunks: mk_chunks(p1),
            is_selected: selected_idx == 0,
            is_multi_selected: false,
            is_kb_focused: false,
            confirm_cancel: false,
        },
        DownloadRow {
            id: s("dl2"),
            filename: s("Blender-5.1-Studio-Assets.7z"),
            package_name: s("Studio Production"),
            url: s("https://mega.nz/file/AetherCoreDemo#KeyMaterial"),
            save_dir: s("/home/alex/Downloads"),
            dest_path: s("/home/alex/Downloads/Blender-5.1-Studio-Assets.7z"),
            engine: s("mega"),
            engine_label: s("Native MEGA AES-CTR"),
            quality_label: s("MEGA AES-CTR (4×)"),
            category: s("archive"),
            status: s("downloading"),
            status_label: s("Downloading"),
            total_text: s("3.4 GB"),
            downloaded_text: s(&format!("{:.1} GB", 3.4 * p2)),
            size_summary: s(&format!("{:.1} GB / 3.4 GB", 3.4 * p2)),
            speed_text: s(&format!("{spd2:.1} MB/s")),
            eta_text: s("ETA ~31s"),
            progress: p2,
            percent_text: s(&format!("{}%", (p2 * 100.0).round() as i32)),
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
            chunks: mk_chunks(p2),
            is_selected: selected_idx == 1,
            is_multi_selected: false,
            is_kb_focused: false,
            confirm_cancel: false,
        },
        DownloadRow {
            id: s("dl3"),
            filename: s("Vulkan-Raytracing-Showcase-4K60.mkv"),
            package_name: s("Cinema 4K"),
            url: s("https://cdn.example.org/vulkan-4k60.mkv"),
            save_dir: s("/home/alex/Downloads"),
            dest_path: s("/home/alex/Downloads/Vulkan-Raytracing-Showcase-4K60.mkv"),
            engine: s("http"),
            engine_label: s("Stream-First 2×"),
            quality_label: s("4K HDR AV1"),
            category: s("video"),
            status: s("downloading"),
            status_label: s("Downloading"),
            total_text: s("2.6 GB"),
            downloaded_text: s(&format!("{:.1} GB", 2.6 * p3)),
            size_summary: s(&format!("{:.1} GB / 2.6 GB", 2.6 * p3)),
            speed_text: s(&format!("{spd3:.1} MB/s")),
            eta_text: s("ETA ~42s"),
            progress: p3,
            percent_text: s(&format!("{}%", (p3 * 100.0).round() as i32)),
            error: s(""),
            route_label: s("Mullvad NL (Amsterdam)"),
            is_live: false,
            password_protected: false,
            has_extracted_dir: false,
            extracted_dir: s(""),
            can_verify: false,
            quota_countdown_text: s(""),
            active_chunks: 2,
            bitrate_text: s("42 Mbps"),
            torrent_meta: s(""),
            sha256: s(""),
            media_profile: s("3840×2160 AV1"),
            completed_at_text: s(""),
            chunks: ModelRc::new(VecModel::from(vec![
                ChunkBarData {
                    id: 0,
                    start_ratio: 0.0,
                    width_ratio: 0.50,
                    fill_ratio: (p3 + 0.06).min(1.0),
                    percent: ((p3 + 0.06).min(1.0) * 100.0) as i32,
                },
                ChunkBarData {
                    id: 1,
                    start_ratio: 0.50,
                    width_ratio: 0.50,
                    fill_ratio: (p3 - 0.06).clamp(0.05, 1.0),
                    percent: ((p3 - 0.06).clamp(0.05, 1.0) * 100.0) as i32,
                },
            ])),
            is_selected: selected_idx == 2,
            is_multi_selected: false,
            is_kb_focused: false,
            confirm_cancel: false,
        },
        DownloadRow {
            id: s("dl4"),
            filename: s("linux-6.19-source-release.torrent"),
            package_name: s("Open Source"),
            url: s("magnet:?xt=urn:btih:aetherdl2026demo"),
            save_dir: s("/home/alex/Downloads"),
            dest_path: s("/home/alex/Downloads/linux-6.19-source-release"),
            engine: s("torrent"),
            engine_label: s("librqbit Native"),
            quality_label: s("BitTorrent"),
            category: s("archive"),
            status: s("seeding"),
            status_label: s("Seeding"),
            total_text: s("1.4 GB"),
            downloaded_text: s("1.4 GB"),
            size_summary: s("1.4 GB / 1.4 GB"),
            speed_text: s("14.2 MB/s ↑"),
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
            active_chunks: 1,
            bitrate_text: s(""),
            torrent_meta: s("Peers: 48 · Seeds: 112 · Ratio: 1.84 · Sequential"),
            sha256: s(""),
            media_profile: s(""),
            completed_at_text: s(""),
            chunks: empty_chunks.clone(),
            is_selected: selected_idx == 3,
            is_multi_selected: false,
            is_kb_focused: false,
            confirm_cancel: false,
        },
        DownloadRow {
            id: s("dl5"),
            filename: s("Unreal-Sample-Shaders-Pack.tar.zst"),
            package_name: s("Studio Production"),
            url: s("https://fileq.net/13x2ajgtsjhe"),
            save_dir: s("/home/alex/Downloads"),
            dest_path: s("/home/alex/Downloads/Unreal-Sample-Shaders-Pack.tar.zst"),
            engine: s("http"),
            engine_label: s("Auto-Extract Engine"),
            quality_label: s("Zstd"),
            category: s("archive"),
            status: s("extracting"),
            status_label: s("Extracting"),
            total_text: s("2.1 GB"),
            downloaded_text: s("2.1 GB"),
            size_summary: s("2.1 GB · Unpacking…"),
            speed_text: s(""),
            eta_text: s(""),
            progress: 0.72,
            percent_text: s("72%"),
            error: s(""),
            route_label: s(""),
            is_live: false,
            password_protected: false,
            has_extracted_dir: false,
            extracted_dir: s(""),
            can_verify: false,
            quota_countdown_text: s(""),
            active_chunks: 1,
            bitrate_text: s(""),
            torrent_meta: s(""),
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
            id: s("dl6"),
            filename: s("FLAC-Symphony-No9-24bit.zip"),
            package_name: s("Lossless Audio"),
            url: s("https://pixeldrain.com/u/AetherAudio"),
            save_dir: s("/home/alex/Downloads"),
            dest_path: s("/home/alex/Downloads/FLAC-Symphony-No9-24bit.zip"),
            engine: s("http"),
            engine_label: s("Queued · Pixeldrain"),
            quality_label: s(""),
            category: s("audio"),
            status: s("queued"),
            status_label: s("Queued"),
            total_text: s("1.8 GB"),
            downloaded_text: s("0 B"),
            size_summary: s("0 B / 1.8 GB"),
            speed_text: s(""),
            eta_text: s(""),
            progress: 0.0,
            percent_text: s("0%"),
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
            torrent_meta: s(""),
            sha256: s(""),
            media_profile: s(""),
            completed_at_text: s(""),
            chunks: empty_chunks,
            is_selected: false,
            is_multi_selected: false,
            is_kb_focused: false,
            confirm_cancel: false,
        },
    ]
}

fn sample_history_and_stars() -> (Vec<DownloadRow>, Vec<UniverseStar>) {
    let empty_chunks = ModelRc::new(VecModel::from(Vec::<ChunkBarData>::new()));
    let entries = [
        (
            "Cyberpunk-4K-Texture-Pack.7z",
            "archive",
            "18.4 GB",
            "Multi-Chunk HTTP",
            "Today 03:42",
            true,
        ),
        (
            "Fedora-45-Workstation-Live.iso",
            "software",
            "2.4 GB",
            "Multi-Chunk HTTP",
            "Today 02:15",
            false,
        ),
        (
            "Dune-OST-Master-24bit-FLAC.zip",
            "audio",
            "1.9 GB",
            "MEGA AES-CTR",
            "Yesterday",
            false,
        ),
        (
            "NASA-JWST-DeepField-RAW.tiff",
            "image",
            "840 MB",
            "Direct HTTP",
            "Yesterday",
            false,
        ),
        (
            "Rust-1.101-Design-Notes.pdf",
            "document",
            "42 MB",
            "Direct HTTP",
            "2 days ago",
            false,
        ),
        (
            "Godot-5-Global-Illumination-4K.mkv",
            "video",
            "4.7 GB",
            "yt-dlp AV1",
            "3 days ago",
            false,
        ),
    ];
    let rows: Vec<DownloadRow> = entries
        .iter()
        .enumerate()
        .map(|(i, (name, cat, sz, eng, when, rec))| DownloadRow {
            id: s(&format!("h{i}")),
            filename: s(name),
            package_name: s(""),
            url: s("https://example.org/file"),
            save_dir: s("/home/alex/Downloads"),
            dest_path: s(&format!("/home/alex/Downloads/{name}")),
            engine: s("http"),
            engine_label: s(eng),
            quality_label: s(""),
            category: s(cat),
            status: s("completed"),
            status_label: s("Completed"),
            total_text: s(sz),
            downloaded_text: s(sz),
            size_summary: s(sz),
            speed_text: s(""),
            eta_text: s(""),
            progress: 1.0,
            percent_text: s("100%"),
            error: s(""),
            route_label: s(""),
            is_live: false,
            password_protected: false,
            has_extracted_dir: *rec,
            extracted_dir: s("/home/alex/Downloads/extracted"),
            can_verify: false,
            quota_countdown_text: s(""),
            active_chunks: 0,
            bitrate_text: s(""),
            torrent_meta: s(""),
            sha256: if i % 2 == 0 {
                s("e3b0c44298fc1c149afbf4c8996fb924")
            } else {
                s("")
            },
            media_profile: s(""),
            completed_at_text: s(when),
            chunks: empty_chunks.clone(),
            is_selected: false,
            is_multi_selected: false,
            is_kb_focused: false,
            confirm_cancel: false,
        })
        .collect();

    // Rich 30-star airy multi-constellation sky spanning the full panoramic horizon
    let cats = ["video", "software", "archive", "audio", "image", "document"];
    let mut stars = Vec::new();
    for i in 0..30u32 {
        let cluster = i / 5;
        let cx = 0.095 + (cluster as f32) * 0.162;
        let cy = 0.30 + ((cluster % 2) as f32) * 0.18;
        let angle = (i % 5) as f32 * 1.26 + cluster as f32 * 0.85;
        let rx = 0.055 + ((i * 19) % 100) as f32 * 0.00055;
        let ry = 0.12 + ((i * 23) % 100) as f32 * 0.0012;
        stars.push(UniverseStar {
            x: (cx + angle.cos() * rx).clamp(0.05, 0.95),
            y: (cy + angle.sin() * ry).clamp(0.13, 0.64),
            size: 0.25 + ((i * 37) % 100) as f32 * 0.0075,
            rgb: category_rgb(cats[(i as usize) % cats.len()]),
            cluster,
            highlighted: i == 0 || i == 7,
            dimmed: false,
            is_record: i == 0,
        });
    }
    (rows, stars)
}

fn sample_quotas() -> Vec<QuotaRow> {
    vec![
        QuotaRow {
            host: s("mega.nz"),
            label: s("MEGA.nz"),
            used_text: s("4.2 GB / 5.0 GB · 6h rolling window"),
            limit_text: s("5.0 GB"),
            window_text: s("6h"),
            percent_used: 0.84,
            is_global_cap: false,
            is_cooling: false,
            status_badge: s("Active"),
            direct_badge: s("Direct 84%"),
            proxy_badge: s("3 proxies ready"),
            reason: s(""),
            note: s("Auto-rotates to healthy Mullvad exit when direct IP nears 5 GB."),
            tracked_text: s("28.4 GB tracked this week"),
        },
        QuotaRow {
            host: s("1fichier.com"),
            label: s("1fichier"),
            used_text: s("Cooldown · Resumes automatically in 14m 22s"),
            limit_text: s("1 file / 30m"),
            window_text: s("30m"),
            percent_used: 1.0,
            is_global_cap: false,
            is_cooling: true,
            status_badge: s("14m 22s"),
            direct_badge: s("Direct Cooling"),
            proxy_badge: s("Proxy bypass available"),
            reason: s("Free IP cooldown detected — auto-resume armed."),
            note: s(""),
            tracked_text: s("11.2 GB tracked this week"),
        },
        QuotaRow {
            host: s("pixeldrain.com"),
            label: s("Pixeldrain"),
            used_text: s("1.8 GB / 6.0 GB · Daily full-speed cap"),
            limit_text: s("6.0 GB"),
            window_text: s("24h"),
            percent_used: 0.30,
            is_global_cap: false,
            is_cooling: false,
            status_badge: s("Fast"),
            direct_badge: s("Direct 30%"),
            proxy_badge: s("2 proxies ready"),
            reason: s(""),
            note: s("Full multi-chunk speed active."),
            tracked_text: s("6.4 GB tracked this week"),
        },
        QuotaRow {
            host: s("fileq.net"),
            label: s("Fileq"),
            used_text: s("2.1 GB / 10.0 GB · Capture Assistant verified"),
            limit_text: s("10.0 GB"),
            window_text: s("24h"),
            percent_used: 0.21,
            is_global_cap: false,
            is_cooling: false,
            status_badge: s("Ready"),
            direct_badge: s("Direct 21%"),
            proxy_badge: s(""),
            reason: s(""),
            note: s("Native multi-chunk capture ready via browser flow."),
            tracked_text: s("4.9 GB tracked this week"),
        },
        QuotaRow {
            host: s("gofile.io"),
            label: s("Gofile"),
            used_text: s("8.9 GB transferred · No hard cap"),
            limit_text: s("Unlimited"),
            window_text: s("24h"),
            percent_used: 0.14,
            is_global_cap: true,
            is_cooling: false,
            status_badge: s("Fast"),
            direct_badge: s("Direct Ready"),
            proxy_badge: s(""),
            reason: s(""),
            note: s("High-throughput CDN mirror."),
            tracked_text: s("19.6 GB tracked this week"),
        },
        QuotaRow {
            host: s("rapidgator.net"),
            label: s("Rapidgator"),
            used_text: s("AllDebrid turbo active · Multi-chunk enabled"),
            limit_text: s("Debrid"),
            window_text: s("24h"),
            percent_used: 0.42,
            is_global_cap: false,
            is_cooling: false,
            status_badge: s("Debrid"),
            direct_badge: s("AllDebrid 42%"),
            proxy_badge: s(""),
            reason: s(""),
            note: s("Bypassed via AllDebrid premium multi-chunk."),
            tracked_text: s("34.1 GB tracked this week"),
        },
    ]
}

fn sample_grabbed() -> Vec<GrabbedRow> {
    let thumb = sample_video_thumbnail();
    let empty_img = Image::default();
    let fmts = ModelRc::new(VecModel::from(vec![
        s("2160p AV1"),
        s("1440p VP9"),
        s("1080p H.264"),
    ]));
    let conts = ModelRc::new(VecModel::from(vec![s("MKV"), s("MP4")]));
    let codecs = ModelRc::new(VecModel::from(vec![s("AV1"), s("VP9")]));
    let empty_s = ModelRc::new(VecModel::from(Vec::<SharedString>::new()));
    vec![
        GrabbedRow {
            id: s("pkg1"),
            url: s(""),
            filename: s("4K Shader Demo & Studio Pack"),
            package_name: s("4K Shader Demo & Studio Pack"),
            size_text: s("6.9 GB"),
            engine: s(""),
            category: s("video"),
            status: s("ready"),
            error: s(""),
            selected: true,
            is_kb_focused: false,
            thumbnail: empty_img.clone(),
            has_thumbnail: false,
            is_pkg_header: true,
            pkg_collapsed: false,
            pkg_count: 2,
            pkg_selected_count: 2,
            pkg_size_text: s("6.9 GB"),
            pkg_summary_text: s("2 files · 6.9 GB · Direct + yt-dlp"),
            speed_tier: s("fast"),
            route_label: s(""),
            is_live: false,
            live_from_start: false,
            meta_text: s(""),
            custom_dir: s(""),
            can_open_browser: false,
            formats: empty_s.clone(),
            selected_format: s(""),
            containers: empty_s.clone(),
            selected_container: s(""),
            codecs: empty_s.clone(),
            selected_codec: s(""),
            has_media_options: false,
        },
        GrabbedRow {
            id: s("g1"),
            url: s("https://youtube.com/watch?v=AetherDemo4K"),
            filename: s("Optical-Raytracing-Demo-4K60-HDR.mkv"),
            package_name: s("4K Shader Demo & Studio Pack"),
            size_text: s("3.8 GB"),
            engine: s("yt-dlp"),
            category: s("video"),
            status: s("ready"),
            error: s(""),
            selected: true,
            is_kb_focused: false,
            thumbnail: thumb,
            has_thumbnail: true,
            is_pkg_header: false,
            pkg_collapsed: false,
            pkg_count: 2,
            pkg_selected_count: 1,
            pkg_size_text: s(""),
            pkg_summary_text: s(""),
            speed_tier: s("fast"),
            route_label: s(""),
            is_live: false,
            live_from_start: false,
            meta_text: s("3840×2160 · 60fps · HDR10 · Opus"),
            custom_dir: s(""),
            can_open_browser: false,
            formats: fmts,
            selected_format: s("2160p AV1"),
            containers: conts,
            selected_container: s("MKV"),
            codecs,
            selected_codec: s("AV1"),
            has_media_options: true,
        },
        GrabbedRow {
            id: s("g2"),
            url: s("https://mega.nz/file/StudioMaterials#Key"),
            filename: s("PBR-Glass-Caustics-Library.7z"),
            package_name: s("4K Shader Demo & Studio Pack"),
            size_text: s("3.1 GB"),
            engine: s("mega"),
            category: s("archive"),
            status: s("ready"),
            error: s(""),
            selected: true,
            is_kb_focused: false,
            thumbnail: empty_img,
            has_thumbnail: false,
            is_pkg_header: false,
            pkg_collapsed: false,
            pkg_count: 2,
            pkg_selected_count: 1,
            pkg_size_text: s(""),
            pkg_summary_text: s(""),
            speed_tier: s("fast"),
            route_label: s("Mullvad DE"),
            is_live: false,
            live_from_start: false,
            meta_text: s("MEGA AES-CTR · 4× Multi-Chunk"),
            custom_dir: s(""),
            can_open_browser: false,
            formats: empty_s.clone(),
            selected_format: s(""),
            containers: empty_s.clone(),
            selected_container: s(""),
            codecs: empty_s,
            selected_codec: s(""),
            has_media_options: false,
        },
    ]
}

fn spawn_ffmpeg_writer(w: u32, h: u32, out_mp4: &Path) -> Child {
    Command::new("ffmpeg")
        .args([
            "-y",
            "-f",
            "rawvideo",
            "-pix_fmt",
            "rgba",
            "-s",
            &format!("{w}x{h}"),
            "-r",
            "60",
            "-i",
            "-",
            "-vf",
            "crop=trunc(iw/2)*2:trunc(ih/2)*2",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            "-crf",
            "17",
            "-preset",
            "medium",
            "-movflags",
            "+faststart",
            out_mp4.to_str().expect("utf8 mp4 path"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("Failed to spawn ffmpeg")
}

fn main() {
    let out_dir = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp/aetherdl_v3_showcase"));
    std::fs::create_dir_all(&out_dir).expect("create out_dir");

    slint::BackendSelector::new()
        .backend_name("winit".into())
        .renderer_name("femtovg".into())
        .select()
        .expect("Failed to select winit + femtovg OpenGL backend");

    let window = AppWindow::new().expect("AppWindow::new");
    window.window().set_size(LogicalSize::new(1280.0, 832.0));

    let gpu_shared = Arc::new(Mutex::new(GpuSharedState::default()));
    gpu_shared.lock().core_fbo_size = 768;
    attach_gpu_renderer(window.window(), Arc::clone(&gpu_shared))
        .expect("attach_gpu_renderer failed");

    let tr = Translator::new("en");
    apply_translations(&window, tr);
    window.set_app_version(s(env!("CARGO_PKG_VERSION")));
    window.global::<Theme>().set_dark_mode(true);
    window.global::<Theme>().set_glow_intensity(s("vivid"));
    window.global::<Theme>().set_accent_variant(s("prism"));
    window.set_route_shield_label(s("Mullvad DE · 28ms"));
    window.set_route_shield_tone(s("emerald"));
    window.set_clipboard_url_host(s("fileq.net"));
    window.set_telemetry_disk_text(s("Free: 570 GB"));
    window.set_telemetry_slots_text(s("Slots: 3 / 4"));
    window.set_telemetry_limit_text(s("Limit: Unlimited"));
    window.set_telemetry_proxy_text(s("Proxy: Mullvad (3 ready)"));
    window.set_telemetry_debrid_text(s("AllDebrid"));
    window.set_quota_cooldown_count(1);
    window.set_grabber_count(2);
    window.set_record_fastest_text(s("248.6 MB/s"));
    window.set_record_biggest_text(s("18.4 GB"));
    window.set_record_total_text(s("1.42 TB"));
    window.set_record_files_text(s("148 files"));

    let (hist_rows, stars) = sample_history_and_stars();
    window.set_history_items(ModelRc::new(VecModel::from(hist_rows)));
    window.set_total_history_count(6);
    window
        .global::<QuotasStore>()
        .set_quotas(ModelRc::new(VecModel::from(sample_quotas())));
    window.set_cooling_count_compat();
    let gs = window.global::<GrabberStore>();
    gs.set_items(ModelRc::new(VecModel::from(sample_grabbed())));
    gs.set_total_count(2);
    gs.set_ready_count(2);
    gs.set_selected_count(2);
    gs.set_selected_size_text(s("6.9 GB"));
    gs.set_summary_text(s("2 links ready · 6.9 GB"));
    gs.set_all_selected(true);

    // Seed Settings
    let ss = window.global::<SettingsStore>();
    let mut settings = ss.get_settings();
    settings.download_dir = s("/home/alex/Downloads");
    settings.max_concurrent = 4;
    settings.chunks_per_download = 8;
    settings.theme = s("dark");
    settings.glow_intensity = s("vivid");
    settings.card_density = s("comfortable");
    settings.clipboard_monitor = true;
    settings.auto_extract = true;
    settings.show_speed_graph = true;
    settings.proxy_mode = s("auto_rotate");
    ss.set_settings(settings);

    let mut motion = MotionEngine::new();
    motion.scene.stars = Arc::from(stars);
    motion.scene.effects_tier = 3;

    // Speed history buffer (60 samples in bytes/sec)
    let speed_hist: Rc<RefCell<[f32; 60]>> = Rc::new(RefCell::new([0.0; 60]));
    let video_dl_model: Rc<VecModel<DownloadRow>> = Rc::new(VecModel::default());
    let motion_rc = Rc::new(RefCell::new(motion));
    let ffmpeg_child: Arc<Mutex<Option<Child>>> = Arc::new(Mutex::new(None));
    let stage = Arc::new(AtomicUsize::new(0));
    let frame_idx = Arc::new(AtomicU32::new(0));
    let video_warmup_frames = Rc::new(RefCell::new(0u32));
    let bound_gpu = Rc::new(RefCell::new(false));
    let bound_starmap_tex: Rc<RefCell<Option<(u32, u32, u32)>>> = Rc::new(RefCell::new(None));
    let waiting_capture = Arc::new(AtomicBool::new(false));

    let out_dir_rc = Rc::new(out_dir);
    let weak = window.as_weak();
    let gpu_rc = Arc::clone(&gpu_shared);

    let timer = slint::Timer::default();
    timer.start(slint::TimerMode::Repeated, Duration::from_millis(16), move || {
        let Some(w) = weak.upgrade() else {
            return;
        };
        if waiting_capture.load(Ordering::Acquire) {
            return;
        }

        // Wait until OpenGL context + FBOs are initialized
        let (gpu_ready, core_tex, wave_tex, star_tex, renderer_name) = {
            let g = gpu_rc.lock();
            (g.active_gpu, g.core_tex, g.waveform_tex, g.starmap_tex, g.renderer_name.clone())
        };
        if !gpu_ready {
            w.window().request_redraw();
            return;
        }
        if !*bound_gpu.borrow() {
            println!("=== dGPU Renderer Active: {renderer_name} ===");
            if let Some(ci) = core_tex.and_then(borrowed_gl_image) {
                w.set_core_image(ci);
            }
            if let Some(wi) = wave_tex.and_then(borrowed_gl_image) {
                w.set_sparkline_image(wi);
            }
            if let Some(si) = star_tex.and_then(borrowed_gl_image) {
                w.set_starmap_image(si);
                *bound_starmap_tex.borrow_mut() = star_tex;
                if let Some((tex_id, _, _)) = star_tex {
                    gpu_rc.lock().bound_starmap_tex_id = tex_id;
                }
            }
            w.global::<Theme>().set_gpu_atmosphere_active(true);
            *bound_gpu.borrow_mut() = true;
            w.window().request_redraw();
            return;
        }
        // Keep Star Map FBO matched 1:1 to exact physical sky box pixels (zero downscale blur!)
        {
            let scale = w.window().scale_factor().max(0.5);
            let sm_w = (w.get_starmap_logical_w() * scale).round().clamp(320.0, 3840.0) as u32;
            let sm_h = (w.get_starmap_logical_h() * scale).round().clamp(120.0, 1024.0) as u32;
            gpu_rc.lock().starmap_desired_size = (sm_w, sm_h);
            if star_tex.is_some() && *bound_starmap_tex.borrow() != star_tex
                && let Some(si) = star_tex.and_then(borrowed_gl_image)
            {
                w.set_starmap_image(si);
                *bound_starmap_tex.borrow_mut() = star_tex;
                if let Some((tex_id, _, _)) = star_tex {
                    gpu_rc.lock().bound_starmap_tex_id = tex_id;
                }
            }
        }

        let cur_stage = stage.load(Ordering::Acquire);
        let cur_f = frame_idx.load(Ordering::Acquire);

        // ── STAGE 0: Capture 14 crisp still dGPU screenshots across every showcase view ──
        const STILL_SHOTS: usize = 14;
        if cur_stage < STILL_SHOTS {
            // Warm up frames per still so Slint layout + FBOs reflect state changes cleanly
            let shot = cur_stage;
            if cur_f == 0 {
                let mut m = motion_rc.borrow_mut();
                m.scene.overlay = motion::OverlayFxState::default();
                m.scene.record_flare = 0.0;
                m.scene.accent_index = 0;
                m.scene.high_contrast = false;
                m.snap_error_alert(false);
                m.set_starmap_view(false, w.get_starmap_aspect());
                m.set_paused_all(false);
                m.set_focus_mode(false);
                w.global::<Theme>().set_accent_variant(s("prism"));
                w.global::<Theme>().set_high_contrast(false);
                w.global::<Theme>().set_error_blend(0.0);
                w.set_focus_mode(false);
                w.set_inspector_open(false);
                w.set_speed_record_active(false);
                w.set_speed_record_badge(s(""));
                w.set_failed_count(0);
                w.set_capture_pill(CapturePillState::default());

                // Default realistic active speed curve
                let mut base_curve = [0.0f32; 60];
                for (i, dst) in base_curve.iter_mut().enumerate() {
                    let t = i as f32 / 59.0;
                    let mbs = 38.0 + 108.0 * t.powf(0.75) + (t * 14.0).sin() * 14.0 + (t * 29.0).cos() * 6.0;
                    *dst = mbs * 1024.0 * 1024.0;
                }
                m.scene.speed_samples = base_curve;
                m.scene.peak_speed_bps = 214.8 * 1024.0 * 1024.0;
                m.scene.active_downloads = 4;
                m.scene.satellites = Arc::from(vec![
                    CoreSatellite { category_rgb: category_rgb("software"), share: 0.48, progress: 0.68, seeding: false, extracting: false, error: false, phase_offset: 0.4 },
                    CoreSatellite { category_rgb: category_rgb("archive"), share: 0.34, progress: 0.56, seeding: false, extracting: false, error: false, phase_offset: 2.3 },
                    CoreSatellite { category_rgb: category_rgb("video"), share: 0.24, progress: 0.44, seeding: false, extracting: false, error: false, phase_offset: 4.1 },
                    CoreSatellite { category_rgb: category_rgb("archive"), share: 0.16, progress: 1.0, seeding: true, extracting: false, error: false, phase_offset: 5.4 },
                ]);
                m.set_throughput_bps(142.6 * 1024.0 * 1024.0, 214.8 * 1024.0 * 1024.0);
                for _ in 0..45 {
                    m.tick(1.0 / 60.0);
                }

                let dls = make_downloads(0.68, 0.56, 0.44, 68.4, 44.8, 29.4, 1);
                let focus_dls: Vec<DownloadRow> = dls
                    .iter()
                    .filter(|d| d.status == "downloading" || d.status == "seeding")
                    .take(4)
                    .cloned()
                    .collect();
                let inspected = dls[1].clone();
                w.set_downloads(ModelRc::new(VecModel::from(dls)));
                w.set_focus_active_downloads(ModelRc::new(VecModel::from(focus_dls)));
                w.set_inspected_item(inspected);
                w.set_total_downloads_count(6);
                w.set_downloads_count(6);
                w.set_active_count(4);
                w.set_queued_count(1);
                w.set_completed_count(1);
                w.set_has_active_downloads(true);
                w.set_speed_text(s("142.6 MB/s"));
                w.set_active_status_text(s("4 active"));
                w.set_peak_speed_text(s("Peak: 214.8 MB/s"));
                w.set_queue_eta_text(s("All done ~14:32"));

                match shot {
                    0 => {
                        // 01: Downloads Obsidian Dark + Capture Assistant Mission Card + Inspector
                        w.global::<Theme>().set_dark_mode(true);
                        w.set_active_view(s("downloads"));
                        w.set_inspector_open(true);
                        w.set_capture_pill(CapturePillState {
                            active: true,
                            state: s("countdown"),
                            host: s("usersdrive.com"),
                            label: s("Waiting for countdown before multi-chunk capture…"),
                            countdown_text: s("4s"),
                            progress: 0.72,
                            browser_visible: false,
                        });
                        m.scene.capture_active = true;
                        m.scene.capture_progress = 0.72;
                        m.snap_dark_mode(true);
                    }
                    1 => {
                        // 02: Downloads Porcelain Paper Light + Blown-Glass Core + Inspector
                        w.global::<Theme>().set_dark_mode(false);
                        w.set_active_view(s("downloads"));
                        w.set_inspector_open(true);
                        m.scene.capture_active = false;
                        m.snap_dark_mode(false);
                    }
                    2 => {
                        // 03: Champagne Gold Speed Record Moment (248.6 MB/s) — dead-center on Orb
                        w.global::<Theme>().set_dark_mode(true);
                        w.set_active_view(s("downloads"));
                        w.set_speed_text(s("248.6 MB/s"));
                        w.set_peak_speed_text(s("⚡ Record: 248.6 MB/s"));
                        w.set_speed_record_active(true);
                        w.set_speed_record_badge(s("248.6 MB/s"));
                        m.snap_dark_mode(true);
                        m.scene.capture_active = false;
                        m.set_throughput_bps(248.6 * 1024.0 * 1024.0, 248.6 * 1024.0 * 1024.0);
                        m.trigger_speed_record([w.get_orb_center_x(), w.get_orb_center_y()]);
                        for _ in 0..16 {
                            m.tick(1.0 / 60.0);
                        }
                    }
                    3 => {
                        // 04: Completion Supernova Orb Arcing into Universe Rail Icon
                        w.global::<Theme>().set_dark_mode(true);
                        w.set_active_view(s("downloads"));
                        m.snap_dark_mode(true);
                        m.scene.capture_active = false;
                        m.trigger_supernova(
                            [0.52, 0.48],
                            [w.get_rail_universe_x(), w.get_rail_universe_y()],
                            tokens::PRISM_CYAN_DARK,
                        );
                        for _ in 0..26 {
                            m.tick(1.0 / 60.0);
                        }
                    }
                    4 => {
                        // 05: Focus Mode (F) Obsidian Dark Bandwidth Aquarium
                        w.global::<Theme>().set_dark_mode(true);
                        w.set_active_view(s("downloads"));
                        w.set_focus_mode(true);
                        w.set_speed_text(s("186.4 MB/s"));
                        m.snap_dark_mode(true);
                        m.set_focus_mode(true);
                        m.set_throughput_bps(186.4 * 1024.0 * 1024.0, 214.8 * 1024.0 * 1024.0);
                        for _ in 0..45 {
                            m.tick(1.0 / 60.0);
                        }
                    }
                    5 => {
                        // 06: Focus Mode (F) Porcelain Paper Light
                        w.global::<Theme>().set_dark_mode(false);
                        w.set_active_view(s("downloads"));
                        w.set_focus_mode(true);
                        w.set_speed_text(s("186.4 MB/s"));
                        m.snap_dark_mode(false);
                        m.set_focus_mode(true);
                        for _ in 0..45 {
                            m.tick(1.0 / 60.0);
                        }
                    }
                    6 => {
                        // 07: Dual-Mode Universe Constellation Star Map (1:1 Physical-Pixel True-Circle Reactive Cosmos)
                        w.global::<Theme>().set_dark_mode(true);
                        w.set_active_view(s("history"));
                        m.snap_dark_mode(true);
                        m.set_starmap_view(true, w.get_starmap_aspect());
                        m.scene.time_secs = 2.65; // frames a live shooting star + mid-filament packets + radar sweep!
                        gpu_rc.lock().render_starmap = true;
                    }
                    7 => {
                        // 08: Host Quotas with Radial Fuel Gauges & Weather
                        w.global::<Theme>().set_dark_mode(true);
                        w.set_active_view(s("quotas"));
                        m.snap_dark_mode(true);
                        gpu_rc.lock().render_starmap = false;
                    }
                    8 => {
                        // 09: LinkGrabber Staging with Thumbnail & Package Grouping
                        w.global::<Theme>().set_dark_mode(true);
                        w.set_active_view(s("grabber"));
                        m.snap_dark_mode(true);
                    }
                    9 => {
                        // 10: Settings Appearance + Energy Spectrum Picker
                        w.global::<Theme>().set_dark_mode(true);
                        w.set_active_view(s("settings"));
                        m.snap_dark_mode(true);
                    }
                    10 => {
                        // 11: Living Sanctuary Idle Empty State
                        w.global::<Theme>().set_dark_mode(true);
                        w.set_active_view(s("downloads"));
                        w.set_downloads(ModelRc::new(VecModel::from(Vec::<DownloadRow>::new())));
                        w.set_focus_active_downloads(ModelRc::new(VecModel::from(Vec::<DownloadRow>::new())));
                        w.set_total_downloads_count(0);
                        w.set_downloads_count(0);
                        w.set_active_count(0);
                        w.set_queued_count(0);
                        w.set_has_active_downloads(false);
                        w.set_speed_text(s("0 B/s"));
                        w.set_active_status_text(s("Idle"));
                        m.snap_dark_mode(true);
                        m.scene.active_downloads = 0;
                        m.scene.satellites = Arc::from([]);
                        m.set_throughput_bps(0.0, 214.8 * 1024.0 * 1024.0);
                        for _ in 0..60 {
                            m.tick(1.0 / 60.0);
                        }
                    }
                    11 => {
                        // 12: Ember Energy Spectrum in Porcelain Paper Light (verifies full spectrum propagation)
                        w.global::<Theme>().set_dark_mode(false);
                        w.global::<Theme>().set_accent_variant(s("ember"));
                        w.set_active_view(s("downloads"));
                        w.set_inspector_open(true);
                        m.snap_dark_mode(false);
                        m.scene.accent_index = 2;
                    }
                    12 => {
                        // 13: WCAG AAA High Contrast Obsidian Dark (verifies opaque surfaces + crisp borders)
                        w.global::<Theme>().set_dark_mode(true);
                        w.global::<Theme>().set_high_contrast(true);
                        w.set_active_view(s("downloads"));
                        w.set_inspector_open(true);
                        m.snap_dark_mode(true);
                        m.scene.high_contrast = true;
                    }
                    _ => {
                        // 14: Failure Alert State — Subtle Red-ish Theme + Hectically Displaced Crimson Orb
                        // Group Failed row cleanly at the top so `• ACTIVE` renders once below `• FAILED`
                        w.global::<Theme>().set_dark_mode(true);
                        w.global::<Theme>().set_error_blend(1.0);
                        w.set_active_view(s("downloads"));
                        w.set_failed_count(1);
                        let mut fail_dls = make_downloads(0.68, 0.41, 0.44, 68.4, 0.0, 29.4, 1);
                        let mut failed_row = fail_dls.remove(1);
                        failed_row.status = s("failed");
                        failed_row.status_label = s("Failed");
                        failed_row.speed_text = s("");
                        failed_row.eta_text = s("");
                        failed_row.error = s("HTTP 503 Origin Timeout — Click Retry to resume via healthy Mullvad proxy");
                        fail_dls.insert(0, failed_row);
                        w.set_downloads(ModelRc::new(VecModel::from(fail_dls)));
                        w.set_active_count(3);
                        w.set_speed_text(s("97.8 MB/s"));
                        w.set_active_status_text(s("3 active · 1 failed"));
                        m.snap_dark_mode(true);
                        m.snap_error_alert(true);
                        // Pick a vivid hectic darting moment so the displaced Orb & wake read clearly in still
                        m.scene.time_secs = 2.42;
                        let mut sats = m.scene.satellites.to_vec();
                        if sats.len() > 1 {
                            sats[1].error = true;
                        }
                        m.scene.satellites = Arc::from(sats);
                        m.set_throughput_bps(97.8 * 1024.0 * 1024.0, 214.8 * 1024.0 * 1024.0);
                    }
                }
                gpu_rc.lock().scene = m.scene.clone();
                frame_idx.store(1, Ordering::Release);
                w.window().request_redraw();
                return;
            }
            // Wait ~28 frames (~460ms) so all 280ms Slint tab/Focus/Inspector transitions settle cleanly
            // Keep live Slint Orb & Universe coordinates synced after layout settles!
            if cur_f < 28 {
                {
                    let orb_c = [w.get_orb_center_x(), w.get_orb_center_y()];
                    let rail_u = [w.get_rail_universe_x(), w.get_rail_universe_y()];
                    let sky_asp = w.get_starmap_aspect();
                    let mut m = motion_rc.borrow_mut();
                    m.set_orb_center(orb_c);
                    if m.scene.starmap_active {
                        m.set_starmap_view(true, sky_asp);
                    }
                    if m.scene.overlay.supernova_active {
                        m.scene.overlay.supernova_to = rail_u;
                    }
                    gpu_rc.lock().scene = m.scene.clone();
                }
                frame_idx.store(cur_f + 1, Ordering::Release);
                w.window().request_redraw();
                return;
            }

            let names = [
                "01-downloads-obsidian-dark.png",
                "02-downloads-porcelain-light.png",
                "03-speed-record-gold.png",
                "04-supernova-arc.png",
                "05-focus-mode-dark.png",
                "06-focus-mode-light.png",
                "07-universe-starmap.png",
                "08-quotas-fuel-gauges.png",
                "09-linkgrabber-obsidian.png",
                "10-settings-spectrum.png",
                "11-sanctuary-idle.png",
                "12-ember-spectrum-light.png",
                "13-high-contrast-dark.png",
                "14-error-alert-hectic-orb.png",
            ];
            let path = out_dir_rc.join(names[shot]);
            let wait_flag = Arc::clone(&waiting_capture);
            let st_arc = Arc::clone(&stage);
            let f_arc = Arc::clone(&frame_idx);
            wait_flag.store(true, Ordering::Release);
            gpu_rc.lock().capture_next_frame = Some(Box::new(move |cw, ch, rgba| {
                save_rgba_png(cw, ch, &rgba, &path);
                println!("Captured dGPU screenshot: {} ({cw}x{ch})", path.display());
                st_arc.fetch_add(1, Ordering::AcqRel);
                f_arc.store(0, Ordering::Release);
                wait_flag.store(false, Ordering::Release);
            }));
            w.window().request_redraw();
            return;
        }

        // ── STAGE 14: 60fps Showcase Video (1140 real dGPU frames = 19.0 seconds) ──
        if std::env::var("SKIP_VIDEO").is_ok_and(|v| v == "1") {
            let _ = slint::quit_event_loop();
            return;
        }
        const TOTAL_VIDEO_FRAMES: u32 = 1140;
        const VIDEO_WARMUP_FRAMES: u32 = 18;
        if cur_f >= TOTAL_VIDEO_FRAMES {
            if let Some(mut child) = ffmpeg_child.lock().take() {
                drop(child.stdin.take());
                let status = child.wait().expect("wait ffmpeg");
                println!("=== Showcase video finished: {status} ===");
            }
            let _ = slint::quit_event_loop();
            return;
        }

        // Reset Shot 14 state cleanly and run an 18-frame warm-up before sending frame 0 to ffmpeg
        // so Slint layout + TitleBar pill settle completely to Living Sanctuary "0 B/s · Idle".
        {
            let mut warmup = video_warmup_frames.borrow_mut();
            if cur_f == 0 && *warmup < VIDEO_WARMUP_FRAMES {
                if *warmup == 0 {
                    let mut m = motion_rc.borrow_mut();
                    let mut sh = speed_hist.borrow_mut();
                    w.global::<Theme>().set_dark_mode(true);
                    w.global::<Theme>().set_accent_variant(s("prism"));
                    w.global::<Theme>().set_high_contrast(false);
                    w.global::<Theme>().set_error_blend(0.0);
                    w.set_active_view(s("downloads"));
                    w.set_focus_mode(false);
                    w.set_inspector_open(false);
                    w.set_speed_record_active(false);
                    w.set_speed_record_badge(s(""));
                    w.set_failed_count(0);
                    w.set_downloads(ModelRc::new(VecModel::from(Vec::<DownloadRow>::new())));
                    w.set_focus_active_downloads(ModelRc::new(VecModel::from(Vec::<DownloadRow>::new())));
                    w.set_total_downloads_count(0);
                    w.set_downloads_count(0);
                    w.set_active_count(0);
                    w.set_queued_count(0);
                    w.set_completed_count(0);
                    w.set_has_active_downloads(false);
                    w.set_speed_text(s("0 B/s"));
                    w.set_active_status_text(s("Idle"));
                    w.set_active_queued_text(s("0 active • 0 queued"));
                    w.set_peak_speed_text(s("Peak: 0 B/s"));
                    w.set_queue_eta_text(s(""));
                    w.set_capture_pill(CapturePillState::default());
                    sh.fill(0.0);
                    m.snap_dark_mode(true);
                    m.snap_error_alert(false);
                    m.set_starmap_view(false, w.get_starmap_aspect());
                    m.scene.accent_index = 0;
                    m.scene.high_contrast = false;
                    m.scene.overlay = motion::OverlayFxState::default();
                    m.scene.satellites = Arc::from([]);
                    m.scene.active_downloads = 0;
                    m.scene.capture_active = false;
                    m.scene.speed_samples = *sh;
                    m.set_focus_mode(false);
                    m.set_throughput_bps(0.0, 214.8 * 1024.0 * 1024.0);
                    for _ in 0..60 {
                        m.tick(1.0 / 60.0);
                    }
                }
                {
                    let mut m = motion_rc.borrow_mut();
                    m.set_orb_center([w.get_orb_center_x(), w.get_orb_center_y()]);
                    gpu_rc.lock().scene = m.scene.clone();
                }
                *warmup += 1;
                w.window().request_redraw();
                return;
            }
        }

        let t = cur_f as f32 / 60.0;
        {
            let mut m = motion_rc.borrow_mut();
            let mut sh = speed_hist.borrow_mut();

            if cur_f == 80 {
                // 1.33s: Paste Portal Ripple + Warp-In Streak from live Omnibar center!
                let omni = [w.get_omnibar_center_x(), w.get_omnibar_center_y()];
                m.trigger_paste_portal(omni);
                m.trigger_warp_in(omni, [0.36, 0.44], tokens::PRISM_CYAN_DARK);
            } else if cur_f == 96 {
                // 1.60s: Transfers ignite!
                w.set_total_downloads_count(6);
                w.set_downloads_count(6);
                w.set_active_count(4);
                w.set_queued_count(1);
                w.set_has_active_downloads(true);
                m.scene.active_downloads = 4;
                m.scene.satellites = Arc::from(vec![
                    CoreSatellite { category_rgb: category_rgb("software"), share: 0.48, progress: 0.18, seeding: false, extracting: false, error: false, phase_offset: 0.3 },
                    CoreSatellite { category_rgb: category_rgb("archive"), share: 0.34, progress: 0.12, seeding: false, extracting: false, error: false, phase_offset: 2.1 },
                    CoreSatellite { category_rgb: category_rgb("video"), share: 0.24, progress: 0.08, seeding: false, extracting: false, error: false, phase_offset: 4.0 },
                    CoreSatellite { category_rgb: category_rgb("archive"), share: 0.16, progress: 1.0, seeding: true, extracting: false, error: false, phase_offset: 5.5 },
                ]);
            } else if cur_f == 330 {
                // 5.50s: Personal Speed Record Champagne Gold Flare — dead-center on live Orb!
                w.set_speed_record_active(true);
                w.set_speed_record_badge(s("248.6 MB/s"));
                m.trigger_speed_record([w.get_orb_center_x(), w.get_orb_center_y()]);
            } else if cur_f == 450 {
                // 7.50s: Transfer completes -> Supernova orb flies to live Universe rail icon!
                w.set_speed_record_active(false);
                m.trigger_supernova(
                    [0.52, 0.48],
                    [w.get_rail_universe_x(), w.get_rail_universe_y()],
                    tokens::PRISM_CYAN_DARK,
                );
            } else if cur_f == 510 {
                // 8.50s: Download failure -> Subtle crimson theme tint + hectically darting red Orb!
                w.set_failed_count(1);
                w.set_active_count(3);
                m.set_error_alert(true);
                let mut sats = m.scene.satellites.to_vec();
                if sats.len() > 1 {
                    sats[1].error = true;
                }
                m.scene.satellites = Arc::from(sats);
            } else if cur_f == 620 {
                // 10.33s: Retried & recovered -> Smoothly calms back to healthy prism!
                w.set_failed_count(0);
                w.set_active_count(4);
                m.set_error_alert(false);
                let mut sats = m.scene.satellites.to_vec();
                if sats.len() > 1 {
                    sats[1].error = false;
                }
                m.scene.satellites = Arc::from(sats);
            } else if cur_f == 660 {
                // 11.00s: Enter Focus Mode (F) Bandwidth Aquarium!
                w.set_focus_mode(true);
                m.set_focus_mode(true);
            } else if cur_f == 765 {
                // 12.75s: Exit Focus Mode -> Live Reactive Animated Universe Star Map (full 3.5s showcase!)
                w.set_focus_mode(false);
                m.set_focus_mode(false);
                w.set_active_view(s("history"));
                m.set_starmap_view(true, w.get_starmap_aspect());
                gpu_rc.lock().render_starmap = true;
            } else if cur_f == 865 {
                // 14.42s: Universe reacts live to Capture Assistant amber orbital scan!
                m.scene.capture_active = true;
                m.scene.capture_progress = 0.55;
                w.set_capture_pill(CapturePillState {
                    active: true,
                    state: s("countdown"),
                    host: s("fileq.net"),
                    label: s("Scanning stream…"),
                    countdown_text: s("3s"),
                    progress: 0.55,
                    browser_visible: false,
                });
            } else if cur_f == 925 {
                // 15.42s: Universe reacts live with Champagne Gold speed-record aurora shockwave!
                m.scene.capture_active = false;
                w.set_capture_pill(CapturePillState::default());
                m.trigger_speed_record([w.get_orb_center_x(), w.get_orb_center_y()]);
            } else if cur_f == 975 {
                // 16.25s: Directional vertical tab glide Universe -> Host Quotas!
                w.set_active_view(s("quotas"));
                m.set_starmap_view(false, w.get_starmap_aspect());
                gpu_rc.lock().render_starmap = false;
            } else if cur_f == 1035 {
                // 17.25s: Directional tab glide back to Downloads + smooth Obsidian -> Porcelain Light crossfade + Inspector slide!
                w.global::<Theme>().set_dark_mode(false);
                m.set_dark_mode(false);
                w.set_active_view(s("downloads"));
                w.set_inspector_open(true);
                w.set_capture_pill(CapturePillState::default());
                m.scene.capture_active = false;
            }

            // Continuous realistic throughput ramp & live progress during active scenes
            if cur_f >= 96 {
                let active_t = (cur_f - 96) as f32 / 60.0;
                let total_mbs = if cur_f < 330 {
                    24.0 + 165.0 * (active_t / 3.9).min(1.0).powf(0.85) + (active_t * 6.0).sin() * 9.0
                } else if cur_f < 450 {
                    238.0 + (active_t * 7.0).sin() * 11.0
                } else {
                    174.0 + (active_t * 5.0).sin() * 12.0
                };
                if cur_f % 3 == 0 {
                    sh.rotate_left(1);
                    sh[59] = total_mbs * 1024.0 * 1024.0;
                    m.scene.speed_samples = *sh;
                }
                m.scene.peak_speed_bps = m.scene.peak_speed_bps.max(total_mbs * 1024.0 * 1024.0);
                m.set_throughput_bps(total_mbs * 1024.0 * 1024.0, 248.6 * 1024.0 * 1024.0);

                // Smoothly animate Capture Assistant countdown during 2.2s..5.2s
                if (132..312).contains(&cur_f) {
                    let cp = (cur_f - 132) as f32 / 180.0;
                    let secs_left = ((1.0 - cp) * 4.0).ceil().max(0.0) as i32;
                    w.set_capture_pill(CapturePillState {
                        active: true,
                        state: if secs_left > 0 { s("countdown") } else { s("capturing") },
                        host: s("usersdrive.com"),
                        label: if secs_left > 0 {
                            s("Auto-clicking countdown before multi-chunk handoff…")
                        } else {
                            s("Captured direct multi-chunk stream ✓")
                        },
                        countdown_text: if secs_left > 0 { s(&format!("{secs_left}s")) } else { s("✓") },
                        progress: 0.25 + cp * 0.75,
                        browser_visible: false,
                    });
                    m.scene.capture_active = true;
                    m.scene.capture_progress = 0.25 + cp * 0.75;
                } else if cur_f == 312 {
                    w.set_capture_pill(CapturePillState::default());
                    m.scene.capture_active = false;
                }

                // Update UI telemetry every 3 frames (20Hz crisp tabular readout)
                // Also step active row selection smoothly so the neon corner-grasping animation plays live!
                if cur_f % 3 == 0 || cur_f == 96 || cur_f == 750 {
                    let p1 = (0.22 + active_t * 0.068).min(0.96);
                    let p2 = (0.14 + active_t * 0.055).min(0.88);
                    let p3 = (0.10 + active_t * 0.046).min(0.80);
                    let s1 = total_mbs * 0.46;
                    let s2 = total_mbs * 0.32;
                    let s3 = total_mbs * 0.22;
                    let sel_idx = if cur_f < 180 {
                        0
                    } else if cur_f < 270 {
                        1
                    } else if cur_f < 360 {
                        2
                    } else {
                        1
                    };
                    let mut dls = make_downloads(p1, p2, p3, s1, s2, s3, sel_idx);
                    if (510..620).contains(&cur_f) {
                        let mut failed_row = dls.remove(1);
                        failed_row.status = s("failed");
                        failed_row.status_label = s("Failed");
                        failed_row.speed_text = s("");
                        failed_row.eta_text = s("");
                        failed_row.error = s("HTTP 503 Origin Timeout — Retry to resume via Mullvad backup route");
                        dls.insert(0, failed_row);
                    }
                    let focus_dls: Vec<DownloadRow> = dls
                        .iter()
                        .filter(|d| d.status == "downloading" || d.status == "seeding")
                        .take(4)
                        .cloned()
                        .collect();
                    let insp = dls[sel_idx].clone();
                    if cur_f == 96 || video_dl_model.row_count() != dls.len() {
                        video_dl_model.set_vec(dls);
                        w.set_downloads(ModelRc::from(video_dl_model.clone()));
                    } else {
                        for (i, row) in dls.into_iter().enumerate() {
                            video_dl_model.set_row_data(i, row);
                        }
                    }
                    w.set_focus_active_downloads(ModelRc::new(VecModel::from(focus_dls)));
                    w.set_inspected_item(insp);
                    w.set_speed_text(s(&format!("{total_mbs:.1} MB/s")));
                    w.set_active_status_text(if (510..620).contains(&cur_f) { s("3 active · 1 failed") } else { s("4 active") });
                    w.set_peak_speed_text(s(&format!("Peak: {:.1} MB/s", m.scene.peak_speed_bps / (1024.0 * 1024.0))));
                    w.set_queue_eta_text(s("All done ~14:32"));
                }
            }

            // Keep live Slint Orb coordinates, Star Map aspect & smooth error_blend synced every single video frame
            m.set_orb_center([w.get_orb_center_x(), w.get_orb_center_y()]);
            if m.scene.starmap_active {
                m.set_starmap_view(true, w.get_starmap_aspect());
            }
            // Gentle subtle cursor parallax sway for cinematic optical depth
            m.set_cursor(0.5 + (t * 0.7).sin() * 0.25, 0.5 + (t * 0.5).cos() * 0.20);
            m.tick(1.0 / 60.0);
            w.global::<Theme>().set_error_blend(m.scene.error_blend);
            gpu_rc.lock().scene = m.scene.clone();
        }

        let ff_arc = Arc::clone(&ffmpeg_child);
        let out_mp4 = out_dir_rc.join("aetherdl-v3-dgpu-showcase.mp4");
        let wait_flag = Arc::clone(&waiting_capture);
        let f_arc = Arc::clone(&frame_idx);
        wait_flag.store(true, Ordering::Release);

        gpu_rc.lock().capture_next_frame = Some(Box::new(move |cw, ch, rgba| {
            let mut ch_opt = ff_arc.lock();
            if ch_opt.is_none() {
                *ch_opt = Some(spawn_ffmpeg_writer(cw, ch, &out_mp4));
            }
            if let Some(child) = ch_opt.as_mut()
                && let Some(stdin) = child.stdin.as_mut()
            {
                let _ = stdin.write_all(&rgba);
            }
            drop(ch_opt);
            f_arc.fetch_add(1, Ordering::AcqRel);
            wait_flag.store(false, Ordering::Release);
        }));
        w.window().request_redraw();
    });

    let _keep_timer = timer;
    window.run().expect("window.run");
}

trait QuotasCompat {
    fn set_cooling_count_compat(&self);
}

impl QuotasCompat for AppWindow {
    fn set_cooling_count_compat(&self) {
        let qs = self.global::<QuotasStore>();
        qs.set_cooling_count(1);
        qs.set_with_usage_count(6);
        qs.set_kpi_cooldowns(s("1 host"));
        qs.set_kpi_usage(s("104.6 GB"));
        qs.set_kpi_proxies(s("3 / 3 ready"));
    }
}
