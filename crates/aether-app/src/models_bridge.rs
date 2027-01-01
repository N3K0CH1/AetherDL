// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Converters and view-model projections bridging `aether-core` / `aether-engine`
//! domain models into Slint UI structs, command palette fuzzy search, batch pattern
//! previews, settings search matching, and context menus.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use aether_core::models::{
    AppSettings, CaptureActivity, DownloadItem, DownloadStatus, EngineStatusRow, GrabbedItem,
    ProxySummary, ProxyUiStatus, UpdateItemRow,
};
use aether_core::quotas::{HostQuotaCard, QuotaSnapshot};
use aether_engine::{expand_url_pattern, is_file_host};
use aether_i18n::{SUPPORTED_LANGUAGES, Translator};
use chrono::{DateTime, Local};
use slint::{ModelRc, SharedString, VecModel};

use crate::{
    CapturePillState, ChunkBarData, CommandRow, ContextMenuItem, DownloadRow, EngineRow,
    GrabbedRow, ProxyRow, QuotaRow, SettingsState, ShortcutRow, UpdateRow,
};

/// Maximum URLs allowed by the Batch Link Pattern Generator.
pub const BATCH_PATTERN_MAX_ITEMS: usize = 200;

/// Canonical Settings dropdown option keys (verified in tests against `aether_core::models::VALID_*`).
pub const SETTINGS_DEBRID_OPTIONS: &[&str] = &[
    "none",
    "alldebrid",
    "realdebrid",
    "debridlink",
    "premiumize",
    "torbox",
];
pub const SETTINGS_TORRENT_OPTIONS: &[&str] = &[
    "auto",
    "native",
    "qbittorrent",
    "transmission",
    "rtorrent",
    "aria2c",
];
pub const SETTINGS_COOKIES_OPTIONS: &[&str] = &[
    "none",
    "file",
    "firefox",
    "librewolf",
    "waterfox",
    "chrome",
    "chromium",
    "brave",
    "edge",
    "vivaldi",
    "opera",
];
pub const SETTINGS_CAPTURE_BROWSER_OPTIONS: &[&str] = &[
    "auto", "chrome", "chromium", "brave", "vivaldi", "edge", "opera",
];
pub const SETTINGS_QUALITY_OPTIONS: &[&str] = &[
    "best",
    "2160p",
    "1440p",
    "1080p",
    "720p",
    "480p",
    "360p",
    "audio_mp3",
    "audio_flac",
];

/// Strip any repeated leading `"Via: "` / `"Via :"` route prefixes so `.slint` renders
/// the localized `Tr.via-prefix` in exactly one place.
pub fn clean_route_label(raw: &str) -> String {
    let mut s = raw.trim();
    loop {
        let low = s.to_ascii_lowercase();
        if let Some(rest) = low.strip_prefix("via:") {
            let offset = s.len() - rest.len();
            s = s[offset..].trim();
        } else if let Some(rest) = low.strip_prefix("via :") {
            let offset = s.len() - rest.len();
            s = s[offset..].trim();
        } else {
            break;
        }
    }
    s.to_string()
}

/// Split multi-line pasted archive passwords and append deduplicated non-empty entries.
/// Returns the number of newly added passwords.
pub fn merge_archive_passwords(existing: &mut Vec<String>, raw: &str) -> usize {
    let mut added = 0usize;
    for line in raw.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !existing.iter().any(|p| p == trimmed) {
            existing.push(trimmed.to_string());
            added += 1;
        }
    }
    added
}

/// Format a byte count into human-readable binary units (`B`, `KB`, `MB`, `GB`, `TB`).
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;

    let b = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if b < MB {
        format!("{:.1} KB", b / KB)
    } else if b < GB {
        format!("{:.2} MB", b / MB)
    } else if b < TB {
        format!("{:.2} GB", b / GB)
    } else {
        format!("{:.2} TB", b / TB)
    }
}

/// Format a byte-per-second throughput rate (e.g. `"0 B/s"`, `"14.2 MB/s"`).
pub fn format_speed(bps: f64) -> String {
    if !bps.is_finite() || bps <= 0.5 {
        return "0 B/s".into();
    }
    format!("{}/s", format_bytes(bps.round() as u64))
}

/// Format a speed limit expressed in KB/s (e.g. `1024` -> `"1.0 MB/s"`).
pub fn format_limit_kbps(kbps: u64, tr: Translator) -> String {
    if kbps == 0 {
        tr.t_or("common.unlimited", "Unlimited")
    } else if kbps >= 1024 {
        format!("{:.1} MB/s", kbps as f64 / 1024.0)
    } else {
        format!("{kbps} KB/s")
    }
}

/// Format a duration in seconds compactly (`45s`, `12m 04s`, `2h 15m`, `1d 3h`).
pub fn format_duration_short(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        let m = secs / 60;
        let s = secs % 60;
        if s == 0 {
            format!("{m}m")
        } else {
            format!("{m}m {s:02}s")
        }
    } else if secs < 86_400 {
        let h = secs / 3600;
        let m = (secs % 3600) / 60;
        if m == 0 {
            format!("{h}h")
        } else {
            format!("{h}h {m:02}m")
        }
    } else {
        let d = secs / 86_400;
        let h = (secs % 86_400) / 3600;
        format!("{d}d {h}h")
    }
}

/// Format media duration as `mm:ss` or `hh:mm:ss`.
pub fn format_media_duration(secs: u64) -> String {
    if secs == 0 {
        return String::new();
    }
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{h}:{m:02}:{s:02}")
    } else {
        format!("{m}:{s:02}")
    }
}

/// Localized human-friendly engine display label.
pub fn engine_display_label(item: &DownloadItem, tr: Translator) -> String {
    match item.engine.as_str() {
        "http" => {
            if item.quality_label == "Debrid Direct" || item.package_name.starts_with("Debrid (") {
                tr.t_or("engine.debrid_multichunk", "Debrid Multi-Chunk")
            } else if item.supports_range || item.chunks.len() > 1 {
                tr.t_or("engine.http_multichunk", "Multi-Chunk HTTP")
            } else {
                tr.t_or("engine.http_stream", "HTTP Stream")
            }
        }
        "torrent" => {
            if item.quality_label.to_ascii_lowercase().contains("rpc")
                || item
                    .quality_label
                    .to_ascii_lowercase()
                    .contains("qbittorrent")
                || item
                    .quality_label
                    .to_ascii_lowercase()
                    .contains("transmission")
                || item.quality_label.to_ascii_lowercase().contains("aria2")
            {
                tr.t_or("engine.torrent_rpc", "BitTorrent RPC Engine")
            } else {
                tr.t_or("engine.torrent_native", "Native BitTorrent (librqbit)")
            }
        }
        "mega" => tr.t_or("engine.mega", "Native MEGA AES-CTR"),
        "ytdlp" => tr.t_or("engine.ytdlp", "yt-dlp Media Engine"),
        "ftp" | "ftps" => tr.t_or("engine.ftp", "FTP / FTPS Engine"),
        "data" => tr.t_or("engine.data_uri", "Data URI Decoder"),
        "webkit" => tr.t_or("engine.browser_stream", "Browser Capture Stream"),
        other => other.to_string(),
    }
}

/// Localized status label for a download item.
pub fn status_display_label(
    status: DownloadStatus,
    queue_rank: Option<usize>,
    tr: Translator,
) -> String {
    match status {
        DownloadStatus::Queued => {
            if let Some(rank) = queue_rank {
                tr.fmt_or(
                    "dl.status.queued_rank",
                    "Queued #{rank}",
                    &[("rank", &rank.to_string())],
                )
            } else {
                tr.t_or("dl.status.queued", "Queued")
            }
        }
        DownloadStatus::Downloading => tr.t_or("dl.status.downloading", "Downloading"),
        DownloadStatus::Paused => tr.t_or("dl.status.paused", "Paused"),
        DownloadStatus::Extracting => tr.t_or("dl.status.extracting", "Extracting"),
        DownloadStatus::Completed => tr.t_or("dl.status.completed", "Completed"),
        DownloadStatus::Failed => tr.t_or("dl.status.failed", "Failed"),
        DownloadStatus::Seeding => tr.t_or("dl.status.seeding", "Seeding"),
    }
}

/// Determine whether a transfer card should offer the "Verify in App" capture button.
pub fn can_verify_download(item: &DownloadItem) -> bool {
    let url_low = item.url.to_ascii_lowercase();
    if !(url_low.starts_with("http://") || url_low.starts_with("https://")) {
        return false;
    }
    if !matches!(item.status, DownloadStatus::Failed | DownloadStatus::Paused) {
        return false;
    }
    let err_low = item.error.to_ascii_lowercase();
    if err_low.is_empty() {
        return false;
    }
    if err_low.contains("cloudflare")
        || err_low.contains("turnstile")
        || err_low.contains("captcha")
        || err_low.contains("verify")
        || err_low.contains("challenge")
        || err_low.contains("403")
        || err_low.contains("429")
        || err_low.contains("browser")
        || err_low.contains("cookie")
        || err_low.contains("expired")
        || err_low.contains("html")
        || err_low.contains("slot")
    {
        return true;
    }
    is_file_host(&item.url)
}

/// Format a UNIX timestamp (seconds) into local `"YYYY-MM-DD HH:MM"` display text.
pub fn format_timestamp_local(ts_opt: Option<f64>) -> String {
    let Some(ts) = ts_opt.filter(|v| v.is_finite() && *v > 0.0) else {
        return String::new();
    };
    let secs = ts as i64;
    let Some(utc) = DateTime::from_timestamp(secs, 0) else {
        return String::new();
    };
    let local: DateTime<Local> = utc.with_timezone(&Local);
    local.format("%Y-%m-%d %H:%M").to_string()
}

/// Convert a domain [`DownloadItem`] into a Slint [`DownloadRow`].
#[allow(clippy::too_many_arguments)]
pub fn download_item_to_row(
    item: &DownloadItem,
    inspected_id: Option<&str>,
    is_multi_selected: bool,
    is_kb_focused: bool,
    confirm_cancel_id: Option<&str>,
    queue_rank: Option<usize>,
    now_unix: f64,
    tr: Translator,
) -> DownloadRow {
    let progress = item.progress_ratio();
    let percent_text = if item.status == DownloadStatus::Completed {
        "100%".to_string()
    } else if item.status == DownloadStatus::Seeding {
        if item.share_ratio > 0.0 {
            format!("{:.2}×", item.share_ratio)
        } else {
            "100%".to_string()
        }
    } else if item.status == DownloadStatus::Extracting {
        tr.t_or("dl.status.extracting_ellipsis", "Extracting…")
    } else if item.total_bytes > 0 {
        format!("{}%", (progress * 100.0).floor().clamp(0.0, 100.0) as i32)
    } else if item.is_live && item.status == DownloadStatus::Downloading {
        tr.t_or("dl.badge_live", "LIVE")
    } else if item.downloaded_bytes > 0 {
        format_bytes(item.downloaded_bytes)
    } else {
        "0%".to_string()
    };

    let downloaded_text = format_bytes(item.downloaded_bytes);
    let total_text = if item.total_bytes > 0 {
        format_bytes(item.total_bytes)
    } else {
        "--".into()
    };

    let size_summary = if item.status == DownloadStatus::Completed {
        if item.total_bytes > 0 {
            format_bytes(item.total_bytes)
        } else if item.downloaded_bytes > 0 {
            format_bytes(item.downloaded_bytes)
        } else {
            String::new()
        }
    } else if item.total_bytes > 0 {
        format!("{downloaded_text} / {total_text}")
    } else if item.downloaded_bytes > 0 {
        downloaded_text.clone()
    } else if item.status == DownloadStatus::Downloading {
        tr.t_or("dl.card.fetching_meta", "Fetching metadata…")
    } else {
        String::new()
    };

    let speed_text = match item.status {
        DownloadStatus::Downloading => format_speed(item.speed_bps),
        DownloadStatus::Seeding => format!("↑ {}", format_speed(item.upload_bps)),
        _ => String::new(),
    };

    let eta_text = if item.status == DownloadStatus::Downloading && item.eta_seconds > 0 {
        tr.fmt_or(
            "dl.card.eta",
            "ETA {time}",
            &[("time", &format_duration_short(item.eta_seconds))],
        )
    } else {
        String::new()
    };

    let quota_countdown_text = if item.quota_reset_at > now_unix {
        let rem = (item.quota_reset_at - now_unix).ceil().max(1.0) as u64;
        tr.fmt_or(
            "dl.card.resets_in",
            "Resets in {time}",
            &[("time", &format_duration_short(rem))],
        )
    } else {
        String::new()
    };

    let total_span = if item.total_bytes > 0 {
        item.total_bytes as f64
    } else {
        item.chunks
            .iter()
            .map(|c| c.end.saturating_add(1))
            .max()
            .unwrap_or(0) as f64
    };

    let chunks_vec: Vec<ChunkBarData> = if total_span > 0.0 {
        item.chunks
            .iter()
            .map(|c| {
                let c_total = c.total_bytes().max(1) as f64;
                let c_done = c.downloaded_bytes() as f64;
                let fill = (c_done / c_total).clamp(0.0, 1.0) as f32;
                ChunkBarData {
                    id: c.id as i32,
                    start_ratio: (c.start as f64 / total_span).clamp(0.0, 1.0) as f32,
                    width_ratio: (c_total / total_span).clamp(0.0, 1.0) as f32,
                    fill_ratio: fill,
                    percent: (fill * 100.0).round() as i32,
                }
            })
            .collect()
    } else {
        Vec::new()
    };

    let active_chunks = {
        let unfinished = item.chunks.iter().filter(|c| !c.is_complete()).count();
        if unfinished > 0 {
            unfinished as i32
        } else {
            item.chunks.len() as i32
        }
    };

    let bitrate_text = if item.bitrate_kbps > 0 {
        format!("{} kbps", item.bitrate_kbps)
    } else {
        String::new()
    };

    // Avoid duplicating `↑ <upload_speed>` inside torrent_meta when `speed_text` already
    // displays the live upload speed during `Seeding`.
    let torrent_meta = if item.engine == "torrent"
        && (item.seeders > 0
            || item.peers > 0
            || item.upload_bps > 0.0
            || item.share_ratio > 0.0
            || item.status == DownloadStatus::Seeding)
    {
        let swarm_short = tr.fmt_or(
            "dl.card.swarm_short",
            "S: {seeders} P: {peers}",
            &[
                ("seeders", &item.seeders.to_string()),
                ("peers", &item.peers.to_string()),
            ],
        );
        let ratio_str = tr.fmt_or(
            "dl.card.ratio",
            "Ratio {ratio}",
            &[("ratio", &format!("{:.2}", item.share_ratio))],
        );
        if item.status == DownloadStatus::Seeding || item.upload_bps <= 0.5 {
            format!("{swarm_short} • {ratio_str}")
        } else {
            format!(
                "{swarm_short} • ↑ {} • {ratio_str}",
                format_speed(item.upload_bps)
            )
        }
    } else {
        String::new()
    };

    let media_profile = if item.engine == "ytdlp" {
        let mut parts: Vec<String> = Vec::new();
        if !item.quality_label.is_empty() {
            parts.push(item.quality_label.clone());
        }
        if !item.container.is_empty() && item.container != "auto" {
            parts.push(item.container.to_ascii_uppercase());
        }
        if !item.codec.is_empty() && item.codec != "auto" {
            parts.push(item.codec.to_ascii_uppercase());
        }
        if item.bitrate_kbps > 0 {
            parts.push(format!("{} kbps", item.bitrate_kbps));
        }
        if item.is_live {
            parts.push(if item.live_from_start {
                tr.t_or("dl.badge_live_from_start", "LIVE • From Start")
            } else {
                tr.t_or("dl.badge_live", "LIVE")
            });
        }
        parts.join(" • ")
    } else {
        String::new()
    };

    let sep = std::path::MAIN_SEPARATOR;
    let trimmed_dir = item.save_dir.trim_end_matches(['/', '\\']);
    let dest_path = if trimmed_dir.is_empty() {
        item.filename.clone()
    } else {
        format!("{trimmed_dir}{sep}{}", item.filename)
    };

    DownloadRow {
        id: SharedString::from(&item.id),
        filename: SharedString::from(&item.filename),
        package_name: SharedString::from(&item.package_name),
        url: SharedString::from(&item.url),
        save_dir: SharedString::from(&item.save_dir),
        dest_path: SharedString::from(dest_path),
        engine: SharedString::from(&item.engine),
        engine_label: SharedString::from(engine_display_label(item, tr)),
        quality_label: SharedString::from(&item.quality_label),
        category: SharedString::from(&item.category),
        status: SharedString::from(item.status.as_str()),
        status_label: SharedString::from(status_display_label(item.status, queue_rank, tr)),
        total_text: SharedString::from(total_text),
        downloaded_text: SharedString::from(downloaded_text),
        size_summary: SharedString::from(size_summary),
        speed_text: SharedString::from(speed_text),
        eta_text: SharedString::from(eta_text),
        progress,
        percent_text: SharedString::from(percent_text),
        error: SharedString::from(&item.error),
        route_label: SharedString::from(clean_route_label(&item.route_label)),
        is_live: item.is_live,
        password_protected: item.password_protected,
        has_extracted_dir: !item.extracted_dir.trim().is_empty(),
        extracted_dir: SharedString::from(&item.extracted_dir),
        can_verify: can_verify_download(item),
        quota_countdown_text: SharedString::from(quota_countdown_text),
        active_chunks,
        bitrate_text: SharedString::from(bitrate_text),
        torrent_meta: SharedString::from(torrent_meta),
        sha256: SharedString::from(&item.sha256),
        media_profile: SharedString::from(media_profile),
        completed_at_text: SharedString::from(format_timestamp_local(item.completed_at)),
        chunks: ModelRc::new(VecModel::from(chunks_vec)),
        is_selected: inspected_id == Some(item.id.as_str()),
        is_multi_selected,
        is_kb_focused,
        confirm_cancel: confirm_cancel_id == Some(item.id.as_str()),
    }
}

/// Convert staged LinkGrabber items into Slint [`GrabbedRow`]s with package grouping:
/// - Packages containing `>= 2` items render under a collapsible `is_pkg_header = true` row
///   with tri-state selected counts and summed size.
/// - Single-item packages render flat without a header row.
#[cfg(test)]
pub fn grabbed_items_to_rows(
    items: &[GrabbedItem],
    collapsed_pkgs: &HashSet<String>,
    search_query: &str,
    default_download_dir: &str,
    thumbnails: &HashMap<String, slint::Image>,
    kb_focused_id: Option<&str>,
    tr: Translator,
) -> Vec<GrabbedRow> {
    grabbed_items_to_rows_with_edit(
        items,
        collapsed_pkgs,
        search_query,
        default_download_dir,
        thumbnails,
        kb_focused_id,
        None,
        tr,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn grabbed_items_to_rows_with_edit(
    items: &[GrabbedItem],
    collapsed_pkgs: &HashSet<String>,
    search_query: &str,
    default_download_dir: &str,
    thumbnails: &HashMap<String, slint::Image>,
    kb_focused_id: Option<&str>,
    editing_item_id: Option<&str>,
    tr: Translator,
) -> Vec<GrabbedRow> {
    let q = search_query.trim().to_ascii_lowercase();
    let filtered: Vec<&GrabbedItem> = items
        .iter()
        .filter(|g| {
            if q.is_empty() || editing_item_id.is_some_and(|eid| !eid.is_empty() && eid == g.id) {
                return true;
            }
            g.filename.to_ascii_lowercase().contains(&q)
                || g.package_name.to_ascii_lowercase().contains(&q)
                || g.url.to_ascii_lowercase().contains(&q)
                || g.engine.to_ascii_lowercase().contains(&q)
                || g.uploader.to_ascii_lowercase().contains(&q)
                || g.error.to_ascii_lowercase().contains(&q)
        })
        .collect();

    // Preserve first-seen package ordering
    let mut pkg_order: Vec<String> = Vec::new();
    let mut groups: HashMap<String, Vec<&GrabbedItem>> = HashMap::new();
    for g in filtered {
        let pkg = if g.package_name.trim().is_empty() {
            "Grabbed Links".to_string()
        } else {
            g.package_name.clone()
        };
        if !groups.contains_key(&pkg) {
            pkg_order.push(pkg.clone());
        }
        groups.entry(pkg).or_default().push(g);
    }

    let mut out = Vec::new();
    for pkg in pkg_order {
        let Some(group) = groups.remove(&pkg) else {
            continue;
        };
        if group.len() >= 2 {
            let collapsed = collapsed_pkgs.contains(&pkg);
            let total_size: u64 = group
                .iter()
                .fold(0u64, |acc, g| acc.saturating_add(g.size_bytes));
            let ready_count = group.iter().filter(|g| g.status != "error").count();
            let selected_count = group
                .iter()
                .filter(|g| g.status != "error" && g.selected)
                .count();
            // Match Slint header checkbox expression: checked when all ready items are selected
            let header_selected_count = if ready_count > 0 && selected_count == ready_count {
                group.len() as i32
            } else {
                selected_count as i32
            };

            let pkg_size_str = if total_size > 0 {
                format_bytes(total_size)
            } else {
                String::new()
            };
            let pkg_files = tr.fmt_or(
                "grabber.pkg_files",
                "{count} files",
                &[("count", &group.len().to_string())],
            );
            let pkg_summary = if pkg_size_str.is_empty() {
                pkg_files
            } else {
                format!("{pkg_files} • {pkg_size_str}")
            };

            let display_pkg = if pkg == "Grabbed Links" {
                tr.t_or("grabber.default_package", "Grabbed Links")
            } else {
                pkg.clone()
            };
            out.push(GrabbedRow {
                id: SharedString::from(format!("pkg::{pkg}")),
                url: SharedString::default(),
                filename: SharedString::from(display_pkg),
                package_name: SharedString::from(&pkg),
                size_text: SharedString::default(),
                engine: SharedString::default(),
                category: SharedString::default(),
                status: SharedString::from("ready"),
                error: SharedString::default(),
                selected: ready_count > 0 && selected_count == ready_count,
                is_kb_focused: false,
                thumbnail: slint::Image::default(),
                has_thumbnail: false,
                is_pkg_header: true,
                pkg_collapsed: collapsed,
                pkg_count: group.len() as i32,
                pkg_selected_count: header_selected_count,
                pkg_size_text: SharedString::from(pkg_size_str),
                pkg_summary_text: SharedString::from(pkg_summary),
                speed_tier: SharedString::default(),
                route_label: SharedString::default(),
                is_live: false,
                live_from_start: false,
                meta_text: SharedString::default(),
                custom_dir: SharedString::default(),
                can_open_browser: false,
                formats: ModelRc::default(),
                selected_format: SharedString::default(),
                containers: ModelRc::default(),
                selected_container: SharedString::default(),
                codecs: ModelRc::default(),
                selected_codec: SharedString::default(),
                has_media_options: false,
            });

            if !collapsed {
                let pkg_len = group.len() as i32;
                for g in group {
                    out.push(grabbed_item_to_row(
                        g,
                        default_download_dir,
                        thumbnails,
                        kb_focused_id,
                        tr,
                        pkg_len,
                    ));
                }
            }
        } else if let Some(single) = group.into_iter().next() {
            // Single-item packages render flat without a package header
            out.push(grabbed_item_to_row(
                single,
                default_download_dir,
                thumbnails,
                kb_focused_id,
                tr,
                1,
            ));
        }
    }
    out
}

fn grabbed_item_to_row(
    g: &GrabbedItem,
    default_download_dir: &str,
    thumbnails: &HashMap<String, slint::Image>,
    kb_focused_id: Option<&str>,
    tr: Translator,
    pkg_count: i32,
) -> GrabbedRow {
    let size_text = if g.size_bytes > 0 {
        if g.size_estimated {
            format!("~{}", format_bytes(g.size_bytes))
        } else {
            format_bytes(g.size_bytes)
        }
    } else if g.is_live {
        tr.t_or("grabber.card.live_stream", "Live Stream")
    } else {
        tr.t_or("grabber.card.size_auto", "Size auto")
    };

    let mut meta_parts: Vec<String> = Vec::new();
    let pkg_trimmed = g.package_name.trim();
    if !pkg_trimmed.is_empty() {
        meta_parts.push(pkg_trimmed.to_string());
    }
    if !size_text.is_empty() {
        meta_parts.push(size_text.clone());
    }
    if !g.uploader.trim().is_empty() && g.uploader.trim() != pkg_trimmed {
        meta_parts.push(g.uploader.trim().to_string());
    }
    if g.duration > 0 {
        meta_parts.push(format_media_duration(g.duration));
    }
    if g.fps > 0 {
        meta_parts.push(format!("{} fps", g.fps));
    }
    if g.bitrate_kbps > 0 {
        meta_parts.push(format!("{} kbps", g.bitrate_kbps));
    }

    let custom_dir =
        if !g.save_dir.trim().is_empty() && g.save_dir.trim() != default_download_dir.trim() {
            Path::new(g.save_dir.trim())
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| g.save_dir.trim().to_string())
        } else {
            String::new()
        };

    let ui_speed_tier = match g.speed_tier.as_str() {
        "throttled" => "slow",
        other => other,
    };

    let has_media_options = g.engine == "ytdlp" && g.status != "error";
    let formats_vec: Vec<SharedString> = g.formats.iter().map(SharedString::from).collect();
    let containers_vec: Vec<SharedString> = g
        .available_containers
        .iter()
        .map(SharedString::from)
        .collect();
    let codecs_vec: Vec<SharedString> = g.available_codecs.iter().map(SharedString::from).collect();

    let (thumbnail, has_thumbnail) = if !g.thumbnail.is_empty()
        && let Some(img) = thumbnails.get(&g.thumbnail)
    {
        (img.clone(), true)
    } else {
        (slint::Image::default(), false)
    };

    GrabbedRow {
        id: SharedString::from(&g.id),
        url: SharedString::from(&g.url),
        filename: SharedString::from(&g.filename),
        package_name: SharedString::from(&g.package_name),
        size_text: SharedString::from(size_text),
        engine: SharedString::from(&g.engine),
        category: SharedString::from(&g.category),
        status: SharedString::from(&g.status),
        error: SharedString::from(&g.error),
        selected: g.selected,
        is_kb_focused: kb_focused_id == Some(g.id.as_str()),
        thumbnail,
        has_thumbnail,
        is_pkg_header: false,
        pkg_collapsed: false,
        pkg_count,
        pkg_selected_count: i32::from(g.selected),
        pkg_size_text: SharedString::default(),
        pkg_summary_text: SharedString::default(),
        speed_tier: SharedString::from(ui_speed_tier),
        route_label: SharedString::from(clean_route_label(&g.route_label)),
        is_live: g.is_live,
        live_from_start: g.live_from_start,
        meta_text: SharedString::from(meta_parts.join(" • ")),
        custom_dir: SharedString::from(custom_dir),
        can_open_browser: g.can_open_browser,
        formats: ModelRc::new(VecModel::from(formats_vec)),
        selected_format: SharedString::from(&g.selected_format),
        containers: ModelRc::new(VecModel::from(containers_vec)),
        selected_container: SharedString::from(&g.selected_container),
        codecs: ModelRc::new(VecModel::from(codecs_vec)),
        selected_codec: SharedString::from(&g.selected_codec),
        has_media_options,
    }
}

/// Aggregated Host Quotas view model including KPI metrics and filtered host cards.
pub struct QuotaViewProjection {
    pub rows: Vec<QuotaRow>,
    pub cooling_count: i32,
    pub with_usage_count: i32,
    pub kpi_cooldowns: SharedString,
    pub kpi_usage: SharedString,
    pub kpi_proxies: SharedString,
}

/// Project a [`QuotaSnapshot`] + [`ProxySummary`] into Slint [`QuotaRow`]s & KPI strings.
pub fn quota_snapshot_to_rows(
    snap: &QuotaSnapshot,
    proxy_summary: &ProxySummary,
    filter: &str,
    search: &str,
    tr: Translator,
) -> QuotaViewProjection {
    let q = search.trim().to_ascii_lowercase();
    let mut cooling_count = 0i32;
    let mut with_usage_count = 0i32;
    let mut total_usage_bytes: u64 = 0;

    for h in &snap.hosts {
        let is_cool = h.remaining_seconds > 0 || h.route_cooling_count > 0;
        if is_cool {
            cooling_count += 1;
        }
        if h.used_bytes > 0 {
            with_usage_count += 1;
            total_usage_bytes = total_usage_bytes.saturating_add(h.used_bytes);
        }
    }

    let mut rows = Vec::new();
    for card in &snap.hosts {
        let is_cool = card.remaining_seconds > 0 || card.route_cooling_count > 0;
        let matches_filter = match filter {
            "cooldown" => is_cool,
            "used" => card.used_bytes > 0,
            _ => true,
        };
        if !matches_filter {
            continue;
        }
        if !q.is_empty()
            && !card.host.to_ascii_lowercase().contains(&q)
            && !card.label.to_ascii_lowercase().contains(&q)
            && !card.note.to_ascii_lowercase().contains(&q)
            && !card.reason.to_ascii_lowercase().contains(&q)
        {
            continue;
        }
        rows.push(host_quota_card_to_row(card, proxy_summary, tr));
    }

    let kpi_cooldowns = if snap.active_cooldowns > 0 && snap.next_reset_seconds > 0 {
        format!(
            "{} ({})",
            snap.active_cooldowns,
            format_duration_short(snap.next_reset_seconds)
        )
    } else {
        snap.active_cooldowns.to_string()
    };

    let kpi_proxies = tr.fmt_or(
        "quotas.stat.proxies_ratio",
        "{ready} / {total}",
        &[
            ("ready", &proxy_summary.healthy_proxies.to_string()),
            ("total", &proxy_summary.total_proxies.to_string()),
        ],
    );

    QuotaViewProjection {
        rows,
        cooling_count,
        with_usage_count,
        kpi_cooldowns: SharedString::from(kpi_cooldowns),
        kpi_usage: SharedString::from(format_bytes(total_usage_bytes)),
        kpi_proxies: SharedString::from(kpi_proxies),
    }
}

fn host_quota_card_to_row(
    card: &HostQuotaCard,
    proxy_summary: &ProxySummary,
    tr: Translator,
) -> QuotaRow {
    let is_global_cap = card.quota_scope == "global";
    let is_cooling = card.remaining_seconds > 0 || card.route_cooling_count > 0;

    let status_badge = if is_cooling {
        let time = format_duration_short(card.remaining_seconds.max(1));
        if card.exact_reset {
            time
        } else {
            format!("~{time}")
        }
    } else {
        tr.t_or("quotas.ready", "Ready")
    };

    let used_fmt = format_bytes(card.used_bytes);
    let limit_text = if card.soft_limit_bytes > 0 {
        format_bytes(card.soft_limit_bytes)
    } else {
        String::new()
    };
    let hours = (card.window_seconds / 3600).max(1);
    let window_text = format!("{hours}h");
    let used_text = if card.soft_limit_bytes > 0 {
        format!("{used_fmt} / ~{limit_text} ({window_text})")
    } else {
        tr.fmt_or(
            "quotas.transferred_win",
            "{size} transferred ({hours}h window)",
            &[("size", &used_fmt), ("hours", &hours.to_string())],
        )
    };

    // Slint ProgressTrack expects 0.0..=1.0 while HostQuotaCard.percent_used is 0.0..=100.0
    let percent_used = if card.soft_limit_bytes > 0 {
        (card.percent_used / 100.0).clamp(0.0, 1.0)
    } else if is_cooling {
        1.0
    } else {
        0.0
    };

    let direct_badge = if card.direct_remaining_seconds > 0 {
        tr.fmt_or(
            "quotas.direct_cooling",
            "Direct: {time}",
            &[(
                "time",
                &format_duration_short(card.direct_remaining_seconds),
            )],
        )
    } else if is_cooling || !is_global_cap {
        tr.t_or("quotas.direct_ready", "Direct: Ready")
    } else {
        String::new()
    };

    let proxy_badge = if !is_global_cap {
        if card.proxy_cooling_count > 0 {
            tr.fmt_or(
                "quotas.proxies_cooling",
                "{count} proxy route(s) cooling",
                &[("count", &card.proxy_cooling_count.to_string())],
            )
        } else if proxy_summary.healthy_proxies > 0 {
            tr.fmt_or(
                "quotas.proxies_ready",
                "{count} proxies ready",
                &[("count", &proxy_summary.healthy_proxies.to_string())],
            )
        } else {
            String::new()
        }
    } else {
        String::new()
    };

    let tracked_text = if card.used_bytes > 0 {
        tr.fmt_or("quotas.tracked", "Tracked: {size}", &[("size", &used_fmt)])
    } else {
        tr.t_or("quotas.no_local", "No local transfers recorded")
    };

    QuotaRow {
        host: SharedString::from(&card.host),
        label: SharedString::from(&card.label),
        used_text: SharedString::from(used_text),
        limit_text: SharedString::from(limit_text),
        window_text: SharedString::from(window_text),
        percent_used,
        is_global_cap,
        is_cooling,
        status_badge: SharedString::from(status_badge),
        direct_badge: SharedString::from(direct_badge),
        proxy_badge: SharedString::from(proxy_badge),
        reason: SharedString::from(&card.reason),
        note: SharedString::from(&card.note),
        tracked_text: SharedString::from(tracked_text),
    }
}

/// Convert a [`ProxyUiStatus`] into a Slint [`ProxyRow`].
pub fn proxy_ui_to_row(
    p: &ProxyUiStatus,
    testing_ids: &HashSet<String>,
    tr: Translator,
) -> ProxyRow {
    let testing = testing_ids.contains(&p.id);
    let status_badge = if testing {
        tr.t_or("proxy.btn_testing", "Testing…")
    } else if !p.enabled {
        tr.t_or("proxy.row.disabled", "Disabled")
    } else if p.quarantined {
        let time_str = format_duration_short(p.quarantine_remaining.ceil().max(1.0) as u64);
        tr.fmt_or(
            "proxy.cooldown_prefix",
            "Cooldown {time}",
            &[("time", &time_str)],
        )
    } else if p.last_ok_at > 0.0 {
        match (!p.last_ip.is_empty(), p.last_latency_ms) {
            (true, Some(ms)) => format!("{} • {} ms", p.last_ip, ms),
            (true, None) => p.last_ip.clone(),
            (false, Some(ms)) => format!("{ms} ms"),
            (false, None) => "OK".into(),
        }
    } else if !p.last_error.is_empty() {
        tr.t_or("proxy.row.error", "Unreachable")
    } else {
        tr.t_or("proxy.row.untested", "Untested")
    };

    let display_label = if p.label.trim().is_empty() {
        format!("{}:{}", p.host, p.port)
    } else {
        p.label.clone()
    };

    ProxyRow {
        id: SharedString::from(&p.id),
        label: SharedString::from(display_label),
        redacted_url: SharedString::from(&p.redacted_url),
        enabled: p.enabled,
        healthy: p.healthy,
        quarantined: p.quarantined,
        testing,
        tor_isolate: p.tor_isolate,
        auto_discovered: p.auto_discovered,
        status_badge: SharedString::from(status_badge),
        last_error: SharedString::from(&p.last_error),
    }
}

/// Convert [`EngineStatusRow`] into Slint [`EngineRow`].
pub fn engine_status_to_row(e: &EngineStatusRow) -> EngineRow {
    EngineRow {
        id: SharedString::from(&e.id),
        name: SharedString::from(&e.name),
        role: SharedString::from(&e.role),
        available: e.available,
        version: SharedString::from(&e.version),
        install_hint: SharedString::from(&e.install_hint),
    }
}

/// Convert [`UpdateItemRow`] into Slint [`UpdateRow`] with accurate `"installed"`,
/// `"update_available"`, and `"missing"` status chips & contextual action button labels.
pub fn update_item_to_row(u: &UpdateItemRow, tr: Translator) -> UpdateRow {
    let (status_label, status_tone) = match u.status.as_str() {
        "installed" => (tr.t_or("updater.tool_installed", "Installed"), "emerald"),
        "up_to_date" => (tr.t_or("updater.up_to_date", "Up to date"), "emerald"),
        "update_available" => (
            tr.t_or("updater.tool_update_available", "Update Available"),
            "amber",
        ),
        "missing" | "not_installed" => (tr.t_or("updater.tool_missing", "Not Installed"), "amber"),
        "bundled" => (tr.t_or("updater.bundled_chip", "Bundled"), "emerald"),
        "error" => (tr.t_or("updater.check_failed", "Check failed"), "rose"),
        other => (other.to_string(), "neutral"),
    };
    let current_ver = if u.current_version.is_empty() {
        tr.t_or("updater.not_installed", "Not installed")
    } else {
        tr.fmt_or(
            "updater.current_ver",
            "Current: {ver}",
            &[("ver", &u.current_version)],
        )
    };
    let latest_ver = if u.latest_version.is_empty() {
        String::new()
    } else {
        tr.fmt_or(
            "updater.latest_ver",
            "Latest: {ver}",
            &[("ver", &u.latest_version)],
        )
    };
    let action_label = if u.name.eq_ignore_ascii_case("AetherDL") {
        tr.t_or("updater.btn_download_app", "Download Update")
    } else if u.name.eq_ignore_ascii_case("yt-dlp") {
        tr.t_or("updater.btn_update_ytdlp", "Update yt-dlp")
    } else {
        tr.t_or("updater.update_btn", "Update")
    };
    UpdateRow {
        name: SharedString::from(&u.name),
        role: SharedString::from(&u.role),
        current_version: SharedString::from(current_ver),
        latest_version: SharedString::from(latest_ver),
        status: SharedString::from(status_label),
        status_tone: SharedString::from(status_tone),
        action_label: SharedString::from(action_label),
        update_available: u.update_available,
        error: SharedString::from(&u.error),
    }
}

/// Convert [`CaptureActivity`] into Slint [`CapturePillState`].
pub fn capture_activity_to_pill(act: &CaptureActivity, tr: Translator) -> CapturePillState {
    if !act.active || act.state == "idle" {
        return CapturePillState::default();
    }
    let host = act.host.trim();
    let countdown_text = if act.countdown_seconds > 0 {
        format_duration_short(act.countdown_seconds as u64)
    } else {
        String::new()
    };

    let label = if !act.label.trim().is_empty() {
        act.label.clone()
    } else {
        match act.state.as_str() {
            "human_gate" => tr.fmt_or(
                "cap.pill.human_gate",
                "Verification Needed • {host}",
                &[("host", host)],
            ),
            "countdown" => {
                if !host.is_empty() {
                    if act.countdown_seconds > 0 {
                        tr.fmt_or(
                            "cap.pill.countdown_continue",
                            "Continuing in {time} • {host}",
                            &[("time", &countdown_text), ("host", host)],
                        )
                    } else {
                        tr.fmt_or(
                            "cap.pill.countdown_now",
                            "Continuing now • {host}",
                            &[("host", host)],
                        )
                    }
                } else {
                    tr.fmt_or(
                        "cap.pill.countdown_continue_nohost",
                        "Continuing in {time}…",
                        &[("time", &countdown_text)],
                    )
                }
            }
            "advancing" => tr.fmt_or(
                "cap.pill.advancing",
                "Capture Assistant • {host} • Advancing…",
                &[("host", host)],
            ),
            "streaming" => tr.fmt_or(
                "cap.pill.capturing",
                "Capture Assistant • {host} • Capturing…",
                &[("host", host)],
            ),
            "probing" => tr.fmt_or(
                "cap.pill.preparing",
                "Preparing link… • {host}",
                &[("host", host)],
            ),
            _ => tr.t_or("cap.pill.working", "Capture Assistant…"),
        }
    };

    let progress = if act.countdown_total > 0 {
        let elapsed = act.countdown_total.saturating_sub(act.countdown_seconds);
        (elapsed as f32 / act.countdown_total as f32).clamp(0.0, 1.0)
    } else if act.state == "streaming" {
        1.0
    } else if act.state == "advancing" {
        0.55
    } else if act.state == "probing" {
        0.25
    } else {
        0.0
    };

    CapturePillState {
        active: true,
        state: SharedString::from(&act.state),
        host: SharedString::from(host),
        label: SharedString::from(label),
        countdown_text: SharedString::from(countdown_text),
        progress,
        browser_visible: act.browser_visible,
    }
}

/// Convert domain [`AppSettings`] to Slint [`SettingsState`].
pub fn settings_to_slint(s: &AppSettings) -> SettingsState {
    // Normalize legacy quality/torrent IDs to canonical Slint dropdown option keys cleanly
    let raw_quality = match s.default_quality.as_str() {
        "mp3" => "audio_mp3",
        "flac" => "audio_flac",
        other => other,
    };
    let ui_quality = if SETTINGS_QUALITY_OPTIONS.contains(&raw_quality) {
        raw_quality
    } else {
        "best"
    };
    let raw_torrent = match s.torrent_engine.as_str() {
        "librqbit" | "libtorrent" => "native",
        "aria2" => "aria2c",
        other => other,
    };
    let ui_torrent_engine = if SETTINGS_TORRENT_OPTIONS.contains(&raw_torrent) {
        raw_torrent
    } else {
        "auto"
    };
    let ui_debrid = if SETTINGS_DEBRID_OPTIONS.contains(&s.debrid_provider.as_str()) {
        s.debrid_provider.as_str()
    } else {
        "none"
    };
    let ui_cookies = if SETTINGS_COOKIES_OPTIONS.contains(&s.cookies_browser.as_str()) {
        s.cookies_browser.as_str()
    } else {
        "none"
    };
    let ui_capture_browser =
        if SETTINGS_CAPTURE_BROWSER_OPTIONS.contains(&s.capture_browser.as_str()) {
            s.capture_browser.as_str()
        } else {
            "auto"
        };
    let ui_seed_ratio = if s.torrent_seed_ratio >= 999.0 {
        "unlimited".to_string()
    } else if s.torrent_seed_ratio <= 0.0 {
        "0.0".to_string()
    } else {
        format!("{:.1}", s.torrent_seed_ratio)
    };

    SettingsState {
        download_dir: SharedString::from(&s.download_dir),
        max_concurrent: s.max_concurrent as i32,
        chunks_per_download: s.chunks_per_download as i32,
        speed_limit_kbps: s.speed_limit_kbps.min(i32::MAX as u64) as i32,
        theme: SharedString::from(&s.theme),
        accent_variant: SharedString::from(&s.accent_variant),
        high_contrast: s.high_contrast,
        glow_intensity: SharedString::from(&s.glow_intensity),
        card_density: SharedString::from(&s.card_density),
        clipboard_monitor: s.clipboard_monitor,
        auto_extract: s.auto_extract,
        deep_page_scan: s.deep_page_scan,
        auto_start_direct: s.auto_start_direct,
        auto_open_capture: s.auto_open_capture,
        capture_browser: SharedString::from(ui_capture_browser),
        default_quality: SharedString::from(ui_quality),
        cookies_browser: SharedString::from(ui_cookies),
        cookies_file: SharedString::from(&s.cookies_file),
        debrid_provider: SharedString::from(ui_debrid),
        debrid_api_key: SharedString::from(&s.debrid_api_key),
        premium_multi_chunk: s.premium_multi_chunk,
        quota_auto_resume: s.quota_auto_resume,
        torrent_engine: SharedString::from(ui_torrent_engine),
        torrent_upload_limit_kbps: s.torrent_upload_limit_kbps.min(i32::MAX as u64) as i32,
        torrent_seed_ratio: SharedString::from(ui_seed_ratio),
        torrent_seed_time_mins: SharedString::from(s.torrent_seed_time_mins.to_string()),
        torrent_max_peers: s.torrent_max_peers as i32,
        torrent_listen_port: s.torrent_listen_port as i32,
        torrent_enable_dht: s.torrent_enable_dht,
        torrent_require_encryption: s.torrent_require_encryption,
        torrent_sequential: s.torrent_sequential,
        show_speed_graph: s.show_speed_graph,
        notifications: s.notifications,
        language: SharedString::from(&s.language),
        proxy_mode: SharedString::from(&s.proxy_mode),
        proxy_bypass_debrid: s.proxy_bypass_debrid,
        proxy_capture_affinity: s.proxy_capture_affinity,
        proxy_hosts_filter: SharedString::from(&s.proxy_hosts_filter),
        dual_stack_failover: s.dual_stack_failover,
        auto_discover_local_proxies: s.auto_discover_local_proxies,
        capture_auto_advance: s.capture_auto_advance,
        reconnect_enabled: s.reconnect_enabled,
        reconnect_command: SharedString::from(&s.reconnect_command),
        reconnect_wait_for_active: s.reconnect_wait_for_active,
        close_to_tray: s.close_to_tray,
        minimize_to_tray: s.minimize_to_tray,
        delete_archive_after_extract: s.delete_archive_after_extract,
    }
}

/// Fuzzy token/subsequence score. Returns `None` if any query token fails to match.
fn fuzzy_score(query: &str, haystack: &str) -> Option<i32> {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return Some(1);
    }
    let hay = haystack.to_ascii_lowercase();
    let mut total_score = 0i32;

    for token in q.split_whitespace() {
        if let Some(pos) = hay.find(token) {
            // Exact prefix or word-boundary substring match scores highest
            let bonus = if pos == 0 {
                120
            } else if hay
                .as_bytes()
                .get(pos.saturating_sub(1))
                .is_some_and(|b| !b.is_ascii_alphanumeric())
            {
                95
            } else {
                70
            };
            total_score += bonus - (pos.min(40) as i32);
        } else {
            // Ordered character subsequence fallback
            let mut hay_chars = hay.chars();
            let mut matched = 0i32;
            let mut consecutive = 0i32;
            for qc in token.chars() {
                let mut found = false;
                let mut skipped = 0i32;
                for hc in hay_chars.by_ref() {
                    if hc == qc {
                        found = true;
                        break;
                    }
                    skipped += 1;
                }
                if !found {
                    return None;
                }
                if skipped == 0 {
                    consecutive += 1;
                }
                matched += 1;
            }
            total_score += matched * 4 + consecutive * 3;
        }
    }
    Some(total_score)
}

struct CmdEntry {
    row: CommandRow,
    keywords: String,
    order: usize,
}

/// Build all 39 Command Palette items across 5 groups (Navigation, Transfers,
/// Proxies & Capture including all 3 Proxy Modes, Interface & Tools, Language Auto + all 12 languages),
/// filtered and ranked by fuzzy token/subsequence matching.
pub fn build_command_palette_items(
    query: &str,
    settings: &AppSettings,
    active_view: &str,
    tr: Translator,
) -> Vec<CommandRow> {
    let g_nav = tr.t_or("cmd.group.nav", "Navigation");
    let g_tx = tr.t_or("cmd.group.transfers", "Transfers");
    let g_proxy = tr.t_or("cmd.group.proxies", "Proxies & Capture");
    let g_ui = tr.t_or("cmd.group.appearance", "Interface & Tools");
    let g_lang = tr.t_or("cmd.group.languages", "Language");

    let mut entries: Vec<CmdEntry> = Vec::with_capacity(39);
    let mut push = |id: &str,
                    group: &str,
                    title: String,
                    shortcut: &str,
                    active: bool,
                    badge: &str,
                    kw: &str| {
        let order = entries.len();
        let keywords = format!("{title} {group} {id} {shortcut} {badge} {kw}");
        entries.push(CmdEntry {
            row: CommandRow {
                id: SharedString::from(id),
                group: SharedString::from(group),
                title: SharedString::from(title),
                shortcut: SharedString::from(shortcut),
                active,
                badge: SharedString::from(badge),
            },
            keywords,
            order,
        });
    };

    // 1. Navigation (5) — marks current active view with checkmark
    push(
        "nav.downloads",
        &g_nav,
        tr.t_or("nav.downloads", "Downloads"),
        "Ctrl+1",
        active_view == "downloads",
        "",
        "queue view active transfers",
    );
    push(
        "nav.grabber",
        &g_nav,
        tr.t_or("nav.grabber", "LinkGrabber"),
        "Ctrl+2",
        active_view == "grabber",
        "",
        "staging links analyze",
    );
    push(
        "nav.history",
        &g_nav,
        tr.t_or("nav.history", "Completed"),
        "Ctrl+3",
        active_view == "history",
        "",
        "history finished done",
    );
    push(
        "nav.quotas",
        &g_nav,
        tr.t_or("nav.quotas", "Host Quotas"),
        "Ctrl+4",
        active_view == "quotas",
        "",
        "limits cooldown mega filehost",
    );
    push(
        "nav.settings",
        &g_nav,
        tr.t_or("nav.settings", "Settings"),
        "Ctrl+,",
        active_view == "settings",
        "",
        "preferences options config",
    );

    // 2. Transfers (8)
    push(
        "tx.paste_grab",
        &g_tx,
        tr.t_or("menu.file.paste_grab", "Paste & Analyze Clipboard"),
        "Ctrl+Shift+V",
        false,
        "",
        "clipboard url grab",
    );
    push(
        "tx.add_links",
        &g_tx,
        tr.t_or("menu.file.add_links", "Add Links"),
        "Ctrl+N",
        false,
        "",
        "omnibar new download url",
    );
    push(
        "tx.import",
        &g_tx,
        tr.t_or("menu.file.import", "Import Links or .torrent…"),
        "Ctrl+I",
        false,
        "",
        "file txt torrent magnet",
    );
    push(
        "tx.batch",
        &g_tx,
        tr.t_or("menu.tools.batch_gen", "Batch Link Pattern Generator…"),
        "Ctrl+B",
        false,
        "",
        "pattern range sequence [01-10]",
    );
    push(
        "tx.start_all",
        &g_tx,
        tr.t_or("menu.downloads.start_all", "Start / Resume All"),
        "F5",
        false,
        "",
        "resume queue begin",
    );
    push(
        "tx.pause_all",
        &g_tx,
        tr.t_or("menu.downloads.pause_all", "Pause All"),
        "F6",
        false,
        "",
        "stop suspend queue",
    );
    push(
        "tx.clear_done",
        &g_tx,
        tr.t_or("menu.downloads.clear_completed", "Clear Completed"),
        "",
        false,
        "",
        "clean remove finished history",
    );
    push(
        "tx.open_dir",
        &g_tx,
        tr.t_or("menu.file.open_dir", "Open Downloads Folder"),
        "Ctrl+O",
        false,
        "",
        "folder directory explorer files",
    );

    // 3. Proxies & Capture (7: 3 Proxy Modes + 4 Actions)
    push(
        "proxy.mode.auto_rotate",
        &g_proxy,
        tr.t_or(
            "proxy.mode.auto_rotate",
            "Auto-Rotate on Quota / Cooldown (Recommended)",
        ),
        "",
        settings.proxy_mode == "auto_rotate",
        "",
        "proxy mode auto rotate quota cooldown vpn ip",
    );
    push(
        "proxy.mode.always_proxy",
        &g_proxy,
        tr.t_or("proxy.mode.always_proxy", "Always Use Proxy Pool"),
        "",
        settings.proxy_mode == "always_proxy",
        "",
        "proxy mode always pool tor socks5 vpn",
    );
    push(
        "proxy.mode.off",
        &g_proxy,
        tr.t_or("proxy.mode.off", "Off (Direct Only)"),
        "",
        settings.proxy_mode == "off",
        "",
        "proxy mode off direct only disable",
    );
    push(
        "proxy.configure",
        &g_proxy,
        tr.t_or("cmd.item.open_proxies", "Configure Proxies & IP Rotation"),
        "",
        false,
        "",
        "tor socks5 vpn mullvad ip rotate",
    );
    push(
        "proxy.scan_local",
        &g_proxy,
        tr.t_or(
            "cmd.item.scan_local_proxies",
            "Scan Local VPN & System Proxies",
        ),
        "",
        false,
        "",
        "discover clash warp v2ray",
    );
    push(
        "proxy.test_all",
        &g_proxy,
        tr.t_or("cmd.item.test_proxies", "Test All Configured Proxies"),
        "",
        false,
        "",
        "health latency check ip",
    );
    push(
        "cap.open",
        &g_proxy,
        tr.t_or("menu.tools.capture", "Built-in Browser Capture…"),
        "",
        false,
        "",
        "cloudflare turnstile captcha chromium verify",
    );

    // 4. Interface & Tools (6)
    let theme_badge = if settings.theme == "dark" {
        tr.t_or("theme.dark_short", "Dark")
    } else {
        tr.t_or("theme.light_short", "Light")
    };
    push(
        "ui.toggle_theme",
        &g_ui,
        tr.t_or("menu.view.toggle_theme", "Switch Dark / Light Theme"),
        "Ctrl+T",
        false,
        &theme_badge,
        "obsidian pearl appearance mode",
    );
    push(
        "ui.focus_mode",
        &g_ui,
        tr.t_or("menu.view.focus_mode", "Focus Mode"),
        "F",
        false,
        "",
        "focus zen aquarium full orb distraction",
    );
    push(
        "ui.high_contrast",
        &g_ui,
        tr.t_or("menu.view.high_contrast", "High Contrast Mode"),
        "",
        settings.high_contrast,
        "",
        "high contrast aaa accessibility hc",
    );
    push(
        "ui.toggle_clipboard",
        &g_ui,
        tr.t_or("menu.grabber.clipboard", "Clipboard Monitor"),
        "Ctrl+M",
        settings.clipboard_monitor,
        "",
        "watch auto copy capture",
    );
    push(
        "ui.toggle_speed_graph",
        &g_ui,
        tr.t_or("menu.view.speed_graph", "Show Live Speed Graph"),
        "",
        settings.show_speed_graph,
        "",
        "sparkline throughput chart",
    );
    push(
        "ui.engines",
        &g_ui,
        tr.t_or("menu.tools.engines", "Inspect Active Engines…"),
        "",
        false,
        "",
        "yt-dlp ffmpeg librqbit mega",
    );
    push(
        "ui.updater",
        &g_ui,
        tr.t_or("menu.tools.updater", "Package & Engine Updater…"),
        "",
        false,
        "",
        "updates release version github",
    );
    push(
        "ui.shortcuts",
        &g_ui,
        tr.t_or("menu.help.shortcuts", "Keyboard Shortcuts"),
        "?",
        false,
        "",
        "hotkeys keybindings help",
    );

    // 5. Language (13: Auto + all 12 supported languages)
    let auto_label = tr.t_or("settings.language.auto", "Auto (System Language)");
    push(
        "lang.auto",
        &g_lang,
        tr.fmt_or(
            "cmd.item.switch_lang",
            "Language: {label}",
            &[("label", &auto_label)],
        ),
        "",
        settings.language == "auto",
        "AUTO",
        "language locale system default i18n",
    );
    for (code, native_name) in SUPPORTED_LANGUAGES {
        let id = format!("lang.{code}");
        let badge = code.to_ascii_uppercase();
        let title = tr.fmt_or(
            "cmd.item.switch_lang",
            "Language: {label}",
            &[("label", native_name)],
        );
        let eng_hint = match *code {
            "en" => "english",
            "de" => "german deutsch",
            "es" => "spanish espanol",
            "fr" => "french francais",
            "pt" => "portuguese portugues",
            "it" => "italian italiano",
            "ru" => "russian",
            "pl" => "polish polski",
            "tr" => "turkish turkce",
            "ja" => "japanese nihongo",
            "zh" => "chinese mandarin",
            "ko" => "korean hangul",
            _ => "",
        };
        push(
            &id,
            &g_lang,
            title,
            "",
            settings.language == *code,
            &badge,
            &format!("language locale i18n {code} {native_name} {eng_hint}"),
        );
    }

    if query.trim().is_empty() {
        return entries.into_iter().map(|e| e.row).collect();
    }

    let mut scored: Vec<(i32, usize, CommandRow)> = entries
        .into_iter()
        .filter_map(|e| fuzzy_score(query, &e.keywords).map(|sc| (sc, e.order, e.row)))
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scored.into_iter().map(|(_, _, row)| row).collect()
}

/// Build all keyboard shortcut rows for the Shortcuts modal, grouped contiguously into
/// Navigation, Transfers, and Interface so exactly 3 clean group headers render.
pub fn build_shortcuts_rows(tr: Translator) -> Vec<ShortcutRow> {
    let rows: &[(&str, &str, &str)] = &[
        // 1. Navigation
        ("Ctrl+K", "cmd.trigger_label", "Command Palette"),
        ("Ctrl+N", "shortcuts.row.omnibar", "Focus Omnibar"),
        (
            "Ctrl+Shift+V",
            "shortcuts.row.paste_grab",
            "Paste & Grab Clipboard",
        ),
        (
            "Ctrl+Shift+Enter",
            "shortcuts.row.instant_dl",
            "Instant Download Now",
        ),
        (
            "Ctrl+B",
            "shortcuts.row.batch_gen",
            "Batch Pattern Generator",
        ),
        (
            "Ctrl+I",
            "shortcuts.row.import_links",
            "Import Link List or .torrent",
        ),
        (
            "Ctrl+F / /",
            "shortcuts.row.search",
            "Focus Search in Active View",
        ),
        (
            "Ctrl+1..5",
            "shortcuts.row.switch_views",
            "Switch Views (Downloads / Grabber / Universe / Quotas / Settings)",
        ),
        ("F", "shortcuts.row.focus_mode", "Toggle Focus Mode"),
        (
            "H",
            "shortcuts.row.toggle_horizon",
            "Collapse / Expand Aether Core Horizon",
        ),
        ("Ctrl+O", "shortcuts.row.open_dir", "Open Downloads Folder"),
        ("Ctrl+,", "shortcuts.row.open_settings", "Open Settings"),
        // 2. Transfers
        (
            "↑ / ↓ / Enter",
            "shortcuts.row.list_nav",
            "Navigate & Open List Items",
        ),
        (
            "Space / Delete",
            "shortcuts.row.list_actions",
            "Toggle Select or Pause/Remove Focused Item",
        ),
        (
            "Ctrl+A",
            "shortcuts.row.select_all",
            "Select All Visible Items",
        ),
        ("F5", "shortcuts.row.start_all", "Start / Resume All"),
        ("F6", "shortcuts.row.pause_all", "Pause All Downloads"),
        (
            "Ctrl+Enter",
            "shortcuts.row.grabber_send",
            "Send Selected in LinkGrabber",
        ),
        (
            "Ctrl+M",
            "shortcuts.row.toggle_clip",
            "Toggle Clipboard Monitor",
        ),
        // 3. Interface & Appearance
        (
            "Ctrl+T",
            "shortcuts.row.toggle_theme",
            "Switch Dark / Light Theme",
        ),
        (
            "Shift+Click",
            "shortcuts.row.skip_confirm",
            "Skip Active Remove Confirmation",
        ),
        ("?", "shortcuts.row.shortcuts", "Show Keyboard Shortcuts"),
        (
            "Esc",
            "shortcuts.row.dismiss",
            "Dismiss Modal / Popover / Inspector",
        ),
        ("Ctrl+Q", "shortcuts.row.quit", "Quit AetherDL"),
    ];

    rows.iter()
        .map(|(keys, key, fallback)| ShortcutRow {
            keys: SharedString::from(*keys),
            description: SharedString::from(tr.t_or(key, fallback)),
        })
        .collect()
}

fn ctx_item(
    id: &str,
    label: String,
    shortcut: &str,
    is_danger: bool,
    checked: bool,
) -> ContextMenuItem {
    ContextMenuItem {
        id: SharedString::from(id),
        label: SharedString::from(label),
        shortcut: SharedString::from(shortcut),
        is_separator: false,
        is_danger,
        checked,
    }
}

fn ctx_sep() -> ContextMenuItem {
    ContextMenuItem {
        id: SharedString::default(),
        label: SharedString::default(),
        shortcut: SharedString::default(),
        is_separator: true,
        is_danger: false,
        checked: false,
    }
}

/// Build the right-click context menu for a Download or Completed History card.
pub fn build_context_menu_for_download(
    item: &DownloadItem,
    is_history: bool,
    tr: Translator,
) -> Vec<ContextMenuItem> {
    let mut items = Vec::new();

    match item.status {
        DownloadStatus::Downloading => {
            items.push(ctx_item(
                "pause",
                tr.t_or("ctx.pause_transfer", "Pause Transfer"),
                "",
                false,
                false,
            ));
        }
        DownloadStatus::Seeding => {
            items.push(ctx_item(
                "stop_seeding",
                tr.t_or("dl.card.stop_seeding", "Stop Seeding"),
                "",
                false,
                false,
            ));
        }
        DownloadStatus::Paused => {
            items.push(ctx_item(
                "resume",
                tr.t_or("ctx.resume_transfer", "Resume Transfer"),
                "",
                false,
                false,
            ));
            items.push(ctx_item(
                "force_start",
                tr.t_or("ctx.force_start", "Force Start Immediately"),
                "",
                false,
                false,
            ));
        }
        DownloadStatus::Queued => {
            items.push(ctx_item(
                "move_up",
                tr.t_or("dl.move_up", "Move Up"),
                "",
                false,
                false,
            ));
            items.push(ctx_item(
                "move_down",
                tr.t_or("dl.move_down", "Move Down"),
                "",
                false,
                false,
            ));
            items.push(ctx_item(
                "move_top",
                tr.t_or("ctx.move_top", "Move to Top of Queue"),
                "",
                false,
                false,
            ));
            items.push(ctx_item(
                "force_start",
                tr.t_or("ctx.force_start", "Force Start Immediately"),
                "",
                false,
                false,
            ));
            items.push(ctx_item(
                "pause",
                tr.t_or("ctx.pause_transfer", "Pause Transfer"),
                "",
                false,
                false,
            ));
        }
        DownloadStatus::Failed => {
            items.push(ctx_item(
                "retry",
                tr.t_or("ctx.retry_transfer", "Retry Transfer"),
                "",
                false,
                false,
            ));
            if can_verify_download(item) {
                items.push(ctx_item(
                    "verify",
                    tr.t_or("dl.card.verify_in_app", "Verify in App"),
                    "",
                    false,
                    false,
                ));
            }
        }
        DownloadStatus::Completed => {
            items.push(ctx_item(
                "open_file",
                tr.t_or("inspector.open_file", "Open File"),
                "",
                false,
                false,
            ));
            if !item.extracted_dir.trim().is_empty() {
                items.push(ctx_item(
                    "open_extracted",
                    tr.t_or("dl.card.open_extracted", "Open Extracted Folder"),
                    "",
                    false,
                    false,
                ));
            }
        }
        DownloadStatus::Extracting => {}
    }

    if item.password_protected {
        items.push(ctx_item(
            "archive_password",
            tr.t_or("inspector.enc_set", "Set Archive Password…"),
            "",
            false,
            false,
        ));
    }

    push_ctx_sep(&mut items);
    items.push(ctx_item(
        "inspect",
        if item.status == DownloadStatus::Completed {
            tr.t_or("ctx.inspect_sha", "Inspect & Verify SHA-256")
        } else {
            tr.t_or("ctx.inspect_chunks", "Inspect Chunks & Details")
        },
        "",
        false,
        false,
    ));
    items.push(ctx_item(
        "open_folder",
        tr.t_or("inspector.show_folder", "Show in Folder"),
        "",
        false,
        false,
    ));
    items.push(ctx_item(
        "copy_url",
        tr.t_or("ctx.copy_source_url", "Copy Source URL"),
        "",
        false,
        false,
    ));
    items.push(ctx_item(
        "copy_path",
        tr.t_or("inspector.copy_path", "Copy Path"),
        "",
        false,
        false,
    ));
    items.push(ctx_item(
        "redownload",
        tr.t_or("ctx.redownload_copy", "Re-download Copy"),
        "",
        false,
        false,
    ));

    push_ctx_sep(&mut items);
    items.push(ctx_item(
        "remove",
        if is_history {
            tr.t_or("ctx.remove_history", "Remove from History")
        } else {
            tr.t_or("ctx.remove_list", "Remove from List")
        },
        "",
        true,
        false,
    ));
    // Note: Destructive disk deletion ("Delete File") requires 2-click confirmation
    // strictly inside the Transfer Inspector panel — never unconfirmed in context menus.
    items
}

/// Build the right-click context menu for empty stage space in Downloads / LinkGrabber.
pub fn build_context_menu_for_stage(tr: Translator) -> Vec<ContextMenuItem> {
    vec![
        ctx_item(
            "stage_paste_grab",
            tr.t_or("menu.file.paste_grab", "Paste & Analyze in LinkGrabber"),
            "Ctrl+Shift+V",
            false,
            false,
        ),
        ctx_item(
            "stage_paste_instant",
            tr.t_or("ctx.paste_instant", "Paste & Download Immediately"),
            "",
            false,
            false,
        ),
        ctx_sep(),
        ctx_item(
            "stage_batch",
            tr.t_or("menu.tools.batch_gen", "Batch Pattern Generator…"),
            "Ctrl+B",
            false,
            false,
        ),
        ctx_item(
            "stage_import",
            tr.t_or("menu.file.import", "Import Link List (.txt)…"),
            "Ctrl+I",
            false,
            false,
        ),
    ]
}

/// Build the right-click context menu for an individual staged LinkGrabber item.
pub fn build_context_menu_for_grabber_item(
    item: &GrabbedItem,
    tr: Translator,
) -> Vec<ContextMenuItem> {
    let mut items = Vec::new();
    if item.status == "error" {
        items.push(ctx_item(
            "grab_retry",
            tr.t_or("ctx.retry_transfer", "Retry Transfer"),
            "",
            false,
            false,
        ));
        items.push(ctx_item(
            "grab_verify",
            tr.t_or("dl.card.verify_in_app", "Verify in App"),
            "",
            false,
            false,
        ));
        if item.can_open_browser {
            items.push(ctx_item(
                "grab_open_browser",
                tr.t_or("grabber.card.browser_btn", "Browser"),
                "",
                false,
                false,
            ));
        }
    } else {
        items.push(ctx_item(
            "grab_toggle_select",
            if item.selected {
                tr.t_or("ctx.deselect_item", "Deselect Item")
            } else {
                tr.t_or("ctx.select_item", "Select Item")
            },
            "",
            false,
            item.selected,
        ));
        items.push(ctx_item(
            "grab_start",
            tr.t_or("omnibar.download_now", "Download Now"),
            "",
            false,
            false,
        ));
        items.push(ctx_item(
            "grab_set_folder",
            tr.t_or("ctx.set_save_folder", "Set Save Folder…"),
            "",
            false,
            false,
        ));
    }
    push_ctx_sep(&mut items);
    items.push(ctx_item(
        "grab_copy_url",
        tr.t_or("ctx.copy_url", "Copy URL"),
        "",
        false,
        false,
    ));
    items.push(ctx_item(
        "grab_remove",
        tr.t_or("ctx.remove_grabber", "Remove from LinkGrabber"),
        "",
        true,
        false,
    ));
    items
}

/// Build the right-click context menu for a LinkGrabber package group header.
pub fn build_context_menu_for_package(
    pkg: &str,
    items: &[GrabbedItem],
    tr: Translator,
) -> Vec<ContextMenuItem> {
    let mut ready_count = 0usize;
    let mut selected_count = 0usize;
    for g in items {
        let g_pkg = if g.package_name.trim().is_empty() {
            "Grabbed Links"
        } else {
            g.package_name.as_str()
        };
        if g_pkg == pkg && g.status != "error" {
            ready_count += 1;
            if g.selected {
                selected_count += 1;
            }
        }
    }

    let mut menu = Vec::new();
    menu.push(ctx_item(
        "pkg_start",
        tr.t_or("ctx.pkg_download_now", "Download Package Now"),
        "",
        false,
        false,
    ));
    menu.push(ctx_item(
        "pkg_set_folder",
        tr.t_or("ctx.pkg_set_folder", "Set Package Folder…"),
        "",
        false,
        false,
    ));
    if selected_count < ready_count || selected_count > 0 {
        push_ctx_sep(&mut menu);
        if selected_count < ready_count {
            menu.push(ctx_item(
                "pkg_select_all",
                tr.t_or("ctx.pkg_select_all", "Select All in Package"),
                "",
                false,
                false,
            ));
        }
        if selected_count > 0 {
            menu.push(ctx_item(
                "pkg_deselect_all",
                tr.t_or("ctx.pkg_deselect_all", "Deselect All in Package"),
                "",
                false,
                false,
            ));
        }
    }
    push_ctx_sep(&mut menu);
    menu.push(ctx_item(
        "pkg_remove",
        tr.t_or("ctx.pkg_remove", "Remove Package"),
        "",
        true,
        false,
    ));
    menu
}

fn push_ctx_sep(items: &mut Vec<ContextMenuItem>) {
    if !items.is_empty() && !items.last().is_some_and(|i| i.is_separator) {
        items.push(ctx_sep());
    }
}

/// Visibility match flags for all 10 Settings cards during live search filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettingsSearchMatches {
    pub appearance: bool,
    pub storage: bool,
    pub speed: bool,
    pub passwords: bool,
    pub proxies: bool,
    pub browser: bool,
    pub media: bool,
    pub torrent: bool,
    pub debrid: bool,
    pub updater: bool,
}

impl Default for SettingsSearchMatches {
    fn default() -> Self {
        Self {
            appearance: true,
            storage: true,
            speed: true,
            passwords: true,
            proxies: true,
            browser: true,
            media: true,
            torrent: true,
            debrid: true,
            updater: true,
        }
    }
}

/// Compute live search matches across all 10 Settings cards using both English keywords
/// AND localized card titles/subtitles from `Translator` (Unicode-aware lowercase matching).
pub fn compute_settings_search_matches(query: &str, tr: Translator) -> SettingsSearchMatches {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return SettingsSearchMatches::default();
    }
    let tokens: Vec<&str> = q.split_whitespace().collect();
    let matches_card = |en_kw: &str, i18n_keys: &[&str]| -> bool {
        let mut hay = String::from(en_kw);
        for key in i18n_keys {
            let localized = tr.t_or(key, "");
            if !localized.is_empty() {
                hay.push(' ');
                hay.push_str(&localized.to_lowercase());
            }
        }
        tokens.iter().all(|tok| hay.contains(tok))
    };

    SettingsSearchMatches {
        appearance: matches_card(
            "appearance interface language locale i18n english deutsch spanish french theme dark obsidian light pearl porcelain spectrum prism aurora ember mint mono high contrast wcag aaa glow intensity neon aura card density comfortable compact desktop notifications live speed sparkline graph system tray close to tray minimize to tray background",
            &[
                "settings.appearance.title",
                "settings.language.title",
                "settings.theme.dark",
                "settings.theme.light",
                "settings.spectrum.title",
                "settings.spectrum.desc",
                "settings.spectrum.prism",
                "settings.spectrum.aurora",
                "settings.spectrum.ember",
                "settings.spectrum.mint",
                "settings.spectrum.mono",
                "settings.high_contrast.title",
                "settings.high_contrast.desc",
                "menu.view.glow",
                "menu.view.density",
                "settings.notifications.title",
                "settings.sparkline.title",
                "settings.tray.close_to_tray",
                "settings.tray.minimize_to_tray",
            ],
        ),
        storage: matches_card(
            "storage extraction default download directory folder path browse auto extract unpack zip tar 7z rar archive delete archive after extraction remove cleanup",
            &[
                "settings.storage.title",
                "settings.storage.dir_label",
                "menu.downloads.auto_extract",
                "settings.storage.extract_sub",
                "settings.extract.delete_after",
            ],
        ),
        speed: matches_card(
            "speed multi-chunk engine max concurrent downloads slots parallel chunks segments global speed limit bandwidth kbps throttle auto-resume quota reset cooldown",
            &[
                "settings.speed.title",
                "settings.speed.max_concurrent",
                "settings.speed.chunks",
                "settings.speed.limit",
                "settings.speed.quota_resume",
            ],
        ),
        passwords: matches_card(
            "archive passwords encrypted zip rar 7z unlock auto-extract password list",
            &["settings.pw.title", "settings.pw.sub"],
        ),
        proxies: matches_card(
            "proxies proxy ip rotation routing mode auto-rotate always proxy direct tor 9050 socks5 1080 mullvad wireguard clash 7890 v2ray v2rayn 10808 warp 40000 scan local test bypass debrid localhost capture affinity flow assistant dual-stack ipv4 ipv6 failover auto-detect vpn hosts filter reconnect fallback command",
            &[
                "proxy.card_title",
                "proxy.mode_title",
                "proxy.bypass_debrid.title",
                "proxy.capture_affinity.title",
                "proxy.flow_assist.title",
                "proxy.dual_stack.title",
                "proxy.auto_discover.title",
                "proxy.advanced_title",
            ],
        ),
        browser: matches_card(
            "browser capture cookies verification auto-open cloudflare turnstile captcha chrome chromium brave vivaldi edge opera session clear cookies.txt netscape firefox librewolf waterfox authenticate age-gated private",
            &[
                "settings.browser.title",
                "settings.browser.auto_open",
                "settings.browser.verify_browser",
                "settings.browser.session_title",
                "settings.browser.cookies_title",
            ],
        ),
        media: matches_card(
            "linkgrabber media automatic clipboard monitor watch deep webpage link scan auto-start direct links default quality 4k 2160p 1440p 1080p 720p 480p 360p mp3 flac yt-dlp stream audio video",
            &[
                "settings.media.title",
                "settings.media.clip_title",
                "menu.grabber.deep_scan",
                "menu.grabber.auto_direct",
                "settings.media.default_quality",
            ],
        ),
        torrent: matches_card(
            "bittorrent torrent engine backend librqbit native qbittorrent transmission rtorrent aria2 aria2c upload speed limit seeding target seed ratio max seed time minutes max peers swarm listen port dht lpd pex peer exchange protocol encryption sequential piece magnet",
            &[
                "settings.torrent.title",
                "settings.torrent.backend",
                "settings.torrent.upload_limit",
                "settings.torrent.seed_ratio",
                "settings.torrent.advanced_title",
                "settings.torrent.dht",
                "settings.torrent.enc",
                "settings.torrent.seq",
            ],
        ),
        debrid: matches_card(
            "debrid multi-hoster provider alldebrid real-debrid realdebrid torbox premiumize debridlink debrid-link api token key rapidgator nitroflare turbobit premium multi-chunk",
            &[
                "settings.debrid.title",
                "settings.debrid.provider",
                "settings.debrid.key_label",
                "settings.debrid.premium_chunks",
            ],
        ),
        updater: matches_card(
            "package engine updates updater check version github releases inspect active engines yt-dlp ffmpeg deno 7z unrar",
            &[
                "settings.updater.title",
                "settings.updater.check_btn",
                "menu.tools.engines",
            ],
        ),
    }
}

/// Preview a JDownloader-style `[start-end]` batch link pattern.
/// Returns `(preview_urls (max 6), total_count, hint)`.
pub fn preview_batch_pattern(pattern: &str, tr: Translator) -> (Vec<String>, usize, String) {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return (
            Vec::new(),
            0,
            tr.t_or(
                "modal.batch.hint_empty",
                "Enter a URL containing [01-10], e.g. https://example.com/archive.part[01-05].rar",
            ),
        );
    }

    let low = trimmed.to_ascii_lowercase();
    if !(low.starts_with("http://")
        || low.starts_with("https://")
        || low.starts_with("ftp://")
        || low.starts_with("ftps://"))
    {
        return (
            Vec::new(),
            0,
            tr.t_or(
                "modal.batch.hint_scheme",
                "URL must start with http://, https://, ftp://, or ftps://.",
            ),
        );
    }

    // Parse `[digits-digits]` ranges directly to give precise error feedback for reversed or >200 spans
    let mut found_range = false;
    let mut total_expected: usize = 1;
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'['
            && let Some(rel_end) = trimmed[i + 1..].find(']')
        {
            let inner = &trimmed[i + 1..i + 1 + rel_end];
            if let Some((a, b)) = inner.split_once('-')
                && !a.is_empty()
                && !b.is_empty()
                && a.len() <= 8
                && b.len() <= 8
                && a.chars().all(|c| c.is_ascii_digit())
                && b.chars().all(|c| c.is_ascii_digit())
            {
                found_range = true;
                let (Ok(start_n), Ok(end_n)) = (a.parse::<usize>(), b.parse::<usize>()) else {
                    return (
                        Vec::new(),
                        0,
                        tr.t_or(
                            "modal.batch.hint_range",
                            "Range must be between 1 and 200 items.",
                        ),
                    );
                };
                if end_n < start_n {
                    return (
                        Vec::new(),
                        0,
                        tr.t_or(
                            "modal.batch.hint_range",
                            "Range must be between 1 and 200 items.",
                        ),
                    );
                }
                let span = end_n - start_n + 1;
                total_expected = total_expected.saturating_mul(span);
                if total_expected > BATCH_PATTERN_MAX_ITEMS {
                    return (
                        Vec::new(),
                        0,
                        tr.t_or(
                            "modal.batch.hint_range",
                            "Range must be between 1 and 200 items.",
                        ),
                    );
                }
                i += rel_end + 2;
                continue;
            }
        }
        i += 1;
    }

    if !found_range {
        return (
            Vec::new(),
            0,
            tr.t_or(
                "modal.batch.hint_token",
                "Add a range token like [01-10] inside the URL.",
            ),
        );
    }

    let expanded = expand_url_pattern(trimmed, BATCH_PATTERN_MAX_ITEMS);
    let total = expanded.len();
    if total == 0 || total > BATCH_PATTERN_MAX_ITEMS {
        return (
            Vec::new(),
            0,
            tr.t_or(
                "modal.batch.hint_range",
                "Range must be between 1 and 200 items.",
            ),
        );
    }
    let preview: Vec<String> = expanded.into_iter().take(6).collect();
    let hint = tr.fmt_or(
        "modal.batch.ready_count",
        "Ready to generate {count} URL(s).",
        &[("count", &total.to_string())],
    );
    (preview, total, hint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_core::models::{
        ChunkState, VALID_CAPTURE_BROWSERS, VALID_COOKIES_BROWSERS, VALID_DEBRID_PROVIDERS,
        VALID_QUALITIES, VALID_TORRENT_ENGINES,
    };
    use slint::Model;

    fn wcag_relative_luminance(hex: u32) -> f64 {
        let lin = |ch: u8| {
            let s = ch as f64 / 255.0;
            if s <= 0.03928 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        };
        let r = ((hex >> 16) & 0xff) as u8;
        let g = ((hex >> 8) & 0xff) as u8;
        let b = (hex & 0xff) as u8;
        0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)
    }

    fn wcag_contrast_ratio(c1: u32, c2: u32) -> f64 {
        let l1 = wcag_relative_luminance(c1);
        let l2 = wcag_relative_luminance(c2);
        let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
        (hi + 0.05) / (lo + 0.05)
    }

    #[test]
    fn command_palette_has_41_commands_proxy_modes_active_view_and_all_12_languages() {
        let settings = AppSettings {
            language: "de".into(),
            proxy_mode: "always_proxy".into(),
            high_contrast: true,
            ..AppSettings::default()
        };
        let tr = Translator::new("en");

        let all = build_command_palette_items("", &settings, "quotas", tr);
        assert_eq!(
            all.len(),
            41,
            "Command palette must contain exactly 41 commands (including 3 proxy modes, focus mode, and high contrast)"
        );

        // Focus Mode and High Contrast toggles are discoverable in Command Palette
        let focus_row = all
            .iter()
            .find(|c| c.id.as_str() == "ui.focus_mode")
            .unwrap();
        assert_eq!(focus_row.shortcut.as_str(), "F");
        let hc_row = all
            .iter()
            .find(|c| c.id.as_str() == "ui.high_contrast")
            .unwrap();
        assert!(hc_row.active);

        // Current active view must be marked active
        let quotas_row = all.iter().find(|c| c.id.as_str() == "nav.quotas").unwrap();
        assert!(quotas_row.active);
        let dl_row = all
            .iter()
            .find(|c| c.id.as_str() == "nav.downloads")
            .unwrap();
        assert!(!dl_row.active);

        // All 3 Proxy Modes exist with active checkmark on current mode
        let mode_auto = all
            .iter()
            .find(|c| c.id.as_str() == "proxy.mode.auto_rotate")
            .unwrap();
        let mode_always = all
            .iter()
            .find(|c| c.id.as_str() == "proxy.mode.always_proxy")
            .unwrap();
        let mode_off = all
            .iter()
            .find(|c| c.id.as_str() == "proxy.mode.off")
            .unwrap();
        assert!(!mode_auto.active);
        assert!(mode_always.active);
        assert!(!mode_off.active);

        // Verify all 12 supported languages + Auto exist and Deutsch is marked active
        let lang_cmds: Vec<&CommandRow> =
            all.iter().filter(|c| c.id.starts_with("lang.")).collect();
        assert_eq!(lang_cmds.len(), 13);
        for (code, _) in SUPPORTED_LANGUAGES {
            let expected_id = format!("lang.{code}");
            assert!(
                lang_cmds.iter().any(|c| c.id.as_str() == expected_id),
                "Missing language command {expected_id}"
            );
        }
        let de_row = lang_cmds
            .iter()
            .find(|c| c.id.as_str() == "lang.de")
            .unwrap();
        assert!(de_row.active);
        let en_row = lang_cmds
            .iter()
            .find(|c| c.id.as_str() == "lang.en")
            .unwrap();
        assert!(!en_row.active);

        // Fuzzy subsequence & token search
        let fuzzy = build_command_palette_items("scn prx", &settings, "downloads", tr);
        assert!(
            fuzzy.iter().any(|c| c.id.as_str() == "proxy.scan_local"),
            "Fuzzy query 'scn prx' should match proxy.scan_local"
        );

        let jp = build_command_palette_items("japanese", &settings, "downloads", tr);
        assert!(jp.iter().any(|c| c.id.as_str() == "lang.ja"));
    }

    #[test]
    fn shortcuts_modal_groups_contiguously_and_includes_quick_search_and_shift_click() {
        let tr = Translator::new("en");
        let rows = build_shortcuts_rows(tr);
        assert!(
            rows.iter().any(|r| r.keys.as_str() == "Ctrl+F / /"),
            "Expected combined 'Ctrl+F / /' quick-search shortcut row"
        );
        assert!(
            rows.iter().any(|r| r.keys.as_str() == "Shift+Click"),
            "Expected 'Shift+Click' confirm-skip shortcut row"
        );
        // Mirror overlays.slint shortcut-group() classification and assert strictly 3 contiguous groups
        let classify = |k: &str| -> u8 {
            if matches!(
                k,
                "Ctrl+K"
                    | "Ctrl+N"
                    | "Ctrl+Shift+V"
                    | "Ctrl+Shift+Enter"
                    | "Ctrl+B"
                    | "Ctrl+I"
                    | "Ctrl+F / /"
                    | "Ctrl+O"
                    | "Ctrl+,"
                    | "Ctrl+1..5"
                    | "F"
                    | "H"
            ) {
                0
            } else if matches!(
                k,
                "F5" | "F6"
                    | "Ctrl+Enter"
                    | "Ctrl+M"
                    | "↑ / ↓ / Enter"
                    | "Space / Delete"
                    | "Ctrl+A"
            ) {
                1
            } else {
                2
            }
        };
        let mut transitions = 0usize;
        let mut prev: Option<u8> = None;
        for row in &rows {
            let g = classify(row.keys.as_str());
            if let Some(p) = prev {
                assert!(
                    g >= p,
                    "Shortcut group regressed from {p} to {g} at '{}'",
                    row.keys
                );
                if g != p {
                    transitions += 1;
                }
            }
            prev = Some(g);
        }
        assert_eq!(
            transitions, 2,
            "Shortcuts modal must emit exactly 3 contiguous groups with zero duplicate headers"
        );
    }

    #[test]
    fn wcag_aa_contrast_passes_for_all_cta_and_warning_gradients() {
        // "Nebula" CTA gradient stops (cyan-700 -> violet-700 -> fuchsia-700) vs #ffffff (>= 4.5:1)
        for stop in [0x0e7490, 0x6d28d9, 0xa21caf] {
            assert!(
                wcag_contrast_ratio(stop, 0xffffff) >= 5.0,
                "CTA stop {stop:06x} must keep white text readable"
            );
        }
        // CTA hover stops vs #ffffff (>= 4.5:1)
        for stop in [0x0f7f9c, 0x7c3aed, 0xb21ccb] {
            assert!(
                wcag_contrast_ratio(stop, 0xffffff) >= 4.5,
                "CTA hover stop {stop:06x} must keep white text readable"
            );
        }
        // Vivid category tile bright gradient starts (`vivid-a`) & dark ends (`vivid-b`) behind white glyph (>= 4.5:1 AA)
        for stop in [
            0xbe185d, 0x7e22ce, 0x6d28d9, 0x0e7490, 0xb45309, 0x047857, 0x475569, 0x9d174d,
            0x6b21a8, 0x4c1d95, 0x155e75, 0x92400e, 0x065f46, 0x1e293b,
        ] {
            assert!(
                wcag_contrast_ratio(stop, 0xffffff) >= 4.5,
                "CategoryIcon stop {stop:06x} must achieve >= 4.5:1 against white glyph"
            );
        }
        // GlowButton warning-mode normal & hover vs #ffffff (>= 5.0:1)
        assert!(wcag_contrast_ratio(0x92400e, 0xffffff) >= 6.5);
        assert!(wcag_contrast_ratio(0x78350f, 0xffffff) >= 8.0);
        assert!(wcag_contrast_ratio(0x9a3412, 0xffffff) >= 7.0);
        assert!(wcag_contrast_ratio(0xb45309, 0xffffff) >= 5.0);
    }

    #[test]
    fn settings_dropdown_options_cover_all_debrid_torrent_cookies_capture_and_quality_options() {
        // All 5 Debrid providers + none
        assert_eq!(SETTINGS_DEBRID_OPTIONS.len(), 6);
        for opt in SETTINGS_DEBRID_OPTIONS {
            assert!(
                VALID_DEBRID_PROVIDERS.contains(opt),
                "Debrid option {opt} missing from VALID_DEBRID_PROVIDERS"
            );
        }
        assert!(SETTINGS_DEBRID_OPTIONS.contains(&"debridlink"));
        assert!(SETTINGS_DEBRID_OPTIONS.contains(&"premiumize"));
        assert!(SETTINGS_DEBRID_OPTIONS.contains(&"torbox"));

        // Auto + all 5 BitTorrent backends
        assert_eq!(SETTINGS_TORRENT_OPTIONS.len(), 6);
        for opt in SETTINGS_TORRENT_OPTIONS {
            assert!(
                VALID_TORRENT_ENGINES.contains(opt),
                "Torrent option {opt} missing from VALID_TORRENT_ENGINES"
            );
        }
        for req in [
            "native",
            "qbittorrent",
            "transmission",
            "rtorrent",
            "aria2c",
        ] {
            assert!(SETTINGS_TORRENT_OPTIONS.contains(&req));
        }

        // None + File + all 9 Cookie browsers
        assert_eq!(SETTINGS_COOKIES_OPTIONS.len(), 11);
        for opt in SETTINGS_COOKIES_OPTIONS {
            assert!(
                VALID_COOKIES_BROWSERS.contains(opt),
                "Cookie browser option {opt} missing from VALID_COOKIES_BROWSERS"
            );
        }
        for req in [
            "firefox",
            "librewolf",
            "waterfox",
            "chrome",
            "chromium",
            "brave",
            "edge",
            "vivaldi",
            "opera",
        ] {
            assert!(SETTINGS_COOKIES_OPTIONS.contains(&req));
        }

        // Auto + all 6 Capture browsers
        assert_eq!(SETTINGS_CAPTURE_BROWSER_OPTIONS.len(), 7);
        for opt in SETTINGS_CAPTURE_BROWSER_OPTIONS {
            assert!(
                VALID_CAPTURE_BROWSERS.contains(opt),
                "Capture browser option {opt} missing from VALID_CAPTURE_BROWSERS"
            );
        }

        // All 9 Default Media Qualities including 360p
        assert_eq!(SETTINGS_QUALITY_OPTIONS.len(), 9);
        assert!(SETTINGS_QUALITY_OPTIONS.contains(&"360p"));
        for opt in SETTINGS_QUALITY_OPTIONS {
            assert!(
                VALID_QUALITIES.contains(opt),
                "Quality option {opt} missing from VALID_QUALITIES"
            );
        }
    }

    #[test]
    fn route_label_cleaning_and_context_menu_safety() {
        assert_eq!(clean_route_label("Via: Mullvad DE"), "Mullvad DE");
        assert_eq!(clean_route_label("Via: Via: Mullvad DE"), "Mullvad DE");
        assert_eq!(
            clean_route_label("  via : Local Tor (9050) "),
            "Local Tor (9050)"
        );
        assert_eq!(clean_route_label("Mullvad NL"), "Mullvad NL");

        // Download context menu must never contain unconfirmed delete_file
        let tr = Translator::new("en");
        let mut item = DownloadItem::new(
            "https://example.com/done.iso".into(),
            "done.iso".into(),
            "/tmp/dl".into(),
        );
        item.status = DownloadStatus::Completed;
        let menu = build_context_menu_for_download(&item, false, tr);
        assert!(
            !menu.iter().any(|m| m.id.as_str() == "delete_file"),
            "Right-click context menu must not expose unconfirmed delete_file"
        );

        // Stage context menu exposes all 4 expected actions
        let stage = build_context_menu_for_stage(tr);
        for expected in [
            "stage_paste_grab",
            "stage_paste_instant",
            "stage_batch",
            "stage_import",
        ] {
            assert!(
                stage.iter().any(|m| m.id.as_str() == expected),
                "Missing stage context menu action {expected}"
            );
        }
    }

    #[test]
    fn archive_passwords_split_multiline_and_deduplicate() {
        let mut list = vec!["existing1".to_string()];
        let added = merge_archive_passwords(&mut list, "passA\r\nexisting1\n  \npassB\npassA\n");
        assert_eq!(added, 2);
        assert_eq!(list, vec!["existing1", "passA", "passB"]);
    }

    #[test]
    fn batch_pattern_preview_handles_valid_reversed_and_overflow() {
        let tr = Translator::new("en");

        let (prev, total, hint) =
            preview_batch_pattern("https://example.com/archive.part[01-05].rar", tr);
        assert_eq!(total, 5);
        assert_eq!(prev.len(), 5);
        assert_eq!(prev[0], "https://example.com/archive.part01.rar");
        assert_eq!(prev[4], "https://example.com/archive.part05.rar");
        assert!(hint.contains('5'));

        // Reversed range rejected
        let (prev_rev, total_rev, _) =
            preview_batch_pattern("https://example.com/file[10-05].zip", tr);
        assert_eq!(total_rev, 0);
        assert!(prev_rev.is_empty());

        // >200 items rejected
        let (prev_big, total_big, _) =
            preview_batch_pattern("https://example.com/file[001-201].zip", tr);
        assert_eq!(total_big, 0);
        assert!(prev_big.is_empty());

        // Invalid scheme rejected
        let (_, total_bad, _) = preview_batch_pattern("javascript:alert([1-3])", tr);
        assert_eq!(total_bad, 0);
    }

    #[test]
    fn settings_search_matcher_covers_all_10_cards_and_localized_titles() {
        let en = Translator::new("en");
        let all = compute_settings_search_matches("", en);
        assert_eq!(all, SettingsSearchMatches::default());

        assert!(compute_settings_search_matches("obsidian", en).appearance);
        assert!(!compute_settings_search_matches("obsidian", en).torrent);

        assert!(compute_settings_search_matches("unpack", en).storage);
        assert!(compute_settings_search_matches("chunks", en).speed);
        assert!(compute_settings_search_matches("archive password", en).passwords);
        assert!(compute_settings_search_matches("mullvad", en).proxies);
        assert!(compute_settings_search_matches("cloudflare", en).browser);
        assert!(compute_settings_search_matches("clipboard", en).media);
        assert!(compute_settings_search_matches("librqbit", en).torrent);
        assert!(compute_settings_search_matches("alldebrid", en).debrid);
        assert!(compute_settings_search_matches("github releases", en).updater);

        // v3 Appearance controls (Porcelain, Energy Spectrum presets, High Contrast WCAG AAA)
        for kw in [
            "porcelain",
            "spectrum",
            "prism",
            "aurora",
            "ember",
            "mint",
            "mono",
            "high contrast",
            "wcag aaa",
        ] {
            let m = compute_settings_search_matches(kw, en);
            assert!(
                m.appearance,
                "v3 Appearance query '{kw}' should match Appearance settings card"
            );
            assert!(
                !m.storage && !m.torrent,
                "v3 Appearance query '{kw}' should not match unrelated cards"
            );
        }

        // Localized German search matches translated titles (including v3 spectrum/high contrast)
        let de = Translator::new("de");
        let de_title = de.t_or("settings.appearance.title", "Erscheinungsbild");
        let first_word = de_title
            .split_whitespace()
            .next()
            .unwrap_or("Erscheinungsbild");
        assert!(
            compute_settings_search_matches(first_word, de).appearance,
            "Localized German query '{first_word}' should match Appearance card"
        );
        let de_hc_title = de.t_or("settings.high_contrast.title", "Hoher Kontrast");
        let first_hc = de_hc_title.split_whitespace().next().unwrap_or("Hoher");
        assert!(
            compute_settings_search_matches(first_hc, de).appearance,
            "Localized German High Contrast query '{first_hc}' should match Appearance card"
        );
        let de_spec_title = de.t_or("settings.spectrum.title", "Energiespektrum");
        let first_spec = de_spec_title
            .split_whitespace()
            .next()
            .unwrap_or("Energiespektrum");
        assert!(
            compute_settings_search_matches(first_spec, de).appearance,
            "Localized German Spectrum query '{first_spec}' should match Appearance card"
        );
        let de_storage_title = de.t_or("settings.storage.title", "Speicher");
        let first_storage = de_storage_title
            .split_whitespace()
            .next()
            .unwrap_or("Speicher");
        assert!(
            compute_settings_search_matches(first_storage, de).storage,
            "Localized German query '{first_storage}' should match Storage card"
        );
    }

    #[test]
    fn download_item_to_row_maps_engine_labels_and_proportional_chunks() {
        let tr = Translator::new("en");
        let mut item = DownloadItem::new(
            "https://example.com/big.iso".into(),
            "big.iso".into(),
            "/tmp/dl".into(),
        );
        item.status = DownloadStatus::Downloading;
        item.total_bytes = 1000;
        item.downloaded_bytes = 500;
        item.speed_bps = 2_097_152.0; // 2 MB/s
        item.eta_seconds = 90;
        item.supports_range = true;
        item.chunks = vec![
            ChunkState {
                id: 0,
                start: 0,
                end: 499,
                current: 500,
            },
            ChunkState {
                id: 1,
                start: 500,
                end: 999,
                current: 500,
            },
        ];

        let row = download_item_to_row(&item, Some(&item.id), false, false, None, None, 1000.0, tr);
        assert_eq!(row.engine_label.as_str(), "Multi-Chunk HTTP");
        assert!(row.is_selected);
        assert_eq!(row.percent_text.as_str(), "50%");
        assert_eq!(row.active_chunks, 1);
        assert_eq!(row.chunks.row_count(), 2);

        // Verify all localized engine display labels
        for (eng, range, qual, expected) in [
            ("http", false, "Original", "HTTP Stream"),
            ("http", true, "Debrid Direct", "Debrid Multi-Chunk"),
            (
                "torrent",
                true,
                "BitTorrent",
                "Native BitTorrent (librqbit)",
            ),
            ("torrent", true, "qBittorrent RPC", "BitTorrent RPC Engine"),
            ("mega", true, "MEGA Encrypted", "Native MEGA AES-CTR"),
            ("ytdlp", false, "1080p", "yt-dlp Media Engine"),
            ("ftp", false, "Original", "FTP / FTPS Engine"),
            ("data", false, "Original", "Data URI Decoder"),
            ("webkit", false, "Browser Stream", "Browser Capture Stream"),
        ] {
            let mut d = item.clone();
            d.chunks.clear();
            d.engine = eng.into();
            d.supports_range = range;
            d.quality_label = qual.into();
            assert_eq!(engine_display_label(&d, tr), expected);
        }

        // Verify seeding torrent does NOT duplicate upload speed inside torrent_meta
        let mut seed_item = item.clone();
        seed_item.engine = "torrent".into();
        seed_item.status = DownloadStatus::Seeding;
        seed_item.seeders = 84;
        seed_item.peers = 19;
        seed_item.upload_bps = 6_500_000.0;
        seed_item.share_ratio = 1.42;
        let seed_row = download_item_to_row(&seed_item, None, false, false, None, None, 1000.0, tr);
        assert!(seed_row.speed_text.as_str().contains("↑"));
        assert!(!seed_row.torrent_meta.as_str().contains("↑"));
        assert!(seed_row.torrent_meta.as_str().contains("S: 84 P: 19"));
        assert!(seed_row.torrent_meta.as_str().contains("Ratio 1.42"));
    }

    #[test]
    fn update_item_to_row_maps_installed_missing_and_update_available_chips_and_actions() {
        let tr = Translator::new("en");
        let app_row = update_item_to_row(
            &UpdateItemRow {
                name: "AetherDL".into(),
                role: "App".into(),
                current_version: "2.0.0".into(),
                latest_version: "2.1.0".into(),
                status: "update_available".into(),
                update_available: true,
                error: String::new(),
            },
            tr,
        );
        assert_eq!(app_row.status.as_str(), "Update Available");
        assert_eq!(app_row.status_tone.as_str(), "amber");
        assert_eq!(app_row.action_label.as_str(), "Download Update");

        let ytdlp_row = update_item_to_row(
            &UpdateItemRow {
                name: "yt-dlp".into(),
                role: "Media".into(),
                current_version: "2026.01.01".into(),
                latest_version: "2026.12.01".into(),
                status: "update_available".into(),
                update_available: true,
                error: String::new(),
            },
            tr,
        );
        assert_eq!(ytdlp_row.action_label.as_str(), "Update yt-dlp");

        let missing_row = update_item_to_row(
            &UpdateItemRow {
                name: "ffmpeg".into(),
                role: "Muxer".into(),
                current_version: String::new(),
                latest_version: String::new(),
                status: "missing".into(),
                update_available: false,
                error: String::new(),
            },
            tr,
        );
        assert_eq!(missing_row.status.as_str(), "Not Installed");
        assert_eq!(missing_row.status_tone.as_str(), "amber");

        let installed_row = update_item_to_row(
            &UpdateItemRow {
                name: "ffmpeg".into(),
                role: "Muxer".into(),
                current_version: "7.1".into(),
                latest_version: String::new(),
                status: "installed".into(),
                update_available: false,
                error: String::new(),
            },
            tr,
        );
        assert_eq!(installed_row.status.as_str(), "Installed");
        assert_eq!(installed_row.status_tone.as_str(), "emerald");
    }

    #[test]
    fn grabbed_items_group_packages_and_collapse_correctly() {
        let tr = Translator::new("en");
        let empty_thumbs = HashMap::new();
        let mut g1 = GrabbedItem::ready("https://a.test/1.rar".into(), "part1.rar".into());
        g1.package_name = "ReleasePack".into();
        g1.size_bytes = 1024 * 1024;
        g1.selected = true;

        let mut g2 = GrabbedItem::ready("https://a.test/2.rar".into(), "part2.rar".into());
        g2.package_name = "ReleasePack".into();
        g2.size_bytes = 2 * 1024 * 1024;
        g2.selected = false;

        let mut solo = GrabbedItem::ready("https://b.test/solo.mp4".into(), "solo.mp4".into());
        solo.package_name = "SoloPkg".into();
        solo.size_bytes = 512 * 1024;

        let items = vec![g1, g2, solo];

        // Expanded: 1 header + 2 children + 1 flat solo = 4 rows
        let rows_exp =
            grabbed_items_to_rows(&items, &HashSet::new(), "", "/dl", &empty_thumbs, None, tr);
        assert_eq!(rows_exp.len(), 4);
        assert!(rows_exp[0].is_pkg_header);
        assert_eq!(rows_exp[0].pkg_count, 2);
        assert_eq!(rows_exp[0].pkg_selected_count, 1);
        assert!(!rows_exp[0].pkg_collapsed);
        assert!(!rows_exp[1].is_pkg_header);
        assert!(!rows_exp[2].is_pkg_header);
        assert!(!rows_exp[3].is_pkg_header);
        assert_eq!(rows_exp[3].filename.as_str(), "solo.mp4");

        // Collapsed: 1 header + 1 flat solo = 2 rows
        let mut collapsed = HashSet::new();
        collapsed.insert("ReleasePack".to_string());
        let rows_col =
            grabbed_items_to_rows(&items, &collapsed, "", "/dl", &empty_thumbs, None, tr);
        assert_eq!(rows_col.len(), 2);
        assert!(rows_col[0].is_pkg_header);
        assert!(rows_col[0].pkg_collapsed);
        assert_eq!(rows_col[1].filename.as_str(), "solo.mp4");
    }

    #[test]
    fn grabbed_items_to_rows_saturates_overflowing_package_sizes() {
        let tr = Translator::new("en");
        let empty_thumbs = HashMap::new();
        let half_plus = u64::MAX / 2 + 100;

        let mut g1 = GrabbedItem::ready("https://a.test/huge1.bin".into(), "huge1.bin".into());
        g1.package_name = "OverflowPack".into();
        g1.size_bytes = half_plus;

        let mut g2 = GrabbedItem::ready("https://a.test/huge2.bin".into(), "huge2.bin".into());
        g2.package_name = "OverflowPack".into();
        g2.size_bytes = half_plus;

        let rows = grabbed_items_to_rows(
            &[g1, g2],
            &HashSet::new(),
            "",
            "/dl",
            &empty_thumbs,
            None,
            tr,
        );
        assert_eq!(rows.len(), 3);
        assert!(rows[0].is_pkg_header);
        let expected_max = format_bytes(u64::MAX);
        assert_eq!(rows[0].pkg_size_text.as_str(), expected_max);
        assert!(rows[0].pkg_summary_text.as_str().contains(&expected_max));
        // Multi-item package children expose parent pkg_count >= 2 for UI indentation rail
        assert_eq!(rows[1].pkg_count, 2);
        assert_eq!(rows[2].pkg_count, 2);
    }

    #[test]
    fn shortcuts_rows_cover_new_navigation_and_horizon_bindings() {
        let tr = Translator::new("en");
        let rows = build_shortcuts_rows(tr);
        let keys: Vec<&str> = rows.iter().map(|r| r.keys.as_str()).collect();
        for expected in [
            "Ctrl+1..5",
            "F",
            "H",
            "↑ / ↓ / Enter",
            "Space / Delete",
            "Ctrl+A",
            "?",
        ] {
            assert!(
                keys.contains(&expected),
                "Shortcuts modal must document '{expected}'"
            );
        }
        let h_row = rows.iter().find(|r| r.keys.as_str() == "H").unwrap();
        assert!(
            h_row
                .description
                .as_str()
                .to_lowercase()
                .contains("horizon"),
            "H shortcut must describe Aether Core Horizon, got: {}",
            h_row.description
        );
    }

    #[test]
    fn grabbed_items_to_rows_with_edit_keeps_focused_row_during_search_and_localizes_default_pkg() {
        let tr_de = Translator::new("de");
        let empty_thumbs = HashMap::new();

        let mut g1 = GrabbedItem::ready("https://a.test/1.zip".into(), "renamed_clip.zip".into());
        g1.id = "edit-id".into();
        g1.package_name = "Grabbed Links".into();

        let mut g2 = GrabbedItem::ready("https://a.test/2.zip".into(), "alpha_other.zip".into());
        g2.id = "other-id".into();
        g2.package_name = "Grabbed Links".into();

        // While renaming g1 so its filename no longer matches active search "alpha", passing
        // editing_item_id keeps g1 visible, AND the default package header localizes filename
        // while preserving internal package_name = "Grabbed Links".
        let rows = grabbed_items_to_rows_with_edit(
            &[g1, g2],
            &HashSet::new(),
            "alpha",
            "/dl",
            &empty_thumbs,
            None,
            Some("edit-id"),
            tr_de,
        );
        assert_eq!(rows.len(), 3);
        assert!(rows[0].is_pkg_header);
        assert_eq!(rows[0].package_name.as_str(), "Grabbed Links");
        assert_eq!(
            rows[0].filename.as_str(),
            tr_de.t_or("grabber.default_package", "Grabbed Links")
        );
        assert_ne!(rows[0].filename.as_str(), "Grabbed Links");
        assert!(rows.iter().any(|r| r.id.as_str() == "edit-id"));
        assert!(rows.iter().any(|r| r.id.as_str() == "other-id"));
    }

    #[test]
    fn context_menus_never_emit_leading_or_consecutive_separators() {
        let tr = Translator::new("en");

        // 1. Extracting download (no primary status actions) must not start with a separator
        let mut dl = DownloadItem::new(
            "https://a.test/arch.zip".into(),
            "arch.zip".into(),
            "/dl".into(),
        );
        dl.status = DownloadStatus::Extracting;
        let dl_menu = build_context_menu_for_download(&dl, false, tr);
        assert!(!dl_menu.is_empty());
        assert!(
            !dl_menu[0].is_separator,
            "Extracting context menu must not start with separator"
        );
        assert!(
            !dl_menu
                .windows(2)
                .any(|w| w[0].is_separator && w[1].is_separator),
            "Download context menu must never contain consecutive separators"
        );

        // 2. Error-only LinkGrabber package must not start with a separator
        let mut err_g = GrabbedItem::ready("https://a.test/fail.bin".into(), "fail.bin".into());
        err_g.status = "error".into();
        err_g.package_name = "BrokenPkg".into();
        let pkg_menu = build_context_menu_for_package("BrokenPkg", &[err_g], tr);
        assert!(!pkg_menu.is_empty());
        assert!(
            !pkg_menu[0].is_separator,
            "Error-only package context menu must not start with separator"
        );
        assert!(
            !pkg_menu
                .windows(2)
                .any(|w| w[0].is_separator && w[1].is_separator),
            "Package context menu must never contain consecutive separators"
        );
    }

    #[test]
    fn settings_to_slint_projects_u32_max_seed_time_without_signed_wrap() {
        for (raw, expected) in [(0u32, "0"), (60u32, "60"), (u32::MAX, "4294967295")] {
            let s = AppSettings {
                torrent_seed_time_mins: raw,
                ..AppSettings::default()
            };
            let projected = settings_to_slint(&s);
            assert_eq!(projected.torrent_seed_time_mins.as_str(), expected);
        }
    }
}
