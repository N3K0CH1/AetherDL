// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Synchronizes all reactive `Tr` Slint properties with `aether-i18n` for instant
//! zero-restart switching across all 12 supported languages (every key verified against `locales/en.json`).

use aether_i18n::Translator;
use slint::{ComponentHandle, SharedString};

use crate::{AppTray, AppWindow, Tr};

/// Push translated tray menu strings into `AppTray`'s own `Tr` global instance.
pub fn apply_tray_translations(tray: &AppTray, tr: Translator) {
    let g = tray.global::<Tr>();
    let s = |key: &str, fallback: &str| -> SharedString { SharedString::from(tr.t_or(key, fallback)) };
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
    let s = |key: &str, fallback: &str| -> SharedString { SharedString::from(tr.t_or(key, fallback)) };
    let s_no_emoji = |key: &str, fallback: &str| -> SharedString {
        let raw = tr.t_or(key, fallback);
        let cleaned = raw.trim_start_matches(['⚡', '🔒', '⚠', '📁', ' ']);
        SharedString::from(if cleaned.is_empty() { fallback } else { cleaned })
    };

    g.set_app_name(SharedString::from("AetherDL"));
    g.set_menu_file(s("menu.file", "File"));
    g.set_menu_downloads(s("menu.downloads", "Downloads"));
    g.set_menu_grabber(s("menu.grabber", "LinkGrabber"));
    g.set_menu_tools(s("menu.tools", "Tools"));
    g.set_menu_view(s("menu.view", "View"));
    g.set_menu_help(s("menu.help", "Help"));

    g.set_menu_file_add_links(s("menu.file.add_links", "Add Links"));
    g.set_menu_file_paste_grab(s("menu.file.paste_grab", "Paste & Analyze Clipboard"));
    g.set_menu_file_import(s("menu.file.import", "Import Links or .torrent…"));
    g.set_menu_file_open_dir(s("menu.file.open_dir", "Open Downloads Folder"));
    g.set_menu_file_settings(s("menu.file.settings", "Settings"));
    g.set_menu_file_quit(s("menu.file.quit", "Quit AetherDL"));

    g.set_menu_dl_start_all(s("menu.downloads.start_all", "Start / Resume All"));
    g.set_menu_dl_pause_all(s("menu.downloads.pause_all", "Pause All"));
    g.set_menu_dl_clear_completed(s("menu.downloads.clear_completed", "Clear Completed"));
    g.set_menu_dl_auto_extract(s("menu.downloads.auto_extract", "Auto-Extract Archives"));
    g.set_menu_dl_speed_limit(s("menu.downloads.speed_limit", "Speed Limit"));

    g.set_menu_grab_start_selected(s("menu.grabber.start_selected", "Send Selected to Downloads"));
    g.set_menu_grab_clear(s("menu.grabber.clear", "Clear LinkGrabber"));
    g.set_menu_grab_clipboard(s("menu.grabber.clipboard", "Clipboard Monitor"));
    g.set_menu_grab_deep_scan(s("menu.grabber.deep_scan", "Deep Webpage Link Scan"));
    g.set_menu_grab_auto_direct(s("menu.grabber.auto_direct", "Auto-Start Direct Links"));

    g.set_menu_tools_cmd_palette(s("menu.tools.cmd_palette", "Command Palette…"));
    g.set_menu_tools_batch_gen(s("menu.tools.batch_gen", "Batch Link Pattern Generator…"));
    g.set_menu_tools_capture(s("menu.tools.capture", "Built-in Browser Capture…"));
    g.set_menu_tools_quotas(s("menu.tools.quotas", "Host Quotas & Limits"));
    g.set_menu_tools_engines(s("menu.tools.engines", "Inspect Active Engines…"));
    g.set_menu_tools_updater(s("menu.tools.updater", "Package & Engine Updater…"));

    g.set_menu_view_toggle_theme(s("menu.view.toggle_theme", "Switch Dark / Light Theme"));
    g.set_menu_view_speed_graph(s("menu.view.speed_graph", "Show Live Speed Graph"));
    g.set_menu_view_glow(s("menu.view.glow", "Glow Intensity"));
    g.set_menu_view_density(s("menu.view.density", "Card Density"));

    g.set_menu_help_shortcuts(s("menu.help.shortcuts", "Keyboard Shortcuts"));
    g.set_menu_help_about(s("menu.help.about", "About AetherDL"));
    g.set_menu_help_version(s("menu.help.version_label", "Version"));
    g.set_menu_help_developer(s("menu.help.developer", "Developer"));

    g.set_common_add(s("common.add", "Add"));
    g.set_common_browse(s("common.browse", "Browse…"));
    g.set_common_cancel(s("common.cancel", "Cancel"));
    g.set_common_show(s("common.show", "Show"));
    g.set_common_hide(s("common.hide", "Hide"));
    g.set_common_unlimited(s("common.unlimited", "Unlimited"));
    g.set_common_apply(s("tpop.apply", "Apply"));
    g.set_common_paste_clipboard(s("common.paste_clipboard", "Paste from Clipboard"));
    g.set_common_import_links(s("common.import_links_torrent", "Import Links / .torrent…"));
    g.set_common_close(s("win.close", "Close"));
    let via_tmpl = tr.t_or("dl.card.via_route", "Via: {route}");
    let via_prefix = via_tmpl.split("{route}").next().unwrap_or("Via: ");
    g.set_via_prefix(SharedString::from(via_prefix));
    g.set_cap_pill_show(s("cap.pill.show", "Show"));
    g.set_cap_pill_show_title(s("cap.pill.show_title", "Show Capture Browser"));
    g.set_cap_pill_cancel_title(s("cap.pill.cancel_title", "Cancel Capture"));
    g.set_toast_dismiss(s("toast.dismiss", "Dismiss"));

    // Tooltips & Window Chrome
    g.set_app_brand_tooltip(s("app.brand_tooltip", "AetherDL — Universal Download Manager"));
    g.set_win_minimize(s("win.minimize", "Minimize"));
    g.set_win_maximize(s("win.maximize", "Maximize"));
    g.set_win_restore(s("win.restore", "Restore"));
    g.set_win_close(s("win.close", "Close"));
    g.set_top_theme_toggle_title(s("top.theme_toggle_title", "Toggle Dark / Light Theme (Ctrl+T)"));
    g.set_top_speed_pill_title(s(
        "top.speed_pill_title",
        "Aggregate active download speed — click to jump to active downloads",
    ));
    g.set_cmd_trigger_title(s(
        "cmd.trigger_title",
        "Open Command Palette — search actions, views, proxies & languages (Ctrl+K)",
    ));
    g.set_sidebar_clip_watch_title(s(
        "sidebar.clip_watch_title",
        "Toggle Automatic Clipboard URL Capture (Ctrl+M)",
    ));
    g.set_omnibar_import_title(s(
        "omnibar.import_title",
        "Import .txt link list or .torrent (Ctrl+I)",
    ));
    g.set_omnibar_batch_title(s(
        "omnibar.batch_title",
        "Batch Link Pattern Generator (Ctrl+B)",
    ));
    g.set_omnibar_clear_title(s("omnibar.clear_title", "Clear input"));
    g.set_omnibar_paste_grab_title(s(
        "omnibar.paste_grab_title",
        "Analyze URLs from your clipboard in LinkGrabber (Ctrl+Shift+V)",
    ));
    g.set_omnibar_grab_links_title(s(
        "omnibar.grab_links_title",
        "Inspect & pick formats in LinkGrabber (Enter)",
    ));
    g.set_omnibar_download_now_title(s(
        "omnibar.download_now_title",
        "Start downloading immediately (Ctrl+Shift+Enter)",
    ));
    g.set_dl_start_all_title(s("dl.start_all_title", "Start or resume all transfers (F5)"));
    g.set_dl_pause_all_title(s("dl.pause_all_title", "Pause all active transfers (F6)"));
    g.set_dl_retry_failed_title(s("dl.retry_failed_title", "Re-queue all failed transfers"));
    g.set_dl_sort_title(s("dl.sort_title", "Sort transfers"));
    g.set_dl_queue_summary_title(s(
        "dl.queue_summary_title",
        "Total remaining queue size and estimated completion time",
    ));
    g.set_ctx_move_top(s("ctx.move_top", "Move to Top of Queue"));
    g.set_ctx_remove_list(s("ctx.remove_list", "Remove from List"));
    g.set_ctx_remove_grabber(s("ctx.remove_grabber", "Remove from LinkGrabber"));
    g.set_ctx_set_save_folder(s("ctx.set_save_folder", "Set Save Folder…"));
    g.set_ctx_copy_url(s("ctx.copy_url", "Copy URL"));
    g.set_grabber_fastest_first_title(s(
        "grabber.fastest_first_title",
        "Move Debrid & fast uncapped mirrors to the top",
    ));
    g.set_grabber_folder_all_title(s(
        "grabber.folder_all_title",
        "Set destination folder for all staged items",
    ));
    g.set_grabber_retry_failed_title(s(
        "grabber.retry_failed_title",
        "Re-analyze all failed extraction cards",
    ));
    g.set_grabber_clear_errors_title(s(
        "grabber.clear_errors_title",
        "Remove all failed extraction cards",
    ));
    g.set_grabber_batch_fmt_title(s(
        "grabber.batch_fmt_title",
        "Set quality for all media links",
    ));
    g.set_quotas_auto_resume_title(s(
        "quotas.auto_resume_title",
        "Automatically resume quota-paused downloads once timer expires",
    ));
    g.set_quotas_global_cap_tip(s(
        "quotas.global_cap_tip",
        "Account or link-wide quota enforced by host — IP rotation cannot reset this cap",
    ));
    g.set_telemetry_slots_title(s(
        "telemetry.slots_title",
        "Click to configure Max Concurrent Downloads",
    ));
    g.set_telemetry_speed_title(s("telemetry.speed_title", "Click to configure Speed Limit"));
    g.set_telemetry_proxy_title(s(
        "telemetry.proxy_title",
        "Proxy routing active — click to configure Proxies & Capture",
    ));
    g.set_telemetry_debrid_title(s(
        "telemetry.debrid_title",
        "Debrid active — click to configure",
    ));
    g.set_telemetry_quota_title(s("telemetry.quota_title", "View active host cooldowns"));
    g.set_settings_debrid_toggle_key_title(s(
        "settings.debrid.toggle_key_title",
        "Show or hide API key",
    ));
    g.set_settings_pw_mask_title(s(
        "settings.pw.mask_title",
        "Reveal or mask saved passwords",
    ));

    g.set_glow_none(s("glow.none", "None"));
    g.set_glow_subtle(s("glow.subtle", "Subtle"));
    g.set_glow_vivid(s("glow.vivid", "Vivid"));
    g.set_glow_ultra(s("glow.ultra", "Ultra"));
    g.set_density_comfortable(s("density.comfortable", "Comfortable"));
    g.set_density_compact(s("density.compact", "Compact"));

    g.set_cmd_trigger_label(s("cmd.trigger_label", "Command Palette"));
    g.set_sidebar_transfers(s("sidebar.section.transfers", "TRANSFERS"));
    g.set_sidebar_system(s("sidebar.section.system", "SYSTEM"));
    g.set_sidebar_categories(s("sidebar.section.categories", "CATEGORIES"));
    g.set_nav_downloads(s("nav.downloads", "Downloads"));
    g.set_nav_grabber(s("nav.grabber", "LinkGrabber"));
    g.set_nav_history(s("nav.history", "Completed"));
    g.set_nav_quotas(s("nav.quotas", "Host Quotas"));
    g.set_nav_settings(s("nav.settings", "Settings"));

    g.set_cat_all(s("cat.all", "All Types"));
    g.set_cat_video(s("cat.video", "Video"));
    g.set_cat_audio(s("cat.audio", "Audio"));
    g.set_cat_archive(s("cat.archive", "Archives"));
    g.set_cat_software(s("cat.software", "Software"));
    g.set_cat_document(s("cat.document", "Docs"));
    g.set_cat_image(s("cat.image", "Images"));
    g.set_cat_other(s("cat.other", "Other"));

    g.set_widget_live_throughput(s("widget.live_throughput", "LIVE THROUGHPUT"));
    g.set_sidebar_clip_watch(s("sidebar.clip_watch", "Clipboard Watch"));
    g.set_sidebar_clip_active(s("sidebar.clip_active", "Active"));
    g.set_sidebar_clip_paused(s("sidebar.clip_paused", "Paused"));

    g.set_omnibar_placeholder(s(
        "omnibar.placeholder",
        "Paste any URL, MEGA, magnet:, playlist, cloud share, FTP, or [01-10] pattern (or drop .torrent)…",
    ));
    g.set_omnibar_paste_grab(s("omnibar.paste_grab", "Paste & Grab"));
    g.set_omnibar_grab_links(s("omnibar.grab_links", "Grab Links"));
    g.set_omnibar_download_now(s("omnibar.download_now", "Download Now"));

    g.set_dl_filter_all(s("dl.filter.all", "All"));
    g.set_dl_filter_active(s("dl.filter.active", "Active"));
    g.set_dl_filter_queued(s("dl.filter.queued", "Queued"));
    g.set_dl_filter_paused(s("dl.filter.paused", "Paused"));
    g.set_dl_filter_completed(s("dl.filter.completed", "Completed"));
    g.set_dl_filter_failed(s("dl.filter.failed", "Failed"));
    g.set_dl_search_placeholder(s("dl.search_placeholder", "Search transfers…"));
    g.set_dl_sort_queue(s("dl.sort.queue", "Queue Order"));
    g.set_dl_sort_active(s("dl.sort.active", "Active First"));
    g.set_dl_sort_newest(s("dl.sort.newest", "Newest"));
    g.set_dl_sort_name(s("dl.sort.name", "Name A–Z"));
    g.set_dl_sort_size(s("dl.sort.size", "Largest"));
    g.set_dl_retry_failed(s("dl.retry_failed", "Retry Failed"));
    g.set_dl_start_all(s("dl.start_all", "Start All"));
    g.set_dl_pause_all(s("dl.pause_all", "Pause All"));
    g.set_dl_clear_done(s("dl.clear_done", "Clear Done"));
    g.set_dl_confirm_clear_done(SharedString::from(tr.fmt_or(
        "dl.confirm_remove_done",
        "Remove {count} from list?",
        &[("count", "0")],
    )));
    g.set_dl_card_stop_seeding(s("dl.card.stop_seeding", "Stop Seeding"));
    g.set_dl_card_verify_in_app(s("dl.card.verify_in_app", "Verify in App"));
    g.set_dl_card_password_chip(s_no_emoji("dl.card.password_chip", "Password"));
    g.set_dl_card_cancel_confirm(s("dl.card.cancel_confirm", "Cancel?"));
    g.set_dl_card_open(s("history.open_btn", "Open"));
    g.set_dl_card_extracted(s("dl.card.extracted", "Extracted"));
    g.set_dl_badge_live(s("dl.badge_live", "LIVE"));
    g.set_dl_badge_auto_extract(s("dl.badge_auto_extract", "Auto-Extract"));
    g.set_dl_batch_pause(s("dl.batch_pause", "Pause Selected"));
    g.set_dl_batch_resume(s("dl.batch_resume", "Resume Selected"));
    g.set_dl_batch_remove(s("dl.batch_remove", "Remove Selected"));
    g.set_dl_move_up(s("dl.move_up", "Move Up"));
    g.set_dl_move_down(s("dl.move_down", "Move Down"));
    g.set_dl_empty_ready_title(s("dl.empty.ready_title", "Ready for Any Download Link"));
    g.set_dl_empty_ready_desc(s(
        "dl.empty.ready_desc",
        "Paste direct HTTP/FTP links, YouTube/streaming playlists, MEGA, BitTorrent magnets, or [01-10] sequences above — or copy any URL and Clipboard Watch will catch it.",
    ));
    g.set_dl_empty_filtered_title(s("dl.empty.filtered_title", "No Matching Transfers"));
    g.set_dl_empty_filtered_desc(s(
        "dl.empty.filtered_desc",
        "No transfers match the active status, category, or search filter.",
    ));
    g.set_dl_empty_show_all(s("dl.empty.show_all", "Show All Transfers"));

    g.set_history_heading(s("history.heading", "Completed Downloads"));
    g.set_history_search_placeholder(s("history.search_placeholder", "Search completed…"));
    g.set_history_open_folder(s("history.open_folder", "Open Folder"));
    g.set_history_clear(s("history.clear", "Clear History"));
    g.set_history_confirm_clear(SharedString::from(tr.fmt_or(
        "dl.confirm_remove_done",
        "Remove {count} from list?",
        &[("count", "0")],
    )));
    g.set_history_empty_title(s("history.empty_title", "No Completed Downloads Yet"));
    g.set_history_empty_desc(s(
        "history.empty_desc",
        "Finished transfers will appear here with quick open, SHA-256 checksum verification, folder reveal, and re-download controls.",
    ));
    g.set_history_empty_filtered_title(s("history.empty_filtered_title", "No Matching Completed Downloads"));
    g.set_history_empty_filtered_desc(s(
        "history.empty_filtered_desc",
        "No finished transfers match the active category or search query.",
    ));
    g.set_history_clear_filter(s("history.clear_filter", "Clear Filter"));

    g.set_grabber_heading(s("grabber.heading", "LinkGrabber Staging"));
    g.set_grabber_search_placeholder(s("grabber.search_placeholder", "Filter staged…"));
    g.set_grabber_batch_quality(s("grabber.batch_fmt.placeholder", "Batch Quality…"));
    g.set_grabber_batch_best(s("grabber.batch_fmt.best", "All: Best Quality"));
    g.set_grabber_batch_2160p(s("grabber.batch_fmt.2160p", "All: 4K (2160p)"));
    g.set_grabber_batch_1440p(s("grabber.batch_fmt.1440p", "All: 2K (1440p)"));
    g.set_grabber_batch_1080p(s("grabber.batch_fmt.1080p", "All: 1080p HD"));
    g.set_grabber_batch_720p(s("grabber.batch_fmt.720p", "All: 720p HD"));
    g.set_grabber_batch_480p(s("grabber.batch_fmt.480p", "All: SD (480p)"));
    g.set_grabber_batch_360p(s("grabber.batch_fmt.360p", "All: 360p"));
    g.set_grabber_batch_mp3(s("grabber.batch_fmt.mp3", "All: MP3 320k"));
    g.set_grabber_batch_flac(s("grabber.batch_fmt.flac", "All: FLAC Lossless"));
    g.set_grabber_card_debrid(s_no_emoji("grabber.card.debrid", "Debrid"));
    g.set_grabber_card_fast_mirror(s("grabber.card.fast_mirror", "Fast Mirror"));
    g.set_grabber_card_slow_tier(s("grabber.card.slow_tier", "Slow Free Tier"));
    g.set_grabber_clear_search(s("grabber.clear_search", "Clear Search"));
    g.set_grabber_no_match_title(s("grabber.no_match_title", "No Matching Staged Links"));
    g.set_grabber_start_selected_prefix(s("grabber.start_selected_prefix", "Start Selected ("));
    g.set_grabber_start_visible_prefix(s("grabber.start_visible_prefix", "Start Visible ("));
    g.set_grabber_fastest_first(s("grabber.fastest_first", "Fastest First"));
    g.set_grabber_folder_all(s("grabber.folder_all", "Folder for All…"));
    g.set_grabber_clear_errors(s("grabber.clear_errors", "Clear Errors"));
    g.set_grabber_select_all(s("grabber.select_all", "Select All"));
    g.set_grabber_deselect_all(s("grabber.deselect_all", "Deselect All"));
    g.set_grabber_select_visible(s("grabber.select_visible", "Select Visible"));
    g.set_grabber_deselect_visible(s("grabber.deselect_visible", "Deselect Visible"));
    g.set_grabber_clear(s("grabber.clear", "Clear"));
    g.set_grabber_confirm_clear(SharedString::from(tr.fmt_or(
        "grabber.confirm_clear",
        "Confirm Clear ({count})?",
        &[("count", "0")],
    )));
    g.set_grabber_from_start(s("grabber.card.from_start", "From Start"));
    g.set_grabber_browser_btn(s("grabber.card.browser_btn", "Browser"));
    g.set_grabber_empty_title(s("grabber.empty_title", "LinkGrabber is Clear"));
    g.set_grabber_empty_desc(s(
        "grabber.empty_desc",
        "Paste URLs in the Omnibar, drop a .txt or .torrent file, or copy any link to stage packages and pick formats before downloading.",
    ));
    g.set_grabber_batch_gen_btn(s("grabber.batch_gen_btn", "Batch Generator…"));

    g.set_quotas_filter_all(s("quotas.filter.all", "All Hosts"));
    g.set_quotas_filter_cooldown(s("quotas.filter.cooldown", "Cooling Down"));
    g.set_quotas_filter_used(s("quotas.filter.used", "With Usage"));
    g.set_quotas_search_placeholder(s("quotas.search_placeholder", "Filter filehosts…"));
    g.set_quotas_auto_resume(s("quotas.auto_resume", "Auto-Resume"));
    g.set_quotas_refresh(s("quotas.refresh", "Refresh"));
    g.set_quotas_stat_cooldowns(s("quotas.stat.cooldowns", "Active Cooldowns"));
    g.set_quotas_stat_usage(s("quotas.stat.usage", "Rolling Usage"));
    g.set_quotas_stat_proxies(s("quotas.stat.proxies", "Healthy Proxy Routes"));
    g.set_quotas_global_cap(s("quotas.global_cap", "Global Cap"));
    g.set_quotas_ready(s("quotas.ready", "Ready"));
    g.set_quotas_reset_counter(s("quotas.reset_counter", "Reset Counter"));
    g.set_quotas_clear_cooldown(s("quotas.clear_cooldown", "Clear Cooldown"));
    g.set_quotas_reset_filter(s("quotas.reset_filter", "Reset Filter"));
    g.set_quotas_empty_title(s("quotas.empty_title", "No Matching File Hosts"));
    g.set_quotas_empty_desc(s(
        "quotas.empty_desc",
        "Adjust your Host Quotas filter or search query to inspect rolling device usage and cooldown timers.",
    ));
    g.set_quotas_disclaimer(s(
        "quotas.disclaimer",
        "Local usage bars track bytes downloaded by this device inside each host's rolling window. Exact cooldown timers come directly from server rate-limit headers (such as MEGA HTTP 509 or HTTP 429 Retry-After). IP-scoped hosts can rotate through your configured Proxy Pool automatically.",
    ));

    g.set_settings_cat_all(s("settings.cat.all", "All"));
    g.set_settings_cat_interface(s("settings.cat.interface", "Interface"));
    g.set_settings_cat_downloads(s("settings.cat.downloads", "Downloads & Speed"));
    g.set_settings_cat_network(s("settings.cat.network", "Proxies & Capture"));
    g.set_settings_cat_media(s("settings.cat.media", "Media & Torrents"));
    g.set_settings_cat_integrations(s("settings.cat.integrations", "Integrations"));
    g.set_settings_search_placeholder(s("settings.search_placeholder", "Search settings…"));
    g.set_settings_search_empty_title(s("settings.search_empty_title", "No Matching Settings"));
    g.set_settings_search_empty_desc(s(
        "settings.search_empty_desc",
        "No preference matches your search query.",
    ));
    g.set_settings_language_auto(s("settings.language.auto", "Auto (System Language)"));

    g.set_settings_appearance_title(s("settings.appearance.title", "Appearance & Interface"));
    g.set_settings_language_title(s("settings.language.title", "Interface Language"));
    g.set_settings_language_sub(s(
        "settings.language.sub",
        "Translates menus, controls, and status messages instantly",
    ));
    g.set_settings_theme_dark(s("settings.theme.dark", "Obsidian Studio"));
    g.set_settings_theme_light(s("settings.theme.light", "Porcelain Paper"));
    g.set_settings_glow_sub(s("settings.glow.sub", "Adjust ambient neon halo & progress aura"));
    g.set_settings_density_sub(s("settings.density.sub", "Choose spacious cards or dense queue rows"));
    g.set_settings_notifications_title(s("settings.notifications.title", "Desktop Notifications"));
    g.set_settings_notifications_sub(s(
        "settings.notifications.sub",
        "Notify on completed or failed downloads",
    ));
    g.set_settings_sparkline_title(s("settings.sparkline.title", "Live Speed Sparkline"));
    g.set_settings_sparkline_sub(s(
        "settings.sparkline.sub",
        "Show live throughput curve in the Downloads hero",
    ));
    g.set_settings_tray_close_to_tray(s("settings.tray.close_to_tray", "Close to System Tray"));
    g.set_settings_tray_close_to_tray_sub(s(
        "settings.tray.close_to_tray_sub",
        "Keep AetherDL running in the background when closing the window",
    ));
    g.set_settings_tray_minimize_to_tray(s(
        "settings.tray.minimize_to_tray",
        "Minimize to System Tray",
    ));
    g.set_settings_tray_minimize_to_tray_sub(s(
        "settings.tray.minimize_to_tray_sub",
        "Hide the window to the system tray instead of the taskbar when minimized",
    ));
    g.set_settings_slots_unit(s("settings.slots_unit", "slots"));

    g.set_settings_storage_title(s("settings.storage.title", "Storage & Extraction"));
    g.set_settings_storage_dir_label(s("settings.storage.dir_label", "Default Download Directory"));
    g.set_settings_storage_extract_sub(s(
        "settings.storage.extract_sub",
        "Automatically unpack .zip, .tar.*, .7z, and .rar files",
    ));
    g.set_settings_extract_delete_after(s(
        "settings.extract.delete_after",
        "Delete Archive After Extraction",
    ));
    g.set_settings_extract_delete_after_sub(s(
        "settings.extract.delete_after_sub",
        "Remove source archive files (including multi-part volumes) after successful extraction",
    ));
    g.set_settings_capture_active_browser_prefix(s(
        "settings.capture.active_browser_prefix",
        "Active Browser: ",
    ));

    g.set_settings_speed_title(s("settings.speed.title", "Speed & Multi-Chunk Engine"));
    g.set_settings_speed_max_concurrent(s("settings.speed.max_concurrent", "Max Concurrent Downloads"));
    g.set_settings_speed_max_concurrent_sub(s(
        "settings.speed.max_concurrent_sub",
        "Active queue slots running in parallel",
    ));
    g.set_settings_speed_chunks(s("settings.speed.chunks", "Parallel Chunks per File"));
    g.set_settings_speed_chunks_sub(s(
        "settings.speed.chunks_sub",
        "Segmented HTTP connections — auto-probes each host mid-stream and scales smoothly",
    ));
    g.set_settings_speed_limit(s("settings.speed.limit", "Global Speed Limit (KB/s)"));
    g.set_settings_speed_limit_sub(s("settings.speed.limit_sub", "0 = Unlimited bandwidth"));
    g.set_settings_speed_quota_resume(s("settings.speed.quota_resume", "Auto-Resume After Quota Reset"));
    g.set_settings_speed_quota_resume_sub(s(
        "settings.speed.quota_resume_sub",
        "Automatically requeue host downloads once their quota cooldown expires",
    ));

    g.set_settings_pw_title(s("settings.pw.title", "Archive Passwords"));
    g.set_settings_pw_sub(s(
        "settings.pw.sub",
        "Tried automatically when auto-extracting password-protected .zip, .rar, and .7z archives.",
    ));
    g.set_settings_pw_placeholder(s("settings.pw.placeholder", "Add archive password (or paste list)…"));
    g.set_settings_pw_empty(s("settings.pw.empty", "No archive passwords saved yet."));
    g.set_settings_pw_clear_confirm(s("settings.pw.clear_confirm", "Clear All?"));

    g.set_proxy_card_title(s("proxy.card_title", "Proxies & IP Rotation"));
    g.set_proxy_mode_title(s("proxy.mode_title", "Proxy Routing Mode"));
    g.set_proxy_mode_sub(s(
        "proxy.mode_sub",
        "Rotate exit IPs automatically when free-tier filehosters hit per-IP cooldowns",
    ));
    g.set_proxy_mode_auto_rotate(s(
        "proxy.mode.auto_rotate",
        "Auto-Rotate on Quota / Cooldown (Recommended)",
    ));
    g.set_proxy_mode_always_proxy(s("proxy.mode.always_proxy", "Always Use Proxy Pool"));
    g.set_proxy_mode_off(s("proxy.mode.off", "Off (Direct Only)"));
    g.set_proxy_presets_label(s("proxy.presets_label", "1-Click Presets & Bulk Import"));
    g.set_proxy_preset_tor(s("proxy.preset.tor", "+ Local Tor 9050"));
    g.set_proxy_preset_socks5(s("proxy.preset.socks5", "+ Local SOCKS5 1080"));
    g.set_proxy_preset_mullvad(s("proxy.preset.mullvad", "+ Mullvad WireGuard"));
    g.set_proxy_preset_clash(s("proxy.preset.clash", "+ Clash 7890"));
    g.set_proxy_preset_v2ray(s("proxy.preset.v2ray", "+ v2rayN 10808"));
    g.set_proxy_preset_warp(s("proxy.preset.warp", "+ WARP 40000"));
    g.set_proxy_bulk_placeholder(s(
        "proxy.bulk_placeholder",
        "socks5h://127.0.0.1:9050, http://user:pass@host:port, host:port:user:pass, or {session}…",
    ));
    g.set_proxy_btn_add(s("proxy.btn_add", "Add Proxies"));
    g.set_proxy_btn_scan_local(s("proxy.btn_scan_local", "Scan Local"));
    g.set_proxy_btn_scanning(s("proxy.btn_scanning", "Scanning…"));
    g.set_proxy_btn_test_all(s("proxy.btn_test_all", "Test All"));
    g.set_proxy_btn_test_one(s("proxy.btn_test_one", "Test Proxy"));
    g.set_proxy_btn_testing(s("proxy.btn_testing", "Testing…"));
    g.set_proxy_btn_clear(s("proxy.btn_clear", "Clear All"));
    g.set_proxy_row_tor_isolate(s("proxy.row.tor_isolate", "Tor Stream Isolation"));
    g.set_proxy_row_auto_badge(s("proxy.row.auto_badge", "Auto-Detected"));
    g.set_proxy_empty(s(
        "proxy.empty",
        "No proxies configured yet — paste endpoints above or click a 1-click preset.",
    ));
    g.set_proxy_bypass_debrid_title(s("proxy.bypass_debrid.title", "Bypass Proxies for Debrid & Localhost"));
    g.set_proxy_bypass_debrid_sub(s(
        "proxy.bypass_debrid.sub",
        "Keep unlocked multi-gigabit Debrid CDN streams and local RPC daemons on direct path",
    ));
    g.set_proxy_capture_affinity_title(s(
        "proxy.capture_affinity.title",
        "Match Browser Capture to Assigned Proxy",
    ));
    g.set_proxy_capture_affinity_sub(s(
        "proxy.capture_affinity.sub",
        "Ensures IP-bound host cookies & download tokens match the transfer's exit IP",
    ));
    g.set_proxy_flow_assist_title(s("proxy.flow_assist.title", "Guided Capture Flow Assistant"));
    g.set_proxy_flow_assist_sub(s(
        "proxy.flow_assist.sub",
        "Blocks ad popups & clicks routine free-tier steps; halts immediately for human CAPTCHAs",
    ));
    g.set_proxy_dual_stack_title(s(
        "proxy.dual_stack.title",
        "Automatic Dual-Stack Direct Failover (IPv4 / IPv6)",
    ));
    g.set_proxy_dual_stack_sub(s(
        "proxy.dual_stack.sub",
        "Switch between IPv4 and IPv6 when dual-stack hosts hit per-IP limits",
    ));
    g.set_proxy_auto_discover_title(s(
        "proxy.auto_discover.title",
        "Auto-Detect Local VPN & System Proxies",
    ));
    g.set_proxy_auto_discover_sub(s(
        "proxy.auto_discover.sub",
        "Discover active local SOCKS5/VPN listeners (Mullvad, Clash, v2rayN, WARP, Tor)",
    ));
    g.set_proxy_advanced_title(s("proxy.advanced_title", "Advanced Routing & Reconnect Fallback"));
    g.set_proxy_hosts_filter_label(s(
        "proxy.hosts_filter.label",
        "Limit Proxy Rotation to Specific Hosts (Optional)",
    ));
    g.set_proxy_hosts_filter_placeholder(s(
        "proxy.hosts_filter.placeholder",
        "Empty = all IP-limited filehosters (or e.g. 1fichier.com, rapidgator.net)",
    ));
    g.set_proxy_reconnect_enable(s(
        "proxy.reconnect.enable",
        "Enable VPN / Router Reconnect Fallback Command",
    ));
    g.set_proxy_reconnect_wait(s(
        "proxy.reconnect.wait_active",
        "Wait for active downloads before reconnecting",
    ));
    g.set_proxy_reconnect_placeholder(s(
        "proxy.reconnect.placeholder",
        "e.g. mullvad reconnect  or  nmcli con down vpn && nmcli con up vpn",
    ));
    g.set_proxy_reconnect_test(s("proxy.reconnect.test_btn", "Test Reconnect"));

    g.set_settings_browser_title(s("settings.browser.title", "Browser Capture & Cookies"));
    g.set_settings_browser_auto_open(s("settings.browser.auto_open", "Auto-Open In-App Verification"));
    g.set_settings_browser_auto_open_sub(s(
        "settings.browser.auto_open_sub",
        "Open verification browser automatically when a Cloudflare/CAPTCHA link is grabbed",
    ));
    g.set_settings_browser_verify(s("settings.browser.verify_browser", "Verification Browser"));
    g.set_settings_browser_auto_best(s("settings.browser.auto_best", "Auto (Best Available)"));
    g.set_settings_browser_session_title(s("settings.browser.session_title", "In-App Capture Session"));
    g.set_settings_browser_session_sub(s(
        "settings.browser.session_sub",
        "Persistent Cloudflare & host verification cookies",
    ));
    g.set_settings_browser_clear_session(s("settings.browser.clear_session", "Clear Session"));
    g.set_settings_browser_cookies_title(s("settings.browser.cookies_title", "Browser Session Cookies"));
    g.set_settings_browser_cookies_sub(s(
        "settings.browser.cookies_sub",
        "Authenticate age-gated or private media downloads",
    ));
    g.set_settings_browser_cookies_none(s("settings.browser.cookies_none", "None (Public)"));
    g.set_settings_browser_cookies_file_opt(s(
        "settings.browser.cookies_file_opt",
        "cookies.txt file…",
    ));
    g.set_settings_browser_no_file(s("settings.browser.no_file", "No file selected"));
    g.set_settings_browser_reading_cookies(s(
        "settings.browser.reading_cookies",
        "Reading cookies…",
    ));
    g.set_settings_browser_cookies_file(s("settings.browser.cookies_file_label", "cookies.txt (Netscape format)"));
    g.set_settings_browser_test_cookies(s("settings.browser.test_cookies", "Test Cookies"));

    g.set_quality_best(s("quality.best", "Best Quality (Auto)"));
    g.set_quality_2160p(s("quality.2160p", "4K Ultra HD (2160p)"));
    g.set_quality_1440p(s("quality.1440p", "2K QHD (1440p)"));
    g.set_quality_1080p(s("quality.1080p", "Full HD (1080p)"));
    g.set_quality_720p(s("quality.720p", "HD (720p)"));
    g.set_quality_480p(s("quality.480p", "SD (480p)"));
    g.set_quality_360p(s("quality.360p", "Low (360p)"));
    g.set_quality_audio_mp3(s("quality.audio_mp3", "Audio Only (MP3 320k)"));
    g.set_quality_audio_flac(s("quality.audio_flac", "Audio Only (FLAC)"));

    g.set_settings_media_title(s("settings.media.title", "LinkGrabber & Media"));
    g.set_settings_media_clip_title(s("settings.media.clip_title", "Automatic Clipboard Monitor"));
    g.set_settings_media_clip_sub(s(
        "settings.media.clip_sub",
        "Capture copied links into LinkGrabber automatically",
    ));
    g.set_settings_media_deep_sub(s(
        "settings.media.deep_sub",
        "Extract downloadable assets from release & index pages",
    ));
    g.set_settings_media_direct_sub(s(
        "settings.media.direct_sub",
        "Queue single direct files immediately without staging",
    ));
    g.set_settings_media_default_quality(s("settings.media.default_quality", "Default Media Quality"));
    g.set_settings_media_quality_sub(s("settings.media.quality_sub", "Preferred preset for media streams"));

    g.set_settings_torrent_title(s("settings.torrent.title", "BitTorrent Engine"));
    g.set_engine_torrent_native(s("engine.torrent_native", "Native BitTorrent (librqbit)"));
    g.set_settings_torrent_backend(s("settings.torrent.backend", "BitTorrent Backend"));
    g.set_settings_torrent_upload_limit(s("settings.torrent.upload_limit", "Upload Speed Limit (KB/s)"));
    g.set_settings_torrent_upload_limit_sub(s(
        "settings.torrent.upload_limit_sub",
        "0 = Unlimited seeding bandwidth",
    ));
    g.set_settings_torrent_seed_ratio(s("settings.torrent.seed_ratio", "Target Seed Ratio"));
    g.set_settings_torrent_seed_ratio_sub(s(
        "settings.torrent.seed_ratio_sub",
        "Stop seeding automatically after reaching ratio",
    ));
    g.set_settings_torrent_seed_stop_imm(s(
        "settings.torrent.seed_stop_imm",
        "0.0 (Stop immediately)",
    ));
    g.set_settings_torrent_advanced(s(
        "settings.torrent.advanced_title",
        "Advanced Swarm, Port & Seeding Controls",
    ));
    g.set_settings_torrent_seed_time(s("settings.torrent.seed_time", "Max Seed Time (minutes)"));
    g.set_settings_torrent_max_peers(s("settings.torrent.max_peers", "Max Peers per Torrent"));
    g.set_settings_torrent_port(s("settings.torrent.port", "BitTorrent Listen Port"));
    g.set_settings_torrent_dht(s("settings.torrent.dht", "Enable DHT, LPD & Peer Exchange"));
    g.set_settings_torrent_enc(s("settings.torrent.enc", "Require Protocol Encryption"));
    g.set_settings_torrent_seq(s("settings.torrent.seq", "Sequential Piece Download"));

    g.set_settings_debrid_title(s("settings.debrid.title", "Debrid & Multi-Hoster"));
    g.set_settings_debrid_provider(s("settings.debrid.provider", "Debrid Provider"));
    g.set_settings_debrid_none(s("settings.debrid.none", "None"));
    g.set_settings_debrid_alldebrid_best(s(
        "settings.debrid.alldebrid_best",
        "AllDebrid (Best for Filehosters)",
    ));
    g.set_settings_debrid_connected(s("settings.debrid.connected", "Connected"));
    g.set_settings_debrid_verifying(s("settings.debrid.verifying", "Verifying key…"));
    g.set_settings_debrid_sub(s(
        "settings.debrid.sub",
        "Unrestrict Rapidgator, Nitroflare, Turbobit & gated links",
    ));
    g.set_settings_debrid_key_label(s("settings.debrid.key_label", "API Token / Key"));
    g.set_settings_debrid_key_placeholder(s("settings.debrid.key_placeholder", "Paste API key…"));
    g.set_settings_debrid_test_key(s("settings.debrid.test_key", "Test Key"));
    g.set_settings_debrid_premium_chunks(s(
        "settings.debrid.premium_chunks",
        "Multi-Chunk for Premium Hoster Accounts",
    ));
    g.set_settings_debrid_premium_chunks_sub(s(
        "settings.debrid.premium_chunks_sub",
        "Allow browser-stream handoff probing for paid Rapidgator & Nitroflare accounts",
    ));

    g.set_settings_updater_title(s("settings.updater.title", "Package & Engine Updates"));
    g.set_settings_updater_check(s("settings.updater.check_btn", "Check for Updates"));
    g.set_settings_updater_inspect(s("menu.tools.engines", "Inspect Active Engines…"));

    g.set_inspector_kicker(s("inspector.kicker", "TRANSFER INSPECTOR"));
    g.set_inspector_status_engine(s("inspector.status_engine", "STATUS & ENGINE"));
    g.set_inspector_quota_cooldown(s("inspector.quota_cooldown", "HOST COOLDOWN"));
    g.set_inspector_view_quotas(s("inspector.view_quotas", "Host Quotas"));
    g.set_inspector_route(s("inspector.route_label", "ASSIGNED ROUTE"));
    g.set_inspector_transferred(s("inspector.transferred", "TRANSFERRED"));
    g.set_inspector_error(s("inspector.error_details", "ERROR DETAILS"));
    g.set_inspector_enc_title(s("inspector.enc_title", "ARCHIVE ENCRYPTION"));
    g.set_inspector_enc_protected(s_no_emoji("inspector.enc_protected", "Password-protected archive"));
    g.set_inspector_enc_set(s("inspector.enc_set", "Set Archive Password…"));
    let chunk_tmpl = tr.t_or("inspector.chunk_num", "Chunk {num}");
    let chunk_prefix = chunk_tmpl.split("{num}").next().unwrap_or("Chunk").trim();
    g.set_inspector_chunk_prefix(SharedString::from(if chunk_prefix.is_empty() {
        "Chunk"
    } else {
        chunk_prefix
    }));
    g.set_inspector_swarm(s("inspector.swarm_title", "BITTORRENT SWARM"));
    g.set_inspector_media(s("inspector.media_profile", "MEDIA STREAM PROFILE"));
    g.set_inspector_source_url(s("inspector.source_url", "SOURCE URL"));
    g.set_inspector_copy_url(s("inspector.copy_url", "Copy URL"));
    g.set_inspector_destination(s("inspector.destination", "DESTINATION"));
    g.set_inspector_copy_path(s("inspector.copy_path", "Copy Path"));
    g.set_inspector_sha_title(s("inspector.sha_title", "SHA-256 INTEGRITY"));
    g.set_inspector_sha_compute(s("inspector.sha_compute", "Compute SHA-256 Checksum"));
    g.set_inspector_sha_computing(s("inspector.sha_computing", "Computing SHA-256…"));
    g.set_inspector_sha_copy(s("inspector.sha_copy", "Copy Hash"));
    g.set_inspector_sha_placeholder(s(
        "inspector.sha_placeholder",
        "Paste expected SHA-256 to compare…",
    ));
    g.set_inspector_sha_match(s("inspector.sha_match", "✓ SHA-256 Match Verified"));
    g.set_inspector_sha_mismatch(s("inspector.sha_mismatch", "✕ Checksum Mismatch"));
    let chunks_heading = tr
        .t_or("inspector.parallel_chunks", "PARALLEL CHUNK CONNECTIONS")
        .replace(" ({count})", "")
        .replace("({count})", "")
        .trim()
        .to_string();
    g.set_inspector_chunks_title(SharedString::from(chunks_heading));
    g.set_inspector_controls(s("inspector.controls", "TRANSFER CONTROLS"));
    g.set_inspector_open_file(s("inspector.open_file", "Open File"));
    g.set_inspector_open_extracted(s("dl.card.open_extracted", "Open Extracted Folder"));
    g.set_inspector_pause(s("inspector.pause", "Pause"));
    g.set_inspector_resume(s("inspector.resume", "Resume"));
    g.set_inspector_retry(s("inspector.retry", "Retry"));
    g.set_inspector_show_folder(s("inspector.show_folder", "Show in Folder"));
    g.set_inspector_force_start(s("inspector.force_start", "Force Start"));
    g.set_inspector_redownload(s("inspector.redownload", "Re-download"));
    g.set_inspector_delete_file(s("inspector.delete_file", "Delete File"));
    g.set_inspector_confirm_delete(s("inspector.confirm_delete", "Confirm Delete File?"));

    g.set_cmd_placeholder(s(
        "cmd.placeholder",
        "Search commands, views, proxy modes, or switch language…",
    ));
    g.set_cmd_empty(s("cmd.empty", "No matching commands found."));
    g.set_cmd_foot_nav(s("cmd.foot_nav", "↑↓ Navigate"));
    g.set_cmd_foot_run(s("cmd.foot_run", "↵ Run"));
    g.set_cmd_foot_close(s("cmd.foot_close", "Esc Close"));

    g.set_modal_shortcuts_title(s("shortcuts.title", "Keyboard Shortcuts"));
    g.set_modal_batch_title(s("modal.batch.title", "Batch Link Pattern Generator"));
    g.set_modal_batch_desc(s(
        "modal.batch.desc",
        "Generate numbered sequences using [start-end] syntax (leading zeros are preserved automatically):",
    ));
    g.set_modal_batch_send(s("modal.batch.send_grabber", "Send to LinkGrabber"));
    g.set_modal_batch_dl_now(s("modal.batch.dl_all_now", "Download All Now"));
    g.set_modal_capture_title(s("modal.capture.title", "Browser Verification & Capture"));
    g.set_modal_capture_open(s("modal.capture.open_btn", "Open Capture Window"));
    g.set_modal_updater_title(s("updater.title", "Package & Engine Updater"));
    g.set_modal_updater_check_again(s("updater.check_again", "Check Again"));
    g.set_modal_updater_checking(s("updater.checking_btn", "Checking…"));
    g.set_modal_updater_update_btn(s("updater.update_btn", "Update"));
    g.set_modal_updater_btn_download_app(s("updater.btn_download_app", "Download Update"));
    g.set_modal_updater_btn_update_ytdlp(s("updater.btn_update_ytdlp", "Update yt-dlp"));
    g.set_modal_updater_not_installed(s("updater.not_installed", "Not installed"));
    g.set_modal_updater_releases(s("updater.open_releases", "Open GitHub Releases"));
    g.set_modal_engines_title(s("modal.engines.title", "Supported Sites & Engines"));
    g.set_modal_pw_title(s("modal.pw.title", "Password-Protected Archive"));
    g.set_modal_pw_placeholder(s("modal.pw.placeholder", "Enter archive password…"));
    g.set_modal_pw_save_title(s("modal.pw.save_title", "Save to Archive Passwords list"));
    g.set_modal_pw_save_sub(s(
        "modal.pw.save_sub",
        "Reuse automatically for future encrypted archives in Settings",
    ));
    g.set_modal_pw_skip(s("modal.pw.skip", "Skip"));
    g.set_modal_pw_pause_dl(s("modal.pw.pause_dl", "Pause Download"));
    g.set_modal_pw_save_auto(s("modal.pw.save_auto", "Save & Auto-Extract"));
    g.set_modal_pw_extract_now(s("modal.pw.extract_now", "Extract Now"));

    g.set_about_title(s("about.title", "About AetherDL"));
    g.set_about_features(s(
        "about.features",
        "Native Rust • Slint 1.19 Liquid Glass • BoringSSL / Chrome-TLS • librqbit • Multi-Chunk HTTP/MEGA/Debrid",
    ));
    g.set_about_desc(s(
        "about.desc",
        "Universal flagship desktop download manager engineered in pure Rust for ultra-low memory footprint, stealth Chrome-TLS impersonation, adaptive 32× multi-chunk segmentation, native MEGA AES-CTR decryption, BitTorrent swarming, automatic proxy rotation, and in-app Cloudflare verification capture.",
    ));
    g.set_about_license_notice(s(
        "about.license_notice",
        "This program comes with ABSOLUTELY NO WARRANTY; you may redistribute it under the terms of GNU GPL v3.0 or later (combined binaries built with Slint are governed by GNU GPL v3.0), subject to GPL-3.0 §5(d) and §7(b)/(c) attribution and modified-version marking terms. Use the buttons below to view LICENSE and NOTICE.",
    ));
    g.set_about_original_author(s("about.original_author", "Original Author"));
    g.set_about_view_license(s("about.view_license", "View License (GPL-3.0)"));
    g.set_about_view_notice(s("about.view_notice", "View Notice & Terms"));
    g.set_legal_back_about(s("legal.back_about", "← Back to About"));

    g.set_tpop_speed_title(s("tpop.speed_title", "Global Speed Limit"));
    g.set_tpop_slots_title(s("settings.speed.max_concurrent", "Max Concurrent Downloads"));
    g.set_tpop_custom_placeholder(s("tpop.custom_placeholder", "Custom KB/s (0 = max)"));
    g.set_tpop_all_speed(s("tpop.all_speed", "All Speed Settings →"));
    g.set_tpop_all_slots(s("tpop.all_slots", "All Queue Settings →"));

    g.set_drop_title(s("drop.title", "Drop Links, .torrent, or .txt List"));
    g.set_drop_sub(s("drop.sub", "Release anywhere to analyze in LinkGrabber"));

    let show_app = format!("{} AetherDL", tr.t_or("common.show", "Show"));
    g.set_tray_show(SharedString::from(tr.t_or("tray.show", &show_app)));
    g.set_tray_paste_grab(s("omnibar.paste_grab", "Paste & Grab"));
    g.set_tray_start_all(s("dl.start_all", "Start All"));
    g.set_tray_pause_all(s("dl.pause_all", "Pause All"));
    g.set_tray_quit(s("menu.file.quit", "Quit AetherDL"));

    // v3 surfaces (Universe, Focus Mode, Capture Rail, View Menu)
    g.set_menu_view_focus_mode(s("menu.view.focus_mode", "Focus Mode"));
    g.set_menu_view_high_contrast(s("menu.view.high_contrast", "High Contrast"));
    g.set_universe_heading(s("universe.heading", "Universe"));
    g.set_universe_search_placeholder(s(
        "universe.search_placeholder",
        "Spotlight stars & search completed transfers…",
    ));
    g.set_universe_hide_sky(s("universe.hide_sky", "Hide Sky"));
    g.set_universe_show_sky(s("universe.show_sky", "Star Map"));
    g.set_universe_record_fastest(s("universe.record.fastest", "FASTEST SPEED"));
    g.set_universe_record_biggest(s("universe.record.biggest", "BIGGEST TRANSFER"));
    g.set_universe_record_lifetime(s("universe.record.lifetime", "LIFETIME VOLUME"));
    g.set_quotas_reset_short(s("quotas.reset_short", "Reset"));
    g.set_capture_step_loaded(s("capture.step.loaded", "Page Loaded"));
    g.set_capture_step_verifying(s("capture.step.verifying", "Verifying"));
    g.set_capture_step_human_gate(s("capture.step.human_gate", "Human Check"));
    g.set_capture_step_countdown(s("capture.step.countdown", "Countdown"));
    g.set_capture_step_capture(s("capture.step.capture", "Multi-Chunk Capture"));
    g.set_capture_btn_focus_browser(s("capture.btn.focus_browser", "Focus Browser"));
    g.set_capture_btn_show_browser(s("capture.btn.show_browser", "Show Browser"));
    g.set_focus_badge(s("focus.badge", "FOCUS MODE"));
    g.set_focus_theme_light(s("focus.theme_light", "Porcelain"));
    g.set_focus_theme_dark(s("focus.theme_dark", "Obsidian"));
    g.set_focus_exit_btn(s("focus.exit_btn", "Exit Focus (F)"));
    g.set_focus_enter_btn(s("focus.enter_btn", "Focus Mode (F)"));
    g.set_focus_tooltip(s("focus.tooltip", "Focus Mode — Aether Core Aquarium (F)"));
    g.set_focus_core_tooltip(s(
        "focus.core_tooltip",
        "Click: Return to Workspace (F) · Double-click: Pause / Resume All",
    ));
    g.set_focus_velocity_header(s("focus.velocity_header", "AETHER CORE · LIVE VELOCITY"));
    g.set_focus_record_header(s("focus.record_header", "PERSONAL SPEED RECORD"));
    g.set_focus_active_suffix(s("focus.active_suffix", "ACTIVE"));
    g.set_focus_queued_suffix(s("focus.queued_suffix", "QUEUED"));
    g.set_focus_freeze_all(s("focus.freeze_all", "Freeze All"));
    g.set_focus_ignite_queue(s("focus.ignite_queue", "Ignite Queue"));
    g.set_focus_return_workspace(s("focus.return_workspace", "Return to Workspace"));
    g.set_settings_appearance_live_preview(s(
        "settings.appearance.live_preview",
        "LIVE APPEARANCE PREVIEW",
    ));

    // v3 Optical Polish & Spectrum / Inspector / Horizon / Omnibar / Rail Keys
    g.set_settings_spectrum_title(s("settings.spectrum.title", "Energy Spectrum"));
    g.set_settings_spectrum_desc(s(
        "settings.spectrum.desc",
        "Re-maps the Aether Core & liquid lanes live; Champagne Gold stays reserved for records.",
    ));
    g.set_settings_spectrum_prism(s("settings.spectrum.prism", "Prism"));
    g.set_settings_spectrum_aurora(s("settings.spectrum.aurora", "Aurora"));
    g.set_settings_spectrum_ember(s("settings.spectrum.ember", "Ember"));
    g.set_settings_spectrum_mint(s("settings.spectrum.mint", "Mint"));
    g.set_settings_spectrum_mono(s("settings.spectrum.mono", "Mono"));
    g.set_settings_high_contrast_title(s(
        "settings.high_contrast.title",
        "High Contrast Mode (WCAG AAA)",
    ));
    g.set_settings_high_contrast_desc(s(
        "settings.high_contrast.desc",
        "Crisp opaque surfaces, maximum text contrast, zero translucency.",
    ));
    g.set_inspector_seeding_outward(s("inspector.seeding_outward", "↑ Seeding Outward"));
    g.set_inspector_swarm_active(s("inspector.swarm_active", "↓ Swarm Active"));
    g.set_inspector_route_you(s("inspector.route_you", "You"));
    g.set_inspector_route_host(s("inspector.route_host", "Host"));
    g.set_horizon_expand_tooltip(s("horizon.expand_tooltip", "Expand Aether Core Horizon (H)"));
    g.set_horizon_collapse_tooltip(s("horizon.collapse_tooltip", "Collapse Horizon (H)"));
    g.set_horizon_speed_record(s_no_emoji("horizon.speed_record", "NEW SPEED RECORD"));
    g.set_horizon_core_tooltip(s(
        "horizon.core_tooltip",
        "Click: Focus Mode (F) · Double-click: Pause / Resume All",
    ));
    g.set_sanctuary_core_tooltip(s(
        "sanctuary.core_tooltip",
        "Click: Focus Omnibar · Double-click: Focus Mode (F)",
    ));
    g.set_capture_badge_title(s("capture.badge_title", "CAPTURE ASSISTANT"));
    g.set_universe_legend(s("universe.legend", "size = bytes · hue = category"));
    let split_tpl = |key: &str, fallback: &str, token: &str| -> (SharedString, SharedString) {
        let raw = tr.t_or(key, fallback);
        if let Some((pre, suf)) = raw.split_once(token) {
            (SharedString::from(pre), SharedString::from(suf))
        } else {
            (SharedString::from(format!("{raw} ")), SharedString::default())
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
    g.set_quotas_ring_wait(s("quotas.ring_wait", "WAIT"));
    g.set_sidebar_cmd_palette_tooltip(s(
        "sidebar.command_palette_tooltip",
        "Command Palette (Ctrl+K)",
    ));
    g.set_cmd_group_nav(s("cmd.group.nav", "Navigation"));
    g.set_cmd_group_transfers(s("cmd.group.transfers", "Transfers"));
    g.set_cmd_group_appearance(s("cmd.group.appearance", "Interface & Tools"));
}
