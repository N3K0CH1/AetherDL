// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Cloud-storage share resolvers covering all 9 cloud share families:
//! Google Drive, Dropbox, OneDrive, Yandex Disk, pCloud, SwissTransfer,
//! Box, Mail.ru Cloud / AnonDrop / VikingFile, and Nextcloud / OwnCloud.

use std::collections::HashMap;
use std::sync::OnceLock;

use aether_core::models::GrabbedItem;
use aether_core::quotas::host_key_from_url;
use aether_core::security::{
    is_valid_remote_api_host, is_valid_remote_http_url, sanitize_filename,
};
use aether_net::DEFAULT_USER_AGENT;
use aether_net::client::{detect_captcha_or_challenge, filename_from_url};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use regex::Regex;
use scraper::{Html, Selector};
use serde_json::Value;
use url::Url;

use crate::{
    MAX_RESOLVER_HTML_BYTES, ResolverContext, ResolverError, browser_headers, build_initial_jar,
    build_resolver_client, check_html_cooldown, fetch_html_or_direct, finalize_probed_headers,
    make_direct_item, make_error_item, probe_resolved_direct, redact_err_for_ctx,
    resolve_generic_direct, resolve_relative_url, scoped_cookie_header, send_get_single,
    try_read_bounded_text,
};

fn json_u64(v: Option<&Value>) -> u64 {
    match v {
        Some(Value::Number(n)) => n
            .as_u64()
            .or_else(|| n.as_f64().filter(|f| *f >= 0.0).map(|f| f as u64))
            .unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<u64>().unwrap_or(0),
        _ => 0,
    }
}

fn blocked_item(url: &str, pkg: &str) -> GrabbedItem {
    make_error_item(
        url,
        pkg,
        "Blocked: the remote link redirects to a local (loopback) or internal network address.",
        Some(false),
    )
}

// ── 1. Google Drive ────────────────────────────────────────────────────────────────────────

/// Parse Google Drive's large-file virus-scan warning `form#download-form` or `a#uc-download-link`.
pub fn parse_gdrive_confirm_html(html_text: &str, page_url: &str) -> Option<String> {
    let doc = Html::parse_document(html_text);
    if let Ok(form_sel) = Selector::parse("form#download-form")
        && let Some(form) = doc.select(&form_sel).next()
    {
        let action = form
            .value()
            .attr("action")
            .and_then(|a| resolve_relative_url(page_url, a))
            .unwrap_or_else(|| page_url.to_string());
        let mut params = Vec::new();
        if let Ok(inp_sel) = Selector::parse("input") {
            for inp in form.select(&inp_sel) {
                if let (Some(name), Some(val)) =
                    (inp.value().attr("name"), inp.value().attr("value"))
                    && !name.is_empty()
                {
                    params.push(format!(
                        "{}={}",
                        utf8_percent_encode(name, NON_ALPHANUMERIC),
                        utf8_percent_encode(val, NON_ALPHANUMERIC)
                    ));
                }
            }
        }
        if !params.is_empty() {
            let sep = if action.contains('?') { '&' } else { '?' };
            return Some(format!("{action}{sep}{}", params.join("&")));
        }
    }

    if let Ok(sel) = Selector::parse("a#uc-download-link")
        && let Some(link) = doc.select(&sel).next()
        && let Some(href) = link.value().attr("href")
        && let Some(joined) = resolve_relative_url(page_url, href)
    {
        return Some(joined);
    }
    if let Ok(a_sel) = Selector::parse("a[href]") {
        for cand in doc.select(&a_sel) {
            if let Some(href) = cand.value().attr("href")
                && href.contains("export=download")
                && href.contains("confirm=")
                && let Some(joined) = resolve_relative_url(page_url, href)
            {
                return Some(joined);
            }
        }
    }
    None
}

fn classify_gdrive_error(
    url: &str,
    html_text: &str,
    last_url: &str,
    last_status: u16,
) -> Option<GrabbedItem> {
    let low_html = html_text.to_ascii_lowercase();
    let low_url = last_url.to_ascii_lowercase();
    if [
        "too many users have viewed or downloaded",
        "download quota exceeded",
        "exceeded the number of",
    ]
    .iter()
    .any(|m| low_html.contains(m))
    {
        return Some(make_error_item(
            url,
            "Google Drive",
            "Google Drive download quota exceeded for this file — try again later or click 'Verify in App' while signed in.",
            Some(true),
        ));
    }
    if matches!(last_status, 401 | 403)
        || low_url.contains("accounts.google.com")
        || ["you need access", "request access", "sign in"]
            .iter()
            .any(|m| low_html.contains(m))
    {
        return Some(make_error_item(
            url,
            "Google Drive",
            "Google Drive file requires sign-in or access permission — click 'Verify in App' to sign in and download.",
            Some(true),
        ));
    }
    if last_status == 404
        || [
            "does not exist",
            "in the owner's trash",
            "sorry, the file you have requested",
        ]
        .iter()
        .any(|m| low_html.contains(m))
    {
        return Some(make_error_item(
            url,
            "Google Drive",
            "Google Drive file not found or in trash.",
            Some(false),
        ));
    }
    if let Some(gate) = detect_captcha_or_challenge(html_text, last_status) {
        return Some(make_error_item(url, "Google Drive", &gate, Some(true)));
    }
    None
}

/// Resolve a Google Drive file or folder share.
pub async fn resolve_gdrive(
    url: &str,
    ctx: &ResolverContext,
) -> Result<Vec<GrabbedItem>, ResolverError> {
    static FILE_ID_RE: OnceLock<Regex> = OnceLock::new();
    static VALID_ID_RE: OnceLock<Regex> = OnceLock::new();

    let Ok(parsed) = Url::parse(url) else {
        return Ok(Vec::new());
    };
    let path = parsed.path();
    if path.contains("/folders/") {
        return Ok(vec![make_error_item(
            url,
            "Google Drive",
            "Google Drive folder links require browser download or individual file URLs.",
            Some(true),
        )]);
    }

    let file_re = FILE_ID_RE.get_or_init(|| Regex::new(r"/file/d/([a-zA-Z0-9_-]+)").unwrap());
    let valid_re = VALID_ID_RE.get_or_init(|| Regex::new(r"^[a-zA-Z0-9_-]+$").unwrap());

    let file_id = file_re
        .captures(path)
        .map(|c| c[1].to_string())
        .or_else(|| {
            parsed
                .query_pairs()
                .find(|(k, _)| k == "id")
                .map(|(_, v)| v.into_owned())
        });
    let Some(fid) = file_id.filter(|id| valid_re.is_match(id)) else {
        return Ok(Vec::new());
    };

    let direct =
        format!("https://drive.usercontent.google.com/download?id={fid}&export=download&confirm=t");
    let uc_url = format!("https://drive.google.com/uc?export=download&id={fid}&confirm=t");
    resolve_gdrive_inner(url, &direct, &uc_url, ctx).await
}

async fn resolve_gdrive_inner(
    url: &str,
    direct: &str,
    uc_url: &str,
    ctx: &ResolverContext,
) -> Result<Vec<GrabbedItem>, ResolverError> {
    let client = build_resolver_client(direct, ctx, 15)?;
    let mut jar = build_initial_jar(ctx, url);
    let mut hdrs = HashMap::new();
    hdrs.insert("User-Agent".into(), DEFAULT_USER_AGENT.into());

    let r1 = match fetch_html_or_direct(
        &client,
        url,
        direct,
        "Google Drive",
        &hdrs,
        ctx,
        &mut jar,
        MAX_RESOLVER_HTML_BYTES,
    )
    .await
    {
        Ok(v) => v,
        Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
        Err(ResolverError::BlockedInternal(_)) => {
            return Ok(vec![blocked_item(url, "Google Drive")]);
        }
        Err(e) => {
            return Ok(vec![make_error_item(
                url,
                "Google Drive",
                &format!(
                    "Google Drive probe failed: {}",
                    redact_err_for_ctx(&e.to_string(), ctx)
                ),
                Some(true),
            )]);
        }
    };
    if let Some(item) = r1.direct_item {
        return Ok(vec![item]);
    }
    let mut html_text = r1.html;
    let mut last_url = r1.final_url;
    let mut last_status = r1.status_code;

    if let Some(confirmed) = parse_gdrive_confirm_html(&html_text, &last_url) {
        let rc = match fetch_html_or_direct(
            &client,
            url,
            &confirmed,
            "Google Drive",
            &hdrs,
            ctx,
            &mut jar,
            MAX_RESOLVER_HTML_BYTES,
        )
        .await
        {
            Ok(v) => v,
            Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
            Err(ResolverError::BlockedInternal(_)) => {
                return Ok(vec![blocked_item(url, "Google Drive")]);
            }
            Err(e) => {
                return Ok(vec![make_error_item(
                    url,
                    "Google Drive",
                    &format!(
                        "Google Drive probe failed: {}",
                        redact_err_for_ctx(&e.to_string(), ctx)
                    ),
                    Some(true),
                )]);
            }
        };
        if let Some(item) = rc.direct_item {
            return Ok(vec![item]);
        }
        html_text = rc.html;
        last_url = rc.final_url;
        last_status = rc.status_code;
        if let Some(err_item) = classify_gdrive_error(url, &html_text, &last_url, last_status) {
            return Ok(vec![err_item]);
        }
    } else if let Some(err_item) = classify_gdrive_error(url, &html_text, &last_url, last_status) {
        return Ok(vec![err_item]);
    }

    // Second pass via drive.google.com/uc
    let r2 = match fetch_html_or_direct(
        &client,
        url,
        uc_url,
        "Google Drive",
        &hdrs,
        ctx,
        &mut jar,
        MAX_RESOLVER_HTML_BYTES,
    )
    .await
    {
        Ok(v) => v,
        Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
        Err(ResolverError::BlockedInternal(_)) => {
            return Ok(vec![blocked_item(url, "Google Drive")]);
        }
        Err(e) => {
            return Ok(vec![make_error_item(
                url,
                "Google Drive",
                &format!(
                    "Google Drive probe failed: {}",
                    redact_err_for_ctx(&e.to_string(), ctx)
                ),
                Some(true),
            )]);
        }
    };
    if let Some(item) = r2.direct_item {
        return Ok(vec![item]);
    }
    if !r2.html.is_empty() {
        html_text = r2.html;
    }
    last_url = r2.final_url;
    last_status = r2.status_code;

    if let Some(confirmed2) = parse_gdrive_confirm_html(&html_text, &last_url) {
        let rc2 = match fetch_html_or_direct(
            &client,
            url,
            &confirmed2,
            "Google Drive",
            &hdrs,
            ctx,
            &mut jar,
            MAX_RESOLVER_HTML_BYTES,
        )
        .await
        {
            Ok(v) => v,
            Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
            Err(ResolverError::BlockedInternal(_)) => {
                return Ok(vec![blocked_item(url, "Google Drive")]);
            }
            Err(e) => {
                return Ok(vec![make_error_item(
                    url,
                    "Google Drive",
                    &format!(
                        "Google Drive probe failed: {}",
                        redact_err_for_ctx(&e.to_string(), ctx)
                    ),
                    Some(true),
                )]);
            }
        };
        if let Some(item) = rc2.direct_item {
            return Ok(vec![item]);
        }
        html_text = rc2.html;
        last_url = rc2.final_url;
        last_status = rc2.status_code;
    }

    if let Some(err_item) = classify_gdrive_error(url, &html_text, &last_url, last_status) {
        return Ok(vec![err_item]);
    }

    Ok(vec![make_error_item(
        url,
        "Google Drive",
        "Google Drive returned a webpage instead of a downloadable file — click 'Verify in App' to download.",
        Some(true),
    )])
}

// ── 2. Dropbox ─────────────────────────────────────────────────────────────────────────────

/// Rewrite a Dropbox `/s/` or `/scl/fi/` share URL to `dl=1` and probe it.
pub async fn resolve_dropbox(
    url: &str,
    ctx: &ResolverContext,
) -> Result<Vec<GrabbedItem>, ResolverError> {
    let Ok(mut parsed) = Url::parse(url) else {
        return Ok(Vec::new());
    };
    if !parsed.path().contains("/s/") && !parsed.path().contains("/scl/fi/") {
        return Ok(Vec::new());
    }
    let mut pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(k, _)| k != "dl")
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    pairs.push(("dl".into(), "1".into()));
    {
        let mut qp = parsed.query_pairs_mut();
        qp.clear();
        for (k, v) in pairs {
            qp.append_pair(&k, &v);
        }
    }
    let direct = parsed.to_string();
    match resolve_generic_direct(&direct, "Dropbox", url, &HashMap::new(), ctx).await {
        Ok(Some(item)) => Ok(vec![item]),
        Ok(None) => Ok(vec![make_error_item(
            url,
            "Dropbox",
            "Dropbox returned a webpage instead of a downloadable file — click 'Verify in App' to download.",
            Some(true),
        )]),
        Err(e @ ResolverError::ProxyRequired(_)) => Err(e),
        Err(ResolverError::BlockedInternal(_)) => Ok(vec![blocked_item(url, "Dropbox")]),
        Err(e) => Ok(vec![make_error_item(
            url,
            "Dropbox",
            &format!("Dropbox error: {}", redact_err_for_ctx(&e.to_string(), ctx)),
            Some(true),
        )]),
    }
}

// ── 3. OneDrive (`1drv.ms` & `onedrive.live.com`) ──────────────────────────────────────────

/// Resolve a `1drv.ms` short link or `onedrive.live.com` share (appending `download=1`).
pub async fn resolve_onedrive(
    url: &str,
    ctx: &ResolverContext,
) -> Result<Vec<GrabbedItem>, ResolverError> {
    let Ok(parsed) = Url::parse(url) else {
        return Ok(Vec::new());
    };
    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    let mut direct = url.to_string();
    let mut extra_hdrs = HashMap::new();

    if host == "1drv.ms" {
        let client = build_resolver_client(url, ctx, 12)?;
        let mut hdrs = HashMap::new();
        if let Some(ref ck) = ctx.cookie_header
            && !ck.trim().is_empty()
        {
            hdrs.insert("Cookie".into(), ck.clone());
        }
        match probe_resolved_direct(&client, url, url, &hdrs, ctx).await {
            Ok(p_short) => {
                if !p_short.resolved_cookie_header.trim().is_empty() {
                    extra_hdrs.insert(
                        "Cookie".into(),
                        p_short.resolved_cookie_header.trim().to_string(),
                    );
                }
                if !p_short.is_html && p_short.status_code < 400 {
                    return Ok(vec![make_direct_item(
                        url,
                        &p_short.final_url,
                        &p_short.filename,
                        "OneDrive",
                        p_short.content_length,
                        p_short.supports_range,
                        &p_short.content_type,
                        extra_hdrs,
                        "",
                    )]);
                }
                if !p_short.final_url.is_empty() {
                    direct = p_short.final_url;
                }
            }
            Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
            Err(ResolverError::BlockedInternal(_)) => {
                return Ok(vec![blocked_item(url, "OneDrive")]);
            }
            Err(_) => {}
        }
    }

    if let Ok(mut p_dir) = Url::parse(&direct)
        && p_dir
            .host_str()
            .unwrap_or("")
            .eq_ignore_ascii_case("onedrive.live.com")
        && !p_dir.query().unwrap_or("").contains("download=1")
    {
        p_dir.query_pairs_mut().append_pair("download", "1");
        direct = p_dir.to_string();
    }

    match resolve_generic_direct(&direct, "OneDrive", url, &extra_hdrs, ctx).await {
        Ok(Some(item)) => Ok(vec![item]),
        Ok(None) => Ok(Vec::new()),
        Err(e @ ResolverError::ProxyRequired(_)) => Err(e),
        Err(ResolverError::BlockedInternal(_)) => Ok(vec![blocked_item(url, "OneDrive")]),
        Err(e) => Ok(vec![make_error_item(
            url,
            "OneDrive",
            &format!(
                "OneDrive error: {}",
                redact_err_for_ctx(&e.to_string(), ctx)
            ),
            Some(true),
        )]),
    }
}

// ── 4. Yandex Disk ─────────────────────────────────────────────────────────────────────────

/// Parse Yandex Disk public resource metadata JSON + optional `/download` href into `GrabbedItem`s.
pub fn parse_yandex_disk_resource(data: &Value, dl_href: &str, url: &str) -> Vec<GrabbedItem> {
    let dl_href = dl_href.trim();
    let dl_href_valid = !dl_href.is_empty()
        && !dl_href.chars().any(char::is_control)
        && is_valid_remote_http_url(dl_href);
    let rtype = data.get("type").and_then(Value::as_str).unwrap_or("");
    if rtype == "file" && dl_href_valid {
        let fname = sanitize_filename(
            data.get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&filename_from_url(dl_href, "")),
        );
        return vec![make_direct_item(
            url,
            dl_href,
            &fname,
            "Yandex Disk",
            json_u64(data.get("size")),
            true,
            data.get("mime_type").and_then(Value::as_str).unwrap_or(""),
            HashMap::new(),
            "yandex",
        )];
    }

    let pkg = sanitize_filename(
        data.get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("Yandex Disk Folder"),
    );
    let mut items = Vec::new();
    if let Some(embedded) = data.pointer("/_embedded/items").and_then(Value::as_array) {
        for entry in embedded {
            if entry.get("type").and_then(Value::as_str) != Some("file") {
                continue;
            }
            let f_url = entry
                .get("file")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if f_url.is_empty()
                || f_url.chars().any(char::is_control)
                || !is_valid_remote_http_url(f_url)
            {
                continue;
            }
            let fname = sanitize_filename(
                entry
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("file"),
            );
            items.push(make_direct_item(
                f_url,
                f_url,
                &fname,
                &pkg,
                json_u64(entry.get("size")),
                true,
                entry.get("mime_type").and_then(Value::as_str).unwrap_or(""),
                HashMap::new(),
                "yandex",
            ));
        }
    }
    if !items.is_empty() {
        return items;
    }
    if dl_href_valid {
        let fname = sanitize_filename(
            data.get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("yandex_archive.zip"),
        );
        return vec![make_direct_item(
            url,
            dl_href,
            &fname,
            "Yandex Disk",
            json_u64(data.get("size")),
            true,
            "",
            HashMap::new(),
            "yandex",
        )];
    }
    Vec::new()
}

/// Merge additional Yandex Disk `_embedded.items` pages into the root resource payload.
pub(crate) fn merge_yandex_embedded_page(root: &mut Value, page: &Value) -> usize {
    let Some(new_items) = page.pointer("/_embedded/items").and_then(Value::as_array) else {
        return 0;
    };
    let added = new_items.len();
    if added == 0 {
        return 0;
    }
    if let Some(target) = root
        .pointer_mut("/_embedded/items")
        .and_then(Value::as_array_mut)
    {
        target.extend(new_items.iter().cloned());
    }
    added
}

/// Resolve a Yandex Disk (`disk.yandex.com` / `disk.yandex.ru` / `yadi.sk`) public share.
pub async fn resolve_yandex_disk(
    url: &str,
    ctx: &ResolverContext,
) -> Result<Vec<GrabbedItem>, ResolverError> {
    const PAGE_LIMIT: usize = 100;
    const MAX_PAGES: usize = 50;

    let api_base = "https://cloud-api.yandex.net/v1/disk/public/resources";
    let encoded_key = utf8_percent_encode(url, NON_ALPHANUMERIC).to_string();
    let meta_url = format!("{api_base}?public_key={encoded_key}&limit={PAGE_LIMIT}");
    let client = build_resolver_client(api_base, ctx, 15)?;
    let mut jar = build_initial_jar(ctx, api_base);
    let mut hdrs = HashMap::new();
    hdrs.insert("User-Agent".into(), DEFAULT_USER_AGENT.into());

    let meta_r = match send_get_single(&client, url, &meta_url, &hdrs, ctx, &mut jar).await {
        Ok(r) => r,
        Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
        Err(ResolverError::BlockedInternal(_)) => {
            return Ok(vec![blocked_item(url, "Yandex Disk")]);
        }
        Err(e) => {
            return Ok(vec![make_error_item(
                url,
                "Yandex Disk",
                &format!(
                    "Yandex Disk error: {}",
                    redact_err_for_ctx(&e.to_string(), ctx)
                ),
                Some(true),
            )]);
        }
    };
    let status = meta_r.status().as_u16();
    if status != 200 {
        return Ok(vec![make_error_item(
            url,
            "Yandex Disk",
            &format!("Yandex Disk returned HTTP {status}"),
            Some(status != 404),
        )]);
    }
    let body = match try_read_bounded_text(meta_r, MAX_RESOLVER_HTML_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            return Ok(vec![make_error_item(
                url,
                "Yandex Disk",
                &format!(
                    "Yandex Disk error: {}",
                    redact_err_for_ctx(&e.to_string(), ctx)
                ),
                Some(true),
            )]);
        }
    };
    let Ok(mut data) = serde_json::from_str::<Value>(&body) else {
        return Ok(vec![make_error_item(
            url,
            "Yandex Disk",
            "Yandex Disk returned non-JSON response",
            Some(true),
        )]);
    };

    // Paginate Yandex Disk folders with >100 items via `offset` so files past the first page
    // are never silently dropped.
    if data.get("type").and_then(Value::as_str) == Some("dir") {
        let initial_len = data
            .pointer("/_embedded/items")
            .and_then(Value::as_array)
            .map(Vec::len)
            .unwrap_or(0);
        let declared_total = data
            .pointer("/_embedded/total")
            .and_then(Value::as_u64)
            .map(|n| n as usize);
        let mut fetched = initial_len;
        let mut page_idx = 1usize;
        while initial_len == PAGE_LIMIT
            && page_idx < MAX_PAGES
            && declared_total.is_none_or(|t| fetched < t)
        {
            let page_url =
                format!("{api_base}?public_key={encoded_key}&limit={PAGE_LIMIT}&offset={fetched}");
            let page_r = match send_get_single(&client, url, &page_url, &hdrs, ctx, &mut jar).await
            {
                Ok(r) if r.status().as_u16() == 200 => r,
                Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
                _ => break,
            };
            let Ok(page_body) = try_read_bounded_text(page_r, MAX_RESOLVER_HTML_BYTES).await else {
                break;
            };
            let Ok(page_val) = serde_json::from_str::<Value>(&page_body) else {
                break;
            };
            let added = merge_yandex_embedded_page(&mut data, &page_val);
            if added == 0 {
                break;
            }
            fetched += added;
            page_idx += 1;
            if added < PAGE_LIMIT {
                break;
            }
        }
    }

    let has_embedded_files = data
        .pointer("/_embedded/items")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|e| {
                e.get("type").and_then(Value::as_str) == Some("file")
                    && e.get("file")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.is_empty())
            })
        });
    let mut dl_href = String::new();
    if !has_embedded_files || data.get("type").and_then(Value::as_str) == Some("file") {
        let dl_api = format!(
            "{api_base}/download?public_key={}",
            utf8_percent_encode(url, NON_ALPHANUMERIC)
        );
        match send_get_single(&client, url, &dl_api, &hdrs, ctx, &mut jar).await {
            Ok(dl_r) if dl_r.status().as_u16() == 200 => {
                if let Ok(txt) = try_read_bounded_text(dl_r, 512 * 1024).await
                    && let Ok(v) = serde_json::from_str::<Value>(&txt)
                {
                    dl_href = v
                        .get("href")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                }
            }
            Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
            _ => {}
        }
    }

    let items = parse_yandex_disk_resource(&data, &dl_href, url);
    if !items.is_empty() {
        Ok(items)
    } else {
        Ok(vec![make_error_item(
            url,
            "Yandex Disk",
            "Could not locate downloadable Yandex Disk file",
            Some(true),
        )])
    }
}

// ── 5. pCloud ──────────────────────────────────────────────────────────────────────────────

/// Parse a pCloud `/getpublinkdownload` JSON payload with `is_valid_remote_api_host` SSRF guard.
pub fn parse_pcloud_json(payload: &Value, url: &str, fallback_name: &str) -> Vec<GrabbedItem> {
    if payload.get("result").and_then(Value::as_i64) != Some(0) {
        let err = payload
            .get("error")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| {
                format!(
                    "pCloud API error {}",
                    payload
                        .get("result")
                        .map(|v| v.to_string())
                        .unwrap_or_default()
                )
            });
        return vec![make_error_item(url, "pCloud", &err, None)];
    }
    let Some(host0) = payload
        .get("hosts")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(Value::as_str)
        .map(str::trim)
    else {
        return Vec::new();
    };
    let path = payload.get("path").and_then(Value::as_str).unwrap_or("");
    if path.is_empty() || !path.starts_with('/') || !is_valid_remote_api_host(host0) {
        return Vec::new();
    }
    let direct = format!("https://{host0}{path}");
    let url_fallback = filename_from_url(&direct, "");
    let fname = sanitize_filename(if !fallback_name.trim().is_empty() {
        fallback_name
    } else {
        &url_fallback
    });
    vec![make_direct_item(
        url,
        &direct,
        &fname,
        "pCloud",
        0,
        true,
        "",
        HashMap::new(),
        "pcloud",
    )]
}

/// Extract the file `"name"` inside pCloud's embedded `"metadata": { ... }` object
/// rather than blindly matching the first `"name"` token on the HTML page.
pub(crate) fn extract_pcloud_metadata_name(html: &str) -> Option<String> {
    static META_OPEN_RE: OnceLock<Regex> = OnceLock::new();
    static META_NAME_RE: OnceLock<Regex> = OnceLock::new();
    let open_re = META_OPEN_RE.get_or_init(|| Regex::new(r#""metadata"\s*:\s*\{"#).unwrap());
    if let Some(m) = open_re.find(html) {
        let start = m.end() - 1; // points at '{'
        let bytes = html.as_bytes();
        let mut depth: usize = 0;
        let mut in_str = false;
        let mut esc = false;
        let mut limit = start.saturating_add(64 * 1024).min(bytes.len());
        while limit > m.start() && !html.is_char_boundary(limit) {
            limit -= 1;
        }
        let mut end_idx = None;
        for (i, &b) in bytes.iter().enumerate().take(limit).skip(start) {
            if in_str {
                if esc {
                    esc = false;
                } else if b == b'\\' {
                    esc = true;
                } else if b == b'"' {
                    in_str = false;
                }
            } else {
                match b {
                    b'"' => in_str = true,
                    b'{' => depth += 1,
                    b'}' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            end_idx = Some(i + 1);
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
        if let Some(end) = end_idx
            && let Ok(meta_val) = serde_json::from_str::<Value>(&html[start..end])
            && let Some(name) = meta_val
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            return Some(name.to_string());
        }
        let name_re = META_NAME_RE.get_or_init(|| {
            Regex::new(r#""metadata"\s*:\s*\{[^{}]*"name"\s*:\s*"([^"]+)""#).unwrap()
        });
        if let Some(c) = name_re.captures(&html[m.start()..limit]) {
            let n = c[1].trim();
            if !n.is_empty() {
                return Some(n.to_string());
            }
        }
    }
    None
}

/// Resolve a pCloud public link (`eapi.pcloud.com` / `api.pcloud.com`).
pub async fn resolve_pcloud(
    url: &str,
    ctx: &ResolverContext,
) -> Result<Vec<GrabbedItem>, ResolverError> {
    static CODE_RE: OnceLock<Regex> = OnceLock::new();
    let Ok(parsed) = Url::parse(url) else {
        return Ok(Vec::new());
    };
    let mut code = parsed
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default();
    let code_from_query = !code.is_empty();
    if code.is_empty() {
        let segs: Vec<&str> = parsed
            .path()
            .trim_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        if let Some(&tail) = segs.last()
            && !tail.eq_ignore_ascii_case("show")
            && !tail.eq_ignore_ascii_case("publink")
        {
            code = tail.to_string();
        }
    }

    let client = build_resolver_client(url, ctx, 15)?;
    let mut jar = build_initial_jar(ctx, url);
    let mut api_hdrs = HashMap::new();
    api_hdrs.insert("User-Agent".into(), DEFAULT_USER_AGENT.into());

    let mut api_host = if parsed
        .host_str()
        .unwrap_or("")
        .to_ascii_lowercase()
        .starts_with("e.")
    {
        "eapi.pcloud.com"
    } else {
        "api.pcloud.com"
    };
    let mut p_json: Option<Value> = None;
    let mut api_status: u16 = 0;
    let mut fallback_name = String::new();

    if !code.is_empty() && code_from_query {
        let ep = format!(
            "https://{api_host}/getpublinkdownload?code={}",
            utf8_percent_encode(&code, NON_ALPHANUMERIC)
        );
        match send_get_single(&client, url, &ep, &api_hdrs, ctx, &mut jar).await {
            Ok(r) => {
                api_status = r.status().as_u16();
                if let Ok(txt) = try_read_bounded_text(r, 512 * 1024).await
                    && let Ok(val) = serde_json::from_str::<Value>(&txt)
                    && val.get("result").and_then(Value::as_i64) == Some(0)
                {
                    p_json = Some(val);
                }
            }
            Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
            Err(_) => {}
        }
    }

    if p_json.is_none() {
        let res = match fetch_html_or_direct(
            &client,
            url,
            url,
            "pCloud",
            &browser_headers(url),
            ctx,
            &mut jar,
            MAX_RESOLVER_HTML_BYTES,
        )
        .await
        {
            Ok(v) => v,
            Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
            Err(ResolverError::BlockedInternal(_)) => return Ok(vec![blocked_item(url, "pCloud")]),
            Err(e) => {
                return Ok(vec![make_error_item(
                    url,
                    "pCloud",
                    &format!("pCloud error: {}", redact_err_for_ctx(&e.to_string(), ctx)),
                    Some(true),
                )]);
            }
        };
        if let Some(item) = res.direct_item {
            return Ok(vec![item]);
        }
        if let Ok(eff_p) = Url::parse(&res.final_url) {
            if eff_p
                .host_str()
                .unwrap_or("")
                .to_ascii_lowercase()
                .starts_with("e.")
            {
                api_host = "eapi.pcloud.com";
            }
            if code.is_empty()
                && let Some((_, v)) = eff_p.query_pairs().find(|(k, _)| k == "code")
            {
                code = v.into_owned();
            }
        }
        if res.status_code == 200 {
            if code.is_empty() {
                let code_re =
                    CODE_RE.get_or_init(|| Regex::new(r#""code"\s*:\s*"([A-Za-z0-9]+)""#).unwrap());
                if let Some(c) = code_re.captures(&res.html) {
                    code = c[1].to_string();
                }
            }
            if let Some(name) = extract_pcloud_metadata_name(&res.html) {
                fallback_name = name;
            }
        }
        if code.is_empty() {
            if let Some(reason) = detect_captcha_or_challenge(&res.html, res.status_code) {
                return Ok(vec![make_error_item(
                    url,
                    "pCloud",
                    &format!("pCloud verification required ({reason}) — click Verify in App."),
                    Some(true),
                )]);
            }
            return Ok(vec![make_error_item(
                url,
                "pCloud",
                "Could not find pCloud share code",
                Some(true),
            )]);
        }
        let ep = format!(
            "https://{api_host}/getpublinkdownload?code={}",
            utf8_percent_encode(&code, NON_ALPHANUMERIC)
        );
        match send_get_single(&client, url, &ep, &api_hdrs, ctx, &mut jar).await {
            Ok(r) => {
                api_status = r.status().as_u16();
                if let Ok(txt) = try_read_bounded_text(r, 512 * 1024).await {
                    p_json = serde_json::from_str::<Value>(&txt).ok();
                }
            }
            Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
            Err(ResolverError::BlockedInternal(_)) => return Ok(vec![blocked_item(url, "pCloud")]),
            Err(e) => {
                return Ok(vec![make_error_item(
                    url,
                    "pCloud",
                    &format!("pCloud error: {}", redact_err_for_ctx(&e.to_string(), ctx)),
                    Some(true),
                )]);
            }
        }
    }

    let Some(val) = p_json else {
        return Ok(vec![make_error_item(
            url,
            "pCloud",
            &format!("pCloud API returned HTTP {api_status}"),
            Some(true),
        )]);
    };
    let mut items = parse_pcloud_json(&val, url, &fallback_name);
    if !items.is_empty() && items[0].status == "ready" {
        match probe_resolved_direct(&client, url, &items[0].resolved_url, &api_hdrs, ctx).await {
            Ok(info) => {
                if info.content_length > 0 {
                    items[0].size_bytes = info.content_length;
                }
                items[0].supports_range = info.supports_range;
                if info.has_content_disposition && !info.filename.is_empty() {
                    items[0].filename = info.filename;
                }
            }
            Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
            Err(ResolverError::BlockedInternal(_)) => return Ok(vec![blocked_item(url, "pCloud")]),
            Err(_) => {}
        }
        return Ok(items);
    }
    if items.is_empty() {
        Ok(vec![make_error_item(
            url,
            "pCloud",
            "pCloud returned no files",
            Some(true),
        )])
    } else {
        Ok(items)
    }
}

// ── 6. SwissTransfer ───────────────────────────────────────────────────────────────────────

/// Parse a SwissTransfer `/api/links/{uuid}` payload with `is_valid_remote_api_host` and `fid` traversal guard.
pub fn parse_swisstransfer_json(payload: &Value, link_uuid: &str, _url: &str) -> Vec<GrabbedItem> {
    let data = if payload.get("data").is_some_and(Value::is_object) {
        payload.get("data").unwrap()
    } else {
        payload
    };
    let container = data.get("container").unwrap_or(&Value::Null);
    let download_host = data
        .get("downloadHost")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("download.swisstransfer.com");
    if !is_valid_remote_api_host(download_host) {
        return Vec::new();
    }

    let short_uuid: String = link_uuid.chars().take(8).collect();
    let pkg = sanitize_filename(
        container
            .get("message")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&format!("SwissTransfer ({short_uuid})")),
    );
    let mut items = Vec::new();
    if let Some(files) = container.get("files").and_then(Value::as_array) {
        for f in files {
            let fid = f
                .get("UUID")
                .or_else(|| f.get("uuid"))
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if fid.is_empty()
                || fid.len() > 128
                || fid.contains("..")
                || !fid
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            {
                continue;
            }
            let fname = sanitize_filename(
                f.get("fileName")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("file"),
            );
            let dl_url = format!("https://{download_host}/api/download/{link_uuid}/{fid}");
            let sz = json_u64(f.get("fileSizeInBytes").or_else(|| f.get("size")));
            let mime = f.get("mimeType").and_then(Value::as_str).unwrap_or("");
            items.push(make_direct_item(
                &dl_url,
                &dl_url,
                &fname,
                &pkg,
                sz,
                true,
                mime,
                HashMap::new(),
                "swisstransfer",
            ));
        }
    }
    items
}

/// Resolve a SwissTransfer `/d/{uuid}` link via `/api/links/{uuid}`.
pub async fn resolve_swisstransfer(
    url: &str,
    ctx: &ResolverContext,
) -> Result<Vec<GrabbedItem>, ResolverError> {
    static UUID_RE: OnceLock<Regex> = OnceLock::new();
    let Ok(parsed) = Url::parse(url) else {
        return Ok(Vec::new());
    };
    let uuid_re = UUID_RE.get_or_init(|| Regex::new(r"/d/([0-9a-fA-F-]+)").unwrap());
    let Some(caps) = uuid_re.captures(parsed.path()) else {
        return Ok(vec![make_error_item(
            url,
            "SwissTransfer",
            "Could not extract SwissTransfer transfer UUID",
            None,
        )]);
    };
    let uuid = &caps[1];
    let api_url = format!("https://www.swisstransfer.com/api/links/{uuid}");
    let client = build_resolver_client(&api_url, ctx, 15)?;
    let mut jar = build_initial_jar(ctx, &api_url);
    let mut hdrs = HashMap::new();
    hdrs.insert("User-Agent".into(), DEFAULT_USER_AGENT.into());
    hdrs.insert("Accept".into(), "application/json".into());

    let r = match send_get_single(&client, url, &api_url, &hdrs, ctx, &mut jar).await {
        Ok(resp) => resp,
        Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
        Err(ResolverError::BlockedInternal(_)) => {
            return Ok(vec![blocked_item(url, "SwissTransfer")]);
        }
        Err(e) => {
            return Ok(vec![make_error_item(
                url,
                "SwissTransfer",
                &format!(
                    "SwissTransfer error: {}",
                    redact_err_for_ctx(&e.to_string(), ctx)
                ),
                Some(true),
            )]);
        }
    };
    let status = r.status().as_u16();
    if status != 200 {
        return Ok(vec![make_error_item(
            url,
            "SwissTransfer",
            &format!("SwissTransfer API HTTP {status}"),
            Some(status != 404),
        )]);
    }
    let txt = match try_read_bounded_text(r, MAX_RESOLVER_HTML_BYTES).await {
        Ok(t) => t,
        Err(e) => {
            return Ok(vec![make_error_item(
                url,
                "SwissTransfer",
                &format!(
                    "SwissTransfer error: {}",
                    redact_err_for_ctx(&e.to_string(), ctx)
                ),
                Some(true),
            )]);
        }
    };
    let Ok(val) = serde_json::from_str::<Value>(&txt) else {
        return Ok(vec![make_error_item(
            url,
            "SwissTransfer",
            "SwissTransfer returned non-JSON payload",
            Some(true),
        )]);
    };
    let items = parse_swisstransfer_json(&val, uuid, url);
    if items.is_empty() {
        Ok(vec![make_error_item(
            url,
            "SwissTransfer",
            "No downloadable files found in SwissTransfer link",
            Some(true),
        )])
    } else {
        Ok(items)
    }
}

// ── 7 & 8. Box, Mail.ru Cloud, AnonDrop & VikingFile ───────────────────────────────────────

fn extract_generic_download_button(html_text: &str, eff_url: &str) -> Option<String> {
    let doc = Html::parse_document(html_text);
    for sel_str in [
        "a#download-btn",
        "a#downloadButton",
        "a.download-btn",
        "a[download]",
        "a[href*='/dl/']",
    ] {
        let Ok(sel) = Selector::parse(sel_str) else {
            continue;
        };
        if let Some(el) = doc.select(&sel).next()
            && let Some(href) = el.value().attr("href")
            && let Some(joined) = resolve_relative_url(eff_url, href)
        {
            return Some(joined);
        }
    }
    None
}

/// Resolve Box (`typedID` -> `box_download_shared_file`), Mail.ru Cloud (`weblink_get`),
/// AnonDrop, and VikingFile (`vik[i1]ngf[i1]le.*`).
pub async fn resolve_box_or_mailru_or_viking(
    url: &str,
    host: &str,
    ctx: &ResolverContext,
) -> Result<Vec<GrabbedItem>, ResolverError> {
    static MAILRU_DISP_RE: OnceLock<Regex> = OnceLock::new();
    static MAILRU_ID_RE: OnceLock<Regex> = OnceLock::new();
    static BOX_FID_RE: OnceLock<Regex> = OnceLock::new();
    static BOX_SNAME_RE: OnceLock<Regex> = OnceLock::new();

    let client = build_resolver_client(url, ctx, 15)?;
    let mut jar = build_initial_jar(ctx, url);
    let res = match fetch_html_or_direct(
        &client,
        url,
        url,
        host,
        &browser_headers(url),
        ctx,
        &mut jar,
        MAX_RESOLVER_HTML_BYTES,
    )
    .await
    {
        Ok(v) => v,
        Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
        Err(ResolverError::BlockedInternal(_)) => return Ok(vec![blocked_item(url, host)]),
        Err(e) => {
            return Ok(vec![make_error_item(
                url,
                host,
                &format!("{host} error: {}", redact_err_for_ctx(&e.to_string(), ctx)),
                Some(true),
            )]);
        }
    };
    if let Some(item) = res.direct_item {
        return Ok(vec![item]);
    }
    if let Some(gate) = detect_captcha_or_challenge(&res.html, res.status_code) {
        return Ok(vec![make_error_item(url, host, &gate, Some(true))]);
    }
    let hkey = {
        let hk = host_key_from_url(url);
        if hk.is_empty() { host.to_string() } else { hk }
    };
    if let Some(cd) = check_html_cooldown(&res.html, &hkey, host, ctx.raise_on_cooldown)? {
        return Ok(vec![make_error_item(url, host, &cd, Some(true))]);
    }

    // Mail.ru Cloud
    if host.contains("cloud.mail.ru") {
        let disp_re = MAILRU_DISP_RE.get_or_init(|| {
            Regex::new(r#""weblink_get"\s*:\s*\[\s*\{\s*[^}]*"url"\s*:\s*"([^"]+)""#).unwrap()
        });
        let id_re = MAILRU_ID_RE.get_or_init(|| Regex::new(r"/public/([^?#]+)").unwrap());
        if let (Some(c_disp), Some(c_id)) = (disp_re.captures(&res.html), id_re.captures(url)) {
            let disp_url = c_disp[1].replace("\\/", "/");
            let direct = format!("{}/{}", disp_url.trim_end_matches('/'), &c_id[1]);
            let mut extra = HashMap::new();
            let ck = scoped_cookie_header(&jar, &direct, &res.final_url);
            if !ck.is_empty() {
                extra.insert("Cookie".into(), ck);
            }
            match probe_resolved_direct(&client, url, &direct, &extra, ctx).await {
                Ok(info) if !info.is_html && info.status_code < 400 => {
                    let final_hdrs = finalize_probed_headers(
                        &jar,
                        extra,
                        &direct,
                        &info.final_url,
                        &info.resolved_cookie_header,
                    );
                    return Ok(vec![make_direct_item(
                        url,
                        &info.final_url,
                        &info.filename,
                        "Mail.ru Cloud",
                        info.content_length,
                        info.supports_range,
                        &info.content_type,
                        final_hdrs,
                        "",
                    )]);
                }
                Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
                Err(ResolverError::BlockedInternal(_)) => return Ok(vec![blocked_item(url, host)]),
                _ => {}
            }
        }
    }

    // Box
    if host.contains("box.com") {
        let fid_re = BOX_FID_RE.get_or_init(|| Regex::new(r#""typedID"\s*:\s*"f_(\d+)""#).unwrap());
        let sname_re = BOX_SNAME_RE.get_or_init(|| Regex::new(r"/s/([a-zA-Z0-9]+)").unwrap());
        if let (Some(c_fid), Some(c_sn), Ok(parsed)) = (
            fid_re.captures(&res.html),
            sname_re.captures(url),
            Url::parse(url),
        ) {
            let direct = format!(
                "{}://{}/index.php?rm=box_download_shared_file&shared_name={}&file_id=f_{}",
                parsed.scheme(),
                parsed.host_str().unwrap_or(host),
                &c_sn[1],
                &c_fid[1]
            );
            let mut extra = HashMap::new();
            let ck = scoped_cookie_header(&jar, &direct, &res.final_url);
            if !ck.is_empty() {
                extra.insert("Cookie".into(), ck);
            }
            match probe_resolved_direct(&client, url, &direct, &extra, ctx).await {
                Ok(info) if !info.is_html && info.status_code < 400 => {
                    let final_hdrs = finalize_probed_headers(
                        &jar,
                        extra,
                        &direct,
                        &info.final_url,
                        &info.resolved_cookie_header,
                    );
                    return Ok(vec![make_direct_item(
                        url,
                        &info.final_url,
                        &info.filename,
                        "Box",
                        info.content_length,
                        info.supports_range,
                        &info.content_type,
                        final_hdrs,
                        "box",
                    )]);
                }
                Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
                Err(ResolverError::BlockedInternal(_)) => return Ok(vec![blocked_item(url, host)]),
                _ => {}
            }
        }
    }

    // AnonDrop / VikingFile / generic button fallback
    if let Some(direct) = extract_generic_download_button(&res.html, &res.final_url) {
        let mut extra = HashMap::new();
        extra.insert("Referer".into(), res.final_url.clone());
        let ck = scoped_cookie_header(&jar, &direct, &res.final_url);
        if !ck.is_empty() {
            extra.insert("Cookie".into(), ck);
        }
        match probe_resolved_direct(&client, url, &direct, &extra, ctx).await {
            Ok(info) if !info.is_html && info.status_code < 400 => {
                let final_hdrs = finalize_probed_headers(
                    &jar,
                    extra,
                    &direct,
                    &info.final_url,
                    &info.resolved_cookie_header,
                );
                return Ok(vec![make_direct_item(
                    url,
                    &info.final_url,
                    &info.filename,
                    host,
                    info.content_length,
                    info.supports_range,
                    &info.content_type,
                    final_hdrs,
                    &hkey,
                )]);
            }
            Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
            Err(ResolverError::BlockedInternal(_)) => return Ok(vec![blocked_item(url, host)]),
            _ => {}
        }
    }

    Ok(vec![make_error_item(
        url,
        host,
        &format!("Could not extract direct download link from {host}."),
        Some(true),
    )])
}

// ── 9. Nextcloud / OwnCloud ────────────────────────────────────────────────────────────────

/// Detect a Nextcloud / OwnCloud public share page via HTML markers and build its `/download` URL.
pub fn parse_nextcloud_html(html_text: &str, page_url: &str) -> Option<String> {
    let lower = html_text.to_ascii_lowercase();
    if ![
        "nextcloud",
        "owncloud",
        "oc-dialog",
        "data-requesttoken",
        "sharingtoken",
    ]
    .iter()
    .any(|m| lower.contains(m))
    {
        return None;
    }
    let mut parsed = Url::parse(page_url).ok()?;
    let clean_path = parsed.path().trim_end_matches('/').to_string();
    if !clean_path.ends_with("/download") {
        parsed.set_path(&format!("{clean_path}/download"));
        parsed.set_query(None);
    }
    Some(parsed.to_string())
}

/// Resolve a Nextcloud / OwnCloud `/(index.php/)?s/<token>` share.
pub async fn resolve_nextcloud(
    url: &str,
    ctx: &ResolverContext,
) -> Result<Vec<GrabbedItem>, ResolverError> {
    let client = build_resolver_client(url, ctx, 12)?;
    let mut jar = build_initial_jar(ctx, url);
    let res = match fetch_html_or_direct(
        &client,
        url,
        url,
        "Nextcloud",
        &browser_headers(url),
        ctx,
        &mut jar,
        MAX_RESOLVER_HTML_BYTES,
    )
    .await
    {
        Ok(v) => v,
        Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
        Err(ResolverError::BlockedInternal(_)) => return Ok(vec![blocked_item(url, "Nextcloud")]),
        Err(_) => return Ok(Vec::new()),
    };
    if let Some(item) = res.direct_item {
        return Ok(vec![item]);
    }
    let Some(direct) = parse_nextcloud_html(&res.html, &res.final_url) else {
        return Ok(Vec::new());
    };
    let mut extra = HashMap::new();
    let ck = scoped_cookie_header(&jar, &direct, &res.final_url);
    if !ck.is_empty() {
        extra.insert("Cookie".into(), ck);
    }
    match probe_resolved_direct(&client, url, &direct, &extra, ctx).await {
        Ok(info) if !info.is_html && info.status_code < 400 => {
            let final_hdrs = finalize_probed_headers(
                &jar,
                extra,
                &direct,
                &info.final_url,
                &info.resolved_cookie_header,
            );
            Ok(vec![make_direct_item(
                url,
                &info.final_url,
                &info.filename,
                "Nextcloud",
                info.content_length,
                info.supports_range,
                &info.content_type,
                final_hdrs,
                "",
            )])
        }
        Err(e @ ResolverError::ProxyRequired(_)) => Err(e),
        Err(ResolverError::BlockedInternal(_)) => Ok(vec![blocked_item(url, "Nextcloud")]),
        _ => Ok(Vec::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gdrive_confirm_form_and_pcloud_swisstransfer_ssrf_guards() {
        let ghtml = r#"<form id="download-form" action="https://drive.usercontent.google.com/download"><input name="id" value="FILE1"><input name="confirm" value="t"><input name="uuid" value="U99"></form>"#;
        let confirmed =
            parse_gdrive_confirm_html(ghtml, "https://drive.google.com/uc?id=FILE1").unwrap();
        assert!(confirmed.contains("id=FILE1"));
        assert!(confirmed.contains("confirm=t"));
        assert!(confirmed.contains("uuid=U99"));

        // pCloud rejects internal API host
        let evil_pcloud =
            serde_json::json!({"result": 0, "hosts": ["127.0.0.1"], "path": "/secret"});
        assert!(
            parse_pcloud_json(
                &evil_pcloud,
                "https://u.pcloud.link/publink/show?code=abc",
                ""
            )
            .is_empty()
        );
        let ok_pcloud = serde_json::json!({"result": 0, "hosts": ["vc409.pcloud.com"], "path": "/dl/archive.zip"});
        let p_items = parse_pcloud_json(
            &ok_pcloud,
            "https://u.pcloud.link/publink/show?code=abc",
            "",
        );
        assert_eq!(p_items.len(), 1);
        assert_eq!(
            p_items[0].resolved_url,
            "https://vc409.pcloud.com/dl/archive.zip"
        );

        // SwissTransfer rejects path traversal fid and internal downloadHost
        let st_evil = serde_json::json!({
            "data": {
                "downloadHost": "download.swisstransfer.com",
                "container": {
                    "message": "Bundle",
                    "files": [
                        {"UUID": "../evil", "fileName": "bad.txt", "fileSizeInBytes": 10},
                        {"UUID": "good-123", "fileName": "good.zip", "fileSizeInBytes": 2048}
                    ]
                }
            }
        });
        let st_items = parse_swisstransfer_json(
            &st_evil,
            "uuid-1234",
            "https://www.swisstransfer.com/d/uuid-1234",
        );
        assert_eq!(st_items.len(), 1);
        assert_eq!(st_items[0].filename, "good.zip");
        assert_eq!(st_items[0].size_bytes, 2048);

        let st_ssrf = serde_json::json!({
            "data": {
                "downloadHost": "169.254.169.254",
                "container": {"files": [{"UUID": "good-123", "fileName": "a.bin"}]}
            }
        });
        assert!(
            parse_swisstransfer_json(
                &st_ssrf,
                "uuid-1234",
                "https://www.swisstransfer.com/d/uuid-1234"
            )
            .is_empty()
        );

        // Nextcloud marker check
        assert_eq!(
            parse_nextcloud_html(
                "<body data-requesttoken='xyz'>Nextcloud</body>",
                "https://cloud.example.com/s/AbCdEfGh12"
            )
            .as_deref(),
            Some("https://cloud.example.com/s/AbCdEfGh12/download")
        );
        assert!(
            parse_nextcloud_html(
                "<html><body>Not a cloud share</body></html>",
                "https://cloud.example.com/s/AbCdEfGh12"
            )
            .is_none()
        );
    }

    #[tokio::test]
    async fn dropbox_and_onedrive_propagate_proxy_required_on_invalid_proxy() {
        let ctx = ResolverContext {
            proxy_url: Some("ftp://bad-proxy:21".into()),
            ..Default::default()
        };
        let dbx_err = resolve_dropbox("https://www.dropbox.com/s/abcdef123456/file.zip?dl=0", &ctx)
            .await
            .unwrap_err();
        assert!(
            matches!(dbx_err, ResolverError::ProxyRequired(_)),
            "resolve_dropbox must propagate ProxyRequired, got {dbx_err:?}"
        );

        let od_err = resolve_onedrive("https://onedrive.live.com/?cid=123&id=456", &ctx)
            .await
            .unwrap_err();
        assert!(
            matches!(od_err, ResolverError::ProxyRequired(_)),
            "resolve_onedrive must propagate ProxyRequired, got {od_err:?}"
        );
    }

    #[test]
    fn yandex_disk_parser_rejects_internal_and_non_http_direct_links() {
        let file_meta = serde_json::json!({
            "type": "file",
            "name": "secret.zip",
            "size": 1024
        });
        for bad_href in [
            "http://127.0.0.1:9222/json",
            "http://169.254.169.254/latest/meta-data/",
            "file:///etc/passwd",
        ] {
            assert!(
                parse_yandex_disk_resource(&file_meta, bad_href, "https://disk.yandex.com/d/abc")
                    .is_empty(),
                "yandex file dl_href={bad_href:?} must be rejected"
            );
        }

        let ok = parse_yandex_disk_resource(
            &file_meta,
            "https://downloader.disk.yandex.ru/disk/ok/secret.zip",
            "https://disk.yandex.com/d/abc",
        );
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].filename, "secret.zip");

        let folder_meta = serde_json::json!({
            "type": "dir",
            "name": "Bundle",
            "_embedded": {
                "items": [
                    {"type": "file", "name": "evil1.bin", "file": "http://127.0.0.1:8080/x"},
                    {"type": "file", "name": "evil2.bin", "file": "file:///etc/shadow"},
                    {"type": "file", "name": "good.bin", "file": "https://downloader.disk.yandex.ru/disk/good.bin", "size": 512}
                ]
            }
        });
        let folder_items =
            parse_yandex_disk_resource(&folder_meta, "", "https://disk.yandex.com/d/abc");
        assert_eq!(folder_items.len(), 1);
        assert_eq!(folder_items[0].filename, "good.bin");
    }

    #[tokio::test]
    async fn resolve_gdrive_propagates_proxy_required_on_both_confirm_fetches() {
        use std::sync::Arc;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut sock);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let path = req_line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .to_string();
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0
                            || line == "\r\n"
                            || line == "\n"
                        {
                            break;
                        }
                    }
                    drop(reader);

                    let body = if path == "/pass1-confirm" {
                        r#"<html><body><form id="download-form" action="/confirm1"><input name="id" value="FILE1"><input name="confirm" value="t"></form></body></html>"#
                    } else if path == "/pass1-plain" {
                        r#"<html><body><p>Try uc endpoint</p></body></html>"#
                    } else if path == "/pass2-confirm" {
                        r#"<html><body><form id="download-form" action="/confirm2"><input name="id" value="FILE1"><input name="confirm" value="t"></form></body></html>"#
                    } else {
                        ""
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let confirm_requires_proxy: crate::ProxyRequiredCheck =
            Arc::new(|u| u.contains("/confirm1") || u.contains("/confirm2"));
        let ctx = ResolverContext {
            proxy_url: None,
            proxy_required_check: Some(confirm_requires_proxy),
            ..Default::default()
        };

        let origin = format!("http://127.0.0.1:{port}/file/d/FILE1/view");
        let p1_confirm = format!("http://127.0.0.1:{port}/pass1-confirm");
        let p1_plain = format!("http://127.0.0.1:{port}/pass1-plain");
        let p2_confirm = format!("http://127.0.0.1:{port}/pass2-confirm");

        let err1 = resolve_gdrive_inner(&origin, &p1_confirm, &p2_confirm, &ctx)
            .await
            .unwrap_err();
        assert!(
            matches!(err1, ResolverError::ProxyRequired(_)),
            "resolve_gdrive pass-1 confirm fetch must propagate ProxyRequired, got {err1:?}"
        );

        let err2 = resolve_gdrive_inner(&origin, &p1_plain, &p2_confirm, &ctx)
            .await
            .unwrap_err();
        assert!(
            matches!(err2, ResolverError::ProxyRequired(_)),
            "resolve_gdrive pass-2 confirm fetch must propagate ProxyRequired, got {err2:?}"
        );
    }

    #[test]
    fn extract_pcloud_metadata_name_ignores_earlier_page_name_fields() {
        let html = r#"
            <script>
              var appConfig = {"name": "pCloud Public Share", "version": 2};
              var publinkData = {
                "result": 0,
                "metadata": {
                  "id": "f123",
                  "name": "actual_archive.tar.gz",
                  "size": 1048576
                }
              };
            </script>
        "#;
        assert_eq!(
            extract_pcloud_metadata_name(html).as_deref(),
            Some("actual_archive.tar.gz")
        );
    }

    #[test]
    fn extract_pcloud_metadata_name_handles_multibyte_utf8_at_64k_boundary_without_panic() {
        // Place a 4-byte UTF-8 character (`🦀`) straddling `start + 65536` inside an unclosed/oversized
        // metadata object so brace matching hits `limit` and falls through to regex slicing.
        let prefix = r#"{"metadata": {"name": "utf8_boundary.bin", "desc": ""#;
        let open_pos = prefix.find(r#""metadata""#).unwrap();
        let start = open_pos + r#""metadata": "#.len();
        assert_eq!(prefix.as_bytes()[start], b'{');

        let target_offset = start + 65535;
        let pad_len = target_offset - prefix.len();
        let mut html = String::with_capacity(target_offset + 64);
        html.push_str(prefix);
        html.push_str(&"a".repeat(pad_len));
        // '🦀' occupies bytes [start+65535 .. start+65539), straddling start+65536!
        html.push('🦀');
        html.push_str("tail\"}");
        assert!(!html.is_char_boundary(start + 65536));

        assert_eq!(
            extract_pcloud_metadata_name(&html).as_deref(),
            Some("utf8_boundary.bin")
        );

        // Also verify zero panic when no `"name"` field is present and multi-byte UTF-8 straddles limit
        let prefix_no_name = r#"{"metadata": {"desc": ""#;
        let start2 = prefix_no_name.find(r#""metadata""#).unwrap() + r#""metadata": "#.len();
        let pad2 = (start2 + 65535) - prefix_no_name.len();
        let mut html2 = String::with_capacity(start2 + 65600);
        html2.push_str(prefix_no_name);
        html2.push_str(&"b".repeat(pad2));
        html2.push('€'); // 3-byte UTF-8 straddling start2 + 65536
        html2.push_str("end\"}");
        assert!(!html2.is_char_boundary(start2 + 65536));
        assert_eq!(extract_pcloud_metadata_name(&html2), None);
    }

    #[test]
    fn yandex_embedded_page_merge_combines_pages_past_100_items() {
        let mk_entries = |range: std::ops::Range<usize>| -> Vec<Value> {
            range
                .map(|i| {
                    serde_json::json!({
                        "type": "file",
                        "name": format!("file_{i:03}.bin"),
                        "file": format!("https://downloader.disk.yandex.ru/disk/item_{i}"),
                        "size": 1024 + i as u64,
                    })
                })
                .collect()
        };
        let mut root = serde_json::json!({
            "type": "dir",
            "name": "BigFolder",
            "_embedded": {
                "total": 105,
                "items": mk_entries(0..100),
            }
        });
        let page2 = serde_json::json!({
            "type": "dir",
            "name": "BigFolder",
            "_embedded": {
                "total": 105,
                "items": mk_entries(100..105),
            }
        });
        assert_eq!(merge_yandex_embedded_page(&mut root, &page2), 5);
        let parsed = parse_yandex_disk_resource(&root, "", "https://disk.yandex.com/d/bigfolder");
        assert_eq!(parsed.len(), 105);
        assert_eq!(parsed[0].filename, "file_000.bin");
        assert_eq!(parsed[104].filename, "file_104.bin");
    }
}
