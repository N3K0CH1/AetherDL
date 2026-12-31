// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Dedicated direct filehoster resolvers covering 10 major families:
//! MediaFire, GoFile, Pixeldrain, Buzzheavier, KrakenFiles, Workupload,
//! FuckingFast, 1Fichier, Qiwi.gg, and Send.cm / Send.now / DataNodes.
//!
//! All HTML fetches stream with a strict 4 MiB cap (`MAX_RESOLVER_HTML_BYTES`)
//! and immediately short-circuit on binary/attachment payloads.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use aether_core::models::GrabbedItem;
use aether_core::proxy::normalize_proxy_url;
use aether_core::quotas::host_key_from_url;
use aether_core::security::{is_valid_remote_http_url, sanitize_filename};
use aether_net::DEFAULT_USER_AGENT;
use aether_net::client::{
    ManagedCookieJar, detect_captcha_or_challenge, filename_from_url, map_wreq_error,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64_STD;
use futures::stream::{self, StreamExt};
use parking_lot::Mutex;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use regex::Regex;
use scraper::{Html, Selector};
use serde_json::Value;
use url::Url;

use crate::{
    MAX_RESOLVER_HTML_BYTES, ResolverContext, ResolverError, browser_headers, build_initial_jar,
    build_resolver_client, check_html_cooldown, check_proxy_hop, extract_direct_meta,
    fetch_html_or_direct, finalize_probed_headers, format_wait_duration,
    has_strong_cooldown_context, html_unescape, make_direct_item, make_error_item, map_net_err,
    parse_host_cooldown_seconds, probe_resolved_direct, redact_err_for_ctx, resolve_relative_url,
    scoped_cookie_header, send_get_single, send_post_form, try_read_bounded_text,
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

fn blocked_error_item(url: &str, pkg: &str) -> GrabbedItem {
    make_error_item(
        url,
        pkg,
        "Blocked: the remote link redirects to a local (loopback) or internal network address.",
        Some(false),
    )
}

// ── 1. MediaFire ───────────────────────────────────────────────────────────────────────────

/// Extract the direct download URL from a MediaFire file HTML page (including Base64 `data-scrambled-url`).
pub fn parse_mediafire_html(html_text: &str, page_url: &str) -> Option<String> {
    static FALLBACK_RE: OnceLock<Regex> = OnceLock::new();
    let doc = Html::parse_document(html_text);
    for sel_str in [
        "a#downloadButton",
        r#"a[aria-label="Download file"]"#,
        "a.input.popsok",
    ] {
        let Ok(sel) = Selector::parse(sel_str) else {
            continue;
        };
        if let Some(btn) = doc.select(&sel).next() {
            if let Some(scrambled) = btn.value().attr("data-scrambled-url") {
                let s = scrambled.trim();
                if !s.is_empty() {
                    let pad_len = (4 - (s.len() % 4)) % 4;
                    let padded = format!("{s}{}", "=".repeat(pad_len));
                    if let Ok(bytes) = B64_STD.decode(padded.as_bytes()) {
                        let decoded = String::from_utf8_lossy(&bytes).trim().to_string();
                        if decoded.starts_with("http://") || decoded.starts_with("https://") {
                            return Some(decoded);
                        }
                    }
                }
            }
            if let Some(href) = btn.value().attr("href") {
                let h = href.trim();
                if h.starts_with("//") {
                    return Some(format!("https:{h}"));
                }
                if h.starts_with("http://") || h.starts_with("https://") {
                    return Some(h.to_string());
                }
                if h.starts_with('/')
                    && !h.starts_with("/?")
                    && let Some(joined) = resolve_relative_url(page_url, h)
                {
                    return Some(joined);
                }
            }
        }
    }
    let re = FALLBACK_RE.get_or_init(|| {
        Regex::new(r#"https?://download\d*\.mediafire\.com/[^\s"'<>\\]+"#).unwrap()
    });
    re.find(html_text).map(|m| m.as_str().to_string())
}

async fn resolve_mediafire_file(
    url: &str,
    client: &wreq::Client,
    ctx: &ResolverContext,
    jar: &mut ManagedCookieJar,
) -> Result<GrabbedItem, ResolverError> {
    let hdrs = browser_headers("https://www.mediafire.com/");
    let res = match fetch_html_or_direct(
        client,
        url,
        url,
        "MediaFire",
        &hdrs,
        ctx,
        jar,
        MAX_RESOLVER_HTML_BYTES,
    )
    .await
    {
        Ok(v) => v,
        Err(ResolverError::BlockedInternal(_)) => return Ok(blocked_error_item(url, "MediaFire")),
        Err(e) => return Err(e),
    };
    if let Some(item) = res.direct_item {
        return Ok(item);
    }
    if let Some(gate) = detect_captcha_or_challenge(&res.html, res.status_code) {
        return Ok(make_error_item(url, "MediaFire", &gate, Some(true)));
    }
    if let Some(cd) =
        check_html_cooldown(&res.html, "mediafire", "MediaFire", ctx.raise_on_cooldown)?
    {
        return Ok(make_error_item(url, "MediaFire", &cd, Some(true)));
    }
    if res.status_code >= 400 {
        return Ok(make_error_item(
            url,
            "MediaFire",
            &format!("MediaFire returned HTTP {}", res.status_code),
            None,
        ));
    }
    let Some(direct) = parse_mediafire_html(&res.html, &res.final_url) else {
        return Ok(make_error_item(
            url,
            "MediaFire",
            "Could not locate MediaFire download button on page",
            Some(true),
        ));
    };

    let mut extra = HashMap::new();
    extra.insert("Referer".into(), "https://www.mediafire.com/".into());
    let ck = scoped_cookie_header(jar, &direct, &res.final_url);
    if !ck.is_empty() {
        extra.insert("Cookie".into(), ck);
    }
    match probe_resolved_direct(client, url, &direct, &extra, ctx).await {
        Ok(info) if !info.is_html && info.status_code < 400 => {
            let final_hdrs = finalize_probed_headers(
                jar,
                extra,
                &direct,
                &info.final_url,
                &info.resolved_cookie_header,
            );
            Ok(make_direct_item(
                url,
                &info.final_url,
                &info.filename,
                "MediaFire",
                info.content_length,
                info.supports_range,
                &info.content_type,
                final_hdrs,
                "mediafire",
            ))
        }
        Ok(_) => Ok(make_error_item(
            url,
            "MediaFire",
            "MediaFire returned a webpage instead of the file — click 'Verify in App' to download.",
            Some(true),
        )),
        Err(e @ ResolverError::ProxyRequired(_)) => Err(e),
        Err(ResolverError::BlockedInternal(_)) => Ok(blocked_error_item(url, "MediaFire")),
        Err(e) => Ok(make_error_item(
            url,
            "MediaFire",
            &format!(
                "MediaFire probe failed: {}",
                redact_err_for_ctx(&e.to_string(), ctx)
            ),
            Some(true),
        )),
    }
}

/// Resolve a MediaFire single file or `/folder/{key}` share (up to 30 files).
pub async fn resolve_mediafire(
    url: &str,
    ctx: &ResolverContext,
) -> Result<Vec<GrabbedItem>, ResolverError> {
    static FOLDER_RE: OnceLock<Regex> = OnceLock::new();
    let client = build_resolver_client(url, ctx, 15)?;
    let mut jar = build_initial_jar(ctx, url);

    if let Ok(parsed) = Url::parse(url) {
        let folder_re = FOLDER_RE.get_or_init(|| Regex::new(r"^/folder/([a-zA-Z0-9]+)").unwrap());
        if let Some(caps) = folder_re.captures(parsed.path()) {
            let folder_key = caps[1].to_string();
            let api_url = format!(
                "https://www.mediafire.com/api/1.5/folder/get_content.php?folder_key={folder_key}&content_type=files&response_format=json"
            );
            let mut api_hdrs = HashMap::new();
            api_hdrs.insert("User-Agent".into(), DEFAULT_USER_AGENT.into());
            let resp = match send_get_single(&client, url, &api_url, &api_hdrs, ctx, &mut jar).await
            {
                Ok(r) => r,
                Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
                Err(ResolverError::BlockedInternal(_)) => {
                    return Ok(vec![blocked_error_item(url, "MediaFire")]);
                }
                Err(e) => {
                    return Ok(vec![make_error_item(
                        url,
                        "MediaFire",
                        &format!(
                            "MediaFire folder error: {}",
                            redact_err_for_ctx(&e.to_string(), ctx)
                        ),
                        Some(true),
                    )]);
                }
            };
            let body = match try_read_bounded_text(resp, MAX_RESOLVER_HTML_BYTES).await {
                Ok(b) => b,
                Err(e) => {
                    return Ok(vec![make_error_item(
                        url,
                        "MediaFire",
                        &format!(
                            "MediaFire folder error: {}",
                            redact_err_for_ctx(&e.to_string(), ctx)
                        ),
                        Some(true),
                    )]);
                }
            };
            let payload: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            let files = payload
                .pointer("/response/folder_content/files")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if !files.is_empty() {
                let mut entries: Vec<(String, String, u64)> = Vec::new();
                for f in files.iter().take(30) {
                    let Some(qkey) = f.get("quickkey").and_then(Value::as_str) else {
                        continue;
                    };
                    if qkey.is_empty() {
                        continue;
                    }
                    let fname = sanitize_filename(
                        f.get("filename")
                            .and_then(Value::as_str)
                            .unwrap_or("mediafire_file"),
                    );
                    let fsize = json_u64(f.get("size"));
                    let file_page = format!(
                        "https://www.mediafire.com/file/{qkey}/{}/file",
                        utf8_percent_encode(&fname, NON_ALPHANUMERIC)
                    );
                    entries.push((file_page, fname, fsize));
                }

                let pkg = format!("MediaFire ({folder_key})");
                let client_arc = Arc::new(client.clone());
                let pkg_ref = &pkg;
                let entry_count = entries.len();
                let resolved_results: Vec<Result<GrabbedItem, ResolverError>> =
                    stream::iter(entries)
                        .map(|(file_page, _fname, fsize)| {
                            let cli = Arc::clone(&client_arc);
                            let mut sub_jar = build_initial_jar(ctx, &file_page);
                            async move {
                                let mut item =
                                    resolve_mediafire_file(&file_page, &cli, ctx, &mut sub_jar)
                                        .await?;
                                if item.size_bytes == 0 && fsize > 0 {
                                    item.size_bytes = fsize;
                                }
                                item.package_name = pkg_ref.clone();
                                Ok(item)
                            }
                        })
                        .buffer_unordered(4)
                        .collect()
                        .await;

                let mut items = Vec::with_capacity(entry_count);
                for res in resolved_results {
                    match res {
                        Ok(it) => items.push(it),
                        Err(cd @ ResolverError::HostCooldownDetected { .. }) => return Err(cd),
                        Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
                        Err(e) => items.push(make_error_item(
                            url,
                            &pkg,
                            &redact_err_for_ctx(&e.to_string(), ctx),
                            Some(true),
                        )),
                    }
                }
                if !items.is_empty() {
                    return Ok(items);
                }
            }
        }
    }

    match resolve_mediafire_file(url, &client, ctx, &mut jar).await {
        Ok(item) => Ok(vec![item]),
        Err(cd @ ResolverError::HostCooldownDetected { .. }) => Err(cd),
        Err(e @ ResolverError::ProxyRequired(_)) => Err(e),
        Err(ResolverError::BlockedInternal(_)) => Ok(vec![blocked_error_item(url, "MediaFire")]),
        Err(e) => Ok(vec![make_error_item(
            url,
            "MediaFire",
            &format!(
                "MediaFire error: {}",
                redact_err_for_ctx(&e.to_string(), ctx)
            ),
            Some(true),
        )]),
    }
}

// ── 2. GoFile ──────────────────────────────────────────────────────────────────────────────

const GOFILE_WT_FALLBACK: &str = "4fd6sg89d7s6";
const GOFILE_WT_TTL: Duration = Duration::from_secs(3600);
const GOFILE_TOKEN_TTL: Duration = Duration::from_secs(600);
const GOFILE_PROXY_CACHE_MAX: usize = 64;

fn gofile_wt_cache() -> &'static Mutex<(Option<Instant>, String)> {
    static CACHE: OnceLock<Mutex<(Option<Instant>, String)>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new((None, GOFILE_WT_FALLBACK.to_string())))
}

fn gofile_token_cache() -> &'static Mutex<HashMap<String, (Instant, String)>> {
    static CACHE: OnceLock<Mutex<HashMap<String, (Instant, String)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

async fn get_gofile_token(
    client: &wreq::Client,
    origin_url: &str,
    ctx: &ResolverContext,
    force_refresh: bool,
) -> Result<String, ResolverError> {
    let norm_proxy = ctx
        .proxy_url
        .as_deref()
        .and_then(normalize_proxy_url)
        .unwrap_or_default();
    let eff_local = if norm_proxy.is_empty() {
        ctx.local_address
            .as_deref()
            .map(str::trim)
            .map(|s| s.trim_matches(|c| c == '[' || c == ']'))
            .filter(|s| !s.is_empty())
            .unwrap_or("")
    } else {
        ""
    };
    let cache_key = format!("{norm_proxy}|{eff_local}");
    if !force_refresh {
        let mut guard = gofile_token_cache().lock();
        guard.retain(|_, (ts, _)| ts.elapsed() < GOFILE_TOKEN_TTL);
        if let Some((ts, tok)) = guard.get(&cache_key)
            && !tok.is_empty()
            && ts.elapsed() < GOFILE_TOKEN_TTL
        {
            return Ok(tok.clone());
        }
    }

    let accounts_url = "https://api.gofile.io/accounts";
    check_proxy_hop(ctx, origin_url, accounts_url)?;
    let resp = client
        .post(accounts_url)
        .header(http::header::USER_AGENT, DEFAULT_USER_AGENT)
        .send()
        .await
        .map_err(|e| ResolverError::Other(redact_err_for_ctx(&e.to_string(), ctx)))?;
    let status = resp.status().as_u16();
    let body = try_read_bounded_text(resp, 512 * 1024).await?;
    let Ok(val) = serde_json::from_str::<Value>(&body) else {
        if let Some(gate) = detect_captcha_or_challenge(&body, status) {
            return Err(ResolverError::Other(gate));
        }
        return Err(ResolverError::Other(format!(
            "GoFile API returned HTTP {status}"
        )));
    };
    let token = val
        .pointer("/data/token")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if token.is_empty() {
        return Err(ResolverError::Other(
            "Could not acquire GoFile guest token".into(),
        ));
    }

    let mut guard = gofile_token_cache().lock();
    guard.retain(|_, (ts, _)| ts.elapsed() < GOFILE_TOKEN_TTL);
    if !guard.contains_key(&cache_key)
        && guard.len() >= GOFILE_PROXY_CACHE_MAX
        && let Some(oldest_key) = guard
            .iter()
            .min_by_key(|(_, (ts, _))| *ts)
            .map(|(k, _)| k.clone())
    {
        guard.remove(&oldest_key);
    }
    guard.insert(cache_key, (Instant::now(), token.clone()));
    Ok(token)
}

async fn get_gofile_wt(
    client: &wreq::Client,
    origin_url: &str,
    ctx: &ResolverContext,
    force_refresh: bool,
) -> Result<String, ResolverError> {
    static WT_RE: OnceLock<Regex> = OnceLock::new();
    let fallback = {
        let guard = gofile_wt_cache().lock();
        if !force_refresh
            && let Some(ts) = guard.0
            && ts.elapsed() < GOFILE_WT_TTL
        {
            return Ok(guard.1.clone());
        }
        guard.1.clone()
    };

    let cfg_url = "https://gofile.io/dist/js/config.js";
    check_proxy_hop(ctx, origin_url, cfg_url)?;
    if let Ok(resp) = client
        .get(cfg_url)
        .header(http::header::USER_AGENT, DEFAULT_USER_AGENT)
        .send()
        .await
        && resp.status().as_u16() == 200
        && let Ok(txt) = try_read_bounded_text(resp, 256 * 1024).await
    {
        let re = WT_RE
            .get_or_init(|| Regex::new(r#"wt\s*[:=]\s*["']([A-Za-z0-9_-]{8,32})["']"#).unwrap());
        if let Some(caps) = re.captures(&txt) {
            let wt = caps[1].to_string();
            let mut guard = gofile_wt_cache().lock();
            *guard = (Some(Instant::now()), wt.clone());
            return Ok(wt);
        }
    }
    Ok(fallback)
}

/// Convert a GoFile API v2 `/contents/{cid}` JSON payload into `GrabbedItem`s.
pub fn parse_gofile_response(
    data: &Value,
    token: &str,
    page_url: &str,
    force_fragment: bool,
) -> Vec<GrabbedItem> {
    if data.get("status").and_then(Value::as_str) != Some("ok") {
        return Vec::new();
    }
    let root = data.get("data").unwrap_or(&Value::Null);
    let pkg_name = sanitize_filename(root.get("name").and_then(Value::as_str).unwrap_or("GoFile"));

    let entries: Vec<&Value> = match root.get("children") {
        Some(Value::Array(arr)) => arr.iter().collect(),
        Some(Value::Object(map)) => map.values().collect(),
        _ => Vec::new(),
    };

    let mut headers = HashMap::new();
    headers.insert("Cookie".into(), format!("accountToken={token}"));

    let mut items = Vec::new();
    for child in &entries {
        if child.get("type").and_then(Value::as_str) == Some("folder") {
            continue;
        }
        let link = child
            .get("link")
            .or_else(|| child.get("directLink"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if link.is_empty() || link.chars().any(char::is_control) || !is_valid_remote_http_url(link)
        {
            continue;
        }
        let fname = sanitize_filename(
            child
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&filename_from_url(link, "")),
        );
        let size = json_u64(child.get("size"));
        let child_id = child.get("id").and_then(Value::as_str).unwrap_or("").trim();
        let item_url = if (entries.len() > 1 || force_fragment) && !child_id.is_empty() {
            format!("{page_url}#{child_id}")
        } else if entries.len() > 1 {
            link.to_string()
        } else {
            page_url.to_string()
        };
        let mime = child.get("mimetype").and_then(Value::as_str).unwrap_or("");
        items.push(make_direct_item(
            &item_url,
            link,
            &fname,
            &pkg_name,
            size,
            true,
            mime,
            headers.clone(),
            "gofile",
        ));
    }
    items
}

fn is_valid_gofile_cid(cid: &str) -> bool {
    !cid.is_empty()
        && cid.len() <= 128
        && cid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn gofile_subfolders(payload: &Value) -> Vec<String> {
    let entries: Vec<&Value> = match payload.pointer("/data/children") {
        Some(Value::Array(arr)) => arr.iter().collect(),
        Some(Value::Object(map)) => map.values().collect(),
        _ => Vec::new(),
    };
    entries
        .into_iter()
        .filter(|c| c.get("type").and_then(Value::as_str) == Some("folder"))
        .filter_map(|c| {
            c.get("code")
                .or_else(|| c.get("id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| is_valid_gofile_cid(s))
                .map(str::to_string)
        })
        .collect()
}

/// Resolve a GoFile `/d/{cid}` share with cached guest token, dynamic `wt`, 401/403 retry,
/// password check, and BFS subfolder traversal (depth <= 3, cap 200 files).
pub async fn resolve_gofile(
    url: &str,
    ctx: &ResolverContext,
) -> Result<Vec<GrabbedItem>, ResolverError> {
    static ID_RE: OnceLock<Regex> = OnceLock::new();
    let Ok(parsed) = Url::parse(url) else {
        return Ok(Vec::new());
    };
    let id_re = ID_RE.get_or_init(|| Regex::new(r"^/d/([a-zA-Z0-9_-]+)").unwrap());
    let Some(caps) = id_re.captures(parsed.path()) else {
        return Ok(Vec::new());
    };
    let content_id = caps[1].to_string();
    let wanted_child = parsed.fragment().unwrap_or("").trim().to_string();
    let clean_page_url = url.split('#').next().unwrap_or(url).to_string();

    let client = build_resolver_client(url, ctx, 15)?;
    let mut token = match get_gofile_token(&client, url, ctx, false).await {
        Ok(t) => t,
        Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
        Err(e) => {
            return Ok(vec![make_error_item(
                url,
                "GoFile",
                &e.to_string(),
                Some(true),
            )]);
        }
    };
    let mut wt = get_gofile_wt(&client, url, ctx, false).await?;

    let fetch_contents = |cid: String, tok: String, wt_val: String| {
        let cli = client.clone();
        let proxy = ctx.proxy_url.clone();
        let ctx_ref = ctx.clone();
        let origin_s = url.to_string();
        async move {
            if !is_valid_gofile_cid(&cid) {
                return Err(ResolverError::Other(
                    "Invalid GoFile content identifier".into(),
                ));
            }
            let endpoint = format!(
                "https://api.gofile.io/contents/{}?wt={}",
                utf8_percent_encode(&cid, NON_ALPHANUMERIC),
                utf8_percent_encode(&wt_val, NON_ALPHANUMERIC)
            );
            check_proxy_hop(&ctx_ref, &origin_s, &endpoint)?;
            let r = cli
                .get(&endpoint)
                .header(http::header::USER_AGENT, DEFAULT_USER_AGENT)
                .header(http::header::AUTHORIZATION, format!("Bearer {tok}"))
                .send()
                .await
                .map_err(|e| map_net_err(map_wreq_error(e, proxy.as_deref())))?;
            let code = r.status().as_u16();
            let txt = try_read_bounded_text(r, MAX_RESOLVER_HTML_BYTES).await?;
            let js = serde_json::from_str::<Value>(&txt).ok();
            Ok::<(Option<Value>, u16), ResolverError>((js, code))
        }
    };

    let (mut res_json, mut res_status) =
        match fetch_contents(content_id.clone(), token.clone(), wt.clone()).await {
            Ok(v) => v,
            Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
            Err(ResolverError::BlockedInternal(_)) => {
                return Ok(vec![blocked_error_item(url, "GoFile")]);
            }
            Err(e) => {
                return Ok(vec![make_error_item(
                    url,
                    "GoFile",
                    &format!("GoFile error: {}", redact_err_for_ctx(&e.to_string(), ctx)),
                    Some(true),
                )]);
            }
        };

    let res_stat_str = res_json
        .as_ref()
        .and_then(|v| v.get("status"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if (matches!(
        res_stat_str,
        "error-notAuth" | "error-auth" | "error-token" | "error-wt" | "error-badRequest"
    ) || matches!(res_status, 401 | 403)
        || (res_json.is_none() && res_status >= 400))
        && let Ok(new_tok) = get_gofile_token(&client, url, ctx, true).await
    {
        token = new_tok;
        wt = get_gofile_wt(&client, url, ctx, true).await?;
        match fetch_contents(content_id.clone(), token.clone(), wt.clone()).await {
            Ok((j2, s2)) => {
                res_json = j2;
                res_status = s2;
            }
            Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
            Err(_) => {}
        }
    }

    let Some(root_json) = res_json else {
        return Ok(vec![make_error_item(
            url,
            "GoFile",
            &format!("GoFile contents returned non-JSON HTTP {res_status}"),
            Some(true),
        )]);
    };

    let root_data = root_json.get("data").unwrap_or(&Value::Null);
    let pw_stat = root_data
        .get("passwordStatus")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let has_pw = root_data
        .get("password")
        .map(|v| match v {
            Value::Bool(b) => *b,
            Value::String(s) => !s.is_empty(),
            _ => false,
        })
        .unwrap_or(false);
    if has_pw && matches!(pw_stat.as_str(), "passwordrequired" | "passwordwrong") {
        return Ok(vec![make_error_item(
            url,
            "GoFile",
            "GoFile folder is password-protected — click 'Verify in App' to unlock and download.",
            Some(true),
        )]);
    }

    let root_pkg = sanitize_filename(
        root_data
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("GoFile"),
    );
    let mut items = parse_gofile_response(
        &root_json,
        &token,
        &clean_page_url,
        !wanted_child.is_empty(),
    );

    // BFS nested subfolders (depth <= 3, total files <= 200)
    let mut visited = HashSet::new();
    visited.insert(content_id.clone());
    let mut queue = VecDeque::new();
    for sub in gofile_subfolders(&root_json) {
        if visited.insert(sub.clone()) {
            queue.push_back((sub, 1usize));
        }
    }
    while let Some((sub_id, depth)) = queue.pop_front() {
        if items.len() >= 200 {
            break;
        }
        let sub_json = match fetch_contents(sub_id, token.clone(), wt.clone()).await {
            Ok((Some(j), _)) => j,
            Ok((None, _)) => continue,
            Err(ResolverError::ProxyRequired(m)) => return Err(ResolverError::ProxyRequired(m)),
            Err(_) => continue,
        };
        if sub_json.get("status").and_then(Value::as_str) != Some("ok") {
            continue;
        }
        for mut sit in parse_gofile_response(&sub_json, &token, &clean_page_url, true) {
            sit.package_name = root_pkg.clone();
            items.push(sit);
            if items.len() >= 200 {
                break;
            }
        }
        if depth < 3 {
            for child_sub in gofile_subfolders(&sub_json) {
                if visited.insert(child_sub.clone()) {
                    queue.push_back((child_sub, depth + 1));
                }
            }
        }
    }

    if !items.is_empty() {
        if !wanted_child.is_empty() {
            let suffix = format!("#{wanted_child}");
            let matched: Vec<GrabbedItem> = items
                .into_iter()
                .filter(|it| it.url.ends_with(&suffix))
                .collect();
            if !matched.is_empty() {
                return Ok(matched);
            }
            return Ok(vec![make_error_item(
                url,
                "GoFile",
                &format!("GoFile item #{wanted_child} was not found in this folder."),
                Some(true),
            )]);
        }
        return Ok(items);
    }

    let status_str = root_json
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    Ok(vec![make_error_item(
        url,
        "GoFile",
        &format!("GoFile returned status: {status_str}"),
        Some(true),
    )])
}

// ── 3. Pixeldrain ──────────────────────────────────────────────────────────────────────────

/// Resolve a Pixeldrain `/u/{fid}` file or `/l/{lid}` list.
pub async fn resolve_pixeldrain(
    url: &str,
    ctx: &ResolverContext,
) -> Result<Vec<GrabbedItem>, ResolverError> {
    static FILE_RE: OnceLock<Regex> = OnceLock::new();
    static LIST_RE: OnceLock<Regex> = OnceLock::new();
    let Ok(parsed) = Url::parse(url) else {
        return Ok(Vec::new());
    };
    let client = build_resolver_client(url, ctx, 12)?;
    let mut jar = build_initial_jar(ctx, url);
    let mut base_hdrs = HashMap::new();
    base_hdrs.insert("User-Agent".into(), DEFAULT_USER_AGENT.into());

    let file_re = FILE_RE.get_or_init(|| Regex::new(r"^/u/([a-zA-Z0-9_-]+)").unwrap());
    if let Some(caps) = file_re.captures(parsed.path()) {
        let fid = &caps[1];
        let direct = format!("https://pixeldrain.com/api/file/{fid}?download");
        let info_url = format!("https://pixeldrain.com/api/file/{fid}/info");
        let resp = match send_get_single(&client, url, &info_url, &base_hdrs, ctx, &mut jar).await {
            Ok(r) => r,
            Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
            Err(ResolverError::BlockedInternal(_)) => {
                return Ok(vec![blocked_error_item(url, "Pixeldrain")]);
            }
            Err(e) => {
                return Ok(vec![make_error_item(
                    url,
                    "Pixeldrain",
                    &format!(
                        "Pixeldrain error: {}",
                        redact_err_for_ctx(&e.to_string(), ctx)
                    ),
                    Some(true),
                )]);
            }
        };
        let status = resp.status().as_u16();
        let ctype = resp
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let retry_after = resp
            .headers()
            .get(http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let body = match try_read_bounded_text(resp, MAX_RESOLVER_HTML_BYTES).await {
            Ok(b) => b,
            Err(e) => {
                return Ok(vec![make_error_item(
                    url,
                    "Pixeldrain",
                    &format!(
                        "Pixeldrain error: {}",
                        redact_err_for_ctx(&e.to_string(), ctx)
                    ),
                    Some(true),
                )]);
            }
        };

        if matches!(status, 401 | 403 | 429) || ctype.contains("html") {
            let gate = detect_captcha_or_challenge(&body, status);
            if gate.is_none() && status == 429 {
                let wait_ra = retry_after
                    .as_deref()
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .map(|v| v.max(5))
                    .or_else(|| parse_host_cooldown_seconds(&body, false))
                    .unwrap_or(3600);
                let exact = retry_after
                    .as_deref()
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .is_some();
                let msg = format!(
                    "Pixeldrain rate limit active (wait {}).",
                    format_wait_duration(wait_ra)
                );
                if ctx.raise_on_cooldown {
                    return Err(ResolverError::cooldown("pixeldrain", wait_ra, msg, exact));
                }
                return Ok(vec![make_error_item(url, "Pixeldrain", &msg, Some(true))]);
            }
            if gate.is_none()
                && let Some(cd) =
                    check_html_cooldown(&body, "pixeldrain", "Pixeldrain", ctx.raise_on_cooldown)?
            {
                return Ok(vec![make_error_item(url, "Pixeldrain", &cd, Some(true))]);
            }
            return Ok(vec![make_error_item(
                url,
                "Pixeldrain",
                gate.as_deref().unwrap_or(&format!(
                    "Pixeldrain limit/gate active (HTTP {status}). Open in app to verify or wait for cooldown."
                )),
                Some(true),
            )]);
        }
        if status == 404 {
            return Ok(vec![make_error_item(
                url,
                "Pixeldrain",
                "Pixeldrain file not found (HTTP 404).",
                Some(false),
            )]);
        }
        let info: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        if info.get("value").and_then(Value::as_str) == Some("file_not_found") {
            return Ok(vec![make_error_item(
                url,
                "Pixeldrain",
                "Pixeldrain file not found.",
                Some(false),
            )]);
        }
        if info.get("value").and_then(Value::as_str) == Some("captcha_required") {
            let msg = info
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("captcha required");
            return Ok(vec![make_error_item(
                url,
                "Pixeldrain",
                &format!(
                    "Pixeldrain limit/CAPTCHA active ({msg}). Open in app or wait for cooldown."
                ),
                Some(true),
            )]);
        }
        let ok_flag = info.get("success").and_then(Value::as_bool).unwrap_or(true);
        if ok_flag
            && let Some(name) = info
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
        {
            let mut dl_hdrs = HashMap::new();
            let ck = scoped_cookie_header(&jar, &direct, url);
            if !ck.is_empty() {
                dl_hdrs.insert("Cookie".into(), ck);
            }
            return Ok(vec![make_direct_item(
                url,
                &direct,
                &sanitize_filename(name),
                "Pixeldrain",
                json_u64(info.get("size")),
                true,
                info.get("mime_type").and_then(Value::as_str).unwrap_or(""),
                dl_hdrs,
                "pixeldrain",
            )]);
        }
        // Fallback probe of direct endpoint
        let mut probe_hdrs = base_hdrs.clone();
        let ck_probe = scoped_cookie_header(&jar, &direct, url);
        if !ck_probe.is_empty() {
            probe_hdrs.insert("Cookie".into(), ck_probe);
        }
        match probe_resolved_direct(&client, url, &direct, &probe_hdrs, ctx).await {
            Ok(pinfo) if !pinfo.is_html && pinfo.status_code < 400 => {
                let fname = if pinfo.filename.is_empty() {
                    format!("{fid}.bin")
                } else {
                    pinfo.filename
                };
                let mut extra_p = HashMap::new();
                if let Some(ck) = probe_hdrs.get("Cookie") {
                    extra_p.insert("Cookie".into(), ck.clone());
                }
                let final_hdrs = finalize_probed_headers(
                    &jar,
                    extra_p,
                    &direct,
                    &pinfo.final_url,
                    &pinfo.resolved_cookie_header,
                );
                return Ok(vec![make_direct_item(
                    url,
                    &pinfo.final_url,
                    &fname,
                    "Pixeldrain",
                    pinfo.content_length,
                    pinfo.supports_range,
                    &pinfo.content_type,
                    final_hdrs,
                    "pixeldrain",
                )]);
            }
            Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
            Err(ResolverError::BlockedInternal(_)) => {
                return Ok(vec![blocked_error_item(url, "Pixeldrain")]);
            }
            _ => {}
        }
        return Ok(vec![make_error_item(
            url,
            "Pixeldrain",
            "Pixeldrain returned a webpage or unavailable file — click 'Verify in App' to download.",
            Some(true),
        )]);
    }

    let list_re = LIST_RE.get_or_init(|| Regex::new(r"^/l/([a-zA-Z0-9_-]+)").unwrap());
    if let Some(caps) = list_re.captures(parsed.path()) {
        let lid = &caps[1];
        let api_url = format!("https://pixeldrain.com/api/list/{lid}");
        let resp = match send_get_single(&client, url, &api_url, &base_hdrs, ctx, &mut jar).await {
            Ok(r) => r,
            Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
            Err(ResolverError::BlockedInternal(_)) => {
                return Ok(vec![blocked_error_item(url, "Pixeldrain")]);
            }
            Err(e) => {
                return Ok(vec![make_error_item(
                    url,
                    "Pixeldrain",
                    &format!(
                        "Pixeldrain list error: {}",
                        redact_err_for_ctx(&e.to_string(), ctx)
                    ),
                    Some(true),
                )]);
            }
        };
        let status = resp.status().as_u16();
        let body = match try_read_bounded_text(resp, MAX_RESOLVER_HTML_BYTES).await {
            Ok(b) => b,
            Err(e) => {
                return Ok(vec![make_error_item(
                    url,
                    "Pixeldrain",
                    &format!(
                        "Pixeldrain list error: {}",
                        redact_err_for_ctx(&e.to_string(), ctx)
                    ),
                    Some(true),
                )]);
            }
        };
        let Ok(data) = serde_json::from_str::<Value>(&body) else {
            return Ok(vec![make_error_item(
                url,
                "Pixeldrain",
                &format!("Pixeldrain returned non-JSON HTTP {status}"),
                Some(true),
            )]);
        };
        let title = sanitize_filename(
            data.get("title")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&format!("Pixeldrain ({lid})")),
        );
        let mut items = Vec::new();
        if let Some(files) = data.get("files").and_then(Value::as_array) {
            for f in files {
                let Some(fid) = f
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let fname = sanitize_filename(
                    f.get("name")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or(&format!("{fid}.bin")),
                );
                let dl_url = format!("https://pixeldrain.com/api/file/{fid}?download");
                let mut item_hdrs = HashMap::new();
                let ck = scoped_cookie_header(&jar, &dl_url, url);
                if !ck.is_empty() {
                    item_hdrs.insert("Cookie".into(), ck);
                }
                items.push(make_direct_item(
                    &format!("https://pixeldrain.com/u/{fid}"),
                    &dl_url,
                    &fname,
                    &title,
                    json_u64(f.get("size")),
                    true,
                    f.get("mime_type").and_then(Value::as_str).unwrap_or(""),
                    item_hdrs,
                    "pixeldrain",
                ));
            }
        }
        if !items.is_empty() {
            return Ok(items);
        }
    }

    Ok(Vec::new())
}

// ── 4. Buzzheavier (`buzzheavier.com`, `bzzhr.co`) ─────────────────────────────────────────

/// Extract the signed HTMX `hx-get` download path and page `<title>` filename from Buzzheavier HTML.
pub fn parse_buzzheavier_hx_get(html_text: &str) -> (Option<String>, String) {
    static HX_RE: OnceLock<Regex> = OnceLock::new();
    static TITLE_RE: OnceLock<Regex> = OnceLock::new();
    let hx_re = HX_RE
        .get_or_init(|| Regex::new(r#"hx-get=["']([^"']*/download(?:\?[^"']+)?)["']"#).unwrap());
    let title_re = TITLE_RE.get_or_init(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap());
    let hx_path = hx_re
        .captures(html_text)
        .and_then(|c| c.get(1))
        .map(|m| html_unescape(m.as_str()));
    let title_name = title_re
        .captures(html_text)
        .and_then(|c| c.get(1))
        .map(|m| sanitize_filename(&html_unescape(m.as_str().trim())))
        .unwrap_or_default();
    (hx_path, title_name)
}

/// Resolve a Buzzheavier / `bzzhr.co` share via its HTMX `hx-get` + `HX-Request: true` flow.
pub async fn resolve_buzzheavier(
    url: &str,
    ctx: &ResolverContext,
) -> Result<Vec<GrabbedItem>, ResolverError> {
    let Ok(parsed) = Url::parse(url) else {
        return Ok(Vec::new());
    };
    let segs: Vec<&str> = parsed
        .path()
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if segs.is_empty() {
        return Ok(Vec::new());
    }
    let fid = if segs[0].eq_ignore_ascii_case("f") && segs.len() >= 2 {
        segs[1]
    } else {
        segs[0]
    };
    let origin = format!(
        "{}://{}",
        parsed.scheme(),
        parsed.host_str().unwrap_or("buzzheavier.com")
    );
    let page_url = format!("{origin}/{fid}");

    let client = build_resolver_client(url, ctx, 15)?;
    let mut jar = build_initial_jar(ctx, url);
    let page_hdrs = browser_headers("https://buzzheavier.com/");
    let res = match fetch_html_or_direct(
        &client,
        url,
        url,
        "Buzzheavier",
        &page_hdrs,
        ctx,
        &mut jar,
        MAX_RESOLVER_HTML_BYTES,
    )
    .await
    {
        Ok(v) => v,
        Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
        Err(ResolverError::BlockedInternal(_)) => {
            return Ok(vec![blocked_error_item(url, "Buzzheavier")]);
        }
        Err(e) => {
            return Ok(vec![make_error_item(
                url,
                "Buzzheavier",
                &format!(
                    "Buzzheavier error: {}",
                    redact_err_for_ctx(&e.to_string(), ctx)
                ),
                Some(true),
            )]);
        }
    };
    if let Some(item) = res.direct_item {
        return Ok(vec![item]);
    }
    if let Some(gate) = detect_captcha_or_challenge(&res.html, res.status_code) {
        return Ok(vec![make_error_item(url, "Buzzheavier", &gate, Some(true))]);
    }
    if let Some(cd) = check_html_cooldown(
        &res.html,
        "buzzheavier",
        "Buzzheavier",
        ctx.raise_on_cooldown,
    )? {
        return Ok(vec![make_error_item(url, "Buzzheavier", &cd, Some(true))]);
    }
    if res.status_code == 404 {
        return Ok(vec![make_error_item(
            url,
            "Buzzheavier",
            "Buzzheavier file not found (HTTP 404).",
            Some(false),
        )]);
    }

    let eff_url = if res.final_url.is_empty() {
        url.to_string()
    } else {
        res.final_url
    };
    let eff_origin = Url::parse(&eff_url)
        .ok()
        .and_then(|u| u.host_str().map(|h| format!("{}://{h}", u.scheme())))
        .unwrap_or(origin);

    let (hx_path, fallback_name) = parse_buzzheavier_hx_get(&res.html);
    let dl_endpoint = hx_path
        .as_deref()
        .and_then(|p| resolve_relative_url(&eff_url, p))
        .unwrap_or_else(|| format!("{eff_origin}/{fid}/download"));

    let mut dl_hdrs = HashMap::new();
    dl_hdrs.insert("User-Agent".into(), DEFAULT_USER_AGENT.into());
    dl_hdrs.insert("Referer".into(), eff_url.clone());
    dl_hdrs.insert("HX-Request".into(), "true".into());
    dl_hdrs.insert("HX-Current-URL".into(), eff_url.clone());

    let dl_r = match send_get_single(&client, url, &dl_endpoint, &dl_hdrs, ctx, &mut jar).await {
        Ok(r) => r,
        Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
        Err(ResolverError::BlockedInternal(_)) => {
            return Ok(vec![blocked_error_item(url, "Buzzheavier")]);
        }
        Err(e) => {
            return Ok(vec![make_error_item(
                url,
                "Buzzheavier",
                &format!(
                    "Buzzheavier error: {}",
                    redact_err_for_ctx(&e.to_string(), ctx)
                ),
                Some(true),
            )]);
        }
    };

    let raw_direct = dl_r
        .headers()
        .get("hx-redirect")
        .or_else(|| dl_r.headers().get(http::header::LOCATION))
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string());

    if raw_direct.is_none() && (200..300).contains(&dl_r.status().as_u16()) {
        let (is_html, is_attach, ctype, fname, clen, supports_range) =
            extract_direct_meta(&dl_r, &dl_endpoint);
        if !is_html && (is_attach || (!ctype.is_empty() && !ctype.starts_with("text/"))) {
            let mut extra_s = HashMap::new();
            extra_s.insert("Referer".into(), eff_url.clone());
            crate::strip_https_referer_on_http_target(&mut extra_s, &dl_endpoint);
            let ck_s = scoped_cookie_header(&jar, &dl_endpoint, &eff_url);
            if !ck_s.is_empty() {
                extra_s.insert("Cookie".into(), ck_s);
            }
            let out_name = if !fname.is_empty() && fname != "download" {
                fname
            } else if !fallback_name.is_empty() {
                fallback_name
            } else {
                format!("{fid}.bin")
            };
            return Ok(vec![make_direct_item(
                url,
                &dl_endpoint,
                &out_name,
                "Buzzheavier",
                clen,
                supports_range,
                &ctype,
                extra_s,
                "buzzheavier",
            )]);
        }
    }

    let Some(raw_dir) = raw_direct.filter(|s| !s.is_empty()) else {
        return Ok(vec![make_error_item(
            url,
            "Buzzheavier",
            "Buzzheavier did not return a CDN download redirect.",
            Some(true),
        )]);
    };
    let direct = resolve_relative_url(&eff_url, &raw_dir).unwrap_or(raw_dir);
    let d_trim = direct.trim_end_matches('/');
    if d_trim == page_url.trim_end_matches('/')
        || d_trim == url.trim_end_matches('/')
        || d_trim == eff_url.trim_end_matches('/')
    {
        return Ok(vec![make_error_item(
            url,
            "Buzzheavier",
            "Buzzheavier rejected the signed download request (token expired or browser verification needed).",
            Some(true),
        )]);
    }

    let mut extra = HashMap::new();
    extra.insert("Referer".into(), eff_url.clone());
    let ck = scoped_cookie_header(&jar, &direct, &eff_url);
    if !ck.is_empty() {
        extra.insert("Cookie".into(), ck);
    }
    match probe_resolved_direct(&client, url, &direct, &extra, ctx).await {
        Ok(info) if !info.is_html && info.status_code < 400 => {
            let out_name = if !info.filename.is_empty() && info.filename != "download" {
                info.filename
            } else if !fallback_name.is_empty() {
                fallback_name
            } else {
                format!("{fid}.bin")
            };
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
                &out_name,
                "Buzzheavier",
                info.content_length,
                info.supports_range,
                &info.content_type,
                final_hdrs,
                "buzzheavier",
            )])
        }
        Ok(info) => Ok(vec![make_error_item(
            url,
            "Buzzheavier",
            &format!(
                "Buzzheavier CDN returned HTTP {} (link gated or expired).",
                info.status_code
            ),
            Some(true),
        )]),
        Err(e @ ResolverError::ProxyRequired(_)) => Err(e),
        Err(ResolverError::BlockedInternal(_)) => Ok(vec![blocked_error_item(url, "Buzzheavier")]),
        Err(e) => Ok(vec![make_error_item(
            url,
            "Buzzheavier",
            &format!(
                "Buzzheavier error: {}",
                redact_err_for_ctx(&e.to_string(), ctx)
            ),
            Some(true),
        )]),
    }
}

// ── 5. KrakenFiles ─────────────────────────────────────────────────────────────────────────

/// Extract `(action_url, token, filename)` from a KrakenFiles HTML page (`form#dl-form`).
pub fn parse_krakenfiles_html(
    html_text: &str,
    page_url: &str,
) -> (Option<String>, Option<String>, String) {
    let doc = Html::parse_document(html_text);
    let Ok(form_sel) = Selector::parse("form#dl-form") else {
        return (None, None, String::new());
    };
    let Some(form) = doc.select(&form_sel).next() else {
        return (None, None, String::new());
    };
    let action_raw = form.value().attr("action").unwrap_or("").trim();
    let action = if action_raw.is_empty() {
        None
    } else {
        resolve_relative_url(page_url, action_raw)
    };
    let token = Selector::parse(r#"input[name="token"]"#)
        .ok()
        .and_then(|sel| form.select(&sel).next())
        .and_then(|el| el.value().attr("value"))
        .map(|v| v.trim().to_string())
        .filter(|s| !s.is_empty());

    let fname = Selector::parse("h5.coin-name, .file-name, title")
        .ok()
        .and_then(|sel| doc.select(&sel).next())
        .map(|el| {
            let txt: String = el.text().collect();
            sanitize_filename(txt.trim())
        })
        .unwrap_or_default();

    (action, token, fname)
}

/// Resolve a KrakenFiles link by posting its `form#dl-form` token and probing the returned JSON `url`.
pub async fn resolve_krakenfiles(
    url: &str,
    ctx: &ResolverContext,
) -> Result<Vec<GrabbedItem>, ResolverError> {
    let client = build_resolver_client(url, ctx, 15)?;
    let mut jar = build_initial_jar(ctx, url);
    let hdrs = browser_headers(url);
    let res = match fetch_html_or_direct(
        &client,
        url,
        url,
        "Krakenfiles",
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
            return Ok(vec![blocked_error_item(url, "Krakenfiles")]);
        }
        Err(e) => {
            return Ok(vec![make_error_item(
                url,
                "Krakenfiles",
                &format!(
                    "Krakenfiles error: {}",
                    redact_err_for_ctx(&e.to_string(), ctx)
                ),
                Some(true),
            )]);
        }
    };
    if let Some(item) = res.direct_item {
        return Ok(vec![item]);
    }
    if let Some(gate) = detect_captcha_or_challenge(&res.html, res.status_code) {
        return Ok(vec![make_error_item(url, "Krakenfiles", &gate, Some(true))]);
    }
    if let Some(cd) = check_html_cooldown(
        &res.html,
        "krakenfiles",
        "Krakenfiles",
        ctx.raise_on_cooldown,
    )? {
        return Ok(vec![make_error_item(url, "Krakenfiles", &cd, Some(true))]);
    }

    let (action_opt, token_opt, fname) = parse_krakenfiles_html(&res.html, &res.final_url);
    let (Some(action), Some(token)) = (action_opt, token_opt) else {
        return Ok(vec![make_error_item(
            url,
            "Krakenfiles",
            "Could not find Krakenfiles download token",
            Some(true),
        )]);
    };

    let mut post_hdrs = HashMap::new();
    post_hdrs.insert("User-Agent".into(), DEFAULT_USER_AGENT.into());
    post_hdrs.insert("Referer".into(), res.final_url.clone());
    post_hdrs.insert("X-Requested-With".into(), "XMLHttpRequest".into());

    let (post_r, _) = match send_post_form(
        &client,
        url,
        &action,
        &[("token".into(), token)],
        &post_hdrs,
        true,
        ctx,
        &mut jar,
    )
    .await
    {
        Ok(v) => v,
        Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
        Err(ResolverError::BlockedInternal(_)) => {
            return Ok(vec![blocked_error_item(url, "Krakenfiles")]);
        }
        Err(e) => {
            return Ok(vec![make_error_item(
                url,
                "Krakenfiles",
                &format!(
                    "Krakenfiles error: {}",
                    redact_err_for_ctx(&e.to_string(), ctx)
                ),
                Some(true),
            )]);
        }
    };
    let post_status = post_r.status().as_u16();
    let post_txt = match try_read_bounded_text(post_r, 512 * 1024).await {
        Ok(t) => t,
        Err(e) => {
            return Ok(vec![make_error_item(
                url,
                "Krakenfiles",
                &format!(
                    "Krakenfiles error: {}",
                    redact_err_for_ctx(&e.to_string(), ctx)
                ),
                Some(true),
            )]);
        }
    };
    let Ok(data) = serde_json::from_str::<Value>(&post_txt) else {
        let gate2 = detect_captcha_or_challenge(&post_txt, post_status);
        return Ok(vec![make_error_item(
            url,
            "Krakenfiles",
            gate2
                .as_deref()
                .unwrap_or(&format!("Krakenfiles returned non-JSON HTTP {post_status}")),
            Some(true),
        )]);
    };
    let raw_direct = data.get("url").and_then(Value::as_str).unwrap_or("").trim();
    if raw_direct.is_empty() {
        let st = data
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("no url");
        return Ok(vec![make_error_item(
            url,
            "Krakenfiles",
            &format!("Krakenfiles returned: {st}"),
            Some(true),
        )]);
    }
    let direct =
        resolve_relative_url(&res.final_url, raw_direct).unwrap_or_else(|| raw_direct.to_string());
    let mut extra = HashMap::new();
    extra.insert("Referer".into(), res.final_url.clone());
    let ck = scoped_cookie_header(&jar, &direct, &res.final_url);
    if !ck.is_empty() {
        extra.insert("Cookie".into(), ck);
    }
    match probe_resolved_direct(&client, url, &direct, &extra, ctx).await {
        Ok(info) if !info.is_html && info.status_code < 400 => {
            let out_name = if !info.filename.is_empty() && info.filename != "download" {
                info.filename
            } else if !fname.is_empty() {
                fname
            } else {
                "krakenfiles_download".into()
            };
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
                &out_name,
                "Krakenfiles",
                info.content_length,
                info.supports_range,
                &info.content_type,
                final_hdrs,
                "krakenfiles",
            )])
        }
        Ok(info) => Ok(vec![make_error_item(
            url,
            "Krakenfiles",
            &format!(
                "Krakenfiles CDN returned HTTP {} webpage — click 'Verify in App' to download.",
                info.status_code
            ),
            Some(true),
        )]),
        Err(e @ ResolverError::ProxyRequired(_)) => Err(e),
        Err(ResolverError::BlockedInternal(_)) => Ok(vec![blocked_error_item(url, "Krakenfiles")]),
        Err(e) => Ok(vec![make_error_item(
            url,
            "Krakenfiles",
            &format!(
                "Krakenfiles probe failed: {}",
                redact_err_for_ctx(&e.to_string(), ctx)
            ),
            Some(true),
        )]),
    }
}

// ── 6. Workupload ──────────────────────────────────────────────────────────────────────────

/// Resolve a Workupload `/file/{fid}` or `/start/{fid}` link via `/api/file/getDownloadServer/{fid}`.
pub async fn resolve_workupload(
    url: &str,
    ctx: &ResolverContext,
) -> Result<Vec<GrabbedItem>, ResolverError> {
    static ID_RE: OnceLock<Regex> = OnceLock::new();
    let Ok(parsed) = Url::parse(url) else {
        return Ok(Vec::new());
    };
    let id_re = ID_RE.get_or_init(|| Regex::new(r"^/(?:file|start)/([a-zA-Z0-9]+)").unwrap());
    let Some(caps) = id_re.captures(parsed.path()) else {
        return Ok(Vec::new());
    };
    let fid = &caps[1];

    let client = build_resolver_client(url, ctx, 15)?;
    let mut jar = build_initial_jar(ctx, url);

    let file_url = format!("https://workupload.com/file/{fid}");
    let r1 = match fetch_html_or_direct(
        &client,
        url,
        &file_url,
        "Workupload",
        &browser_headers("https://workupload.com/"),
        ctx,
        &mut jar,
        MAX_RESOLVER_HTML_BYTES,
    )
    .await
    {
        Ok(v) => v,
        Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
        Err(ResolverError::BlockedInternal(_)) => {
            return Ok(vec![blocked_error_item(url, "Workupload")]);
        }
        Err(e) => {
            return Ok(vec![make_error_item(
                url,
                "Workupload",
                &format!(
                    "Workupload error: {}",
                    redact_err_for_ctx(&e.to_string(), ctx)
                ),
                Some(true),
            )]);
        }
    };
    if let Some(item) = r1.direct_item {
        return Ok(vec![item]);
    }
    if let Some(gate) = detect_captcha_or_challenge(&r1.html, r1.status_code) {
        return Ok(vec![make_error_item(url, "Workupload", &gate, Some(true))]);
    }
    if let Some(cd) =
        check_html_cooldown(&r1.html, "workupload", "Workupload", ctx.raise_on_cooldown)?
    {
        return Ok(vec![make_error_item(url, "Workupload", &cd, Some(true))]);
    }
    if r1.status_code == 404 {
        return Ok(vec![make_error_item(
            url,
            "Workupload",
            "Workupload file not found (HTTP 404).",
            Some(false),
        )]);
    }

    let start_url = format!("https://workupload.com/start/{fid}");
    let r2 = match fetch_html_or_direct(
        &client,
        url,
        &start_url,
        "Workupload",
        &browser_headers(&file_url),
        ctx,
        &mut jar,
        MAX_RESOLVER_HTML_BYTES,
    )
    .await
    {
        Ok(v) => v,
        Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
        Err(ResolverError::BlockedInternal(_)) => {
            return Ok(vec![blocked_error_item(url, "Workupload")]);
        }
        Err(e) => {
            return Ok(vec![make_error_item(
                url,
                "Workupload",
                &format!(
                    "Workupload error: {}",
                    redact_err_for_ctx(&e.to_string(), ctx)
                ),
                Some(true),
            )]);
        }
    };
    if let Some(item) = r2.direct_item {
        return Ok(vec![item]);
    }
    if let Some(gate) = detect_captcha_or_challenge(&r2.html, r2.status_code) {
        return Ok(vec![make_error_item(url, "Workupload", &gate, Some(true))]);
    }

    let api_url = format!("https://workupload.com/api/file/getDownloadServer/{fid}");
    let mut api_hdrs = HashMap::new();
    api_hdrs.insert("User-Agent".into(), DEFAULT_USER_AGENT.into());
    api_hdrs.insert("Referer".into(), r2.final_url.clone());
    api_hdrs.insert("X-Requested-With".into(), "XMLHttpRequest".into());

    let api_r = match send_get_single(&client, url, &api_url, &api_hdrs, ctx, &mut jar).await {
        Ok(r) => r,
        Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
        Err(ResolverError::BlockedInternal(_)) => {
            return Ok(vec![blocked_error_item(url, "Workupload")]);
        }
        Err(e) => {
            return Ok(vec![make_error_item(
                url,
                "Workupload",
                &format!(
                    "Workupload error: {}",
                    redact_err_for_ctx(&e.to_string(), ctx)
                ),
                Some(true),
            )]);
        }
    };
    let api_status = api_r.status().as_u16();
    let api_txt = match try_read_bounded_text(api_r, 512 * 1024).await {
        Ok(t) => t,
        Err(e) => {
            return Ok(vec![make_error_item(
                url,
                "Workupload",
                &format!(
                    "Workupload error: {}",
                    redact_err_for_ctx(&e.to_string(), ctx)
                ),
                Some(true),
            )]);
        }
    };
    if let Some(gate2) = detect_captcha_or_challenge(&api_txt, api_status) {
        return Ok(vec![make_error_item(url, "Workupload", &gate2, Some(true))]);
    }
    let Ok(payload) = serde_json::from_str::<Value>(&api_txt) else {
        return Ok(vec![make_error_item(
            url,
            "Workupload",
            "Workupload returned a human-verification / HTML challenge instead of a download server JSON.",
            Some(true),
        )]);
    };
    let direct = payload
        .pointer("/data/url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if direct.is_empty() {
        return Ok(vec![make_error_item(
            url,
            "Workupload",
            "Workupload did not return a download server URL",
            Some(true),
        )]);
    }
    let mut extra = HashMap::new();
    extra.insert("Referer".into(), r2.final_url.clone());
    let ck = scoped_cookie_header(&jar, direct, &r2.final_url);
    if !ck.is_empty() {
        extra.insert("Cookie".into(), ck);
    }
    match probe_resolved_direct(&client, url, direct, &extra, ctx).await {
        Ok(info) if !info.is_html && info.status_code < 400 => {
            let final_hdrs = finalize_probed_headers(
                &jar,
                extra,
                direct,
                &info.final_url,
                &info.resolved_cookie_header,
            );
            Ok(vec![make_direct_item(
                url,
                &info.final_url,
                &info.filename,
                "Workupload",
                info.content_length,
                info.supports_range,
                &info.content_type,
                final_hdrs,
                "workupload",
            )])
        }
        Ok(_) => Ok(vec![make_error_item(
            url,
            "Workupload",
            "Workupload CDN returned a verification webpage — click 'Verify in App' to download.",
            Some(true),
        )]),
        Err(e @ ResolverError::ProxyRequired(_)) => Err(e),
        Err(ResolverError::BlockedInternal(_)) => Ok(vec![blocked_error_item(url, "Workupload")]),
        Err(e) => Ok(vec![make_error_item(
            url,
            "Workupload",
            &format!(
                "Workupload error: {}",
                redact_err_for_ctx(&e.to_string(), ctx)
            ),
            Some(true),
        )]),
    }
}

// ── 7. FuckingFast ─────────────────────────────────────────────────────────────────────────

/// Extract the direct download URL embedded in FuckingFast's `window.open(...)` script.
pub fn parse_fuckingfast_html(html_text: &str) -> Option<String> {
    static WIN_RE: OnceLock<Regex> = OnceLock::new();
    static QUOTED_RE: OnceLock<Regex> = OnceLock::new();
    let win_re = WIN_RE.get_or_init(|| {
        Regex::new(r#"window\.open\(\s*["'](https?://fuckingfast\.co/dl/[^"']+)["']"#).unwrap()
    });
    if let Some(caps) = win_re.captures(html_text) {
        return Some(caps[1].to_string());
    }
    let q_re = QUOTED_RE
        .get_or_init(|| Regex::new(r#"["'](https?://fuckingfast\.co/dl/[^"'\s<>]+)["']"#).unwrap());
    q_re.captures(html_text).map(|c| c[1].to_string())
}

/// Resolve a FuckingFast page to its direct CDN binary URL.
pub async fn resolve_fuckingfast(
    url: &str,
    ctx: &ResolverContext,
) -> Result<Vec<GrabbedItem>, ResolverError> {
    let client = build_resolver_client(url, ctx, 15)?;
    let mut jar = build_initial_jar(ctx, url);
    let res = match fetch_html_or_direct(
        &client,
        url,
        url,
        "FuckingFast",
        &browser_headers(url),
        ctx,
        &mut jar,
        MAX_RESOLVER_HTML_BYTES,
    )
    .await
    {
        Ok(v) => v,
        Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
        Err(ResolverError::BlockedInternal(_)) => {
            return Ok(vec![blocked_error_item(url, "FuckingFast")]);
        }
        Err(e) => {
            return Ok(vec![make_error_item(
                url,
                "FuckingFast",
                &format!(
                    "FuckingFast error: {}",
                    redact_err_for_ctx(&e.to_string(), ctx)
                ),
                Some(true),
            )]);
        }
    };
    if let Some(item) = res.direct_item {
        return Ok(vec![item]);
    }
    if let Some(gate) = detect_captcha_or_challenge(&res.html, res.status_code) {
        return Ok(vec![make_error_item(url, "FuckingFast", &gate, Some(true))]);
    }
    let Some(direct) = parse_fuckingfast_html(&res.html) else {
        return Ok(vec![make_error_item(
            url,
            "FuckingFast",
            "Could not locate FuckingFast direct link on page",
            Some(true),
        )]);
    };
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
            Ok(vec![make_direct_item(
                url,
                &info.final_url,
                &info.filename,
                "FuckingFast",
                info.content_length,
                info.supports_range,
                &info.content_type,
                final_hdrs,
                "",
            )])
        }
        Ok(_) => Ok(vec![make_error_item(
            url,
            "FuckingFast",
            "FuckingFast returned a webpage instead of file — click 'Verify in App' to download.",
            Some(true),
        )]),
        Err(e @ ResolverError::ProxyRequired(_)) => Err(e),
        Err(ResolverError::BlockedInternal(_)) => Ok(vec![blocked_error_item(url, "FuckingFast")]),
        Err(e) => Ok(vec![make_error_item(
            url,
            "FuckingFast",
            &format!(
                "FuckingFast error: {}",
                redact_err_for_ctx(&e.to_string(), ctx)
            ),
            Some(true),
        )]),
    }
}

// ── 8. 1Fichier ────────────────────────────────────────────────────────────────────────────

/// Parse a 1Fichier HTML page; returns `(Some(direct_url), None)` or `(None, Some(error_message))`.
pub fn parse_1fichier_html(
    html_text: &str,
    page_url: &str,
    status_code: u16,
) -> (Option<String>, Option<String>) {
    static WAIT_RE: OnceLock<Regex> = OnceLock::new();
    if let Some(gate) = detect_captcha_or_challenge(html_text, status_code) {
        return (None, Some(gate));
    }
    let doc = Html::parse_document(html_text);
    if let Ok(sel) = Selector::parse("a.ok.btn-general, a[href*='1fichier.com/c']")
        && let Some(ok_btn) = doc.select(&sel).next()
        && let Some(href) = ok_btn.value().attr("href")
        && let Some(joined) = resolve_relative_url(page_url, href)
    {
        return (Some(joined), None);
    }
    if let Some(wait_s) = parse_host_cooldown_seconds(html_text, true) {
        return (
            None,
            Some(format!(
                "1Fichier free download cooldown active (wait {}) — retry later or use your browser.",
                format_wait_duration(wait_s)
            )),
        );
    }
    let low = html_text.to_ascii_lowercase();
    if low.contains("you must wait") || low.contains("please wait") {
        let re = WAIT_RE.get_or_init(|| {
            Regex::new(r"(?i)wait\s+(?:at\s+least\s+)?(\d+)\s*(minute|second)s?").unwrap()
        });
        if let Some(caps) = re.captures(html_text) {
            return (
                None,
                Some(format!(
                    "1Fichier free download cooldown active (wait {} {}(s)) — retry later or use your browser.",
                    &caps[1],
                    caps[2].to_ascii_lowercase()
                )),
            );
        }
        return (
            None,
            Some(
                "1Fichier free download cooldown timer is active — retry later or wait in your browser."
                    .into(),
            ),
        );
    }
    if let Ok(sel) = Selector::parse(r#"input[name="adz"]"#)
        && doc.select(&sel).next().is_some()
    {
        return (
            None,
            Some("1Fichier requires clicking through its browser download page.".into()),
        );
    }
    (
        None,
        Some("Could not locate direct 1Fichier download link.".into()),
    )
}

fn extract_1fichier_adz_form(
    html_text: &str,
    page_url: &str,
) -> Option<(String, Vec<(String, String)>)> {
    let doc = Html::parse_document(html_text);
    let adz_sel = Selector::parse(r#"input[name="adz"]"#).ok()?;
    let adz_el = doc.select(&adz_sel).next()?;
    let adz_val = adz_el.value().attr("value").unwrap_or("").to_string();

    let form_sel = Selector::parse("form").ok()?;

    // Locate the form containing input[name="adz"]
    let mut fields: HashMap<String, String> = HashMap::new();
    let mut action = page_url.to_string();
    let mut matched_form = false;

    for form in doc.select(&form_sel) {
        if form.select(&adz_sel).next().is_some() {
            matched_form = true;
            if let Some(act) = form.value().attr("action").filter(|s| !s.trim().is_empty())
                && let Some(joined) = resolve_relative_url(page_url, act)
            {
                action = joined;
            }
            let mut fields_vec = extract_html_form_fields(form, &["dl_no_ssl"], None);
            for (k, v) in fields_vec.drain(..) {
                fields.insert(k, v);
            }
            break;
        }
    }
    if !matched_form {
        fields.insert("adz".into(), adz_val);
    }
    fields.remove("dl_no_ssl");
    fields
        .entry("dlinline".into())
        .or_insert_with(|| "on".into());

    Some((action, fields.into_iter().collect()))
}

fn check_1fichier_cooldown_err(
    html_text: &str,
    raise_on_cooldown: bool,
) -> Result<(), ResolverError> {
    if !raise_on_cooldown || html_text.is_empty() {
        return Ok(());
    }
    if let Some(wait_s) = parse_host_cooldown_seconds(html_text, true) {
        let msg = format!(
            "1Fichier free download cooldown active (wait {}) — retry later or use another route.",
            format_wait_duration(wait_s)
        );
        return Err(ResolverError::cooldown("1fichier", wait_s, msg, true));
    }
    let low = html_text.to_ascii_lowercase();
    if low.contains("you must wait") || low.contains("please wait") {
        return Err(ResolverError::cooldown(
            "1fichier",
            1800,
            "1Fichier free download cooldown timer is active — retry later or wait in your browser.",
            false,
        ));
    }
    Ok(())
}

/// Resolve a 1Fichier link (handling `a.ok.btn-general`, cooldown detection, and `input[name="adz"]` POST).
pub async fn resolve_1fichier(
    url: &str,
    ctx: &ResolverContext,
) -> Result<Vec<GrabbedItem>, ResolverError> {
    let client = build_resolver_client(url, ctx, 15)?;
    let mut jar = build_initial_jar(ctx, url);
    let res = match fetch_html_or_direct(
        &client,
        url,
        url,
        "1Fichier",
        &browser_headers(url),
        ctx,
        &mut jar,
        MAX_RESOLVER_HTML_BYTES,
    )
    .await
    {
        Ok(v) => v,
        Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
        Err(ResolverError::BlockedInternal(_)) => {
            return Ok(vec![blocked_error_item(url, "1Fichier")]);
        }
        Err(e) => {
            return Ok(vec![make_error_item(
                url,
                "1Fichier",
                &format!(
                    "1Fichier error: {}",
                    redact_err_for_ctx(&e.to_string(), ctx)
                ),
                Some(true),
            )]);
        }
    };
    if let Some(item) = res.direct_item {
        return Ok(vec![item]);
    }
    if res.status_code == 404 {
        return Ok(vec![make_error_item(
            url,
            "1Fichier",
            "1Fichier file not found (HTTP 404).",
            Some(false),
        )]);
    }

    let mut eff_url = res.final_url;
    let (mut direct, mut err) = parse_1fichier_html(&res.html, &eff_url, res.status_code);
    if direct.is_none() {
        check_1fichier_cooldown_err(&res.html, ctx.raise_on_cooldown)?;
    }

    if direct.is_none()
        && res.status_code < 400
        && detect_captcha_or_challenge(&res.html, res.status_code).is_none()
        && let Some((action, post_fields)) = extract_1fichier_adz_form(&res.html, &eff_url)
    {
        let mut post_hdrs = HashMap::new();
        post_hdrs.insert("User-Agent".into(), DEFAULT_USER_AGENT.into());
        post_hdrs.insert("Referer".into(), eff_url.clone());

        let (post_r, post_final_url) = match send_post_form(
            &client,
            url,
            &action,
            &post_fields,
            &post_hdrs,
            true,
            ctx,
            &mut jar,
        )
        .await
        {
            Ok(v) => v,
            Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
            Err(ResolverError::BlockedInternal(_)) => {
                return Ok(vec![blocked_error_item(url, "1Fichier")]);
            }
            Err(e) => {
                return Ok(vec![make_error_item(
                    url,
                    "1Fichier",
                    &format!(
                        "1Fichier error: {}",
                        redact_err_for_ctx(&e.to_string(), ctx)
                    ),
                    Some(true),
                )]);
            }
        };
        let post_status = post_r.status().as_u16();
        let (is_html, is_attach, ctype, fname, clen, supports_range) =
            extract_direct_meta(&post_r, &post_final_url);
        if !is_html
            && post_status < 400
            && (is_attach || (!ctype.is_empty() && !ctype.starts_with("text/")))
        {
            let mut extra_p = HashMap::new();
            extra_p.insert("Referer".into(), eff_url.clone());
            crate::strip_https_referer_on_http_target(&mut extra_p, &post_final_url);
            let ck_p = scoped_cookie_header(&jar, &post_final_url, &eff_url);
            if !ck_p.is_empty() {
                extra_p.insert("Cookie".into(), ck_p);
            }
            return Ok(vec![make_direct_item(
                url,
                &post_final_url,
                &fname,
                "1Fichier",
                clen,
                supports_range,
                &ctype,
                extra_p,
                "1fichier",
            )]);
        }
        eff_url = post_final_url;
        let post_html = match try_read_bounded_text(post_r, MAX_RESOLVER_HTML_BYTES).await {
            Ok(h) => h,
            Err(e) => {
                return Ok(vec![make_error_item(
                    url,
                    "1Fichier",
                    &format!(
                        "1Fichier error: {}",
                        redact_err_for_ctx(&e.to_string(), ctx)
                    ),
                    Some(true),
                )]);
            }
        };
        let (d2, e2) = parse_1fichier_html(&post_html, &eff_url, post_status);
        direct = d2;
        err = e2;
        if direct.is_none() {
            check_1fichier_cooldown_err(&post_html, ctx.raise_on_cooldown)?;
        }
    }

    let Some(direct_url) = direct else {
        return Ok(vec![make_error_item(
            url,
            "1Fichier",
            err.as_deref().unwrap_or("1Fichier extraction failed"),
            Some(true),
        )]);
    };

    let mut extra = HashMap::new();
    extra.insert("Referer".into(), eff_url.clone());
    let ck = scoped_cookie_header(&jar, &direct_url, &eff_url);
    if !ck.is_empty() {
        extra.insert("Cookie".into(), ck);
    }
    match probe_resolved_direct(&client, url, &direct_url, &extra, ctx).await {
        Ok(info) if !info.is_html && info.status_code < 400 => {
            let final_hdrs = finalize_probed_headers(
                &jar,
                extra,
                &direct_url,
                &info.final_url,
                &info.resolved_cookie_header,
            );
            Ok(vec![make_direct_item(
                url,
                &info.final_url,
                &info.filename,
                "1Fichier",
                info.content_length,
                info.supports_range,
                &info.content_type,
                final_hdrs,
                "1fichier",
            )])
        }
        Ok(_) => Ok(vec![make_error_item(
            url,
            "1Fichier",
            "1Fichier returned a webpage instead of file — click 'Verify in App' to download.",
            Some(true),
        )]),
        Err(e @ ResolverError::ProxyRequired(_)) => Err(e),
        Err(ResolverError::BlockedInternal(_)) => Ok(vec![blocked_error_item(url, "1Fichier")]),
        Err(e) => Ok(vec![make_error_item(
            url,
            "1Fichier",
            &format!(
                "1Fichier error: {}",
                redact_err_for_ctx(&e.to_string(), ctx)
            ),
            Some(true),
        )]),
    }
}

// ── 9. Qiwi.gg (`qiwi.gg`, `spyderrock.com`, `qiwi.lol`) ───────────────────────────────────

/// Extract direct CDN download URL and filename from a Qiwi.gg HTML page.
pub fn parse_qiwigg_html(html_text: &str, page_url: &str) -> (Option<String>, String) {
    static CDN_RE: OnceLock<Regex> = OnceLock::new();
    let doc = Html::parse_document(html_text);
    let fname = Selector::parse("h1, .page_TextHeading__file, title")
        .ok()
        .and_then(|sel| doc.select(&sel).next())
        .map(|el| {
            let txt: String = el.text().collect();
            sanitize_filename(txt.trim())
        })
        .unwrap_or_default();

    for sel_str in [
        "a#DownloadButton",
        "a[href*='spyderrock.com']",
        "a[href*='qiwi.lol']",
        "a[download]",
    ] {
        let Ok(sel) = Selector::parse(sel_str) else {
            continue;
        };
        if let Some(el) = doc.select(&sel).next()
            && let Some(href) = el.value().attr("href")
            && let Some(joined) = resolve_relative_url(page_url, href)
        {
            return (Some(joined), fname);
        }
    }

    let re = CDN_RE.get_or_init(|| {
        Regex::new(r#"(?i)https?://(?:[a-z0-9-]+\.)*(?:spyderrock\.com|qiwi\.lol)/[^\s"'<>]+"#)
            .unwrap()
    });
    (re.find(html_text).map(|m| m.as_str().to_string()), fname)
}

/// Resolve a Qiwi.gg / SpyderRock / `qiwi.lol` file link.
pub async fn resolve_qiwigg(
    url: &str,
    ctx: &ResolverContext,
) -> Result<Vec<GrabbedItem>, ResolverError> {
    let client = build_resolver_client(url, ctx, 15)?;
    let mut jar = build_initial_jar(ctx, url);
    let res = match fetch_html_or_direct(
        &client,
        url,
        url,
        "Qiwi.gg",
        &browser_headers(url),
        ctx,
        &mut jar,
        MAX_RESOLVER_HTML_BYTES,
    )
    .await
    {
        Ok(v) => v,
        Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
        Err(ResolverError::BlockedInternal(_)) => {
            return Ok(vec![blocked_error_item(url, "Qiwi.gg")]);
        }
        Err(e) => {
            return Ok(vec![make_error_item(
                url,
                "Qiwi.gg",
                &format!("Qiwi.gg error: {}", redact_err_for_ctx(&e.to_string(), ctx)),
                Some(true),
            )]);
        }
    };
    if let Some(item) = res.direct_item {
        return Ok(vec![item]);
    }
    if let Some(gate) = detect_captcha_or_challenge(&res.html, res.status_code) {
        return Ok(vec![make_error_item(url, "Qiwi.gg", &gate, Some(true))]);
    }
    let (direct_opt, fname) = parse_qiwigg_html(&res.html, &res.final_url);
    let Some(direct) = direct_opt else {
        return Ok(vec![make_error_item(
            url,
            "Qiwi.gg",
            "Could not extract Qiwi.gg direct download URL",
            Some(true),
        )]);
    };
    let mut extra = HashMap::new();
    extra.insert("Referer".into(), res.final_url.clone());
    let ck = scoped_cookie_header(&jar, &direct, &res.final_url);
    if !ck.is_empty() {
        extra.insert("Cookie".into(), ck);
    }
    match probe_resolved_direct(&client, url, &direct, &extra, ctx).await {
        Ok(info) if !info.is_html && info.status_code < 400 => {
            let out_name = if !info.filename.is_empty() && info.filename != "download" {
                info.filename
            } else if !fname.is_empty() {
                fname
            } else {
                "qiwi_download".into()
            };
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
                &out_name,
                "Qiwi.gg",
                info.content_length,
                info.supports_range,
                &info.content_type,
                final_hdrs,
                "",
            )])
        }
        Ok(_) => Ok(vec![make_error_item(
            url,
            "Qiwi.gg",
            "Qiwi.gg returned a webpage instead of the file — click 'Verify in App' to download.",
            Some(true),
        )]),
        Err(e @ ResolverError::ProxyRequired(_)) => Err(e),
        Err(ResolverError::BlockedInternal(_)) => Ok(vec![blocked_error_item(url, "Qiwi.gg")]),
        Err(e) => Ok(vec![make_error_item(
            url,
            "Qiwi.gg",
            &format!("Qiwi.gg error: {}", redact_err_for_ctx(&e.to_string(), ctx)),
            Some(true),
        )]),
    }
}

/// Extract HTML `<form>` input fields following standard browser form-submission semantics:
/// skips `button`/`reset`/`image`/`file` and `disabled` inputs, skips unchecked `checkbox`/`radio`
/// inputs, and includes at most one `submit` button (preferring `preferred_submit_hint`, e.g.
/// `"method_free"`, so competing premium submit buttons are never sent together).
fn extract_html_form_fields(
    form: scraper::ElementRef<'_>,
    skip_names: &[&str],
    preferred_submit_hint: Option<&str>,
) -> Vec<(String, String)> {
    let Ok(ctrl_sel) = Selector::parse("input, button, textarea, select") else {
        return Vec::new();
    };
    let opt_sel = Selector::parse("option").ok();
    let mut fields = Vec::new();
    let mut submits: Vec<(String, String)> = Vec::new();
    for ctrl in form.select(&ctrl_sel) {
        let el = ctrl.value();
        if el.attr("disabled").is_some() {
            continue;
        }
        let Some(name) = el.attr("name").filter(|s| !s.is_empty()) else {
            continue;
        };
        if skip_names.iter().any(|s| name.eq_ignore_ascii_case(s)) {
            continue;
        }
        let tag = el.name();
        if tag.eq_ignore_ascii_case("input") {
            let itype = el
                .attr("type")
                .unwrap_or("text")
                .trim()
                .to_ascii_lowercase();
            let val = el.attr("value").unwrap_or("").to_string();
            match itype.as_str() {
                "button" | "reset" | "image" | "file" => continue,
                "checkbox" | "radio" => {
                    if el.attr("checked").is_some() {
                        let v = if val.is_empty() {
                            "on".to_string()
                        } else {
                            val
                        };
                        fields.push((name.to_string(), v));
                    }
                }
                "submit" => submits.push((name.to_string(), val)),
                _ => fields.push((name.to_string(), val)),
            }
        } else if tag.eq_ignore_ascii_case("button") {
            let btype = el
                .attr("type")
                .unwrap_or("submit")
                .trim()
                .to_ascii_lowercase();
            if btype.is_empty() || btype == "submit" {
                let val = el.attr("value").unwrap_or("").to_string();
                submits.push((name.to_string(), val));
            }
        } else if tag.eq_ignore_ascii_case("textarea") {
            let text_val: String = ctrl.text().collect();
            fields.push((name.to_string(), text_val));
        } else if tag.eq_ignore_ascii_case("select")
            && let Some(ref osel) = opt_sel
        {
            let is_multiple = el.attr("multiple").is_some();
            let mut selected_vals: Vec<String> = Vec::new();
            let mut first_enabled: Option<String> = None;
            for opt in ctrl.select(osel) {
                let oel = opt.value();
                if oel.attr("disabled").is_some() {
                    continue;
                }
                let in_disabled_optgroup = opt.ancestors().any(|anc| {
                    anc.value().as_element().is_some_and(|ae| {
                        ae.name().eq_ignore_ascii_case("optgroup") && ae.attr("disabled").is_some()
                    })
                });
                if in_disabled_optgroup {
                    continue;
                }
                let oval = match oel.attr("value") {
                    Some(v) => v.to_string(),
                    None => opt.text().collect::<String>().trim().to_string(),
                };
                if first_enabled.is_none() {
                    first_enabled = Some(oval.clone());
                }
                if oel.attr("selected").is_some() {
                    selected_vals.push(oval);
                }
            }
            if is_multiple {
                for v in selected_vals {
                    fields.push((name.to_string(), v));
                }
            } else if let Some(v) = selected_vals.pop().or(first_enabled) {
                fields.push((name.to_string(), v));
            }
        }
    }
    if !submits.is_empty() {
        let chosen = preferred_submit_hint
            .and_then(|hint| {
                let hl = hint.to_ascii_lowercase();
                submits.iter().find(|(n, v)| {
                    n.to_ascii_lowercase().contains(&hl) || v.to_ascii_lowercase().contains(&hl)
                })
            })
            .or_else(|| {
                submits.iter().find(|(n, v)| {
                    !n.to_ascii_lowercase().contains("premium")
                        && !v.to_ascii_lowercase().contains("premium")
                })
            })
            .or_else(|| submits.first());
        if let Some((n, v)) = chosen {
            fields.push((n.clone(), v.clone()));
        }
    }
    fields
}

// ── 10. Send.cm / Send.now & DataNodes (XFileSharing) ──────────────────────────────────────

fn extract_xfs_form(html_text: &str, page_url: &str) -> Option<(String, Vec<(String, String)>)> {
    let doc = Html::parse_document(html_text);
    let f1_sel = Selector::parse(r#"form[name="F1"]"#).ok()?;
    let form_sel = Selector::parse("form").ok()?;
    let op_sel = Selector::parse(r#"input[name="op"]"#).ok()?;
    let id_sel = Selector::parse(r#"input[name="id"]"#).ok()?;

    let form = doc.select(&f1_sel).next().or_else(|| {
        doc.select(&form_sel)
            .find(|f| f.select(&op_sel).next().is_some() || f.select(&id_sel).next().is_some())
    })?;

    let fields = extract_html_form_fields(form, &[], Some("method_free"));
    let action = form
        .value()
        .attr("action")
        .filter(|s| !s.trim().is_empty())
        .and_then(|act| resolve_relative_url(page_url, act))
        .unwrap_or_else(|| page_url.to_string());
    Some((action, fields))
}

fn extract_xfs_post_url(post_html: &str, ct_post: &str, page_eff_url: &str) -> Option<String> {
    static DL_RE: OnceLock<Regex> = OnceLock::new();
    let trimmed = post_html.trim_start();
    if (ct_post.contains("json") || trimmed.starts_with('{'))
        && let Ok(val) = serde_json::from_str::<Value>(post_html)
        && let Some(u) = val
            .get("url")
            .or_else(|| val.pointer("/data/url"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        return resolve_relative_url(page_eff_url, u).or_else(|| Some(u.to_string()));
    }

    let doc = Html::parse_document(post_html);
    if let Ok(a_sel) = Selector::parse("a[href]") {
        for a_tag in doc.select(&a_sel) {
            if let Some(href) = a_tag
                .value()
                .attr("href")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && let Some(abs_href) = resolve_relative_url(page_eff_url, href)
                && let Ok(p) = Url::parse(&abs_href)
                && (p.path().contains("/d/") || p.path().contains("/cgi-bin/dl.cgi"))
            {
                return Some(abs_href);
            }
        }
    }

    let dl_re = DL_RE.get_or_init(|| {
        Regex::new(r#"(?i)https?://[^\s"'<>]+(?:/d/|/cgi-bin/dl\.cgi)[^\s"'<>]*"#).unwrap()
    });
    dl_re.find(post_html).map(|m| html_unescape(m.as_str()))
}

/// Resolve a Send.cm / Send.now or DataNodes XFileSharing link.
pub async fn resolve_sendcm_or_datanodes(
    url: &str,
    label: &str,
    ctx: &ResolverContext,
) -> Result<Vec<GrabbedItem>, ResolverError> {
    let Ok(parsed) = Url::parse(url) else {
        return Ok(Vec::new());
    };
    let has_fid = parsed
        .path()
        .split('/')
        .any(|seg| !seg.is_empty() && seg.len() >= 6);
    if !has_fid {
        return Ok(Vec::new());
    }
    let hkey = {
        let hk = host_key_from_url(url);
        if !hk.is_empty() {
            hk
        } else if label.to_ascii_lowercase().contains("send") {
            "sendcm".into()
        } else {
            "datanodes".into()
        }
    };

    let client = build_resolver_client(url, ctx, 15)?;
    let mut jar = build_initial_jar(ctx, url);
    let res = match fetch_html_or_direct(
        &client,
        url,
        url,
        label,
        &browser_headers(url),
        ctx,
        &mut jar,
        MAX_RESOLVER_HTML_BYTES,
    )
    .await
    {
        Ok(v) => v,
        Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
        Err(ResolverError::BlockedInternal(_)) => {
            return Ok(vec![blocked_error_item(url, label)]);
        }
        Err(e) => {
            return Ok(vec![make_error_item(
                url,
                label,
                &format!("{label} error: {}", redact_err_for_ctx(&e.to_string(), ctx)),
                Some(true),
            )]);
        }
    };
    if let Some(item) = res.direct_item {
        return Ok(vec![item]);
    }
    if let Some(gate) = detect_captcha_or_challenge(&res.html, res.status_code) {
        return Ok(vec![make_error_item(url, label, &gate, Some(true))]);
    }
    if let Some(wait_pre) = parse_host_cooldown_seconds(&res.html, false)
        && (wait_pre >= 30 || has_strong_cooldown_context(&res.html))
        && let Some(cd) = check_html_cooldown(&res.html, &hkey, label, ctx.raise_on_cooldown)?
    {
        return Ok(vec![make_error_item(url, label, &cd, Some(true))]);
    }

    if let Some((action, form_fields)) = extract_xfs_form(&res.html, &res.final_url) {
        let mut post_hdrs = HashMap::new();
        post_hdrs.insert("User-Agent".into(), DEFAULT_USER_AGENT.into());
        post_hdrs.insert("Referer".into(), res.final_url.clone());

        let (post_r, post_final_url) = match send_post_form(
            &client,
            url,
            &action,
            &form_fields,
            &post_hdrs,
            false,
            ctx,
            &mut jar,
        )
        .await
        {
            Ok(v) => v,
            Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
            Err(ResolverError::BlockedInternal(_)) => {
                return Ok(vec![blocked_error_item(url, label)]);
            }
            Err(e) => {
                return Ok(vec![make_error_item(
                    url,
                    label,
                    &format!("{label} error: {}", redact_err_for_ctx(&e.to_string(), ctx)),
                    Some(true),
                )]);
            }
        };

        let mut loc = post_r
            .headers()
            .get(http::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let post_status = post_r.status().as_u16();
        let ct_post = post_r
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        if loc.is_empty() && post_status < 400 {
            let (is_html, is_attach, ctype, fname, clen, supports_range) =
                extract_direct_meta(&post_r, &post_final_url);
            if !is_html
                && (is_attach
                    || (!ctype.is_empty()
                        && !ctype.starts_with("text/")
                        && !ctype.contains("json")))
            {
                let mut extra_p = HashMap::new();
                extra_p.insert("Referer".into(), res.final_url.clone());
                crate::strip_https_referer_on_http_target(&mut extra_p, &post_final_url);
                let ck_p = scoped_cookie_header(&jar, &post_final_url, &res.final_url);
                if !ck_p.is_empty() {
                    extra_p.insert("Cookie".into(), ck_p);
                }
                return Ok(vec![make_direct_item(
                    url,
                    &post_final_url,
                    &fname,
                    label,
                    clen,
                    supports_range,
                    &ctype,
                    extra_p,
                    &hkey,
                )]);
            }
        }
        let mut post_html = String::new();
        if loc.is_empty()
            && (ct_post.contains("html")
                || ct_post.contains("text/")
                || ct_post.contains("json")
                || ct_post.is_empty())
        {
            post_html = match try_read_bounded_text(post_r, 512 * 1024).await {
                Ok(h) => h,
                Err(e) => {
                    return Ok(vec![make_error_item(
                        url,
                        label,
                        &format!("{label} error: {}", redact_err_for_ctx(&e.to_string(), ctx)),
                        Some(true),
                    )]);
                }
            };
            if let Some(found) = extract_xfs_post_url(&post_html, &ct_post, &res.final_url) {
                loc = found;
            }
        }
        if !loc.is_empty()
            && let Some(resolved_loc) = resolve_relative_url(&res.final_url, &loc)
        {
            loc = resolved_loc;
        }
        if loc.starts_with("http://") || loc.starts_with("https://") {
            let mut extra = HashMap::new();
            extra.insert("Referer".into(), res.final_url.clone());
            let ck = scoped_cookie_header(&jar, &loc, &res.final_url);
            if !ck.is_empty() {
                extra.insert("Cookie".into(), ck);
            }
            match probe_resolved_direct(&client, url, &loc, &extra, ctx).await {
                Ok(info) if !info.is_html && info.status_code < 400 => {
                    let final_hdrs = finalize_probed_headers(
                        &jar,
                        extra,
                        &loc,
                        &info.final_url,
                        &info.resolved_cookie_header,
                    );
                    return Ok(vec![make_direct_item(
                        url,
                        &info.final_url,
                        &info.filename,
                        label,
                        info.content_length,
                        info.supports_range,
                        &info.content_type,
                        final_hdrs,
                        &hkey,
                    )]);
                }
                Ok(_) => {
                    return Ok(vec![make_error_item(
                        url,
                        label,
                        &format!(
                            "{label} returned a webpage instead of the file — click 'Verify in App' to download."
                        ),
                        Some(true),
                    )]);
                }
                Err(e @ ResolverError::ProxyRequired(_)) => {
                    return Err(e);
                }
                Err(ResolverError::BlockedInternal(_)) => {
                    return Ok(vec![blocked_error_item(url, label)]);
                }
                Err(e) => {
                    return Ok(vec![make_error_item(
                        url,
                        label,
                        &format!("{label} error: {}", redact_err_for_ctx(&e.to_string(), ctx)),
                        Some(true),
                    )]);
                }
            }
        }
        if !post_html.is_empty()
            && let Some(cd) = check_html_cooldown(&post_html, &hkey, label, ctx.raise_on_cooldown)?
        {
            return Ok(vec![make_error_item(url, label, &cd, Some(true))]);
        }
    }

    if let Some(cd) = check_html_cooldown(&res.html, &hkey, label, ctx.raise_on_cooldown)? {
        return Ok(vec![make_error_item(url, label, &cd, Some(true))]);
    }
    Ok(vec![make_error_item(
        url,
        label,
        &format!("{label} requires completing a browser gate or Debrid unrestriction."),
        Some(true),
    )])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mediafire_scrambled_url_and_fallback() {
        let page = "https://www.mediafire.com/file/xyz/game.zip/file";

        // 1. Valid base64 `data-scrambled-url`
        let encoded = B64_STD.encode("https://download1234.mediafire.com/abc/game.zip");
        let html = format!(r#"<a id="downloadButton" data-scrambled-url="{encoded}">Download</a>"#);
        assert_eq!(
            parse_mediafire_html(&html, page).as_deref(),
            Some("https://download1234.mediafire.com/abc/game.zip")
        );

        // 2. Malformed/non-HTTP `data-scrambled-url` falls back cleanly to `href`
        let bad_b64 = B64_STD.encode("javascript:alert(1)");
        let html_fallback_href = format!(
            r#"<a id="downloadButton" data-scrambled-url="{bad_b64}" href="//download2264.mediafire.com/tok/game.zip">Download</a>"#
        );
        assert_eq!(
            parse_mediafire_html(&html_fallback_href, page).as_deref(),
            Some("https://download2264.mediafire.com/tok/game.zip")
        );

        // 3. Relative `href` resolves against `page_url`
        let html_rel = r#"<a id="downloadButton" href="/dl/game.zip">Download</a>"#;
        assert_eq!(
            parse_mediafire_html(html_rel, page).as_deref(),
            Some("https://www.mediafire.com/dl/game.zip")
        );

        // 4. Missing `#downloadButton` falls back to inline download URL regex
        let html_regex =
            r#"<script>var u = "https://download99.mediafire.com/xyz/game.zip";</script>"#;
        assert_eq!(
            parse_mediafire_html(html_regex, page).as_deref(),
            Some("https://download99.mediafire.com/xyz/game.zip")
        );

        // 5. Missing attributes & no download URL returns None
        let html_empty = r#"<a id="downloadButton" href="/?promo=1">Download</a>"#;
        assert_eq!(parse_mediafire_html(html_empty, page), None);
    }

    #[test]
    fn buzzheavier_kraken_fuckingfast_1fichier_qiwi_parsers() {
        let bh_html = r#"<html><head><title>Archive.7z</title></head><body><a hx-get="/abc123/download?t=99&amp;sig=ok">DL</a></body></html>"#;
        let (hx, title) = parse_buzzheavier_hx_get(bh_html);
        assert_eq!(hx.as_deref(), Some("/abc123/download?t=99&sig=ok"));
        assert_eq!(title, "Archive.7z");

        let kf_html = r#"<h5 class="coin-name">Pack.rar</h5><form id="dl-form" action="/download/xyz"><input name="token" value="TOK42"></form>"#;
        let (act, tok, fname) =
            parse_krakenfiles_html(kf_html, "https://krakenfiles.com/view/xyz/file.html");
        assert_eq!(act.as_deref(), Some("https://krakenfiles.com/download/xyz"));
        assert_eq!(tok.as_deref(), Some("TOK42"));
        assert_eq!(fname, "Pack.rar");

        let ff_html = r#"<script>function dl(){ window.open("https://fuckingfast.co/dl/ABCDEF123"); }</script>"#;
        assert_eq!(
            parse_fuckingfast_html(ff_html).as_deref(),
            Some("https://fuckingfast.co/dl/ABCDEF123")
        );

        let f1_ok =
            r#"<a class="ok btn-general" href="https://a-12.1fichier.com/c999">Click here</a>"#;
        let (d1, e1) = parse_1fichier_html(f1_ok, "https://1fichier.com/?abc", 200);
        assert_eq!(d1.as_deref(), Some("https://a-12.1fichier.com/c999"));
        assert!(e1.is_none());

        let f1_cd = r#"<div class="ct_warn">Warning ! You must wait 30 minutes</div>"#;
        let (d2, e2) = parse_1fichier_html(f1_cd, "https://1fichier.com/?abc", 200);
        assert!(d2.is_none());
        assert!(e2.unwrap().contains("30m"));

        let qiwi_html = r#"<h1>video.mp4</h1><a href="https://spyderrock.com/a1b2c3.mp4">DL</a>"#;
        let (qurl, qname) = parse_qiwigg_html(qiwi_html, "https://qiwi.gg/file/a1b2c3");
        assert_eq!(qurl.as_deref(), Some("https://spyderrock.com/a1b2c3.mp4"));
        assert_eq!(qname, "video.mp4");
    }

    #[test]
    fn gofile_response_parser_attaches_account_cookie() {
        let payload = serde_json::json!({
            "status": "ok",
            "data": {
                "name": "ReleaseFolder",
                "children": {
                    "c1": {"id": "c1", "type": "file", "name": "rom.iso", "size": 4096, "link": "https://store1.gofile.io/download/c1/rom.iso"}
                }
            }
        });
        let items = parse_gofile_response(&payload, "GUESTTOK", "https://gofile.io/d/abc", false);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].filename, "rom.iso");
        assert_eq!(items[0].size_bytes, 4096);
        assert_eq!(
            items[0].extra_headers.get("Cookie").map(String::as_str),
            Some("accountToken=GUESTTOK")
        );

        // Belt-and-suspenders SSRF check: internal / non-http direct links in GoFile JSON are skipped
        let evil_payload = serde_json::json!({
            "status": "ok",
            "data": {
                "name": "EvilFolder",
                "children": {
                    "c1": {"id": "c1", "type": "file", "name": "a.bin", "link": "http://127.0.0.1:9222/json"},
                    "c2": {"id": "c2", "type": "file", "name": "b.bin", "link": "http://169.254.169.254/latest/meta-data/"},
                    "c3": {"id": "c3", "type": "file", "name": "c.bin", "link": "file:///etc/passwd"},
                    "c4": {"id": "c4", "type": "file", "name": "ok.bin", "link": "https://store2.gofile.io/download/c4/ok.bin"}
                }
            }
        });
        let filtered =
            parse_gofile_response(&evil_payload, "GUESTTOK", "https://gofile.io/d/abc", false);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].filename, "ok.bin");
    }

    #[test]
    fn gofile_subfolders_rejects_traversal_and_query_injection_cids() {
        let payload = serde_json::json!({
            "status": "ok",
            "data": {
                "children": [
                    {"type": "folder", "code": "Valid_Sub-01"},
                    {"type": "folder", "id": "550e8400-e29b-41d4-a716-446655440000"},
                    {"type": "folder", "code": "../../accounts/me"},
                    {"type": "folder", "code": "abc?wt=evil&x=1"},
                    {"type": "folder", "code": "foo/bar"},
                    {"type": "folder", "code": "abc#frag"},
                    {"type": "folder", "code": "bad id"},
                    {"type": "folder", "code": ""}
                ]
            }
        });
        let subs = gofile_subfolders(&payload);
        assert_eq!(
            subs,
            vec![
                "Valid_Sub-01".to_string(),
                "550e8400-e29b-41d4-a716-446655440000".to_string()
            ]
        );
    }

    #[tokio::test]
    async fn resolve_1fichier_and_sendcm_propagate_proxy_required_on_form_post() {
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

                    let body = if path == "/f1page" {
                        r#"<html><body><form action="/f1post" method="post"><input name="adz" value="tok123"></form></body></html>"#
                    } else if path == "/abcdef123456" {
                        r#"<html><body><form name="F1" action="/xfspost" method="post"><input name="op" value="download2"><input name="id" value="abcdef123456"></form></body></html>"#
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

        let post_requires_proxy: crate::ProxyRequiredCheck =
            Arc::new(|u| u.contains("/f1post") || u.contains("/xfspost"));
        let ctx = ResolverContext {
            proxy_url: None,
            proxy_required_check: Some(post_requires_proxy),
            ..Default::default()
        };

        let f1_url = format!("http://127.0.0.1:{port}/f1page");
        let f1_err = resolve_1fichier(&f1_url, &ctx).await.unwrap_err();
        assert!(
            matches!(f1_err, ResolverError::ProxyRequired(_)),
            "resolve_1fichier must propagate ProxyRequired on adz POST, got {f1_err:?}"
        );

        let xfs_url = format!("http://127.0.0.1:{port}/abcdef123456");
        let xfs_err = resolve_sendcm_or_datanodes(&xfs_url, "Send.cm", &ctx)
            .await
            .unwrap_err();
        assert!(
            matches!(xfs_err, ResolverError::ProxyRequired(_)),
            "resolve_sendcm_or_datanodes must propagate ProxyRequired on XFS POST, got {xfs_err:?}"
        );
    }

    #[test]
    fn extract_1fichier_adz_form_keeps_https_and_never_sets_dl_no_ssl() {
        let html_plain = r#"
            <html><body>
              <form action="/?abc123" method="post">
                <input type="hidden" name="adz" value="tok_abc">
                <input type="checkbox" name="dl_no_ssl" value="on">
                <button type="submit">Access to download</button>
              </form>
            </body></html>
        "#;
        let (action, fields) =
            extract_1fichier_adz_form(html_plain, "https://1fichier.com/?abc123")
                .expect("adz form should parse");
        assert_eq!(action, "https://1fichier.com/?abc123");
        assert_eq!(
            fields
                .iter()
                .find(|(k, _)| k == "adz")
                .map(|(_, v)| v.as_str()),
            Some("tok_abc")
        );
        assert!(
            !fields.iter().any(|(k, _)| k == "dl_no_ssl"),
            "1Fichier form submission must NEVER set dl_no_ssl=on (must stay strictly HTTPS): {fields:?}"
        );

        let html_checked = r#"
            <html><body>
              <form action="/?abc123" method="post">
                <input type="hidden" name="adz" value="tok_def">
                <input type="hidden" name="dl_no_ssl" value="on">
              </form>
            </body></html>
        "#;
        let (_, fields2) =
            extract_1fichier_adz_form(html_checked, "https://1fichier.com/?abc123").unwrap();
        assert_eq!(
            fields2
                .iter()
                .find(|(k, _)| k == "adz")
                .map(|(_, v)| v.as_str()),
            Some("tok_def")
        );
        assert!(!fields2.iter().any(|(k, _)| k == "dl_no_ssl"));
    }
}
