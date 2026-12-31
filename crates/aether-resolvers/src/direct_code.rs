// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Code forge, open-archive, gallery, and ephemeral direct-host resolvers
//! (GitHub, GitLab, Codeberg, HuggingFace, SourceForge, Archive.org, Filebin,
//! Modrinth, Bunkr/CyberDrop, 10 ephemeral hosts), plus the unified
//! `resolve_file_host` dispatcher with automatic Debrid fallback.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use aether_core::models::GrabbedItem;
use aether_core::quotas::host_key_from_url;
use aether_core::security::{is_valid_remote_http_url, normalize_host_dots, sanitize_filename};
use aether_net::client::{detect_captcha_or_challenge, filename_from_url};
use aether_net::mega::resolve_mega_url;
use aether_net::{DEFAULT_USER_AGENT, NetError};
use futures::future::BoxFuture;
use futures::stream::{self, StreamExt};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use regex::Regex;
use scraper::{Html, Selector};
use serde_json::Value;
use url::Url;

use crate::cloud_shares::{
    resolve_box_or_mailru_or_viking, resolve_dropbox, resolve_gdrive, resolve_nextcloud,
    resolve_onedrive, resolve_pcloud, resolve_swisstransfer, resolve_yandex_disk,
};
use crate::debrid::{
    is_debrid_only_host, is_debrid_supported_host_with_local_address,
    unrestrict_link_with_local_address,
};
use crate::filehosters::{
    resolve_1fichier, resolve_buzzheavier, resolve_fuckingfast, resolve_gofile,
    resolve_krakenfiles, resolve_mediafire, resolve_pixeldrain, resolve_qiwigg,
    resolve_sendcm_or_datanodes, resolve_workupload,
};
use crate::{
    DIRECT_EPHEMERAL_HOSTS, MAX_RESOLVER_HTML_BYTES, ResolverContext, ResolverError,
    browser_headers, build_initial_jar, build_resolver_client, fetch_html_or_direct,
    guard_resolved_items, host_matches_domain, is_bunkr_or_cyberdrop, is_remote_to_internal,
    is_viking_mirror, looks_like_nextcloud_url, make_direct_item, make_error_item,
    probe_resolved_direct, redact_err_for_ctx, resolve_generic_direct, resolve_relative_url,
    scoped_cookie_header, send_get_single, try_read_bounded_text,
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

// ── GitHub ─────────────────────────────────────────────────────────────────────────────────

/// Resolve GitHub `/blob/` (raw.githubusercontent.com) and `/releases` (GitHub REST API assets).
pub async fn resolve_github(
    url: &str,
    ctx: &ResolverContext,
) -> Result<Vec<GrabbedItem>, ResolverError> {
    let Ok(parsed) = Url::parse(url) else {
        return Ok(Vec::new());
    };
    let parts: Vec<&str> = parsed.path().split('/').filter(|s| !s.is_empty()).collect();

    // /owner/repo/blob/ref/path... -> raw.githubusercontent.com
    if parts.len() >= 5 && parts[2] == "blob" {
        let (owner, repo, git_ref) = (parts[0], parts[1], parts[3]);
        let rest = parts[4..].join("/");
        let raw_url = format!("https://raw.githubusercontent.com/{owner}/{repo}/{git_ref}/{rest}");
        let pkg = format!("{owner}/{repo}");
        match resolve_generic_direct(&raw_url, &pkg, url, &HashMap::new(), ctx).await {
            Ok(Some(item)) => return Ok(vec![item]),
            Ok(None) => {
                return Ok(vec![make_error_item(
                    url,
                    &pkg,
                    "GitHub returned a webpage or error instead of raw file.",
                    Some(true),
                )]);
            }
            Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
            Err(ResolverError::BlockedInternal(_)) => return Ok(vec![blocked_item(url, &pkg)]),
            Err(_) => {
                return Ok(vec![make_error_item(
                    url,
                    &pkg,
                    "GitHub returned a webpage or error instead of raw file.",
                    Some(true),
                )]);
            }
        }
    }

    // /owner/repo/releases[/latest|/tag/<tag>|/download/...]
    if parts.len() >= 3 && parts[2] == "releases" {
        let (owner, repo) = (parts[0], parts[1]);
        let pkg_repo = format!("{owner}/{repo}");
        if parts.len() >= 4 && parts[3] == "download" {
            return match resolve_generic_direct(url, &pkg_repo, url, &HashMap::new(), ctx).await {
                Ok(Some(item)) => Ok(vec![item]),
                Err(e @ ResolverError::ProxyRequired(_)) => Err(e),
                Err(ResolverError::BlockedInternal(_)) => Ok(vec![blocked_item(url, &pkg_repo)]),
                _ => Ok(Vec::new()),
            };
        }
        let api_url = if parts.len() >= 5 && parts[3] == "tag" {
            let joined_tag = parts[4..].join("/");
            let decoded_tag = percent_decode_str(&joined_tag)
                .decode_utf8_lossy()
                .into_owned();
            format!(
                "https://api.github.com/repos/{owner}/{repo}/releases/tags/{}",
                utf8_percent_encode(&decoded_tag, NON_ALPHANUMERIC)
            )
        } else if parts.len() == 3 || (parts.len() == 4 && parts[3] == "latest") {
            format!("https://api.github.com/repos/{owner}/{repo}/releases/latest")
        } else {
            return Ok(Vec::new());
        };

        let client = build_resolver_client(&api_url, ctx, 12)?;
        let mut jar = build_initial_jar(ctx, &api_url);
        let mut hdrs = HashMap::new();
        hdrs.insert("User-Agent".into(), DEFAULT_USER_AGENT.into());
        hdrs.insert("Accept".into(), "application/vnd.github+json".into());

        match send_get_single(&client, url, &api_url, &hdrs, ctx, &mut jar).await {
            Ok(r) if r.status().as_u16() == 200 => {
                if let Ok(txt) = try_read_bounded_text(r, MAX_RESOLVER_HTML_BYTES).await
                    && let Ok(rel) = serde_json::from_str::<Value>(&txt)
                {
                    let tag = rel
                        .get("tag_name")
                        .and_then(Value::as_str)
                        .unwrap_or("release");
                    let pkg = sanitize_filename(&format!("{repo} {tag}"));
                    if let Some(assets) = rel.get("assets").and_then(Value::as_array) {
                        let mut out = Vec::new();
                        for a in assets {
                            let Some(dl_url) = a
                                .get("browser_download_url")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| {
                                    !s.is_empty()
                                        && !s.chars().any(char::is_control)
                                        && is_valid_remote_http_url(s)
                                })
                            else {
                                continue;
                            };
                            let fname = sanitize_filename(
                                a.get("name")
                                    .and_then(Value::as_str)
                                    .unwrap_or(&filename_from_url(dl_url, "")),
                            );
                            out.push(make_direct_item(
                                dl_url,
                                dl_url,
                                &fname,
                                &pkg,
                                json_u64(a.get("size")),
                                true,
                                a.get("content_type").and_then(Value::as_str).unwrap_or(""),
                                HashMap::new(),
                                "",
                            ));
                        }
                        if !out.is_empty() {
                            return Ok(out);
                        }
                    }
                }
            }
            Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
            Err(ResolverError::BlockedInternal(_)) => {
                return Ok(vec![blocked_item(url, &pkg_repo)]);
            }
            _ => {}
        }
    }

    Ok(Vec::new())
}

// ── GitLab / Codeberg / HuggingFace ────────────────────────────────────────────────────────

/// Resolve GitLab (`/-/blob/` -> `/-/raw/`), Codeberg (`/src/branch/` -> `/raw/branch/`), or generic `/blob/` -> `/raw/`.
pub async fn resolve_gitlab_codeberg(
    url: &str,
    host_label: &str,
    ctx: &ResolverContext,
) -> Result<Vec<GrabbedItem>, ResolverError> {
    let Ok(parsed) = Url::parse(url) else {
        return Ok(Vec::new());
    };
    let direct = if parsed.path().contains("/-/blob/") {
        Some(url.replacen("/-/blob/", "/-/raw/", 1))
    } else if parsed.path().contains("/src/branch/") {
        Some(url.replacen("/src/branch/", "/raw/branch/", 1))
    } else if parsed.path().contains("/blob/") {
        Some(url.replacen("/blob/", "/raw/", 1))
    } else {
        None
    };

    let Some(raw_url) = direct else {
        return Ok(Vec::new());
    };
    match resolve_generic_direct(&raw_url, host_label, url, &HashMap::new(), ctx).await {
        Ok(Some(item)) => Ok(vec![item]),
        Ok(None) => Ok(vec![make_error_item(
            url,
            host_label,
            &format!("{host_label} returned a webpage or error instead of raw file."),
            Some(true),
        )]),
        Err(e @ ResolverError::ProxyRequired(_)) => Err(e),
        Err(ResolverError::BlockedInternal(_)) => Ok(vec![blocked_item(url, host_label)]),
        Err(_) => Ok(vec![make_error_item(
            url,
            host_label,
            &format!("{host_label} returned a webpage or error instead of raw file."),
            Some(true),
        )]),
    }
}

/// Resolve HuggingFace `/blob/` -> `/resolve/` direct download URLs.
pub async fn resolve_huggingface(
    url: &str,
    ctx: &ResolverContext,
) -> Result<Vec<GrabbedItem>, ResolverError> {
    let Ok(parsed) = Url::parse(url) else {
        return Ok(Vec::new());
    };
    if !parsed.path().contains("/blob/") {
        return Ok(Vec::new());
    }
    let direct = url.replacen("/blob/", "/resolve/", 1);
    match resolve_generic_direct(&direct, "HuggingFace", url, &HashMap::new(), ctx).await {
        Ok(Some(item)) => Ok(vec![item]),
        Ok(None) => Ok(vec![make_error_item(
            url,
            "HuggingFace",
            "HuggingFace returned a webpage instead of a downloadable file — click 'Verify in App' to download.",
            Some(true),
        )]),
        Err(e @ ResolverError::ProxyRequired(_)) => Err(e),
        Err(ResolverError::BlockedInternal(_)) => Ok(vec![blocked_item(url, "HuggingFace")]),
        Err(_) => Ok(vec![make_error_item(
            url,
            "HuggingFace",
            "HuggingFace returned a webpage instead of a downloadable file — click 'Verify in App' to download.",
            Some(true),
        )]),
    }
}

// ── SourceForge ────────────────────────────────────────────────────────────────────────────

/// Resolve a SourceForge `/files/` or `/download` URL using `User-Agent: curl/8.5.0`.
pub async fn resolve_sourceforge(
    url: &str,
    ctx: &ResolverContext,
) -> Result<Vec<GrabbedItem>, ResolverError> {
    let Ok(parsed) = Url::parse(url) else {
        return Ok(Vec::new());
    };
    let path = parsed.path();
    if !path.contains("/files/") && !path.ends_with("/download") {
        return Ok(Vec::new());
    }
    let mut hdrs = HashMap::new();
    hdrs.insert("User-Agent".into(), "curl/8.5.0".into());
    let client = build_resolver_client(url, ctx, 12)?;
    match probe_resolved_direct(&client, url, url, &hdrs, ctx).await {
        Ok(info) if !info.is_html && info.status_code < 400 => Ok(vec![make_direct_item(
            url,
            &info.final_url,
            &info.filename,
            "SourceForge",
            info.content_length,
            info.supports_range,
            &info.content_type,
            hdrs,
            "",
        )]),
        Err(e @ ResolverError::ProxyRequired(_)) => Err(e),
        Err(ResolverError::BlockedInternal(_)) => Ok(vec![blocked_item(url, "SourceForge")]),
        _ => Ok(Vec::new()),
    }
}

// ── Archive.org ────────────────────────────────────────────────────────────────────────────

/// Extract up to 80 public downloadable files from an Archive.org `/metadata/{id}` JSON payload.
pub fn parse_archive_org_metadata(identifier: &str, data: &Value) -> Vec<GrabbedItem> {
    const SKIP_FORMATS: &[&str] = &[
        "Metadata",
        "Item Tile",
        "Archive BitTorrent",
        "MARC Binary",
        "MARC Source",
        "JSON",
    ];
    let pkg = sanitize_filename(
        data.pointer("/metadata/title")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(identifier),
    );
    let mut items: Vec<(bool, u64, GrabbedItem)> = Vec::new();
    let Some(files) = data.get("files").and_then(Value::as_array) else {
        return Vec::new();
    };
    for f in files {
        let Some(name) = f
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let fmt = f.get("format").and_then(Value::as_str).unwrap_or("");
        if name.ends_with("_meta.xml")
            || name.ends_with("_files.xml")
            || name.ends_with("_meta.sqlite")
            || name.ends_with("_archive.torrent")
            || SKIP_FORMATS.contains(&fmt)
        {
            continue;
        }
        let is_private = match f.get("private") {
            Some(Value::Bool(b)) => *b,
            Some(Value::String(s)) => s.eq_ignore_ascii_case("true") || s == "1",
            _ => false,
        };
        if is_private {
            continue;
        }
        let encoded_name = name
            .split('/')
            .map(|seg| utf8_percent_encode(seg, NON_ALPHANUMERIC).to_string())
            .collect::<Vec<_>>()
            .join("/");
        let dl_url = format!("https://archive.org/download/{identifier}/{encoded_name}");
        let leaf = name.rsplit('/').next().unwrap_or(name);
        let fname = sanitize_filename(leaf);
        let sz = json_u64(f.get("size"));
        let is_original = f
            .get("source")
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("original"));
        items.push((
            is_original,
            sz,
            make_direct_item(
                &dl_url,
                &dl_url,
                &fname,
                &pkg,
                sz,
                true,
                "",
                HashMap::new(),
                "",
            ),
        ));
    }
    // Prioritize `source == "original"` and larger primary files before applying the 80-file cap
    // so derived thumbnails/previews never crowd out the primary archive/ISO/media files.
    items.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    items.into_iter().take(80).map(|(_, _, it)| it).collect()
}

/// Resolve an Archive.org `/details/{id}` item into its public files (up to 80).
pub async fn resolve_archive_org(
    url: &str,
    ctx: &ResolverContext,
) -> Result<Vec<GrabbedItem>, ResolverError> {
    static ID_RE: OnceLock<Regex> = OnceLock::new();
    let Ok(parsed) = Url::parse(url) else {
        return Ok(Vec::new());
    };
    let id_re = ID_RE.get_or_init(|| Regex::new(r"^/details/([^/?#]+)").unwrap());
    let Some(caps) = id_re.captures(parsed.path()) else {
        return Ok(Vec::new());
    };
    let identifier = &caps[1];
    let meta_url = format!("https://archive.org/metadata/{identifier}");
    let client = build_resolver_client(&meta_url, ctx, 15)?;
    let mut jar = build_initial_jar(ctx, &meta_url);
    let mut hdrs = HashMap::new();
    hdrs.insert("User-Agent".into(), DEFAULT_USER_AGENT.into());

    match send_get_single(&client, url, &meta_url, &hdrs, ctx, &mut jar).await {
        Ok(r) if r.status().as_u16() == 200 => {
            let txt = try_read_bounded_text(r, MAX_RESOLVER_HTML_BYTES).await?;
            if let Ok(payload) = serde_json::from_str::<Value>(&txt) {
                let items = parse_archive_org_metadata(identifier, &payload);
                if !items.is_empty() {
                    return Ok(items);
                }
            }
            Ok(Vec::new())
        }
        Err(e @ ResolverError::ProxyRequired(_)) => Err(e),
        Err(ResolverError::BlockedInternal(_)) => Ok(vec![blocked_item(url, "Archive.org")]),
        Err(e) => Ok(vec![make_error_item(
            url,
            "Archive.org",
            &format!(
                "Archive.org metadata error: {}",
                redact_err_for_ctx(&e.to_string(), ctx)
            ),
            Some(true),
        )]),
        _ => Ok(Vec::new()),
    }
}

// ── Filebin ────────────────────────────────────────────────────────────────────────────────

/// Parse a Filebin JSON bin listing into `GrabbedItem`s (keeping raw server name in URL).
pub fn parse_filebin_response(data: &Value, bin_id: &str) -> Vec<GrabbedItem> {
    let mut items = Vec::new();
    let Some(files) = data.get("files").and_then(Value::as_array) else {
        return items;
    };
    let enc_bin = utf8_percent_encode(bin_id, NON_ALPHANUMERIC).to_string();
    let pkg = format!("Filebin ({bin_id})");
    for f in files {
        let raw_name = f
            .get("filename")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("file");
        let fname = sanitize_filename(raw_name);
        let enc_name = utf8_percent_encode(raw_name, NON_ALPHANUMERIC).to_string();
        let dl_url = format!("https://filebin.net/{enc_bin}/{enc_name}");
        items.push(make_direct_item(
            &dl_url,
            &dl_url,
            &fname,
            &pkg,
            json_u64(f.get("bytes")),
            true,
            f.get("content-type").and_then(Value::as_str).unwrap_or(""),
            HashMap::new(),
            "",
        ));
    }
    items
}

/// Resolve a Filebin single file or `/bin` JSON listing.
pub async fn resolve_filebin(
    url: &str,
    ctx: &ResolverContext,
) -> Result<Vec<GrabbedItem>, ResolverError> {
    let Ok(parsed) = Url::parse(url) else {
        return Ok(Vec::new());
    };
    let parts: Vec<&str> = parsed.path().split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Ok(Vec::new());
    }
    if parts.len() >= 2 {
        return match resolve_generic_direct(url, "Filebin", url, &HashMap::new(), ctx).await {
            Ok(Some(item)) => Ok(vec![item]),
            Err(e @ ResolverError::ProxyRequired(_)) => Err(e),
            Err(ResolverError::BlockedInternal(_)) => Ok(vec![blocked_item(url, "Filebin")]),
            _ => Ok(Vec::new()),
        };
    }
    let bin_id = parts[0];
    let bin_url = format!("https://filebin.net/{bin_id}");
    let client = build_resolver_client(&bin_url, ctx, 12)?;
    let mut jar = build_initial_jar(ctx, &bin_url);
    let mut hdrs = HashMap::new();
    hdrs.insert("User-Agent".into(), DEFAULT_USER_AGENT.into());
    hdrs.insert("Accept".into(), "application/json".into());

    match send_get_single(&client, url, &bin_url, &hdrs, ctx, &mut jar).await {
        Ok(r) if r.status().as_u16() == 200 => {
            let ct = r
                .headers()
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_ascii_lowercase();
            if ct.contains("json")
                && let Ok(txt) = try_read_bounded_text(r, MAX_RESOLVER_HTML_BYTES).await
                && let Ok(payload) = serde_json::from_str::<Value>(&txt)
            {
                return Ok(parse_filebin_response(&payload, bin_id));
            }
            Ok(Vec::new())
        }
        Err(e @ ResolverError::ProxyRequired(_)) => Err(e),
        Err(ResolverError::BlockedInternal(_)) => Ok(vec![blocked_item(url, "Filebin")]),
        _ => Ok(Vec::new()),
    }
}

// ── Modrinth ───────────────────────────────────────────────────────────────────────────────

/// Extract the primary release file from a Modrinth versions array payload.
pub fn parse_modrinth_versions(
    versions: &[Value],
    project_slug: &str,
    url: &str,
) -> Vec<GrabbedItem> {
    let Some(ver) = versions.first() else {
        return Vec::new();
    };
    let Some(files) = ver.get("files").and_then(Value::as_array) else {
        return Vec::new();
    };
    let primary = files
        .iter()
        .find(|f| f.get("primary").and_then(Value::as_bool) == Some(true))
        .or_else(|| files.first());
    let Some(pf) = primary else {
        return Vec::new();
    };
    let Some(dl_url) = pf
        .get("url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| {
            !s.is_empty() && !s.chars().any(char::is_control) && is_valid_remote_http_url(s)
        })
    else {
        return Vec::new();
    };
    let fname = sanitize_filename(
        pf.get("filename")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&filename_from_url(dl_url, "")),
    );
    vec![make_direct_item(
        url,
        dl_url,
        &fname,
        &format!("Modrinth ({project_slug})"),
        json_u64(pf.get("size")),
        true,
        "",
        HashMap::new(),
        "",
    )]
}

/// Resolve a Modrinth CDN link, exact `/version/{ver}` (without silent latest fallback!), or project latest release.
pub async fn resolve_modrinth(
    url: &str,
    ctx: &ResolverContext,
) -> Result<Vec<GrabbedItem>, ResolverError> {
    resolve_modrinth_with_api_base(url, "https://api.modrinth.com", ctx).await
}

async fn resolve_modrinth_with_api_base(
    url: &str,
    api_base: &str,
    ctx: &ResolverContext,
) -> Result<Vec<GrabbedItem>, ResolverError> {
    let Ok(parsed) = Url::parse(url) else {
        return Ok(Vec::new());
    };
    if parsed
        .host_str()
        .unwrap_or("")
        .to_ascii_lowercase()
        .starts_with("cdn.")
    {
        return match resolve_generic_direct(url, "Modrinth", url, &HashMap::new(), ctx).await {
            Ok(Some(item)) => Ok(vec![item]),
            Err(e @ ResolverError::ProxyRequired(_)) => Err(e),
            Err(ResolverError::BlockedInternal(_)) => Ok(vec![blocked_item(url, "Modrinth")]),
            _ => Ok(Vec::new()),
        };
    }
    let parts: Vec<&str> = parsed.path().split('/').filter(|s| !s.is_empty()).collect();
    if parts.len() < 2 {
        return Ok(Vec::new());
    }
    let kind = parts[0].to_ascii_lowercase();
    if matches!(
        kind.as_str(),
        "user" | "organization" | "collection" | "dashboard" | "settings"
    ) {
        return Ok(Vec::new());
    }
    let slug = parts[1];
    let specific_ver = if parts.len() >= 4 && parts[2].eq_ignore_ascii_case("version") {
        percent_decode_str(parts[3])
            .decode_utf8_lossy()
            .into_owned()
    } else {
        String::new()
    };

    let client = build_resolver_client(url, ctx, 15)?;
    let mut jar = build_initial_jar(ctx, url);
    let mut hdrs = HashMap::new();
    hdrs.insert("User-Agent".into(), DEFAULT_USER_AGENT.into());

    if !specific_ver.is_empty() {
        let enc_ver = utf8_percent_encode(&specific_ver, NON_ALPHANUMERIC).to_string();
        let ep1 = format!("{api_base}/v2/version/{enc_ver}");
        let mut ver_val: Option<Value> = None;
        match send_get_single(&client, url, &ep1, &hdrs, ctx, &mut jar).await {
            Ok(r) if r.status().as_u16() == 200 => {
                if let Ok(txt) = try_read_bounded_text(r, 1024 * 1024).await {
                    ver_val = serde_json::from_str::<Value>(&txt).ok();
                }
            }
            Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
            Err(ResolverError::BlockedInternal(_)) => {
                return Ok(vec![blocked_item(url, "Modrinth")]);
            }
            _ => {}
        }
        if ver_val.is_none() {
            let enc_slug = utf8_percent_encode(slug, NON_ALPHANUMERIC).to_string();
            let ep2 = format!("{api_base}/v2/project/{enc_slug}/version/{enc_ver}");
            match send_get_single(&client, url, &ep2, &hdrs, ctx, &mut jar).await {
                Ok(r) if r.status().as_u16() == 200 => {
                    if let Ok(txt) = try_read_bounded_text(r, 1024 * 1024).await {
                        ver_val = serde_json::from_str::<Value>(&txt).ok();
                    }
                }
                Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
                Err(ResolverError::BlockedInternal(_)) => {
                    return Ok(vec![blocked_item(url, "Modrinth")]);
                }
                _ => {}
            }
        }
        if let Some(v_obj) = ver_val {
            let items = parse_modrinth_versions(&[v_obj], slug, url);
            if !items.is_empty() {
                return Ok(items);
            }
        }
        return Ok(vec![make_error_item(
            url,
            "Modrinth",
            &format!("Modrinth version '{specific_ver}' was not found."),
            Some(false),
        )]);
    }

    let enc_slug = utf8_percent_encode(slug, NON_ALPHANUMERIC).to_string();
    let ep = format!("{api_base}/v2/project/{enc_slug}/version");
    match send_get_single(&client, url, &ep, &hdrs, ctx, &mut jar).await {
        Ok(r) if r.status().as_u16() == 200 => {
            if let Ok(txt) = try_read_bounded_text(r, MAX_RESOLVER_HTML_BYTES).await
                && let Ok(Value::Array(vers)) = serde_json::from_str::<Value>(&txt)
            {
                return Ok(parse_modrinth_versions(&vers, slug, url));
            }
            Ok(Vec::new())
        }
        Err(e @ ResolverError::ProxyRequired(_)) => Err(e),
        Err(ResolverError::BlockedInternal(_)) => Ok(vec![blocked_item(url, "Modrinth")]),
        Err(e) => Ok(vec![make_error_item(
            url,
            "Modrinth",
            &format!(
                "Modrinth error: {}",
                redact_err_for_ctx(&e.to_string(), ctx)
            ),
            Some(true),
        )]),
        _ => Ok(Vec::new()),
    }
}

// ── Bunkr / CyberDrop ──────────────────────────────────────────────────────────────────────

fn extract_bunkr_direct_media(html_text: &str, eff_url: &str) -> Vec<String> {
    let doc = Html::parse_document(html_text);
    let mut direct_links = Vec::new();
    let mut seen = HashSet::new();
    for (sel_str, attr) in [
        ("a#download-btn", "href"),
        ("a.ic-download-01", "href"),
        ("video source", "src"),
        ("img.max-h-full", "src"),
    ] {
        let Ok(sel) = Selector::parse(sel_str) else {
            continue;
        };
        for el in doc.select(&sel) {
            let Some(raw) = el.value().attr(attr).map(str::trim) else {
                continue;
            };
            if raw.is_empty() || raw.starts_with('#') {
                continue;
            }
            let Some(abs_u) = resolve_relative_url(eff_url, raw) else {
                continue;
            };
            let p_low = Url::parse(&abs_u)
                .ok()
                .map(|u| u.path().to_ascii_lowercase())
                .unwrap_or_default();
            if (abs_u.starts_with("http://") || abs_u.starts_with("https://"))
                && !p_low.starts_with("/f/")
                && !p_low.starts_with("/v/")
                && !p_low.starts_with("/i/")
                && seen.insert(abs_u.clone())
            {
                direct_links.push(abs_u);
            }
        }
    }
    direct_links
}

fn extract_bunkr_album_pages(
    html_text: &str,
    eff_url: &str,
    origin_url: &str,
    host_label: &str,
) -> (Vec<String>, String, bool) {
    let doc = Html::parse_document(html_text);
    let mut pages = Vec::new();
    let mut seen = HashSet::new();
    let mut blocked_internal = false;

    if let Ok(sel) = Selector::parse("a[href*='/f/']") {
        for el in doc.select(&sel) {
            let Some(raw) = el.value().attr("href").map(str::trim) else {
                continue;
            };
            if raw.is_empty() || raw.starts_with('#') {
                continue;
            }
            let Some(abs_u) = resolve_relative_url(eff_url, raw) else {
                continue;
            };
            if is_remote_to_internal(origin_url, &abs_u) {
                blocked_internal = true;
                continue;
            }
            if (abs_u.starts_with("http://") || abs_u.starts_with("https://"))
                && seen.insert(abs_u.clone())
            {
                pages.push(abs_u);
            }
        }
    }

    let album_title = Selector::parse("h1, title")
        .ok()
        .and_then(|s| doc.select(&s).next())
        .map(|el| {
            let t: String = el.text().collect();
            let clean = sanitize_filename(t.trim());
            clean.chars().take(64).collect()
        })
        .filter(|s: &String| !s.is_empty())
        .unwrap_or_else(|| host_label.to_string());

    (pages, album_title, blocked_internal)
}

/// Resolve a Bunkr or CyberDrop single `/f/` page or album (expanding up to 20 subpages concurrently).
pub async fn resolve_bunkr_cyberdrop(
    url: &str,
    host_label: &str,
    ctx: &ResolverContext,
) -> Result<Vec<GrabbedItem>, ResolverError> {
    let client = build_resolver_client(url, ctx, 15)?;
    let mut jar = build_initial_jar(ctx, url);
    let res = match fetch_html_or_direct(
        &client,
        url,
        url,
        host_label,
        &browser_headers(url),
        ctx,
        &mut jar,
        MAX_RESOLVER_HTML_BYTES,
    )
    .await
    {
        Ok(v) => v,
        Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
        Err(ResolverError::BlockedInternal(_)) => return Ok(vec![blocked_item(url, host_label)]),
        Err(_) => return Ok(Vec::new()),
    };
    if let Some(item) = res.direct_item {
        return Ok(vec![item]);
    }
    if let Some(gate) = detect_captcha_or_challenge(&res.html, res.status_code) {
        return Ok(vec![make_error_item(url, host_label, &gate, Some(true))]);
    }

    let direct_links = extract_bunkr_direct_media(&res.html, &res.final_url);
    if !direct_links.is_empty() {
        let single = direct_links.len() == 1;
        return Ok(direct_links
            .into_iter()
            .take(50)
            .map(|link| {
                let mut hdrs = HashMap::new();
                hdrs.insert("Referer".into(), res.final_url.clone());
                crate::strip_https_referer_on_http_target(&mut hdrs, &link);
                let ck = scoped_cookie_header(&jar, &link, &res.final_url);
                if !ck.is_empty() {
                    hdrs.insert("Cookie".into(), ck);
                }
                let item_url = if single { url } else { &link };
                make_direct_item(
                    item_url,
                    &link,
                    &filename_from_url(&link, ""),
                    host_label,
                    0,
                    true,
                    "",
                    hdrs,
                    "",
                )
            })
            .collect());
    }

    let (item_pages, album_pkg, mut blocked_internal_sub) =
        extract_bunkr_album_pages(&res.html, &res.final_url, url, host_label);
    if !item_pages.is_empty() {
        let batch: Vec<String> = item_pages.into_iter().take(20).collect();
        let client_arc = Arc::new(client);
        let album_jar = Arc::new(jar);
        let eff_ref = res.final_url.clone();
        let pkg_ref = album_pkg.clone();

        let sub_results: Vec<(Option<GrabbedItem>, bool, Option<String>)> = stream::iter(batch)
            .map(|page_u| {
                let cli = Arc::clone(&client_arc);
                let base_jar = Arc::clone(&album_jar);
                let referer = eff_ref.clone();
                let pkg = pkg_ref.clone();
                async move {
                    if is_remote_to_internal(url, &page_u) {
                        return (None, true, None);
                    }
                    let mut sub_jar = (*base_jar).clone();
                    match fetch_html_or_direct(
                        &cli,
                        url,
                        &page_u,
                        &pkg,
                        &browser_headers(&referer),
                        ctx,
                        &mut sub_jar,
                        MAX_RESOLVER_HTML_BYTES,
                    )
                    .await
                    {
                        Ok(sub_res) => {
                            if let Some(d_it) = sub_res.direct_item {
                                return (Some(d_it), false, None);
                            }
                            if sub_res.status_code >= 400 || sub_res.html.is_empty() {
                                return (None, false, None);
                            }
                            let sub_links =
                                extract_bunkr_direct_media(&sub_res.html, &sub_res.final_url);
                            if let Some(dl) = sub_links.into_iter().next() {
                                if is_remote_to_internal(url, &dl) {
                                    return (None, true, None);
                                }
                                let mut h = HashMap::new();
                                h.insert("Referer".into(), sub_res.final_url.clone());
                                crate::strip_https_referer_on_http_target(&mut h, &dl);
                                let ck = scoped_cookie_header(&sub_jar, &dl, &sub_res.final_url);
                                if !ck.is_empty() {
                                    h.insert("Cookie".into(), ck);
                                }
                                return (
                                    Some(make_direct_item(
                                        &page_u,
                                        &dl,
                                        &filename_from_url(&dl, ""),
                                        &pkg,
                                        0,
                                        true,
                                        "",
                                        h,
                                        "",
                                    )),
                                    false,
                                    None,
                                );
                            }
                            (None, false, None)
                        }
                        Err(ResolverError::ProxyRequired(msg)) => (None, false, Some(msg)),
                        Err(ResolverError::BlockedInternal(_)) => (None, true, None),
                        Err(_) => (None, false, None),
                    }
                }
            })
            .buffer_unordered(4)
            .collect()
            .await;

        let mut resolved_items = Vec::new();
        let mut proxy_blocked_msg: Option<String> = None;
        for (it_opt, was_blocked, proxy_err) in sub_results {
            if was_blocked {
                blocked_internal_sub = true;
            }
            if proxy_blocked_msg.is_none() && proxy_err.is_some() {
                proxy_blocked_msg = proxy_err;
            }
            if let Some(it) = it_opt {
                resolved_items.push(it);
            }
        }
        if let Some(msg) = proxy_blocked_msg {
            return Err(ResolverError::ProxyRequired(msg));
        }
        if !resolved_items.is_empty() {
            return Ok(resolved_items);
        }
        if blocked_internal_sub {
            return Ok(vec![blocked_item(url, host_label)]);
        }
        return Ok(vec![make_error_item(
            url,
            host_label,
            &format!(
                "{host_label} album items require browser verification — click 'Verify in App' to download."
            ),
            Some(true),
        )]);
    }

    if blocked_internal_sub {
        return Ok(vec![blocked_item(url, host_label)]);
    }
    Ok(Vec::new())
}

// ── Declarative Hoster Registry (`HosterSpec`) ─────────────────────────────────────────────

type HosterResolverFn =
    for<'a> fn(
        &'a str,
        &'a str,
        &'a ResolverContext,
    ) -> BoxFuture<'a, Result<Option<Vec<GrabbedItem>>, ResolverError>>;

#[derive(Clone, Copy)]
enum HosterMatcher {
    /// Matches apex or any subdomain (`host_matches_domain`).
    Suffixes(&'static [&'static str]),
    /// Matches exact normalized hostnames only.
    Exact(&'static [&'static str]),
    /// Custom predicate on `(normalized_host, parsed_url)`.
    Custom(fn(&str, &Url) -> bool),
}

impl HosterMatcher {
    fn matches(self, host: &str, parsed: &Url) -> bool {
        match self {
            Self::Suffixes(domains) => domains.iter().any(|d| host_matches_domain(host, d)),
            Self::Exact(hosts) => hosts.contains(&host),
            Self::Custom(pred) => pred(host, parsed),
        }
    }
}

/// Declarative entry binding a file-hoster / cloud-share / code-forge / gallery family's
/// host & path matcher to its async resolver function.
struct HosterSpec {
    id: &'static str,
    matcher: HosterMatcher,
    resolve: HosterResolverFn,
}

fn non_empty_items(items: Vec<GrabbedItem>) -> Option<Vec<GrabbedItem>> {
    if items.is_empty() { None } else { Some(items) }
}

fn match_bunkr_or_cyberdrop(host: &str, _parsed: &Url) -> bool {
    is_bunkr_or_cyberdrop(host)
}

fn match_dropbox_share(host: &str, parsed: &Url) -> bool {
    host_matches_domain(host, "dropbox.com")
        && (parsed.path().contains("/s/") || parsed.path().contains("/scl/fi/"))
}

fn match_huggingface_blob(host: &str, parsed: &Url) -> bool {
    host_matches_domain(host, "huggingface.co") && parsed.path().contains("/blob/")
}

fn match_box_mailru_viking(host: &str, _parsed: &Url) -> bool {
    matches!(
        host,
        "anondrop.net" | "www.anondrop.net" | "box.com" | "cloud.mail.ru"
    ) || host_matches_domain(host, "box.com")
        || is_viking_mirror(host)
}

fn match_nextcloud(_host: &str, parsed: &Url) -> bool {
    looks_like_nextcloud_url(parsed)
}

fn dispatch_ephemeral<'a>(
    url: &'a str,
    host: &'a str,
    ctx: &'a ResolverContext,
) -> BoxFuture<'a, Result<Option<Vec<GrabbedItem>>, ResolverError>> {
    Box::pin(async move {
        match resolve_generic_direct(url, host, url, &HashMap::new(), ctx).await {
            Ok(Some(it)) => Ok(Some(vec![it])),
            Err(e @ ResolverError::ProxyRequired(_)) => Err(e),
            Err(ResolverError::BlockedInternal(_)) => Ok(Some(vec![blocked_item(url, host)])),
            _ => Ok(None),
        }
    })
}

fn dispatch_bunkr_cyberdrop<'a>(
    url: &'a str,
    host: &'a str,
    ctx: &'a ResolverContext,
) -> BoxFuture<'a, Result<Option<Vec<GrabbedItem>>, ResolverError>> {
    Box::pin(async move {
        let label = if host.contains("bunkr") {
            "Bunkr"
        } else {
            "CyberDrop"
        };
        Ok(non_empty_items(
            resolve_bunkr_cyberdrop(url, label, ctx).await?,
        ))
    })
}

/// Ordered registry of all 29 dedicated hoster/cloud/forge/gallery families dispatched by
/// [`resolve_file_host`] after MEGA native and Debrid-only checks.
const HOSTER_REGISTRY: &[HosterSpec] = &[
    HosterSpec {
        id: "mediafire",
        matcher: HosterMatcher::Suffixes(&["mediafire.com"]),
        resolve: |url, _, ctx| {
            Box::pin(async move { Ok(non_empty_items(resolve_mediafire(url, ctx).await?)) })
        },
    },
    HosterSpec {
        id: "gdrive",
        matcher: HosterMatcher::Exact(&[
            "drive.google.com",
            "docs.google.com",
            "drive.usercontent.google.com",
        ]),
        resolve: |url, _, ctx| {
            Box::pin(async move { Ok(non_empty_items(resolve_gdrive(url, ctx).await?)) })
        },
    },
    HosterSpec {
        id: "gofile",
        matcher: HosterMatcher::Suffixes(&["gofile.io"]),
        resolve: |url, _, ctx| {
            Box::pin(async move { Ok(non_empty_items(resolve_gofile(url, ctx).await?)) })
        },
    },
    HosterSpec {
        id: "pixeldrain",
        matcher: HosterMatcher::Exact(&["pixeldrain.com", "www.pixeldrain.com"]),
        resolve: |url, _, ctx| {
            Box::pin(async move { Ok(non_empty_items(resolve_pixeldrain(url, ctx).await?)) })
        },
    },
    HosterSpec {
        id: "archive_org",
        matcher: HosterMatcher::Suffixes(&["archive.org"]),
        resolve: |url, _, ctx| {
            Box::pin(async move { Ok(non_empty_items(resolve_archive_org(url, ctx).await?)) })
        },
    },
    HosterSpec {
        id: "krakenfiles",
        matcher: HosterMatcher::Suffixes(&["krakenfiles.com"]),
        resolve: |url, _, ctx| {
            Box::pin(async move { Ok(non_empty_items(resolve_krakenfiles(url, ctx).await?)) })
        },
    },
    HosterSpec {
        id: "workupload",
        matcher: HosterMatcher::Suffixes(&["workupload.com"]),
        resolve: |url, _, ctx| {
            Box::pin(async move { Ok(non_empty_items(resolve_workupload(url, ctx).await?)) })
        },
    },
    HosterSpec {
        id: "fuckingfast",
        matcher: HosterMatcher::Suffixes(&["fuckingfast.co"]),
        resolve: |url, _, ctx| {
            Box::pin(async move { Ok(non_empty_items(resolve_fuckingfast(url, ctx).await?)) })
        },
    },
    HosterSpec {
        id: "1fichier",
        matcher: HosterMatcher::Suffixes(&["1fichier.com"]),
        resolve: |url, _, ctx| {
            Box::pin(async move { Ok(non_empty_items(resolve_1fichier(url, ctx).await?)) })
        },
    },
    HosterSpec {
        id: "filebin",
        matcher: HosterMatcher::Suffixes(&["filebin.net"]),
        resolve: |url, _, ctx| {
            Box::pin(async move { Ok(non_empty_items(resolve_filebin(url, ctx).await?)) })
        },
    },
    HosterSpec {
        id: "ephemeral_direct",
        matcher: HosterMatcher::Exact(DIRECT_EPHEMERAL_HOSTS),
        resolve: dispatch_ephemeral,
    },
    HosterSpec {
        id: "github",
        matcher: HosterMatcher::Exact(&["github.com", "www.github.com"]),
        resolve: |url, _, ctx| {
            Box::pin(async move { Ok(non_empty_items(resolve_github(url, ctx).await?)) })
        },
    },
    HosterSpec {
        id: "gitlab",
        matcher: HosterMatcher::Suffixes(&["gitlab.com"]),
        resolve: |url, _, ctx| {
            Box::pin(async move {
                Ok(non_empty_items(
                    resolve_gitlab_codeberg(url, "GitLab", ctx).await?,
                ))
            })
        },
    },
    HosterSpec {
        id: "codeberg",
        matcher: HosterMatcher::Exact(&["codeberg.org", "www.codeberg.org"]),
        resolve: |url, _, ctx| {
            Box::pin(async move {
                Ok(non_empty_items(
                    resolve_gitlab_codeberg(url, "Codeberg", ctx).await?,
                ))
            })
        },
    },
    HosterSpec {
        id: "sourceforge",
        matcher: HosterMatcher::Suffixes(&["sourceforge.net"]),
        resolve: |url, _, ctx| {
            Box::pin(async move { Ok(non_empty_items(resolve_sourceforge(url, ctx).await?)) })
        },
    },
    HosterSpec {
        id: "buzzheavier",
        matcher: HosterMatcher::Suffixes(&["buzzheavier.com", "bzzhr.co"]),
        resolve: |url, _, ctx| {
            Box::pin(async move { Ok(non_empty_items(resolve_buzzheavier(url, ctx).await?)) })
        },
    },
    HosterSpec {
        id: "bunkr_cyberdrop",
        matcher: HosterMatcher::Custom(match_bunkr_or_cyberdrop),
        resolve: dispatch_bunkr_cyberdrop,
    },
    HosterSpec {
        id: "dropbox",
        matcher: HosterMatcher::Custom(match_dropbox_share),
        resolve: |url, _, ctx| {
            Box::pin(async move { Ok(non_empty_items(resolve_dropbox(url, ctx).await?)) })
        },
    },
    HosterSpec {
        id: "huggingface",
        matcher: HosterMatcher::Custom(match_huggingface_blob),
        resolve: |url, _, ctx| {
            Box::pin(async move { Ok(non_empty_items(resolve_huggingface(url, ctx).await?)) })
        },
    },
    HosterSpec {
        id: "onedrive",
        matcher: HosterMatcher::Exact(&["onedrive.live.com", "1drv.ms"]),
        resolve: |url, _, ctx| {
            Box::pin(async move { Ok(non_empty_items(resolve_onedrive(url, ctx).await?)) })
        },
    },
    HosterSpec {
        id: "yandex_disk",
        matcher: HosterMatcher::Exact(&["disk.yandex.com", "disk.yandex.ru", "yadi.sk"]),
        resolve: |url, _, ctx| {
            Box::pin(async move { Ok(non_empty_items(resolve_yandex_disk(url, ctx).await?)) })
        },
    },
    HosterSpec {
        id: "pcloud",
        matcher: HosterMatcher::Suffixes(&["pcloud.link", "pcloud.com"]),
        resolve: |url, _, ctx| {
            Box::pin(async move { Ok(non_empty_items(resolve_pcloud(url, ctx).await?)) })
        },
    },
    HosterSpec {
        id: "swisstransfer",
        matcher: HosterMatcher::Exact(&["swisstransfer.com", "www.swisstransfer.com"]),
        resolve: |url, _, ctx| {
            Box::pin(async move { Ok(non_empty_items(resolve_swisstransfer(url, ctx).await?)) })
        },
    },
    HosterSpec {
        id: "modrinth",
        matcher: HosterMatcher::Exact(&["modrinth.com", "www.modrinth.com", "cdn.modrinth.com"]),
        resolve: |url, _, ctx| {
            Box::pin(async move { Ok(non_empty_items(resolve_modrinth(url, ctx).await?)) })
        },
    },
    HosterSpec {
        id: "qiwigg",
        matcher: HosterMatcher::Suffixes(&["qiwi.gg", "spyderrock.com", "qiwi.lol"]),
        resolve: |url, _, ctx| {
            Box::pin(async move { Ok(non_empty_items(resolve_qiwigg(url, ctx).await?)) })
        },
    },
    HosterSpec {
        id: "sendcm",
        matcher: HosterMatcher::Exact(&["send.cm", "www.send.cm", "send.now", "www.send.now"]),
        resolve: |url, _, ctx| {
            Box::pin(async move {
                Ok(non_empty_items(
                    resolve_sendcm_or_datanodes(url, "Send.cm", ctx).await?,
                ))
            })
        },
    },
    HosterSpec {
        id: "datanodes",
        matcher: HosterMatcher::Exact(&["datanodes.to", "www.datanodes.to"]),
        resolve: |url, _, ctx| {
            Box::pin(async move {
                Ok(non_empty_items(
                    resolve_sendcm_or_datanodes(url, "DataNodes", ctx).await?,
                ))
            })
        },
    },
    HosterSpec {
        id: "box_mailru_viking",
        matcher: HosterMatcher::Custom(match_box_mailru_viking),
        resolve: |url, host, ctx| {
            Box::pin(async move {
                Ok(non_empty_items(
                    resolve_box_or_mailru_or_viking(url, host, ctx).await?,
                ))
            })
        },
    },
    HosterSpec {
        id: "nextcloud",
        matcher: HosterMatcher::Custom(match_nextcloud),
        resolve: |url, _, ctx| {
            Box::pin(async move { Ok(non_empty_items(resolve_nextcloud(url, ctx).await?)) })
        },
    },
];

fn lookup_hoster_spec(host: &str, parsed: &Url) -> Option<&'static HosterSpec> {
    HOSTER_REGISTRY
        .iter()
        .find(|spec| spec.matcher.matches(host, parsed))
}

// ── Unified `resolve_file_host` Dispatcher ─────────────────────────────────────────────────

/// Unified file-hoster / cloud-share / code-forge / gallery / Debrid dispatcher.
///
/// Returns:
/// - `Ok(Some(items))` when matched and handled by a dedicated resolver (or Debrid)
/// - `Ok(None)` when `url` is not a recognized dedicated host (caller proceeds to generic probe/yt-dlp/scrape)
/// - `Err(ResolverError::HostCooldownDetected { .. })` when `ctx.raise_on_cooldown` is true and Debrid could not bypass
pub async fn resolve_file_host(
    url: &str,
    ctx: &ResolverContext,
) -> Result<Option<Vec<GrabbedItem>>, ResolverError> {
    let res = resolve_file_host_inner(url, ctx).await?;
    Ok(res.map(|items| guard_resolved_items(url, items)))
}

async fn try_debrid_fallback(url: &str, ctx: &ResolverContext) -> Option<GrabbedItem> {
    if !ctx.has_debrid() || ctx.debrid_blocked_by_proxy_policy() {
        return None;
    }
    let prov = &ctx.settings.debrid_provider;
    let key = &ctx.settings.debrid_api_key;
    let deb_proxy = ctx.debrid_proxy();
    let local_addr = ctx.local_address.as_deref();
    if is_debrid_supported_host_with_local_address(url, prov, key, deb_proxy, local_addr).await
        != Some(false)
    {
        let item =
            unrestrict_link_with_local_address(prov, key, url, deb_proxy, local_addr).await?;
        if item.status == "ready" {
            return Some(item);
        }
    }
    None
}

async fn resolve_file_host_inner(
    url: &str,
    ctx: &ResolverContext,
) -> Result<Option<Vec<GrabbedItem>>, ResolverError> {
    let Ok(parsed) = Url::parse(url) else {
        return Ok(None);
    };
    let Some(raw_host) = parsed.host_str() else {
        return Ok(None);
    };
    let host = normalize_host_dots(raw_host);
    let has_debrid = ctx.has_debrid();
    let debrid_allowed = has_debrid && !ctx.debrid_blocked_by_proxy_policy();
    let deb_proxy = ctx.debrid_proxy();
    let local_addr = ctx.local_address.as_deref();

    // 1. MEGA native engine + Debrid fallback on bandwidth quota
    if host_matches_domain(&host, "mega.nz") || host_matches_domain(&host, "mega.co.nz") {
        if ctx.check_proxy_required(url) || ctx.check_proxy_required(aether_net::mega::MEGA_API_URL)
        {
            return Err(ResolverError::ProxyRequired(
                crate::ALWAYS_PROXY_BLOCK_MSG.into(),
            ));
        }
        let route = ctx.checked_route_spec()?;
        match resolve_mega_url(url, &route, None).await {
            Ok(mega_items) => {
                let all_quota_err = debrid_allowed
                    && !mega_items.is_empty()
                    && mega_items.iter().all(|it| it.status == "error")
                    && mega_items.iter().any(|it| {
                        let low = it.error.to_ascii_lowercase();
                        low.contains("quota") || low.contains("bandwidth")
                    });
                if all_quota_err
                    && let Some(deb_item) = unrestrict_link_with_local_address(
                        &ctx.settings.debrid_provider,
                        &ctx.settings.debrid_api_key,
                        url,
                        deb_proxy,
                        local_addr,
                    )
                    .await
                    && deb_item.status == "ready"
                {
                    return Ok(Some(vec![deb_item]));
                }
                return Ok(Some(mega_items));
            }
            Err(NetError::MegaQuotaExceeded {
                wait_seconds,
                exact,
            }) => {
                if debrid_allowed
                    && let Some(deb_item) = unrestrict_link_with_local_address(
                        &ctx.settings.debrid_provider,
                        &ctx.settings.debrid_api_key,
                        url,
                        deb_proxy,
                        local_addr,
                    )
                    .await
                    && deb_item.status == "ready"
                {
                    return Ok(Some(vec![deb_item]));
                }
                let wait_u64 = wait_seconds.ceil().max(5.0) as u64;
                let msg = format!(
                    "MEGA bandwidth quota exceeded (resets in {})",
                    crate::format_wait_duration(wait_u64)
                );
                if ctx.raise_on_cooldown {
                    return Err(ResolverError::cooldown("mega", wait_u64, msg, exact));
                }
                return Ok(Some(vec![make_error_item(url, "MEGA", &msg, Some(false))]));
            }
            Err(NetError::ProxyRequired(msg)) => {
                return Err(ResolverError::ProxyRequired(msg));
            }
            Err(e) => {
                return Ok(Some(vec![make_error_item(
                    url,
                    "MEGA",
                    &redact_err_for_ctx(&e.to_string(), ctx),
                    Some(false),
                )]));
            }
        }
    }

    // 2. Debrid-only CAPTCHA/paywall hosters (30 domains)
    if is_debrid_only_host(url) {
        if has_debrid && ctx.debrid_blocked_by_proxy_policy() {
            return Err(ResolverError::ProxyRequired(
                crate::ALWAYS_PROXY_BLOCK_MSG.into(),
            ));
        }
        if debrid_allowed
            && is_debrid_supported_host_with_local_address(
                url,
                &ctx.settings.debrid_provider,
                &ctx.settings.debrid_api_key,
                deb_proxy,
                local_addr,
            )
            .await
                == Some(true)
            && let Some(mut item) = unrestrict_link_with_local_address(
                &ctx.settings.debrid_provider,
                &ctx.settings.debrid_api_key,
                url,
                deb_proxy,
                local_addr,
            )
            .await
        {
            if item.status == "error" && item.host_key.is_empty() {
                item.host_key = host_key_from_url(url);
            }
            return Ok(Some(vec![item]));
        }
        let mut err_item = make_error_item(
            url,
            &host,
            &format!(
                "{host} requires interactive verification (CAPTCHA/timer) or Debrid. Click 'Verify in App' to download cleanly with ad-blocking, or configure a Debrid key in Settings."
            ),
            Some(true),
        );
        if err_item.host_key.is_empty() {
            err_item.host_key = host_key_from_url(url);
        }
        return Ok(Some(vec![err_item]));
    }

    // 3. Dedicated filehosters, cloud shares, code forges, archives, galleries, and ephemeral hosts
    let dispatch_res: Result<Option<Vec<GrabbedItem>>, ResolverError> =
        if let Some(spec) = lookup_hoster_spec(&host, &parsed) {
            tracing::debug!(hoster = spec.id, "Dispatching filehoster resolver");
            (spec.resolve)(url, &host, ctx).await
        } else {
            Ok(None)
        };

    let res = match dispatch_res {
        Ok(v) => v,
        Err(ResolverError::BlockedInternal(_)) => {
            return Ok(Some(vec![blocked_item(
                url,
                if host.is_empty() { "File Host" } else { &host },
            )]));
        }
        Err(cd @ ResolverError::HostCooldownDetected { .. }) => {
            if let Some(deb_item) = try_debrid_fallback(url, ctx).await {
                return Ok(Some(vec![deb_item]));
            }
            if ctx.raise_on_cooldown {
                return Err(cd);
            }
            return Ok(Some(vec![make_error_item(
                url,
                &host,
                &cd.to_string(),
                Some(true),
            )]));
        }
        Err(e) => return Err(e),
    };

    // Automatic Debrid fallback when a free host hits an interactive gate or cooldown
    if let Some(ref items) = res
        && items.len() == 1
        && items[0].status == "error"
        && items[0].can_open_browser
        && let Some(deb_item) = try_debrid_fallback(url, ctx).await
    {
        return Ok(Some(vec![deb_item]));
    }

    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hoster_registry_has_unique_ids_and_matches_all_supported_families() {
        let mut seen = HashSet::new();
        for spec in HOSTER_REGISTRY {
            assert!(
                seen.insert(spec.id),
                "duplicate hoster spec id in HOSTER_REGISTRY: {}",
                spec.id
            );
        }
        assert_eq!(HOSTER_REGISTRY.len(), 29);

        let samples: &[(&str, &str)] = &[
            (
                "https://www.mediafire.com/file/abc/test.zip/file",
                "mediafire",
            ),
            ("https://drive.google.com/file/d/123/view", "gdrive"),
            ("https://gofile.io/d/abc123", "gofile"),
            ("https://pixeldrain.com/u/xyz", "pixeldrain"),
            ("https://archive.org/details/sample", "archive_org"),
            ("https://krakenfiles.com/view/abc/file.html", "krakenfiles"),
            ("https://workupload.com/file/abc", "workupload"),
            ("https://fuckingfast.co/abc", "fuckingfast"),
            ("https://1fichier.com/?abc", "1fichier"),
            ("https://filebin.net/bin1/a.zip", "filebin"),
            ("https://files.catbox.moe/abc.zip", "ephemeral_direct"),
            ("https://github.com/owner/repo/releases/latest", "github"),
            ("https://gitlab.com/org/repo/-/blob/main/a.bin", "gitlab"),
            (
                "https://codeberg.org/org/repo/src/branch/main/a.bin",
                "codeberg",
            ),
            (
                "https://sourceforge.net/projects/foo/files/a.zip/download",
                "sourceforge",
            ),
            ("https://buzzheavier.com/abc", "buzzheavier"),
            ("https://bunkr.si/f/abc", "bunkr_cyberdrop"),
            ("https://www.dropbox.com/s/abc123/file.zip?dl=0", "dropbox"),
            (
                "https://huggingface.co/org/model/blob/main/weights.bin",
                "huggingface",
            ),
            ("https://onedrive.live.com/?cid=1&id=2", "onedrive"),
            ("https://disk.yandex.ru/d/abc", "yandex_disk"),
            ("https://u.pcloud.link/publink/show?code=abc", "pcloud"),
            ("https://www.swisstransfer.com/d/abc", "swisstransfer"),
            ("https://modrinth.com/mod/sodium", "modrinth"),
            ("https://qiwi.gg/file/abc", "qiwigg"),
            ("https://send.cm/abcdef123", "sendcm"),
            ("https://datanodes.to/abcdef123", "datanodes"),
            ("https://vikingfile.com/f/abc", "box_mailru_viking"),
            ("https://cloud.example.org/s/ABCDEFGH1234", "nextcloud"),
        ];
        assert_eq!(samples.len(), HOSTER_REGISTRY.len());
        for (raw_url, expected_id) in samples {
            let parsed = Url::parse(raw_url).unwrap();
            let host = normalize_host_dots(parsed.host_str().unwrap());
            let spec = lookup_hoster_spec(&host, &parsed)
                .unwrap_or_else(|| panic!("expected {raw_url} to match {expected_id}"));
            assert_eq!(spec.id, *expected_id, "wrong spec for {raw_url}");
            assert!(
                crate::is_file_host(raw_url),
                "is_file_host({raw_url}) must stay in sync with HOSTER_REGISTRY"
            );
        }

        // Dropbox / HuggingFace non-share paths must NOT dispatch to filehoster resolver
        let db_home = Url::parse("https://www.dropbox.com/home").unwrap();
        assert!(lookup_hoster_spec("www.dropbox.com", &db_home).is_none());
        let hf_root = Url::parse("https://huggingface.co/org/model").unwrap();
        assert!(lookup_hoster_spec("huggingface.co", &hf_root).is_none());
    }

    #[test]
    fn archive_org_filebin_and_modrinth_parsers() {
        let arch = serde_json::json!({
            "metadata": {"title": "Retro ROMs"},
            "files": [
                {"name": "info_meta.xml", "format": "Metadata", "size": "120"},
                {"name": "secret.zip", "format": "ZIP", "size": "999", "private": "true"},
                {"name": "roms/game 1.zip", "format": "ZIP", "size": "4096"}
            ]
        });
        let a_items = parse_archive_org_metadata("retro-roms", &arch);
        assert_eq!(a_items.len(), 1);
        assert_eq!(a_items[0].filename, "game 1.zip");
        assert_eq!(a_items[0].size_bytes, 4096);
        assert_eq!(a_items[0].package_name, "Retro ROMs");

        let fb = serde_json::json!({
            "files": [
                {"filename": "report final.pdf", "bytes": 8192, "content-type": "application/pdf"}
            ]
        });
        let fb_items = parse_filebin_response(&fb, "bin99");
        assert_eq!(fb_items.len(), 1);
        assert_eq!(fb_items[0].filename, "report final.pdf");
        assert!(
            fb_items[0]
                .resolved_url
                .starts_with("https://filebin.net/bin99/")
        );

        let mod_vers = vec![serde_json::json!({
            "files": [
                {"url": "https://cdn.modrinth.com/data/a/b/secondary.jar", "filename": "secondary.jar", "size": 100, "primary": false},
                {"url": "https://cdn.modrinth.com/data/a/b/sodium.jar", "filename": "sodium.jar", "size": 50000, "primary": true}
            ]
        })];
        let m_items =
            parse_modrinth_versions(&mod_vers, "sodium", "https://modrinth.com/mod/sodium");
        assert_eq!(m_items.len(), 1);
        assert_eq!(m_items[0].filename, "sodium.jar");
        assert_eq!(m_items[0].size_bytes, 50000);
    }

    #[test]
    fn bunkr_subpage_jar_seeded_with_origin_url_blocks_cross_site_cookie_leak() {
        let ctx = ResolverContext {
            cookie_header: Some("session=BUNKR_SECRET".into()),
            ..Default::default()
        };
        let origin_album = "https://bunkr.si/a/album123";
        let same_site_page = "https://bunkr.si/f/item1";
        let cross_site_page = "https://evil-tracker.example/f/item1";

        let jar = build_initial_jar(&ctx, origin_album);
        assert_eq!(
            jar.cookie_header_for_url(same_site_page),
            "session=BUNKR_SECRET"
        );
        assert_eq!(
            jar.cookie_header_for_url(cross_site_page),
            "",
            "origin album cookies MUST NOT be sent to a cross-site subpage URL"
        );
    }

    #[tokio::test]
    async fn mega_resolver_fails_closed_on_invalid_proxy_url() {
        let ctx = ResolverContext {
            proxy_url: Some("ftp://bad-proxy:21".into()),
            ..Default::default()
        };
        let err = resolve_file_host("https://mega.nz/file/abcdefgh#1234567890", &ctx)
            .await
            .unwrap_err();
        assert!(
            matches!(err, ResolverError::ProxyRequired(_)),
            "MEGA resolver must fail closed with ProxyRequired, got {err:?}"
        );
    }

    #[tokio::test]
    async fn resolve_generic_direct_callers_propagate_proxy_required_on_invalid_proxy() {
        let ctx = ResolverContext {
            proxy_url: Some("ftp://bad-proxy:21".into()),
            ..Default::default()
        };
        let urls = [
            "https://github.com/owner/repo/blob/main/README.md",
            "https://github.com/owner/repo/releases/download/v1.0/app.zip",
            "https://gitlab.com/group/proj/-/blob/main/file.bin",
            "https://codeberg.org/owner/repo/src/branch/main/file.bin",
            "https://huggingface.co/org/model/blob/main/weights.bin",
            "https://filebin.net/bin123/archive.zip",
            "https://cdn.modrinth.com/data/abc/versions/123/mod.jar",
            "https://files.catbox.moe/abc123.zip",
            "https://www.dropbox.com/s/abcdef123456/file.zip?dl=0",
            "https://onedrive.live.com/?cid=123&id=456",
        ];
        for url in urls {
            let err = resolve_file_host(url, &ctx).await.unwrap_err();
            assert!(
                matches!(err, ResolverError::ProxyRequired(_)),
                "resolve_file_host({url}) must propagate ProxyRequired, got {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn mega_always_proxy_blocks_when_only_mega_api_host_requires_proxy() {
        let only_mega_api: crate::ProxyRequiredCheck = Arc::new(|u| u.contains("g.api.mega.co.nz"));
        let ctx = ResolverContext {
            proxy_url: None,
            proxy_required_check: Some(only_mega_api),
            ..Default::default()
        };
        let url = "https://mega.nz/file/abcdefgh#1234567890";
        assert!(!ctx.check_proxy_required(url));
        assert!(ctx.check_proxy_required(aether_net::mega::MEGA_API_URL));

        let err = resolve_file_host(url, &ctx).await.unwrap_err();
        assert!(
            matches!(err, ResolverError::ProxyRequired(_)),
            "resolve_file_host must fail closed with ProxyRequired when MEGA_API_URL requires proxy, got {err:?}"
        );
    }

    #[tokio::test]
    async fn resolve_modrinth_propagates_proxy_required_on_fallback_version_endpoint() {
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
                    // Return 404 on ep1 (/v2/version/{ver}) so resolve_modrinth falls back to ep2 (/v2/project/{slug}/version/{ver})
                    let resp =
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let ep2_requires_proxy: crate::ProxyRequiredCheck =
            Arc::new(|u| u.contains("/v2/project/"));
        let ctx = ResolverContext {
            proxy_url: None,
            proxy_required_check: Some(ep2_requires_proxy),
            ..Default::default()
        };

        let base = format!("http://127.0.0.1:{port}");
        let url = format!("{base}/mod/sodium/version/0.5.8");
        let err = resolve_modrinth_with_api_base(&url, &base, &ctx)
            .await
            .unwrap_err();
        assert!(
            matches!(err, ResolverError::ProxyRequired(_)),
            "resolve_modrinth ep2 must propagate ProxyRequired instead of returning 'not found', got {err:?}"
        );
    }
}
