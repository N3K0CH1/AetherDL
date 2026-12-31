// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Security invariants: SSRF/internal-network classification, DNS rebinding guards,
//! secret redaction, RFC 6265 cookie domain scoping, and cross-platform filename sanitization.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;

use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use regex::Regex;
use url::Url;

/// Multi-label public suffixes and shared-hosting domains where cookies MUST NOT be scoped broadly.
pub const MULTI_LABEL_PUBLIC_SUFFIXES: &[&str] = &[
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "com.au",
    "net.au",
    "org.au",
    "co.jp",
    "ne.jp",
    "or.jp",
    "co.kr",
    "or.kr",
    "com.br",
    "net.br",
    "org.br",
    "com.ar",
    "com.cn",
    "net.cn",
    "org.cn",
    "com.tw",
    "com.hk",
    "co.nz",
    "co.za",
    "co.in",
    "com.mx",
    "com.tr",
    "com.ua",
    "com.pl",
    "com.sg",
    "com.my",
    "eu.org",
    "us.to",
    "uk.to",
    "github.io",
    "gitlab.io",
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "netlify.app",
    "herokuapp.com",
    "onrender.com",
    "blogspot.com",
    "fly.dev",
    "railway.app",
    "glitch.me",
    "surge.sh",
    "neocities.org",
    "appspot.com",
    "web.app",
    "firebaseapp.com",
    "cloudfront.net",
    "amazonaws.com",
    "s3.amazonaws.com",
    "azurewebsites.net",
    "blob.core.windows.net",
    "r2.dev",
];

/// Return true if `raw_host` is itself a single-label TLD or listed multi-label public suffix.
pub fn is_public_suffix(raw_host: &str) -> bool {
    let host = normalize_host_dots(raw_host);
    !host.is_empty()
        && (!host.contains('.') || MULTI_LABEL_PUBLIC_SUFFIXES.contains(&host.as_str()))
}

const WIN32_RESERVED_DEVICES: &[&str] = &[
    "con",
    "prn",
    "aux",
    "nul",
    "conin$",
    "conout$",
    "com0",
    "com1",
    "com2",
    "com3",
    "com4",
    "com5",
    "com6",
    "com7",
    "com8",
    "com9",
    "com\u{00B9}",
    "com\u{00B2}",
    "com\u{00B3}",
    "lpt0",
    "lpt1",
    "lpt2",
    "lpt3",
    "lpt4",
    "lpt5",
    "lpt6",
    "lpt7",
    "lpt8",
    "lpt9",
    "lpt\u{00B9}",
    "lpt\u{00B2}",
    "lpt\u{00B3}",
];

/// Normalize Unicode IDNA dot separators (`\u{3002}`, `\u{ff0e}`, `\u{ff61}`) and trim trailing dots.
pub fn normalize_host_dots(raw: &str) -> String {
    let mut s = raw
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .replace(['\u{3002}', '\u{ff0e}', '\u{ff61}'], ".");
    while s.ends_with('.') {
        s.pop();
    }
    s.to_ascii_lowercase()
}

/// Parse legacy `inet_aton` IPv4 shorthands (decimal integer, octal/hex parts, 1-3 dotted parts).
pub fn parse_legacy_ipv4(host: &str) -> Option<Ipv4Addr> {
    if host.is_empty() || host.contains(':') {
        return None;
    }
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Some(ip);
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut vals: Vec<u64> = Vec::with_capacity(parts.len());
    for part in &parts {
        if part.is_empty() {
            return None;
        }
        let v = if let Some(hex_str) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            if hex_str.is_empty() {
                return None;
            }
            u64::from_str_radix(hex_str, 16).ok()?
        } else if part.len() > 1
            && part.starts_with('0')
            && part.bytes().all(|b| b.is_ascii_digit())
        {
            u64::from_str_radix(part, 8).ok()?
        } else if part.bytes().all(|b| b.is_ascii_digit()) {
            part.parse::<u64>().ok()?
        } else {
            return None;
        };
        vals.push(v);
    }

    let addr_u32: u32 = match vals.len() {
        1 => u32::try_from(vals[0]).ok()?,
        2 => {
            if vals[0] > 0xff || vals[1] > 0x00ff_ffff {
                return None;
            }
            ((vals[0] as u32) << 24) | (vals[1] as u32)
        }
        3 => {
            if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff {
                return None;
            }
            ((vals[0] as u32) << 24) | ((vals[1] as u32) << 16) | (vals[2] as u32)
        }
        4 => {
            if vals.iter().any(|&v| v > 0xff) {
                return None;
            }
            ((vals[0] as u32) << 24)
                | ((vals[1] as u32) << 16)
                | ((vals[2] as u32) << 8)
                | (vals[3] as u32)
        }
        _ => return None,
    };
    Some(Ipv4Addr::from(addr_u32))
}

/// Return true if an IP address belongs to loopback, private, link-local, CGNAT, ULA,
/// site-local, unspecified, multicast, or IPv4-mapped internal space.
pub fn is_internal_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_internal_ipv4(v4),
        IpAddr::V6(v6) => is_internal_ipv6(v6),
    }
}

pub fn is_internal_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT
        || o[0] == 0 // 0.0.0.0/8
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmark
        || o[0] >= 240 // reserved
}

pub fn is_internal_ipv6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    // Deprecated IPv4-compatible IPv6 (::/96, includes :: and ::1)
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        return true;
    }
    // RFC 2765 SIIT IPv4-translated (::ffff:0:0:0/96)
    if segs[0..4] == [0, 0, 0, 0] && segs[4] == 0xffff && segs[5] == 0 {
        return true;
    }
    // IPv4-mapped IPv6 (::ffff:0:0/96)
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_internal_ipv4(v4);
    }
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
        || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (segs[0] & 0xffc0) == 0xfec0 // fec0::/10 deprecated site-local
        || segs[0] == 0x2002 // 2002::/16 6to4 (can embed private/loopback IPv4)
        || (segs[0] == 0x2001 && segs[1] == 0x0000) // 2001::/32 Teredo
        || (segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0x0000) // 2001:2::/48 benchmarking (RFC 5180)
        || (segs[0] == 0x2001 && (segs[1] & 0xfff0) == 0x0010) // 2001:10::/28 ORCHID (RFC 4843)
        || (segs[0] == 0x2001 && (segs[1] & 0xfff0) == 0x0020) // 2001:20::/28 ORCHIDv2 (RFC 7343)
        || (segs[0] == 0x2001 && segs[1] == 0x0db8) // 2001:db8::/32 documentation (RFC 3849)
        || (segs[0] == 0x3fff && (segs[1] & 0xf000) == 0x0000) // 3fff::/20 documentation (RFC 9637)
        || (segs[0] == 0x0064 && segs[1] == 0xff9b) // NAT64 well-known prefix
        || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0) // 100::/64 discard
}

pub fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.is_loopback() || v4.is_unspecified()
            } else {
                v6.is_loopback() || v6.is_unspecified()
            }
        }
    }
}

fn is_loopback_host_normalized(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    if matches!(
        host,
        "localhost"
            | "localhost.localdomain"
            | "localhost4"
            | "localhost4.localdomain4"
            | "localhost6"
            | "localhost6.localdomain6"
            | "ip6-localhost"
            | "ip6-loopback"
    ) || host.ends_with(".localhost")
    {
        return true;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return is_loopback_ip(ip);
    }
    if let Some((base, _)) = host.split_once('%')
        && let Ok(ip) = base.parse::<IpAddr>()
    {
        return is_loopback_ip(ip);
    }
    if let Some(v4) = parse_legacy_ipv4(host) {
        return v4.is_loopback() || v4.is_unspecified();
    }
    false
}

fn is_internal_host_normalized(host: &str) -> bool {
    if host.is_empty() {
        return true;
    }
    if is_loopback_host_normalized(host)
        || host == "metadata.google.internal"
        || host == "metadata.goog"
        || host == "metadata"
        || host.ends_with(".internal")
        || host.ends_with(".local")
    {
        return true;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return is_internal_ip(ip);
    }
    if let Some(v4) = parse_legacy_ipv4(host) {
        return is_internal_ipv4(v4);
    }
    // Strip IPv6 zone identifier (%eth0)
    if let Some((base, _)) = host.split_once('%')
        && let Ok(ip) = base.parse::<IpAddr>()
    {
        return is_internal_ip(ip);
    }
    false
}

/// Return true if a hostname or IP literal targets a loopback / unspecified address.
pub fn is_loopback_host(raw_host: &str) -> bool {
    let host = normalize_host_dots(raw_host);
    if host.is_empty() {
        return false;
    }
    if is_loopback_host_normalized(&host) {
        return true;
    }
    if let Ok(ascii) = idna::domain_to_ascii(&host) {
        let norm_ascii = normalize_host_dots(&ascii);
        if is_loopback_host_normalized(&norm_ascii) {
            return true;
        }
    }
    false
}

/// Return true if a hostname or IP literal resolves syntactically to any internal/private/metadata network.
pub fn is_internal_host(raw_host: &str) -> bool {
    if raw_host
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '\\' | '@' | '?' | '#'))
    {
        return true;
    }
    let host = normalize_host_dots(raw_host);
    if host.is_empty() {
        return true;
    }
    if is_internal_host_normalized(&host) {
        return true;
    }
    if let Ok(ascii) = idna::domain_to_ascii(&host) {
        let norm_ascii = normalize_host_dots(&ascii);
        if is_internal_host_normalized(&norm_ascii) {
            return true;
        }
    }
    false
}

/// Extract the raw host string from a URL (handling unparsed legacy forms too).
fn extract_raw_host(raw_url: &str) -> Option<String> {
    if let Ok(parsed) = Url::parse(raw_url)
        && let Some(h) = parsed.host_str()
    {
        return Some(h.to_string());
    }
    // Fallback for exotic legacy forms that `url::Url` rejects or rewrites
    let after_scheme = raw_url.split_once("://")?.1;
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    if hostport.starts_with('[') {
        let end = hostport.find(']')?;
        Some(hostport[1..end].to_string())
    } else {
        Some(hostport.split(':').next().unwrap_or("").to_string())
    }
}

pub fn is_loopback_url(raw_url: &str) -> bool {
    extract_raw_host(raw_url)
        .map(|h| is_loopback_host(&h))
        .unwrap_or(false)
}

pub fn is_internal_url(raw_url: &str) -> bool {
    extract_raw_host(raw_url)
        .map(|h| is_internal_host(&h))
        .unwrap_or(true)
}

/// Enforce `http://` or `https://` scheme and block remote -> internal SSRF transitions.
pub fn validate_http_redirect(origin_url: &str, target_url: &str) -> Result<Url, String> {
    let parsed = Url::parse(target_url).map_err(|e| format!("Invalid target URL: {e}"))?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(format!("Blocked unsupported redirect scheme: {scheme}"));
    }
    let Some(host) = parsed.host_str() else {
        return Err("Blocked URL without hostname".into());
    };
    let origin_internal = Url::parse(origin_url.trim()).ok().is_some_and(|u| {
        matches!(u.scheme().to_ascii_lowercase().as_str(), "http" | "https")
            && u.host_str().is_some_and(is_internal_host)
    });
    if !origin_internal && is_internal_host(host) {
        return Err(format!(
            "Blocked redirect from remote origin to internal address ({host})"
        ));
    }
    Ok(parsed)
}

/// Return true if a remote URL is valid for external API/CDN usage (http/https + non-internal host).
pub fn is_valid_remote_http_url(raw_url: &str) -> bool {
    match Url::parse(raw_url) {
        Ok(u) => {
            matches!(u.scheme(), "http" | "https")
                && u.host_str().map(|h| !is_internal_host(h)).unwrap_or(false)
        }
        Err(_) => false,
    }
}

/// Validate a hostname returned by an untrusted remote API (e.g. pCloud, SwissTransfer).
pub fn is_valid_remote_api_host(raw_host: &str) -> bool {
    if raw_host.is_empty()
        || raw_host
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
        || raw_host.contains('/')
        || raw_host.contains('\\')
        || raw_host.contains('@')
        || raw_host.contains('?')
        || raw_host.contains('#')
    {
        return false;
    }
    let probe = format!("https://{raw_host}/");
    is_valid_remote_http_url(&probe)
}

/// Redact proxy credentials, Debrid keys, auth headers, and raw `torrent-b64://` blobs from logs/UI.
pub fn redact_proxy_secrets(text: &str, extra_secrets: &[String]) -> String {
    static URL_CREDS_RE: OnceLock<Regex> = OnceLock::new();
    static HOST_PORT_USER_PASS_RE: OnceLock<Regex> = OnceLock::new();
    static AUTH_HDR_RE: OnceLock<Regex> = OnceLock::new();
    static QUERY_SECRET_RE: OnceLock<Regex> = OnceLock::new();
    static TORRENT_B64_RE: OnceLock<Regex> = OnceLock::new();

    if text.is_empty() {
        return String::new();
    }

    let url_creds = URL_CREDS_RE.get_or_init(|| {
        Regex::new(r"(?i)\b((?:https?|socks5h?|socks4a?|ftps?)://)([^/\s]+)@").unwrap()
    });
    let host_port_up = HOST_PORT_USER_PASS_RE.get_or_init(|| {
        Regex::new(r"\b((?:\d{1,3}\.){3}\d{1,3}|[A-Za-z0-9.-]+\.[A-Za-z]{2,}):(\d{2,5}):([^:\s]+):([^\s]+)")
            .unwrap()
    });
    let auth_hdr = AUTH_HDR_RE.get_or_init(|| {
        Regex::new(r"(?i)\b((?:Proxy-)?Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)([^\s,;]+)")
            .unwrap()
    });
    let query_secret = QUERY_SECRET_RE.get_or_init(|| {
        Regex::new(r"(?i)([?&](?:apikey|api_key|token|passkey|authkey|torrent_pass|secret|password)=)([^&\s]+)")
            .unwrap()
    });
    let torrent_b64 =
        TORRENT_B64_RE.get_or_init(|| Regex::new(r"torrent-b64://[A-Za-z0-9+/=_-]+").unwrap());

    let mut out = url_creds.replace_all(text, "${1}***@").into_owned();
    out = host_port_up
        .replace_all(&out, "${1}:${2}:***:***")
        .into_owned();
    out = auth_hdr.replace_all(&out, "${1}***").into_owned();
    out = query_secret.replace_all(&out, "${1}***").into_owned();
    out = torrent_b64
        .replace_all(&out, "torrent-b64://[redacted]")
        .into_owned();

    for secret in extra_secrets {
        let s = secret.trim();
        if s.len() < 3 {
            continue;
        }
        out = out.replace(s, "***");
        let pct = utf8_percent_encode(s, NON_ALPHANUMERIC).to_string();
        if pct != s {
            out = out.replace(&pct, "***");
        }
        let plus = pct.replace("%20", "+");
        if plus != pct && plus != s {
            out = out.replace(&plus, "***");
        }
        if let Ok(decoded) = percent_decode_str(s).decode_utf8()
            && decoded.len() >= 3
            && decoded.as_ref() != s
        {
            out = out.replace(decoded.as_ref(), "***");
        }
    }
    out
}

/// Extract the effective registrable site domain respecting multi-label TLDs & shared hosting suffixes.
/// Always prefers the LONGEST matching public suffix (e.g. `s3.amazonaws.com` over `amazonaws.com`).
pub fn registrable_domain(raw_host: &str) -> String {
    let host = normalize_host_dots(raw_host);
    if host.is_empty() || host.parse::<IpAddr>().is_ok() || parse_legacy_ipv4(&host).is_some() {
        return host;
    }
    let mut best_suffix: Option<&str> = None;
    for &suffix in MULTI_LABEL_PUBLIC_SUFFIXES {
        let matches = host == suffix
            || (host.len() > suffix.len()
                && host.ends_with(suffix)
                && host.as_bytes()[host.len() - suffix.len() - 1] == b'.');
        if matches && best_suffix.map(|b| suffix.len() > b.len()).unwrap_or(true) {
            best_suffix = Some(suffix);
        }
    }
    if let Some(suffix) = best_suffix {
        if host == suffix {
            return host;
        }
        let prefix = &host[..host.len() - suffix.len() - 1];
        let label = prefix.rsplit('.').next().unwrap_or("");
        if !label.is_empty() {
            return format!("{label}.{suffix}");
        }
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() >= 2 {
        format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1])
    } else {
        host
    }
}

/// RFC 6265 cookie domain matching (exact host-only vs dot-domain, never across IP literals or public suffixes).
pub fn cookie_domain_matches(cookie_domain: &str, request_host: &str) -> bool {
    let req = normalize_host_dots(request_host);
    let raw_cd = cookie_domain.trim().to_ascii_lowercase();
    if req.is_empty() || raw_cd.is_empty() {
        return false;
    }
    let host_only = !raw_cd.starts_with('.');
    let cd = normalize_host_dots(raw_cd.trim_start_matches('.'));
    if cd.is_empty() {
        return false;
    }
    let req_is_ip = req.parse::<IpAddr>().is_ok() || parse_legacy_ipv4(&req).is_some();
    if req_is_ip {
        return host_only && req == cd;
    }
    if req == cd {
        return true;
    }
    if host_only {
        return false;
    }
    // Reject overly broad public suffix domains
    if !cd.contains('.') || MULTI_LABEL_PUBLIC_SUFFIXES.contains(&cd.as_str()) {
        return false;
    }
    req.ends_with(&format!(".{cd}"))
}

/// RFC 6265 cookie path matching.
pub fn cookie_path_matches(cookie_path: &str, request_path: &str) -> bool {
    let cp = if cookie_path.is_empty() {
        "/"
    } else {
        cookie_path
    };
    let rp = if request_path.is_empty() {
        "/"
    } else {
        request_path
    };
    if rp == cp {
        return true;
    }
    if let Some(rest) = rp.strip_prefix(cp) {
        return cp.ends_with('/') || rest.starts_with('/');
    }
    false
}

/// Return true if two URLs share the same site for cookie forwarding (HTTP/HTTPS only; never allows HTTPS -> HTTP downgrade).
pub fn can_forward_cookies(from_url: &str, to_url: &str) -> bool {
    let (Ok(a), Ok(b)) = (Url::parse(from_url), Url::parse(to_url)) else {
        return false;
    };
    let a_scheme = a.scheme();
    let b_scheme = b.scheme();
    if !(a_scheme.eq_ignore_ascii_case("http") || a_scheme.eq_ignore_ascii_case("https"))
        || !(b_scheme.eq_ignore_ascii_case("http") || b_scheme.eq_ignore_ascii_case("https"))
    {
        return false;
    }
    if a_scheme.eq_ignore_ascii_case("https") && !b_scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let (Some(ha), Some(hb)) = (a.host_str(), b.host_str()) else {
        return false;
    };
    let da = registrable_domain(ha);
    let db = registrable_domain(hb);
    !da.is_empty() && da == db
}

/// Constant-time byte slice equality check for secrets/tokens.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Return true if `name` has a Win32 reserved device stem (`CON`, `NUL`, `COM0`..`COM9`,
/// `COM¹`..`COM³`, `LPT0`..`LPT9`, `LPT¹`..`LPT³`, `CONIN$`, `CONOUT$`, etc.).
pub fn is_win32_reserved_device_name(name: &str) -> bool {
    let stem_lower = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(['.', ' '])
        .to_ascii_lowercase();
    WIN32_RESERVED_DEVICES.contains(&stem_lower.as_str())
}

fn is_bidi_or_bom_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{061C}'
            | '\u{FEFF}'
    )
}

/// Cross-platform filename sanitization:
/// - Strips path separators, traversal, control bytes, Unicode Bidi/BOM spoofing format chars,
///   NTFS ADS colons, and invalid Windows chars
/// - Prefixes `_` for Win32 reserved device names (`CON`, `NUL`, `COM1`, etc.)
/// - Clamps to <= 215 UTF-8 bytes preserving compound extensions (`.tar.gz`, etc.) so `.aetherpart` fits <= 255B.
pub fn sanitize_filename(raw: &str) -> String {
    let stripped = raw.trim().replace('\\', "/");
    let leaf = stripped
        .rsplit('/')
        .find(|seg| !seg.is_empty() && *seg != "." && *seg != "..")
        .unwrap_or("download");

    // Strip NTFS Alternate Data Streams (`file.txt:zone.identifier`)
    let no_ads = leaf.split(':').next().unwrap_or(leaf);

    let mut clean = String::with_capacity(no_ads.len());
    for ch in no_ads.chars() {
        if is_bidi_or_bom_char(ch) {
            continue;
        }
        let bad =
            ch.is_control() || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|');
        if bad {
            clean.push('_');
        } else {
            clean.push(ch);
        }
    }

    // Strip leading/trailing whitespace and trailing dots/spaces (Windows forbidden)
    let clean = clean.trim().trim_end_matches(['.', ' ']).to_string();
    let mut clean = if clean.is_empty() || clean == "." || clean == ".." {
        "download".to_string()
    } else {
        clean
    };

    // Guard Win32 reserved device stems (`CON`, `CON.txt`, `CON .txt`, `NUL.zip`, ...)
    if is_win32_reserved_device_name(&clean) {
        clean.insert(0, '_');
    }

    let mut clamped = clamp_filename_utf8(&clean, 215);
    // Re-check after UTF-8 clamping: trimming trailing spaces/dots on a truncated stem
    // (e.g. `"CON" + " "*215 + "x"`) can newly expose a Win32 reserved device name.
    if is_win32_reserved_device_name(&clamped) {
        clamped.insert(0, '_');
        if clamped.len() > 215 {
            clamped = clamp_filename_utf8(&clamped, 215);
        }
    }
    clamped
}

/// Truncate a filename to at most `max_bytes` UTF-8 bytes while preserving extension (incl. `.tar.*`).
pub fn clamp_filename_utf8(name: &str, max_bytes: usize) -> String {
    if name.len() <= max_bytes {
        return name.to_string();
    }
    let ext = extract_compound_ext(name);
    if !ext.is_empty() && ext.len() + 4 < max_bytes {
        let stem = &name[..name.len() - ext.len()];
        let budget = max_bytes - ext.len();
        let mut end = budget.min(stem.len());
        while end > 0 && !stem.is_char_boundary(end) {
            end -= 1;
        }
        let cut = stem[..end].trim_end_matches(['.', ' ']);
        if !cut.is_empty() {
            return format!("{cut}{ext}");
        }
    }
    let mut end = max_bytes.min(name.len());
    while end > 0 && !name.is_char_boundary(end) {
        end -= 1;
    }
    let cut = name[..end].trim_end_matches(['.', ' ']);
    if cut.is_empty() {
        "download".into()
    } else {
        cut.to_string()
    }
}

pub fn extract_compound_ext(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    for compound in [".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst", ".tar.lz4"] {
        if lower.ends_with(compound) && name.len() > compound.len() {
            return name[name.len() - compound.len()..].to_string();
        }
    }
    if let Some(dot) = name.rfind('.') {
        let ext = &name[dot..];
        if dot > 0 && ext.len() <= 16 && !ext.contains(' ') {
            return ext.to_string();
        }
    }
    String::new()
}

/// Strictly allow-listed legal document names (`LICENSE` or `NOTICE` only).
pub fn is_allowed_legal_doc(name: &str) -> bool {
    matches!(name, "LICENSE" | "NOTICE")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_classifier_blocks_all_internal_and_legacy_forms() {
        for blocked in [
            "http://127.0.0.1/",
            "http://127.1/",
            "http://2130706433/",
            "http://2852039166/", // 169.254.169.254
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://localhost:8080/",
            "http://sub.localhost/",
            "http://10.0.0.1/",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
            "http://100.64.0.1/",
            "http://0.0.0.0/",
            "http://[fc00::1]/",
            "http://[fe80::1]/",
            "http://[fec0::1]/",
            "http://[2002:7f00:0001::1]/",
            "http://[2002:a9fe:a9fe::1]/",
            "http://[::ffff:0:127.0.0.1]/",
            "http://[::ffff:0:1.2.3.4]/",
            "http://[::127.0.0.1]/",
            "http://[::1.2.3.4]/",
            "http://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/",
            "http://localhost\u{3002}localdomain/",
        ] {
            assert!(is_internal_url(blocked), "expected internal: {blocked}");
        }
        assert!(!is_internal_url("https://example.com/file.zip"));
        assert!(!is_internal_url("https://1.1.1.1/"));
        assert!(!is_internal_url("https://[2606:4700:4700::1111]/"));
        assert!(validate_http_redirect("https://example.com/", "http://127.1/secret").is_err());
        assert!(validate_http_redirect("https://example.com/", "file:///etc/passwd").is_err());
        assert!(validate_http_redirect("https://example.com/", "javascript:alert(1)").is_err());
    }

    #[test]
    fn secret_redaction_scrubs_credentials_and_tokens() {
        let msg = "Failed via socks5h://alice:p@ss#123@10.0.0.5:1080 and 1.2.3.4:8080:bob:s3cr3t with ?apikey=MYKEY999";
        let clean = redact_proxy_secrets(msg, &["MYKEY999".into()]);
        assert!(!clean.contains("alice"));
        assert!(!clean.contains("p@ss#123"));
        assert!(!clean.contains("ss#123"), "suffix after @ leaked: {clean}");
        assert!(
            clean.contains("socks5h://***@10.0.0.5:1080"),
            "got: {clean}"
        );
        assert!(!clean.contains("s3cr3t"));
        assert!(!clean.contains("MYKEY999"));
    }

    #[test]
    fn cookie_domain_scoping_blocks_public_suffixes_and_ip_subdomains() {
        assert!(cookie_domain_matches(".example.com", "cdn.example.com"));
        assert!(!cookie_domain_matches("example.com", "cdn.example.com"));
        assert!(!cookie_domain_matches(".github.io", "evil.github.io"));
        assert!(!cookie_domain_matches(".co.kr", "site.co.kr"));
        assert!(!cookie_domain_matches(".1.2.3.4", "1.2.3.4"));
        assert!(cookie_domain_matches("1.2.3.4", "1.2.3.4"));
        assert!(!can_forward_cookies(
            "https://example.com/a",
            "http://example.com/b"
        ));
        assert!(can_forward_cookies(
            "https://dl.example.com/a",
            "https://cdn.example.com/b"
        ));
    }

    #[test]
    fn longest_suffix_match_prevents_s3_shadowing_and_covers_shared_hosts() {
        assert_eq!(
            registrable_domain("bucket1.s3.amazonaws.com"),
            "bucket1.s3.amazonaws.com"
        );
        assert_eq!(
            registrable_domain("bucket2.s3.amazonaws.com"),
            "bucket2.s3.amazonaws.com"
        );
        assert_eq!(registrable_domain("s3.amazonaws.com"), "s3.amazonaws.com");
        assert!(is_public_suffix("s3.amazonaws.com"));
        assert!(!can_forward_cookies(
            "https://bucket1.s3.amazonaws.com/a",
            "https://bucket2.s3.amazonaws.com/b"
        ));
        assert!(!cookie_domain_matches(
            ".s3.amazonaws.com",
            "bucket1.s3.amazonaws.com"
        ));

        for suffix in [
            "com.ar",
            "onrender.com",
            "blogspot.com",
            "fly.dev",
            "railway.app",
            "glitch.me",
            "surge.sh",
            "neocities.org",
            "eu.org",
            "us.to",
            "uk.to",
            "r2.dev",
            "blob.core.windows.net",
        ] {
            let site_a = format!("alpha.{suffix}");
            let site_b = format!("beta.{suffix}");
            assert_eq!(registrable_domain(&site_a), site_a);
            assert!(is_public_suffix(suffix));
            assert!(
                !cookie_domain_matches(&format!(".{suffix}"), &site_a),
                "suffix {suffix} must reject broad cookie scope"
            );
            assert!(
                !can_forward_cookies(
                    &format!("https://{site_a}/1"),
                    &format!("https://{site_b}/2")
                ),
                "suffix {suffix} must isolate sibling tenants"
            );
        }
    }

    #[test]
    fn idna_fullwidth_unicode_hosts_blocked_as_internal_and_loopback() {
        // Fullwidth metadata / internal / local hosts
        assert!(is_internal_host(
            "ｍｅｔａｄａｔａ.ｇｏｏｇｌｅ.ｉｎｔｅｒｎａｌ"
        ));
        assert!(is_internal_host("ｍｅｔａｄａｔａ"));
        assert!(is_internal_host("svc.ｉｎｔｅｒｎａｌ"));
        assert!(is_internal_host("printer.ｌｏｃａｌ"));
        assert!(is_internal_host("１６９.２５４.１６９.２５４"));

        // Fullwidth loopback hosts
        assert!(is_loopback_host(
            "ｌｏｃａｌｈｏｓｔ.ｌｏｃａｌｄｏｍａｉｎ"
        ));
        assert!(is_internal_host(
            "ｌｏｃａｌｈｏｓｔ.ｌｏｃａｌｄｏｍａｉｎ"
        ));
        assert!(is_loopback_host("ｓｕｂ.ｌｏｃａｌｈｏｓｔ"));
        assert!(is_loopback_host("１２７.０.０.１"));
        assert!(is_loopback_host("１２７.１"));
        assert!(is_loopback_host("２１３０７０６４３３"));
        assert!(is_internal_host("１２７.０.０.１"));

        // Public host remains unaffected
        assert!(!is_internal_host("ｅｘａｍｐｌｅ.ｃｏｍ"));
        assert!(!is_loopback_host("ｅｘａｍｐｌｅ.ｃｏｍ"));
    }

    #[test]
    fn filename_sanitization_handles_traversal_win32_devices_and_ads() {
        assert_eq!(sanitize_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_filename("CON.txt"), "_CON.txt");
        assert_eq!(sanitize_filename("CON .txt"), "_CON .txt");
        assert_eq!(sanitize_filename("COM1   .tar.gz"), "_COM1   .tar.gz");
        assert_eq!(sanitize_filename("nul"), "_nul");
        assert_eq!(
            sanitize_filename("payload.exe:Zone.Identifier"),
            "payload.exe"
        );
        let long_name = format!("{}.tar.gz", "a".repeat(300));
        let clamped = sanitize_filename(&long_name);
        assert!(clamped.len() <= 215);
        assert!(clamped.ends_with(".tar.gz"));
    }

    #[test]
    fn filename_sanitization_prefixes_win32_conin_and_conout_devices() {
        assert_eq!(sanitize_filename("CONIN$"), "_CONIN$");
        assert_eq!(sanitize_filename("CONOUT$.txt"), "_CONOUT$.txt");
        assert_eq!(sanitize_filename("CONIN$ .log"), "_CONIN$ .log");
    }

    #[test]
    fn filename_sanitization_blocks_win32_devices_exposed_by_utf8_clamping() {
        assert_eq!(
            sanitize_filename(&format!("CON{}x", " ".repeat(215))),
            "_CON"
        );
        assert_eq!(
            sanitize_filename(&format!("CONIN${}x.zip", " ".repeat(215))),
            "_CONIN$.zip"
        );
        assert_eq!(
            sanitize_filename(&format!("COM1{}x.tar.gz", " ".repeat(215))),
            "_COM1.tar.gz"
        );
        let long_con = sanitize_filename(&format!("CON.{}.txt", "a".repeat(220)));
        assert!(
            long_con.starts_with("_CON."),
            "expected _CON. prefix, got: {long_con}"
        );
        assert!(
            long_con.ends_with(".txt"),
            "expected .txt extension preserved, got: {long_con}"
        );
        assert!(
            long_con.len() <= 215,
            "expected <= 215 bytes, got {}",
            long_con.len()
        );
    }

    #[test]
    fn validate_http_redirect_fails_closed_on_empty_malformed_and_non_http_origins() {
        assert!(
            validate_http_redirect("", "http://169.254.169.254/latest/meta-data/").is_err(),
            "empty origin must fail closed for internal targets"
        );
        assert!(
            validate_http_redirect("   ", "http://169.254.169.254/latest/meta-data/").is_err(),
            "whitespace-only origin must fail closed for internal targets"
        );
        assert!(
            validate_http_redirect("not-a-url", "http://127.0.0.1:8080/admin").is_err(),
            "malformed origin must fail closed for internal targets"
        );
        assert!(
            validate_http_redirect("javascript:void(0)", "http://[::1]/secret").is_err(),
            "non-HTTP(S) origin must fail closed for internal targets"
        );
        assert!(
            validate_http_redirect("file:///etc/passwd", "http://127.0.0.1:8080/admin").is_err(),
            "file:// origin must fail closed for internal targets"
        );
        assert!(
            validate_http_redirect("http://127.0.0.1:8080/a", "http://127.0.0.1:8080/b").is_ok(),
            "legitimate loopback HTTP origin -> loopback HTTP target must remain allowed"
        );
    }

    #[test]
    fn remote_api_host_rejects_control_and_whitespace_characters() {
        for bad in [
            "example.com\r\nX-Injected:80",
            "cdn.example.com\r\n",
            "\r\ncdn.example.com",
            "cdn.example.com\t",
            " cdn.example.com ",
            "cdn\n.example.com",
            "cdn\t.example.com",
            "cdn\0.example.com",
            "cdn .example.com",
            "cdn\u{000B}.example.com",
            "127.0.0.1",
            "localhost",
            "",
        ] {
            assert!(
                !is_valid_remote_api_host(bad),
                "expected invalid remote API host: {bad:?}"
            );
        }
        for good in [
            "cdn.example.com",
            "pcloud123.pcloud.com",
            "download.swisstransfer.com:443",
        ] {
            assert!(
                is_valid_remote_api_host(good),
                "expected valid remote API host: {good:?}"
            );
        }
    }

    #[test]
    fn sanitize_filename_strips_unicode_bidi_rlo_and_bom_spoofing_chars() {
        // Classic RLO extension spoofing: visually appears as "invoice_exe.pdf"
        assert_eq!(
            sanitize_filename("invoice_\u{202E}fdp.exe"),
            "invoice_fdp.exe"
        );
        // All Bidi override, embedding, isolate, mark, and BOM format characters stripped
        let all_bidi = "\u{FEFF}a\u{202A}b\u{202B}c\u{202C}d\u{202D}e\u{202E}f\u{2066}g\u{2067}h\u{2068}i\u{2069}j\u{200E}k\u{200F}l\u{061C}.txt";
        assert_eq!(sanitize_filename(all_bidi), "abcdefghijkl.txt");
        // Bidi chars masking a Win32 reserved device name still get prefixed cleanly
        assert_eq!(sanitize_filename("\u{202E}\u{FEFF}CON.txt"), "_CON.txt");
        // Filename consisting solely of bidi/BOM chars falls back to "download"
        assert_eq!(sanitize_filename("\u{202E}\u{2066}\u{FEFF}"), "download");
    }

    #[test]
    fn constant_time_eq_compares_bytes_accurately() {
        assert!(constant_time_eq(b"secret-token-123", b"secret-token-123"));
        assert!(!constant_time_eq(b"secret-token-123", b"secret-token-124"));
        assert!(!constant_time_eq(b"short", b"longer"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn is_internal_host_fails_closed_on_nul_control_and_delimiter_chars() {
        for bad in [
            "127.0.0.1\0.example.com",
            "169.254.169.254\0.example.com",
            "::1\0",
            "[::1\0]",
            "example.com\0",
            "example.com\r\n",
            "example\x07.com",
            "example\t.com",
            "example .com",
            " example.com",
            "127.0.0.1@example.com",
            "example.com/path",
            "example.com\\path",
            "example.com?query",
            "example.com#frag",
        ] {
            assert!(
                is_internal_host(bad),
                "is_internal_host must fail closed for malformed host: {bad:?}"
            );
        }
        assert!(!is_internal_host("example.com"));
        assert!(!is_internal_host("1.1.1.1"));
        assert!(!is_internal_host("[2606:4700:4700::1111]"));
    }

    #[test]
    fn filename_sanitization_blocks_extended_win32_com0_lpt0_and_superscript_devices() {
        for name in [
            "COM0",
            "com0.txt",
            "LPT0",
            "lpt0 .zip",
            "COM\u{00B9}",
            "com\u{00B9}.bin",
            "COM\u{00B2}.tar.gz",
            "COM\u{00B3} .log",
            "LPT\u{00B9}",
            "lpt\u{00B2}.dat",
            "LPT\u{00B3}.iso",
        ] {
            assert_eq!(
                sanitize_filename(name),
                format!("_{name}"),
                "expected Win32 reserved device prefix for {name:?}"
            );
        }
    }

    #[test]
    fn ssrf_classifier_blocks_linux_loopback_aliases_and_metadata_goog() {
        let loopback_aliases = [
            "localhost4",
            "localhost4.localdomain4",
            "localhost6",
            "localhost6.localdomain6",
            "ip6-localhost",
            "ip6-loopback",
        ];
        for host in loopback_aliases {
            assert!(
                is_loopback_host(host),
                "expected loopback alias to match is_loopback_host: {host}"
            );
            assert!(
                is_internal_host(host),
                "expected loopback alias to be blocked by is_internal_host: {host}"
            );
            assert!(
                is_internal_host(&format!("{host}.")),
                "expected trailing-dot loopback alias to be blocked: {host}."
            );
            assert!(
                is_internal_url(&format!("http://{host}/secret")),
                "expected loopback alias URL to be blocked: {host}"
            );
        }

        assert!(
            is_internal_host("metadata.goog"),
            "expected metadata.goog to be blocked by is_internal_host"
        );
        assert!(
            is_internal_host("METADATA.GOOG."),
            "expected uppercase/trailing-dot metadata.goog to be blocked"
        );
        assert!(
            is_internal_url("http://metadata.goog/computeMetadata/v1/"),
            "expected metadata.goog URL to be blocked"
        );
        assert!(
            !is_loopback_host("metadata.goog"),
            "metadata.goog is internal cloud metadata, not a loopback alias"
        );
    }

    #[test]
    fn ssrf_classifier_blocks_ipv6_benchmark_documentation_and_discard_ranges() {
        for blocked in [
            "http://[2001:2::1]/",            // RFC 5180 IPv6 benchmarking
            "http://[2001:db8::1]/",          // RFC 3849 documentation
            "http://[100::1]/",               // RFC 6666 discard-only
            "http://[64:ff9b:1::127.0.0.1]/", // RFC 8215 local-use NAT64
        ] {
            assert!(
                is_internal_url(blocked),
                "expected reserved IPv6 range to be blocked: {blocked}"
            );
        }
    }
}
