# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Optional Debrid multi-hoster unrestriction (Real-Debrid, AllDebrid, TorBox, Debrid-Link, Premiumize)."""

from __future__ import annotations

import hashlib
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote, quote_plus, unquote, urlparse

import httpx

from .models import GrabbedItem
from .net_utils import (
    USER_AGENT,
    extract_proxy_secret_variants,
    filename_from_url,
    infer_category,
    is_internal_url,
    normalize_proxy_url,
    redact_proxy_error,
    redact_secret_tokens,
    safe_json,
    sanitize_filename,
)
from .proxy_manager import redact_proxy_secrets
from .quotas import host_key_from_url

_TORBOX_POLL_ATTEMPTS = 10
_TORBOX_POLL_INTERVAL = 0.5
_PROVIDER_LABELS = {
    "realdebrid": "Real-Debrid",
    "alldebrid": "AllDebrid",
    "torbox": "TorBox",
    "debridlink": "Debrid-Link",
    "premiumize": "Premiumize",
}

# Hosts whose free downloads require interactive CAPTCHAs / paywalls,
# unlocked via an optional Debrid API key in Settings.
DEBRID_ONLY_DOMAINS = (
    "rapidgator.net",
    "rg.to",
    "nitroflare.com",
    "katfile.com",
    "katfile.biz",
    "katfile.cc",
    "katfile.cloud",
    "katfile.online",
    "turbobit.net",
    "ddownload.com",
    "ddl.to",
    "k2s.cc",
    "keep2share.cc",
    "hitfile.net",
    "fikper.com",
    "hexupload.net",
    "megaup.net",
    "uploadgig.com",
    "filefactory.com",
    "mexashare.com",
    "rapidrar.com",
    "alfafile.net",
    "clicknupload.click",
    "dailyuploads.net",
    "drop.download",
    "usersdrive.com",
    "douploads.net",
    "fileq.net",
    "filedot.to",
    "uploady.io",
)


DEBRID_CDN_DOMAINS: tuple[str, ...] = (
    "real-debrid.com",
    "rdeb.io",
    "alldebrid.com",
    "debrid.it",
    "torbox.app",
    "tb-cdn.st",
    "debrid-link.com",
    "debrid.link",
    "premiumize.me",
    "energycdn.com",
)

DEBRID_CDN_HINTS: tuple[str, ...] = (
    "real-debrid",
    "rdeb.io",
    "alldebrid",
    "debrid.it",
    "torbox",
    "tb-cdn",
    "debrid-link",
    "debrid.link",
    "premiumize",
    "energycdn",
)


def is_debrid_cdn_url(url: str) -> bool:
    """Return True if `url` points directly to a known Debrid provider CDN host.

    Only exact or dot-suffix matches of DEBRID_CDN_DOMAINS against the parsed
    hostname count: substring hints (``torbox.attacker.com``, ``/torbox-v2.zip``)
    must never qualify, because a positive match can bypass ``always_proxy``.
    """
    try:
        host = (urlparse(str(url or "")).hostname or "").lower().rstrip(".")
    except ValueError:
        return False
    if not host:
        return False
    return any(host == dom or host.endswith(f".{dom}") for dom in DEBRID_CDN_DOMAINS)


def is_debrid_only_host(url: str) -> bool:
    """Return True if host is typically CAPTCHA/paywall-locked for free automation."""
    host = (urlparse(url).hostname or "").lower()
    return any(host == dom or host.endswith(f".{dom}") for dom in DEBRID_ONLY_DOMAINS)


def _redact_secret(text: str, secret: str = "", *, proxy_url: str | None = None) -> str:
    if not text:
        return ""
    out = str(text)
    if secret:
        out = redact_secret_tokens(
            out,
            (secret, quote(secret, safe=""), quote_plus(secret), unquote(secret)),
        )
    out = redact_proxy_error(out, proxy_url)
    return redact_proxy_secrets(out, extract_proxy_secret_variants(proxy_url) or None)


def _make_debrid_client(*, timeout: float, proxy_url: str | None = None) -> httpx.Client:
    """Create an httpx.Client with trust_env=False so ambient HTTP_PROXY env vars never trigger Debrid IP bans."""
    norm_proxy = normalize_proxy_url(proxy_url) if proxy_url else None
    if norm_proxy:
        return httpx.Client(
            timeout=timeout,
            headers={"User-Agent": USER_AGENT},
            proxy=norm_proxy,
            trust_env=False,
        )
    return httpx.Client(
        timeout=timeout,
        headers={"User-Agent": USER_AGENT},
        trust_env=False,
    )


_DOMAINS_LOCK = threading.Lock()
_DOMAINS_FETCH_LOCKS: dict[tuple[str, str], threading.Lock] = {}
_DOMAINS_CACHE: dict[tuple[str, str], tuple[float, frozenset[str]]] = {}
_DOMAINS_TTL_OK = 3600.0
_DOMAINS_TTL_ERR = 120.0


def invalidate_domain_cache() -> None:
    """Clear cached Debrid hoster domain lists (e.g. when provider or API key changes)."""
    with _DOMAINS_LOCK:
        _DOMAINS_CACHE.clear()


def _safe_int(val: Any, default: int = 0) -> int:
    try:
        if val is None or val == "":
            return default
        return int(float(val))
    except (TypeError, ValueError):
        return default


def _safe_float(val: Any, default: float = 0.0) -> float:
    try:
        if val is None or val == "":
            return default
        return float(val)
    except (TypeError, ValueError):
        return default


def _extract_domain_strings(items: Any) -> set[str]:
    out: set[str] = set()
    if isinstance(items, list):
        for entry in items:
            if isinstance(entry, str):
                d = entry.strip().lower().lstrip(".")
                if d and "." in d and " " not in d:
                    out.add(d)
            elif isinstance(entry, dict):
                for key in ("domains", "domain", "host", "name"):
                    v = entry.get(key)
                    if isinstance(v, list):
                        out.update(_extract_domain_strings(v))
                    elif isinstance(v, str):
                        d = v.strip().lower().lstrip(".")
                        if d and "." in d and " " not in d:
                            out.add(d)
    elif isinstance(items, dict):
        for k, v in items.items():
            if isinstance(v, (list, dict)):
                out.update(_extract_domain_strings(v))
            elif isinstance(k, str) and "." in k and " " not in k:
                out.add(k.strip().lower().lstrip("."))
    return out


def get_provider_domains(provider: str, api_key: str = "", *, proxy_url: str | None = None) -> frozenset[str]:
    """Return cached set of hoster domains supported by the configured Debrid provider (1h TTL, single-flight)."""
    prov = (provider or "none").strip().lower()
    key = (api_key or "").strip()
    if prov == "none":
        return frozenset()
    if prov in ("premiumize", "torbox") and not key:
        return frozenset()
    key_sig = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16] if prov in ("premiumize", "torbox") else ""
    cache_key = (prov, key_sig)

    now = time.monotonic()
    with _DOMAINS_LOCK:
        cached = _DOMAINS_CACHE.get(cache_key)
        if cached is not None:
            ts, doms = cached
            ttl = _DOMAINS_TTL_OK if doms else _DOMAINS_TTL_ERR
            if (now - ts) < ttl:
                return doms
        fetch_lock = _DOMAINS_FETCH_LOCKS.get(cache_key)
        if fetch_lock is None:
            fetch_lock = threading.Lock()
            _DOMAINS_FETCH_LOCKS[cache_key] = fetch_lock

    with fetch_lock:
        now = time.monotonic()
        with _DOMAINS_LOCK:
            cached = _DOMAINS_CACHE.get(cache_key)
            if cached is not None:
                ts, doms = cached
                ttl = _DOMAINS_TTL_OK if doms else _DOMAINS_TTL_ERR
                if (now - ts) < ttl:
                    return doms

        domains: set[str] = set()
        try:
            with _make_debrid_client(timeout=4.0, proxy_url=proxy_url) as client:
                if prov == "realdebrid":
                    r = client.get("https://api.real-debrid.com/rest/1.0/hosts/domains")
                    if r.status_code == 200:
                        domains = _extract_domain_strings(safe_json(r))
                elif prov == "alldebrid":
                    r = client.get(
                        "https://api.alldebrid.com/v4/hosts/domains",
                        params={"agent": "AetherDL"},
                    )
                    d = _safe_json(r)
                    if r.status_code == 200 and d.get("status") == "success":
                        domains = _extract_domain_strings((d.get("data") or {}).get("hosts"))
                elif prov == "debridlink":
                    r = client.get("https://debrid-link.com/api/v2/downloader/domains")
                    d = _safe_json(r)
                    if r.status_code == 200 and d.get("success"):
                        domains = _extract_domain_strings(d.get("value"))
                elif prov == "premiumize" and key:
                    r = client.get("https://www.premiumize.me/api/services/list", params={"apikey": key})
                    d = _safe_json(r)
                    if r.status_code == 200:
                        domains = _extract_domain_strings(d.get("directdl"))
                elif prov == "torbox" and key:
                    r = client.get(
                        "https://api.torbox.app/v1/api/webdl/hosters",
                        headers={"Authorization": f"Bearer {key}"},
                    )
                    d = _safe_json(r)
                    if r.status_code == 200 and d.get("success"):
                        domains = _extract_domain_strings(d.get("data"))
        except Exception:
            domains = set()

        frozen = frozenset(domains)
        now_done = time.monotonic()
        with _DOMAINS_LOCK:
            prev = _DOMAINS_CACHE.get(cache_key)
            if not frozen and prev is not None and prev[1] and (now_done - prev[0]) < _DOMAINS_TTL_OK:
                return prev[1]
            # Avoid poisoning the global domain cache when a transient proxy failure returns empty
            if frozen or not proxy_url:
                _DOMAINS_CACHE[cache_key] = (now_done, frozen)
        return frozen


def is_debrid_supported_host(
    url: str,
    provider: str,
    api_key: str = "",
    *,
    proxy_url: str | None = None,
) -> bool | None:
    """Return True if url's host is in the provider's supported domain list, False if not, or None if list unavailable."""
    doms = get_provider_domains(provider, api_key, proxy_url=proxy_url)
    if doms:
        host = (urlparse(url).hostname or "").lower().lstrip(".")
        if not host:
            return False
        return any(host == d or host.endswith(f".{d}") for d in doms)
    if is_debrid_only_host(url):
        return True
    return None


def _safe_json(resp: httpx.Response) -> dict[str, Any]:
    data = safe_json(resp)
    return data if isinstance(data, dict) else {}


def test_account(provider: str, api_key: str, *, proxy_url: str | None = None) -> dict[str, Any]:
    """Verify a Real-Debrid / AllDebrid / Debrid-Link / Premiumize / TorBox API token."""
    prov = (provider or "none").lower()
    key = (api_key or "").strip()
    if prov == "none" or not key:
        return {"ok": False, "message": "Select a provider and enter an API key."}

    try:
        with _make_debrid_client(timeout=12.0, proxy_url=proxy_url) as client:
            if prov == "realdebrid":
                r = client.get(
                    "https://api.real-debrid.com/rest/1.0/user",
                    headers={"Authorization": f"Bearer {key}"},
                )
                if r.status_code != 200:
                    return {"ok": False, "message": f"Real-Debrid rejected key (HTTP {r.status_code})."}
                d = _safe_json(r)
                user = d.get("username") or "user"
                ptype = d.get("type") or "free"
                return {"ok": True, "username": user, "message": f"Connected as {user} ({ptype})"}

            if prov == "alldebrid":
                r = client.get(
                    "https://api.alldebrid.com/v4/user",
                    headers={"Authorization": f"Bearer {key}"},
                    params={"agent": "AetherDL"},
                )
                d = _safe_json(r)
                if r.status_code != 200 or d.get("status") != "success":
                    err = (d.get("error") or {}).get("message") or f"HTTP {r.status_code}"
                    return {"ok": False, "message": _redact_secret(str(err), key, proxy_url=proxy_url)}
                user_obj = (d.get("data") or {}).get("user") or {}
                user = user_obj.get("username") or "user"
                prem = "Premium" if user_obj.get("isPremium") else "Free"
                return {"ok": True, "username": user, "message": f"Connected as {user} ({prem})"}

            if prov == "torbox":
                r = client.get(
                    "https://api.torbox.app/v1/api/user/me",
                    headers={"Authorization": f"Bearer {key}"},
                )
                d = _safe_json(r)
                if r.status_code != 200 or not d.get("success"):
                    msg = str(d.get("detail") or f"Invalid TorBox key (HTTP {r.status_code})")
                    return {"ok": False, "message": _redact_secret(msg, key, proxy_url=proxy_url)}
                user_obj = d.get("data") or {}
                email = user_obj.get("email") or "TorBox user"
                return {"ok": True, "username": email, "message": f"Connected as {email}"}

            if prov == "debridlink":
                r = client.get(
                    "https://debrid-link.com/api/v2/account/infos",
                    headers={"Authorization": f"Bearer {key}"},
                )
                d = _safe_json(r)
                if r.status_code != 200 or not d.get("success"):
                    err = d.get("error") or f"HTTP {r.status_code}"
                    return {"ok": False, "message": _redact_secret(f"Debrid-Link rejected key ({err}).", key, proxy_url=proxy_url)}
                val = d.get("value") or {}
                user = str(val.get("username") or val.get("email") or "user")
                is_prem = bool(val.get("premium") or _safe_int(val.get("accountType")) == 1 or _safe_int(val.get("premiumLeft")) > 0)
                tier = "Premium" if is_prem else "Free"
                return {"ok": True, "username": user, "message": f"Connected as {user} ({tier})"}

            if prov == "premiumize":
                r = client.get(
                    "https://www.premiumize.me/api/account/info",
                    params={"apikey": key},
                )
                d = _safe_json(r)
                if r.status_code != 200 or d.get("status") != "success":
                    err = d.get("message") or f"HTTP {r.status_code}"
                    return {"ok": False, "message": _redact_secret(f"Premiumize rejected key ({err}).", key, proxy_url=proxy_url)}
                cid = str(d.get("customer_id") or "user")
                prem_until = _safe_float(d.get("premium_until"))
                tier = "Premium" if prem_until > time.time() else "Free"
                return {"ok": True, "username": cid, "message": f"Connected as {cid} ({tier})"}
    except Exception as exc:
        return {"ok": False, "message": f"Debrid check failed: {_redact_secret(str(exc), key, proxy_url=proxy_url)}"}

    return {"ok": False, "message": f"Unknown provider: {provider}"}


def unrestrict_link(
    provider: str,
    api_key: str,
    url: str,
    *,
    proxy_url: str | None = None,
    raise_on_transport_error: bool = False,
) -> GrabbedItem | None:
    """Resolve a host link through an authenticated Debrid provider."""
    prov = (provider or "none").lower()
    key = (api_key or "").strip()
    if prov == "none" or not key:
        return None

    direct = ""
    fname = ""
    size = 0

    def _req_with_429_retry(client: httpx.Client, method: str, endpoint: str, **kwargs: Any) -> httpx.Response:
        fn = getattr(client, method.lower(), None)
        call = (lambda: fn(endpoint, **kwargs)) if callable(fn) else (lambda: client.request(method, endpoint, **kwargs))
        resp = call()
        if resp.status_code == 429:
            hdrs = getattr(resp, "headers", None) or {}
            ra = (hdrs.get("retry-after") or "").strip()
            ra_val = _safe_float(ra, 0.0)
            wait_s = min(4.0, max(0.8, ra_val)) if ra_val > 0 else 1.5
            time.sleep(wait_s)
            resp = call()
        return resp

    try:
        with _make_debrid_client(timeout=18.0, proxy_url=proxy_url) as client:
            if prov == "realdebrid":
                r = _req_with_429_retry(
                    client,
                    "POST",
                    "https://api.real-debrid.com/rest/1.0/unrestrict/link",
                    headers={"Authorization": f"Bearer {key}"},
                    data={"link": url},
                )
                d = _safe_json(r)
                if r.status_code != 200:
                    err = d.get("error") or (r.text[:160] if r.text else f"HTTP {r.status_code}")
                    raise RuntimeError(f"Real-Debrid: {err}")
                direct = str(d.get("download") or "")
                fname = sanitize_filename(str(d.get("filename") or ""), "")
                size = _safe_int(d.get("filesize"))

            elif prov == "alldebrid":
                r = _req_with_429_retry(
                    client,
                    "GET",
                    "https://api.alldebrid.com/v4/link/unlock",
                    headers={"Authorization": f"Bearer {key}"},
                    params={"agent": "AetherDL", "link": url},
                )
                d = _safe_json(r)
                if r.status_code != 200 or d.get("status") != "success":
                    err = (d.get("error") or {}).get("message") or f"HTTP {r.status_code}"
                    raise RuntimeError(f"AllDebrid: {err}")
                info = d.get("data") or {}
                direct = str(info.get("link") or "")
                fname = sanitize_filename(str(info.get("filename") or ""), "")
                size = _safe_int(info.get("filesize"))
                delayed_id = info.get("delayed")
                if not direct and delayed_id:
                    for _ in range(8):
                        time.sleep(1.0)
                        dr = _req_with_429_retry(
                            client,
                            "GET",
                            "https://api.alldebrid.com/v4/link/delayed",
                            headers={"Authorization": f"Bearer {key}"},
                            params={"agent": "AetherDL", "id": str(delayed_id)},
                        )
                        dd = _safe_json(dr)
                        if dr.status_code != 200 or dd.get("status") == "error":
                            err = (dd.get("error") or {}).get("message") or f"HTTP {dr.status_code}"
                            raise RuntimeError(f"AllDebrid: {err}")
                        ddata = dd.get("data") or {}
                        dstat = _safe_int(ddata.get("status"))
                        if dstat == 2 and ddata.get("link"):
                            direct = str(ddata.get("link") or "")
                            if not fname and ddata.get("filename"):
                                fname = sanitize_filename(str(ddata.get("filename") or ""), "")
                            if not size and ddata.get("filesize"):
                                size = _safe_int(ddata.get("filesize"))
                            break
                        if dstat in (3, 4):
                            raise RuntimeError("AllDebrid: Delayed link failed on host")
                    if not direct:
                        raise RuntimeError("AllDebrid: Link is still preparing on host — retry in a moment.")

            elif prov == "torbox":
                r = _req_with_429_retry(
                    client,
                    "POST",
                    "https://api.torbox.app/v1/api/webdl/createwebdownload",
                    headers={"Authorization": f"Bearer {key}"},
                    data={"link": url},
                )
                d = _safe_json(r)
                if r.status_code != 200 or not d.get("success"):
                    raise RuntimeError(f"TorBox: {d.get('detail') or f'HTTP {r.status_code}'}")
                wid = (d.get("data") or {}).get("webdownload_id")
                if not wid:
                    raise RuntimeError("TorBox: API did not return a webdownload_id for this link")
                ready = False
                file_id: str | None = None
                wid_str = str(wid)
                for attempt in range(_TORBOX_POLL_ATTEMPTS):
                    my_resp = _req_with_429_retry(
                        client,
                        "GET",
                        "https://api.torbox.app/v1/api/webdl/mylist",
                        headers={"Authorization": f"Bearer {key}"},
                        params={"id": wid_str, "bypass_cache": "true"},
                    )
                    my_r = _safe_json(my_resp)
                    if my_resp.status_code in (401, 403, 404):
                        raise RuntimeError(f"TorBox: {my_r.get('detail') or f'HTTP {my_resp.status_code}'}")
                    w_data = my_r.get("data")
                    w_item: dict[str, Any] = {}
                    if isinstance(w_data, list):
                        for cand in w_data:
                            if isinstance(cand, dict) and cand.get("id") is not None and str(cand.get("id")) == wid_str:
                                w_item = cand
                                break
                        if (
                            not w_item
                            and len(w_data) == 1
                            and isinstance(w_data[0], dict)
                            and w_data[0].get("id") is None
                        ):
                            w_item = w_data[0]
                    elif isinstance(w_data, dict):
                        w_item = w_data
                    if w_item:
                        files_list = w_item.get("files")
                        if isinstance(files_list, list) and files_list:
                            first_f = max(
                                (f for f in files_list if isinstance(f, dict)),
                                key=lambda f: _safe_int(f.get("size")),
                                default=None,
                            )
                            if first_f:
                                if first_f.get("id") is not None:
                                    file_id = str(first_f.get("id"))
                                if first_f.get("short_name") or first_f.get("name"):
                                    fname = sanitize_filename(str(first_f.get("short_name") or first_f.get("name") or ""), "")
                                if first_f.get("size"):
                                    size = _safe_int(first_f.get("size"))
                        if not fname and w_item.get("name"):
                            fname = sanitize_filename(str(w_item.get("name") or ""), "")
                        if not size and w_item.get("size"):
                            size = _safe_int(w_item.get("size"))
                        state_low = str(w_item.get("download_state") or "").lower()
                        if "error" in state_low or "fail" in state_low:
                            raise RuntimeError("TorBox: Web download failed")
                        if bool(w_item.get("download_present")) or state_low in ("cached", "completed", "ready", "uploading"):
                            ready = True
                            break
                    if attempt < _TORBOX_POLL_ATTEMPTS - 1:
                        time.sleep(_TORBOX_POLL_INTERVAL)
                if not ready:
                    raise RuntimeError("TorBox: Web download still preparing — try again in a few seconds.")
                req_params: dict[str, str] = {"token": key, "web_id": wid_str}
                if file_id is not None:
                    req_params["file_id"] = file_id
                dl_resp = _req_with_429_retry(
                    client,
                    "GET",
                    "https://api.torbox.app/v1/api/webdl/requestdl",
                    headers={"Authorization": f"Bearer {key}"},
                    params=req_params,
                )
                dl_r = _safe_json(dl_resp)
                if dl_resp.status_code != 200 or not dl_r.get("success"):
                    raise RuntimeError(f"TorBox: {dl_r.get('detail') or f'HTTP {dl_resp.status_code}'}")
                direct = str(dl_r.get("data") or "")

            elif prov == "debridlink":
                r = _req_with_429_retry(
                    client,
                    "POST",
                    "https://debrid-link.com/api/v2/downloader/add",
                    headers={"Authorization": f"Bearer {key}"},
                    json={"url": url},
                )
                d = _safe_json(r)
                if r.status_code != 200 or not d.get("success"):
                    err = d.get("error") or r.status_code
                    raise RuntimeError(f"Debrid-Link: {err}")
                raw_val = d.get("value")
                val = raw_val[0] if isinstance(raw_val, list) and raw_val else (raw_val if isinstance(raw_val, dict) else {})
                direct = str(val.get("downloadUrl") or "")
                fname = sanitize_filename(str(val.get("name") or ""), "")
                size = _safe_int(val.get("size"))

            elif prov == "premiumize":
                r = _req_with_429_retry(
                    client,
                    "POST",
                    "https://www.premiumize.me/api/transfer/directdl",
                    data={"src": url, "apikey": key},
                )
                d = _safe_json(r)
                if r.status_code != 200 or d.get("status") != "success":
                    err = d.get("message") or r.status_code
                    raise RuntimeError(f"Premiumize: {err}")
                direct = str(d.get("location") or "")
                fname = sanitize_filename(str(d.get("filename") or ""), "")
                size = _safe_int(d.get("filesize"))
                content_list = d.get("content")
                if not direct and isinstance(content_list, list) and content_list:
                    with_link = [c for c in content_list if isinstance(c, dict) and c.get("link")]
                    if with_link:
                        best = max(with_link, key=lambda c: _safe_int(c.get("size")))
                        direct = str(best.get("link") or "")
                        if not fname and best.get("path"):
                            fname = sanitize_filename(str(best.get("path") or ""), "")
                        if not size:
                            size = _safe_int(best.get("size"))
            if not direct:
                raise RuntimeError(f"{_PROVIDER_LABELS.get(prov, prov.upper())}: Provider did not return a direct download URL")
            try:
                parsed_direct = urlparse(direct)
            except ValueError as exc:
                raise RuntimeError(
                    f"{_PROVIDER_LABELS.get(prov, prov.upper())}: Provider returned a malformed download URL"
                ) from exc
            if (
                parsed_direct.scheme.lower() not in ("http", "https")
                or not (parsed_direct.hostname or "").strip()
                or is_internal_url(direct)
            ):
                raise RuntimeError(
                    f"{_PROVIDER_LABELS.get(prov, prov.upper())}: Provider returned an invalid or unsafe download URL"
                )
    except Exception as exc:
        if raise_on_transport_error and isinstance(
            exc, (httpx.ProxyError, httpx.ConnectError, httpx.ConnectTimeout)
        ):
            raise
        label = _PROVIDER_LABELS.get(prov, prov.upper())
        return GrabbedItem(
            url=url,
            resolved_url=url,
            filename=filename_from_url(url),
            package_name=f"Debrid ({label})",
            engine="http",
            host_key=host_key_from_url(url),
            selected=False,
            can_open_browser=True,
            status="error",
            error=_redact_secret(str(exc), key, proxy_url=proxy_url),
        )

    final_name = fname or filename_from_url(direct)
    label = _PROVIDER_LABELS.get(prov, prov.upper())
    return GrabbedItem(
        url=url,
        resolved_url=direct,
        filename=final_name,
        package_name=f"Debrid ({label})",
        size_bytes=size,
        engine="http",
        host_key="",
        category=infer_category(final_name),
        formats=[{"id": "best", "label": "Debrid Direct", "ext": Path(final_name).suffix.lstrip(".")}],
        selected_format="best",
        supports_range=True,
        speed_tier="debrid",
        status="ready",
    )
