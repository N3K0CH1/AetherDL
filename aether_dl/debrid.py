"""Optional Debrid multi-hoster unrestriction (Real-Debrid, AllDebrid, TorBox, Debrid-Link, Premiumize)."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from .models import GrabbedItem
from .net_utils import USER_AGENT, filename_from_url, infer_category, sanitize_filename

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


def is_debrid_only_host(url: str) -> bool:
    """Return True if host is typically CAPTCHA/paywall-locked for free automation."""
    host = (urlparse(url).hostname or "").lower()
    return any(host == dom or host.endswith(f".{dom}") for dom in DEBRID_ONLY_DOMAINS)


def _safe_json(resp: httpx.Response) -> dict[str, Any]:
    try:
        data = resp.json()
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def test_account(provider: str, api_key: str) -> dict[str, Any]:
    """Verify a Real-Debrid / AllDebrid / Debrid-Link / Premiumize / TorBox API token."""
    prov = (provider or "none").lower()
    key = (api_key or "").strip()
    if prov == "none" or not key:
        return {"ok": False, "message": "Select a provider and enter an API key."}

    try:
        with httpx.Client(timeout=12.0, headers={"User-Agent": USER_AGENT}) as client:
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
                    params={"agent": "AetherDL", "apikey": key},
                )
                d = _safe_json(r)
                if r.status_code != 200 or d.get("status") != "success":
                    err = (d.get("error") or {}).get("message") or f"HTTP {r.status_code}"
                    return {"ok": False, "message": str(err)}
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
                    return {"ok": False, "message": str(d.get("detail") or f"Invalid TorBox key (HTTP {r.status_code})")}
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
                    return {"ok": False, "message": f"Debrid-Link rejected key ({err})."}
                val = d.get("value") or {}
                user = str(val.get("username") or val.get("email") or "user")
                is_prem = bool(val.get("premium") or val.get("accountType") == 1 or (val.get("premiumLeft") or 0) > 0)
                tier = "Premium" if is_prem else "Free"
                return {"ok": True, "username": user, "message": f"Connected as {user} ({tier})"}

            if prov == "premiumize":
                r = client.get(
                    "https://www.premiumize.me/api/account/info",
                    headers={"Authorization": f"Bearer {key}"},
                    params={"apikey": key},
                )
                d = _safe_json(r)
                if r.status_code != 200 or d.get("status") != "success":
                    err = d.get("message") or f"HTTP {r.status_code}"
                    return {"ok": False, "message": f"Premiumize rejected key ({err})."}
                cid = str(d.get("customer_id") or "user")
                prem_until = float(d.get("premium_until") or 0)
                tier = "Premium" if prem_until > time.time() else "Free"
                return {"ok": True, "username": cid, "message": f"Connected as {cid} ({tier})"}
    except Exception as exc:
        return {"ok": False, "message": f"Debrid check failed: {exc}"}

    return {"ok": False, "message": f"Unknown provider: {provider}"}


def unrestrict_link(provider: str, api_key: str, url: str) -> GrabbedItem | None:
    """Resolve a host link through an authenticated Debrid provider."""
    prov = (provider or "none").lower()
    key = (api_key or "").strip()
    if prov == "none" or not key:
        return None

    direct = ""
    fname = ""
    size = 0
    try:
        with httpx.Client(timeout=18.0, headers={"User-Agent": USER_AGENT}) as client:
            if prov == "realdebrid":
                r = client.post(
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
                size = int(d.get("filesize") or 0)

            elif prov == "alldebrid":
                r = client.get(
                    "https://api.alldebrid.com/v4/link/unlock",
                    params={"agent": "AetherDL", "apikey": key, "link": url},
                )
                d = _safe_json(r)
                if r.status_code != 200 or d.get("status") != "success":
                    err = (d.get("error") or {}).get("message") or f"HTTP {r.status_code}"
                    raise RuntimeError(f"AllDebrid: {err}")
                info = d.get("data") or {}
                direct = str(info.get("link") or "")
                fname = sanitize_filename(str(info.get("filename") or ""), "")
                size = int(info.get("filesize") or 0)

            elif prov == "torbox":
                r = client.post(
                    "https://api.torbox.app/v1/api/webdl/createwebdownload",
                    headers={"Authorization": f"Bearer {key}"},
                    data={"link": url},
                )
                d = _safe_json(r)
                if r.status_code != 200 or not d.get("success"):
                    raise RuntimeError(f"TorBox: {d.get('detail') or f'HTTP {r.status_code}'}")
                wid = (d.get("data") or {}).get("webdownload_id")
                if wid:
                    ready = False
                    for attempt in range(_TORBOX_POLL_ATTEMPTS):
                        my_resp = client.get(
                            "https://api.torbox.app/v1/api/webdl/mylist",
                            headers={"Authorization": f"Bearer {key}"},
                            params={"id": str(wid), "bypass_cache": "true"},
                        )
                        my_r = _safe_json(my_resp)
                        w_data = my_r.get("data")
                        w_item = w_data[0] if isinstance(w_data, list) and w_data else (w_data if isinstance(w_data, dict) else {})
                        if w_item:
                            if not fname and w_item.get("name"):
                                fname = sanitize_filename(str(w_item.get("name") or ""), "")
                            if not size and w_item.get("size"):
                                size = int(w_item.get("size") or 0)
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
                    dl_resp = client.get(
                        "https://api.torbox.app/v1/api/webdl/requestdl",
                        params={"token": key, "web_id": str(wid)},
                    )
                    dl_r = _safe_json(dl_resp)
                    if dl_resp.status_code != 200 or not dl_r.get("success"):
                        raise RuntimeError(f"TorBox: {dl_r.get('detail') or f'HTTP {dl_resp.status_code}'}")
                    direct = str(dl_r.get("data") or "")

            elif prov == "debridlink":
                r = client.post(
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
                size = int(val.get("size") or 0)

            elif prov == "premiumize":
                r = client.post(
                    "https://www.premiumize.me/api/transfer/directdl",
                    headers={"Authorization": f"Bearer {key}"},
                    data={"src": url, "apikey": key},
                )
                d = _safe_json(r)
                if r.status_code != 200 or d.get("status") != "success":
                    err = d.get("message") or r.status_code
                    raise RuntimeError(f"Premiumize: {err}")
                direct = str(d.get("location") or "")
                fname = sanitize_filename(str(d.get("filename") or ""), "")
                size = int(d.get("filesize") or 0)
                content_list = d.get("content")
                if not direct and isinstance(content_list, list) and content_list:
                    with_link = [c for c in content_list if isinstance(c, dict) and c.get("link")]
                    if with_link:
                        best = max(with_link, key=lambda c: int(c.get("size") or 0))
                        direct = str(best.get("link") or "")
                        if not fname and best.get("path"):
                            fname = sanitize_filename(str(best.get("path") or ""), "")
                        if not size:
                            size = int(best.get("size") or 0)
    except Exception as exc:
        label = _PROVIDER_LABELS.get(prov, prov.upper())
        return GrabbedItem(
            url=url,
            resolved_url=url,
            filename=filename_from_url(url),
            package_name=f"Debrid ({label})",
            engine="http",
            selected=False,
            can_open_browser=True,
            status="error",
            error=str(exc),
        )

    if not direct:
        return None
    final_name = fname or filename_from_url(direct)
    label = _PROVIDER_LABELS.get(prov, prov.upper())
    return GrabbedItem(
        url=url,
        resolved_url=direct,
        filename=final_name,
        package_name=f"Debrid ({label})",
        size_bytes=size,
        engine="http",
        category=infer_category(final_name),
        formats=[{"id": "best", "label": "Debrid Direct", "ext": Path(final_name).suffix.lstrip(".")}],
        selected_format="best",
        supports_range=True,
        speed_tier="debrid",
        status="ready",
    )
