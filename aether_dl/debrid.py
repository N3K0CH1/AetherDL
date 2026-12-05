"""Optional Debrid multi-hoster unrestriction (Real-Debrid, AllDebrid, TorBox)."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from .models import GrabbedItem
from .net_utils import USER_AGENT, filename_from_url, infer_category, sanitize_filename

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


def test_account(provider: str, api_key: str) -> dict[str, Any]:
    """Verify a Real-Debrid / AllDebrid / TorBox API token and return account status."""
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
                d = r.json()
                user = d.get("username") or "user"
                ptype = d.get("type") or "free"
                return {"ok": True, "username": user, "message": f"Connected as {user} ({ptype})"}

            if prov == "alldebrid":
                r = client.get(
                    "https://api.alldebrid.com/v4/user",
                    params={"agent": "AetherDL", "apikey": key},
                )
                d = r.json()
                if d.get("status") != "success":
                    err = (d.get("error") or {}).get("message") or "Invalid AllDebrid key"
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
                d = r.json()
                if not d.get("success"):
                    return {"ok": False, "message": str(d.get("detail") or "Invalid TorBox key")}
                user_obj = d.get("data") or {}
                email = user_obj.get("email") or "TorBox user"
                return {"ok": True, "username": email, "message": f"Connected as {email}"}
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
                if r.status_code != 200:
                    err = r.json().get("error") if r.headers.get("content-type", "").startswith("application/json") else r.text
                    raise RuntimeError(f"Real-Debrid: {err or r.status_code}")
                d = r.json()
                direct = str(d.get("download") or "")
                fname = sanitize_filename(str(d.get("filename") or ""))
                size = int(d.get("filesize") or 0)

            elif prov == "alldebrid":
                r = client.get(
                    "https://api.alldebrid.com/v4/link/unlock",
                    params={"agent": "AetherDL", "apikey": key, "link": url},
                )
                d = r.json()
                if d.get("status") != "success":
                    err = (d.get("error") or {}).get("message") or "Unlock failed"
                    raise RuntimeError(f"AllDebrid: {err}")
                info = d.get("data") or {}
                direct = str(info.get("link") or "")
                fname = sanitize_filename(str(info.get("filename") or ""))
                size = int(info.get("filesize") or 0)

            elif prov == "torbox":
                r = client.post(
                    "https://api.torbox.app/v1/api/webdl/createwebdownload",
                    headers={"Authorization": f"Bearer {key}"},
                    data={"link": url},
                )
                d = r.json()
                if not d.get("success"):
                    raise RuntimeError(f"TorBox: {d.get('detail') or 'Unrestrict failed'}")
                wid = (d.get("data") or {}).get("webdownload_id")
                if wid:
                    dl_r = client.get(
                        "https://api.torbox.app/v1/api/webdl/requestdl",
                        params={"token": key, "web_id": str(wid)},
                    ).json()
                    direct = str(dl_r.get("data") or "")
    except Exception as exc:
        return GrabbedItem(
            url=url,
            resolved_url=url,
            filename=filename_from_url(url),
            package_name=f"Debrid ({prov})",
            engine="http",
            selected=False,
            can_open_browser=True,
            status="error",
            error=str(exc),
        )

    if not direct:
        return None
    final_name = fname or filename_from_url(direct)
    return GrabbedItem(
        url=url,
        resolved_url=direct,
        filename=final_name,
        package_name=f"Debrid ({prov.upper()})",
        size_bytes=size,
        engine="http",
        category=infer_category(final_name),
        formats=[{"id": "best", "label": "Debrid Direct", "ext": Path(final_name).suffix.lstrip(".")}],
        selected_format="best",
        supports_range=True,
        status="ready",
    )
