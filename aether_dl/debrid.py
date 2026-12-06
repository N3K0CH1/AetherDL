"""Optional Debrid multi-hoster unrestriction (Real-Debrid, AllDebrid, TorBox, Debrid-Link, Premiumize)."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any
from urllib.parse import quote, quote_plus, urlparse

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


def is_debrid_only_host(url: str) -> bool:
    """Return True if host is typically CAPTCHA/paywall-locked for free automation."""
    host = (urlparse(url).hostname or "").lower()
    return any(host == dom or host.endswith(f".{dom}") for dom in DEBRID_ONLY_DOMAINS)


def _redact_secret(text: str, secret: str) -> str:
    if not secret or not text:
        return text
    out = text.replace(secret, "[REDACTED]")
    q1 = quote(secret, safe="")
    if q1 and q1 != secret:
        out = out.replace(q1, "[REDACTED]")
    q2 = quote_plus(secret)
    if q2 and q2 not in (secret, q1):
        out = out.replace(q2, "[REDACTED]")
    return out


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
                    headers={"Authorization": f"Bearer {key}"},
                    params={"agent": "AetherDL"},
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
        return {"ok": False, "message": f"Debrid check failed: {_redact_secret(str(exc), key)}"}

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

    def _req_with_429_retry(client: httpx.Client, method: str, endpoint: str, **kwargs: Any) -> httpx.Response:
        fn = getattr(client, method.lower(), None)
        call = (lambda: fn(endpoint, **kwargs)) if callable(fn) else (lambda: client.request(method, endpoint, **kwargs))
        resp = call()
        if resp.status_code == 429:
            hdrs = getattr(resp, "headers", None) or {}
            ra = (hdrs.get("retry-after") or "").strip()
            wait_s = min(4.0, max(0.8, float(ra))) if ra.isdigit() else 1.5
            time.sleep(wait_s)
            resp = call()
        return resp

    try:
        with httpx.Client(timeout=18.0, headers={"User-Agent": USER_AGENT}) as client:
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
                size = int(d.get("filesize") or 0)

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
                size = int(info.get("filesize") or 0)
                delayed_id = info.get("delayed")
                if not direct and delayed_id:
                    for _ in range(8):
                        time.sleep(1.0)
                        dr = client.get(
                            "https://api.alldebrid.com/v4/link/delayed",
                            headers={"Authorization": f"Bearer {key}"},
                            params={"agent": "AetherDL", "id": str(delayed_id)},
                        )
                        dd = _safe_json(dr)
                        ddata = dd.get("data") or {}
                        if int(ddata.get("status") or 0) == 2 and ddata.get("link"):
                            direct = str(ddata.get("link") or "")
                            if not fname and ddata.get("filename"):
                                fname = sanitize_filename(str(ddata.get("filename") or ""), "")
                            if not size and ddata.get("filesize"):
                                size = int(ddata.get("filesize") or 0)
                            break
                        if int(ddata.get("status") or 0) in (3, 4):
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
                        files_list = w_item.get("files")
                        if isinstance(files_list, list) and files_list:
                            first_f = max(
                                (f for f in files_list if isinstance(f, dict)),
                                key=lambda f: int(f.get("size") or 0),
                                default=None,
                            )
                            if first_f:
                                if first_f.get("id") is not None:
                                    file_id = str(first_f.get("id"))
                                if not fname and (first_f.get("short_name") or first_f.get("name")):
                                    fname = sanitize_filename(str(first_f.get("short_name") or first_f.get("name") or ""), "")
                                if not size and first_f.get("size"):
                                    size = int(first_f.get("size") or 0)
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
                req_params: dict[str, str] = {"token": key, "web_id": str(wid)}
                if file_id is not None:
                    req_params["file_id"] = file_id
                dl_resp = client.get(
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
                size = int(val.get("size") or 0)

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
            if not direct:
                raise RuntimeError(f"{_PROVIDER_LABELS.get(prov, prov.upper())}: Provider did not return a direct download URL")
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
            error=_redact_secret(str(exc), key),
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
