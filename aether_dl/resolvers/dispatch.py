# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Central dispatcher `resolve_file_host` routing known cloud/filehost/debrid URLs to domain resolvers."""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from ..debrid import (
    is_debrid_only_host as _orig_is_debrid_only_host,
    is_debrid_supported_host as _orig_is_debrid_supported_host,
    unrestrict_link as _orig_unrestrict_link,
)
from ..mega_engine import MegaQuotaExceeded, resolve_mega_url as _orig_resolve_mega_url
from ..models import GrabbedItem
from ..net_utils import callable_accepts_kwarg
from ..quotas import host_key_from_url
from .cloud_shares import (
    _resolve_box_or_mailru_or_viking as _orig_resolve_box_or_mailru_or_viking,
    _resolve_gdrive as _orig_resolve_gdrive,
    _resolve_nextcloud as _orig_resolve_nextcloud,
    _resolve_pcloud as _orig_resolve_pcloud,
    _resolve_swisstransfer as _orig_resolve_swisstransfer,
    _resolve_yandex_disk as _orig_resolve_yandex_disk,
)
from .common import (
    HostCooldownDetected,
    LoopbackRedirectBlocked,
    _RESOLVER_LOCAL_ADDRESS,
    _RESOLVER_ORIGIN_URL,
    _RESOLVER_RAISE_ON_TRANSPORT,
    _call_probe_http,
    _guard_resolved_items,
    _hr_attr,
    _is_bunkr_or_cyberdrop,
    _is_viking_mirror,
    _looks_like_nextcloud_url,
    _make_direct_item,
    _make_error_item,
    _maybe_reraise_transport_error,
    _resolve_generic_direct as _orig_resolve_generic_direct,
)
from .direct_and_code import (
    _resolve_archive_org as _orig_resolve_archive_org,
    _resolve_bunkr_cyberdrop as _orig_resolve_bunkr_cyberdrop,
    _resolve_filebin as _orig_resolve_filebin,
    _resolve_github as _orig_resolve_github,
    _resolve_gitlab_codeberg as _orig_resolve_gitlab_codeberg,
    _resolve_modrinth as _orig_resolve_modrinth,
    _resolve_sourceforge as _orig_resolve_sourceforge,
)
from .filehosters import (
    _resolve_1fichier as _orig_resolve_1fichier,
    _resolve_buzzheavier as _orig_resolve_buzzheavier,
    _resolve_fuckingfast as _orig_resolve_fuckingfast,
    _resolve_gofile as _orig_resolve_gofile,
    _resolve_krakenfiles as _orig_resolve_krakenfiles,
    _resolve_mediafire as _orig_resolve_mediafire,
    _resolve_pixeldrain as _orig_resolve_pixeldrain,
    _resolve_qiwigg as _orig_resolve_qiwigg,
    _resolve_sendcm_or_datanodes as _orig_resolve_sendcm_or_datanodes,
    _resolve_workupload as _orig_resolve_workupload,
)


def _disp(attr_name: str, orig_fn: Any, source_module: str) -> Any:
    return _hr_attr(attr_name, orig_fn, orig_fn, source_module)


def _call_resolve_generic_direct(*args: Any, **kwargs: Any) -> list[GrabbedItem]:
    return _disp("_resolve_generic_direct", _orig_resolve_generic_direct, "aether_dl.resolvers.common")(
        *args, **kwargs
    )


def _call_is_debrid_supported(
    url: str,
    provider: str,
    api_key: str,
    *,
    proxy_url: str | None = None,
) -> bool | None:
    sup_fn = _disp("is_debrid_supported_host", _orig_is_debrid_supported_host, "aether_dl.debrid")
    if proxy_url and callable_accepts_kwarg(sup_fn, "proxy_url"):
        return sup_fn(url, provider, api_key, proxy_url=proxy_url)
    return sup_fn(url, provider, api_key)


def _call_unrestrict_debrid(
    provider: str,
    api_key: str,
    url: str,
    *,
    proxy_url: str | None = None,
) -> GrabbedItem | None:
    unrestrict_fn = _disp("unrestrict_link", _orig_unrestrict_link, "aether_dl.debrid")
    kw: dict[str, Any] = {}
    if proxy_url and callable_accepts_kwarg(unrestrict_fn, "proxy_url"):
        kw["proxy_url"] = proxy_url
    if _RESOLVER_RAISE_ON_TRANSPORT.get() and callable_accepts_kwarg(unrestrict_fn, "raise_on_transport_error"):
        kw["raise_on_transport_error"] = True
    return unrestrict_fn(provider, api_key, url, **kw)


def resolve_file_host(
    url: str,
    *,
    debrid_provider: str = "none",
    debrid_api_key: str = "",
    cookies: Any = None,
    proxy_url: str | None = None,
    local_address: str | None = None,
    proxy_bypass_debrid: bool = True,
    raise_on_cooldown: bool = False,
) -> list[GrabbedItem] | None:
    """Resolve a known file-hosting URL into direct GrabbedItem(s), or None if not matched."""
    token = _RESOLVER_LOCAL_ADDRESS.set(str(local_address).strip() if local_address else None)
    t_tok = _RESOLVER_RAISE_ON_TRANSPORT.set(bool(raise_on_cooldown))
    o_tok = _RESOLVER_ORIGIN_URL.set(str(url or ""))
    try:
        res = _resolve_file_host_inner(
            url,
            debrid_provider=debrid_provider,
            debrid_api_key=debrid_api_key,
            cookies=cookies,
            proxy_url=proxy_url,
            local_address=local_address,
            proxy_bypass_debrid=proxy_bypass_debrid,
            raise_on_cooldown=raise_on_cooldown,
        )
        # Resolver-extracted URLs must never steer a remote link at local (loopback) services
        return _guard_resolved_items(str(url or ""), res)
    finally:
        _RESOLVER_ORIGIN_URL.reset(o_tok)
        _RESOLVER_RAISE_ON_TRANSPORT.reset(t_tok)
        _RESOLVER_LOCAL_ADDRESS.reset(token)


def _resolve_file_host_inner(
    url: str,
    *,
    debrid_provider: str = "none",
    debrid_api_key: str = "",
    cookies: Any = None,
    proxy_url: str | None = None,
    local_address: str | None = None,
    proxy_bypass_debrid: bool = True,
    raise_on_cooldown: bool = False,
) -> list[GrabbedItem] | None:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    has_debrid = bool(debrid_provider and debrid_provider != "none" and debrid_api_key.strip())
    deb_proxy = proxy_url if not proxy_bypass_debrid else None

    if host in ("mega.nz", "mega.co.nz") or host.endswith((".mega.nz", ".mega.co.nz")):
        try:
            mega_fn = _disp("resolve_mega_url", _orig_resolve_mega_url, "aether_dl.mega_engine")
            mega_kw: dict[str, Any] = {}
            if proxy_url:
                mega_kw["proxy_url"] = proxy_url
            if local_address:
                mega_kw["local_address"] = local_address
            if raise_on_cooldown:
                mega_kw["raise_on_cooldown"] = True
            if "local_address" in mega_kw and not callable_accepts_kwarg(mega_fn, "local_address"):
                mega_kw.pop("local_address", None)
            mega_items = mega_fn(url, **mega_kw)
            if (
                has_debrid
                and mega_items
                and all(it.status == "error" for it in mega_items)
                and any(
                    "quota" in (it.error or "").lower() or "bandwidth" in (it.error or "").lower()
                    for it in mega_items
                )
            ):
                deb_mega = _call_unrestrict_debrid(
                    debrid_provider,
                    debrid_api_key,
                    url,
                    proxy_url=deb_proxy,
                )
                if deb_mega and deb_mega.status == "ready":
                    return [deb_mega]
            return mega_items
        except MegaQuotaExceeded as exc:
            if has_debrid:
                deb_mega = _call_unrestrict_debrid(
                    debrid_provider,
                    debrid_api_key,
                    url,
                    proxy_url=deb_proxy,
                )
                if deb_mega and deb_mega.status == "ready":
                    return [deb_mega]
            if raise_on_cooldown:
                raise HostCooldownDetected("mega", exc.wait_seconds, str(exc), exact=True) from exc
            return [_make_error_item(url, "MEGA", str(exc), can_open_browser=False)]

    # Premium/Captcha-heavy hosters handled via optional Debrid account (bypasses proxy unless proxy_bypass_debrid=False)
    is_debrid_only_fn = _disp("is_debrid_only_host", _orig_is_debrid_only_host, "aether_dl.debrid")
    if is_debrid_only_fn(url):
        if has_debrid and _call_is_debrid_supported(
            url, debrid_provider, debrid_api_key, proxy_url=deb_proxy
        ) is True:
            item = _call_unrestrict_debrid(
                debrid_provider,
                debrid_api_key,
                url,
                proxy_url=deb_proxy,
            )
            if item:
                if item.status == "error" and not item.host_key:
                    item.host_key = host_key_from_url(url)
                return [item]
        err_item = _make_error_item(
            url,
            host,
            f"{host} requires interactive verification (CAPTCHA/timer) or Debrid. Click 'Verify in App' to download cleanly with ad-blocking, or configure a Debrid key in Settings.",
            can_open_browser=True,
        )
        if not err_item.host_key:
            err_item.host_key = host_key_from_url(url)
        return [err_item]

    res: list[GrabbedItem] | None = None
    p_kw = {"proxy_url": proxy_url} if proxy_url else {}
    _fh = "aether_dl.resolvers.filehosters"
    _cs = "aether_dl.resolvers.cloud_shares"
    _dc = "aether_dl.resolvers.direct_and_code"
    try:
        if host == "mediafire.com" or host.endswith(".mediafire.com"):
            res = _disp("_resolve_mediafire", _orig_resolve_mediafire, _fh)(
                url, cookies=cookies, raise_on_cooldown=raise_on_cooldown, **p_kw
            )
        elif host in ("drive.google.com", "docs.google.com", "drive.usercontent.google.com"):
            res = _disp("_resolve_gdrive", _orig_resolve_gdrive, _cs)(url, cookies=cookies, **p_kw)
        elif host == "gofile.io" or host.endswith(".gofile.io"):
            res = _disp("_resolve_gofile", _orig_resolve_gofile, _fh)(url, cookies=cookies, **p_kw)
        elif host in ("pixeldrain.com", "www.pixeldrain.com"):
            res = _disp("_resolve_pixeldrain", _orig_resolve_pixeldrain, _fh)(
                url, cookies=cookies, raise_on_cooldown=raise_on_cooldown, **p_kw
            )
        elif host == "archive.org" or host.endswith(".archive.org"):
            res = _disp("_resolve_archive_org", _orig_resolve_archive_org, _dc)(url, **p_kw) or None
        elif host == "krakenfiles.com" or host.endswith(".krakenfiles.com"):
            res = _disp("_resolve_krakenfiles", _orig_resolve_krakenfiles, _fh)(
                url, cookies=cookies, raise_on_cooldown=raise_on_cooldown, **p_kw
            )
        elif host == "workupload.com" or host.endswith(".workupload.com"):
            res = _disp("_resolve_workupload", _orig_resolve_workupload, _fh)(
                url, cookies=cookies, raise_on_cooldown=raise_on_cooldown, **p_kw
            )
        elif host == "fuckingfast.co" or host.endswith(".fuckingfast.co"):
            res = _disp("_resolve_fuckingfast", _orig_resolve_fuckingfast, _fh)(url, cookies=cookies, **p_kw)
        elif host == "1fichier.com" or host.endswith(".1fichier.com"):
            res = _disp("_resolve_1fichier", _orig_resolve_1fichier, _fh)(
                url, cookies=cookies, raise_on_cooldown=raise_on_cooldown, **p_kw
            )
        elif host == "filebin.net" or host.endswith(".filebin.net"):
            res = _disp("_resolve_filebin", _orig_resolve_filebin, _dc)(url, **p_kw) or None
        elif host in ("catbox.moe", "files.catbox.moe", "litterbox.catbox.moe", "0x0.st", "transfer.sh", "uguu.se", "pomf2.lain.la", "qu.ax", "bashupload.com", "temp.sh"):
            res = _call_resolve_generic_direct(url, host, cookies=cookies, **p_kw) or None
        elif host in ("github.com", "www.github.com"):
            res = _disp("_resolve_github", _orig_resolve_github, _dc)(url, **p_kw) or None
        elif host == "gitlab.com" or host.endswith(".gitlab.com"):
            res = _disp("_resolve_gitlab_codeberg", _orig_resolve_gitlab_codeberg, _dc)(
                url, "GitLab", cookies=cookies, **p_kw
            ) or None
        elif host == "codeberg.org":
            res = _disp("_resolve_gitlab_codeberg", _orig_resolve_gitlab_codeberg, _dc)(
                url, "Codeberg", cookies=cookies, **p_kw
            ) or None
        elif host == "sourceforge.net" or host.endswith(".sourceforge.net"):
            res = _disp("_resolve_sourceforge", _orig_resolve_sourceforge, _dc)(url, **p_kw) or None
        elif host == "buzzheavier.com" or host.endswith(".buzzheavier.com"):
            res = _disp("_resolve_buzzheavier", _orig_resolve_buzzheavier, _fh)(
                url, cookies=cookies, raise_on_cooldown=raise_on_cooldown, **p_kw
            ) or None
        elif _is_bunkr_or_cyberdrop(host):
            label = "Bunkr" if "bunkr" in host else "CyberDrop"
            res = _disp("_resolve_bunkr_cyberdrop", _orig_resolve_bunkr_cyberdrop, _dc)(
                url, label, cookies=cookies, **p_kw
            ) or None
        elif (host == "dropbox.com" or host.endswith(".dropbox.com")) and ("/s/" in parsed.path or "/scl/fi/" in parsed.path):
            qs = parse_qs(parsed.query, keep_blank_values=True)
            qs["dl"] = ["1"]
            direct = urlunparse(parsed._replace(query=urlencode(qs, doseq=True)))
            res = _call_resolve_generic_direct(direct, "Dropbox", cookies=cookies, orig_url=url, **p_kw) or [
                _make_error_item(
                    url,
                    "Dropbox",
                    "Dropbox returned a webpage instead of a downloadable file — click 'Verify in App' to download.",
                    can_open_browser=True,
                )
            ]
        elif host == "huggingface.co" and "/blob/" in parsed.path:
            direct = url.replace("/blob/", "/resolve/", 1)
            res = _call_resolve_generic_direct(direct, "HuggingFace", cookies=cookies, orig_url=url, **p_kw) or [
                _make_error_item(
                    url,
                    "HuggingFace",
                    "HuggingFace returned a webpage instead of a downloadable file — click 'Verify in App' to download.",
                    can_open_browser=True,
                )
            ]
        elif host in ("onedrive.live.com", "1drv.ms"):
            direct = url
            if host == "1drv.ms":
                try:
                    p_short = _call_probe_http(url, cookies=cookies, proxy_url=proxy_url)
                    if not p_short["is_html"] and p_short["status_code"] < 400:
                        res = [
                            _make_direct_item(
                                url=url,
                                resolved_url=p_short["resolved_url"],
                                filename=p_short["filename"],
                                package_name="OneDrive",
                                size_bytes=int(p_short["content_length"] or 0),
                                supports_range=bool(p_short["supports_range"]),
                                content_type=p_short["content_type"],
                            )
                        ]
                    else:
                        direct = str(p_short.get("resolved_url") or url)
                except LoopbackRedirectBlocked:
                    raise
                except Exception as exc:
                    _maybe_reraise_transport_error(exc, raise_on_cooldown=raise_on_cooldown)
                    direct = url
            if res is None:
                p_dir = urlparse(direct)
                if (p_dir.hostname or "").lower() == "onedrive.live.com" and "download=1" not in p_dir.query:
                    sep = "&" if p_dir.query else ""
                    direct = urlunparse(p_dir._replace(query=f"{p_dir.query}{sep}download=1"))
                res = _call_resolve_generic_direct(direct, "OneDrive", cookies=cookies, orig_url=url, **p_kw) or None
        elif host in ("disk.yandex.com", "disk.yandex.ru", "yadi.sk"):
            res = _disp("_resolve_yandex_disk", _orig_resolve_yandex_disk, _cs)(url, **p_kw)
        elif host in ("pcloud.link", "pcloud.com") or host.endswith((".pcloud.link", ".pcloud.com")):
            res = _disp("_resolve_pcloud", _orig_resolve_pcloud, _cs)(url, **p_kw)
        elif host in ("swisstransfer.com", "www.swisstransfer.com"):
            res = _disp("_resolve_swisstransfer", _orig_resolve_swisstransfer, _cs)(url, **p_kw)
        elif host in ("modrinth.com", "www.modrinth.com", "cdn.modrinth.com"):
            res = _disp("_resolve_modrinth", _orig_resolve_modrinth, _dc)(url, **p_kw) or None
        elif host == "qiwi.gg" or host.endswith(".qiwi.gg"):
            res = _disp("_resolve_qiwigg", _orig_resolve_qiwigg, _fh)(url, cookies=cookies, **p_kw)
        elif host in ("send.cm", "www.send.cm", "send.now", "www.send.now"):
            res = _disp("_resolve_sendcm_or_datanodes", _orig_resolve_sendcm_or_datanodes, _fh)(
                url, "Send.cm", cookies=cookies, raise_on_cooldown=raise_on_cooldown, **p_kw
            )
        elif host in ("datanodes.to", "www.datanodes.to"):
            res = _disp("_resolve_sendcm_or_datanodes", _orig_resolve_sendcm_or_datanodes, _fh)(
                url, "DataNodes", cookies=cookies, raise_on_cooldown=raise_on_cooldown, **p_kw
            )
        elif (
            host in ("anondrop.net", "www.anondrop.net", "box.com", "cloud.mail.ru")
            or host.endswith(".box.com")
            or _is_viking_mirror(host)
        ):
            res = _disp("_resolve_box_or_mailru_or_viking", _orig_resolve_box_or_mailru_or_viking, _cs)(
                url, host, cookies=cookies, raise_on_cooldown=raise_on_cooldown, **p_kw
            )
        elif _looks_like_nextcloud_url(parsed):
            res = _disp("_resolve_nextcloud", _orig_resolve_nextcloud, _cs)(url, cookies=cookies, **p_kw) or None
    except LoopbackRedirectBlocked:
        return [
            _make_error_item(
                url,
                host or "File Host",
                "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                can_open_browser=False,
            )
        ]
    except HostCooldownDetected as cd_exc:
        if has_debrid and _call_is_debrid_supported(
            url, debrid_provider, debrid_api_key, proxy_url=deb_proxy
        ) is not False:
            debrid_item = _call_unrestrict_debrid(
                debrid_provider,
                debrid_api_key,
                url,
                proxy_url=deb_proxy,
            )
            if debrid_item and debrid_item.status == "ready":
                return [debrid_item]
        if raise_on_cooldown:
            raise
        return [_make_error_item(url, host or cd_exc.host_key, str(cd_exc), can_open_browser=True)]

    # Optional Debrid fallback when a free host hits a CAPTCHA/cooldown gate (skip for permanent 404/deleted items)
    if (
        res
        and len(res) == 1
        and res[0].status == "error"
        and res[0].can_open_browser
        and has_debrid
        and _call_is_debrid_supported(
            url, debrid_provider, debrid_api_key, proxy_url=deb_proxy
        ) is not False
    ):
        debrid_item = _call_unrestrict_debrid(
            debrid_provider,
            debrid_api_key,
            url,
            proxy_url=deb_proxy,
        )
        if debrid_item and debrid_item.status == "ready":
            return [debrid_item]

    return res
