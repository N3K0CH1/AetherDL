"""BitTorrent metadata parser and loopback aria2c JSON-RPC manager."""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

import httpx

from .models import GrabbedItem
from .net_utils import infer_category, sanitize_filename


DEFAULT_DHT_ENTRY_POINT = "dht.transmissionbt.com:6881"
DEFAULT_PUBLIC_TRACKERS: tuple[str, ...] = (
    "udp://tracker.opentrackr.org:1337/announce",
    "udp://open.stealth.si:80/announce",
    "udp://tracker.torrent.eu.org:451/announce",
    "udp://exodus.desync.com:6969/announce",
    "udp://open.demonii.com:1337/announce",
    "udp://tracker.dler.org:6969/announce",
    "udp://explodie.org:6969/announce",
    "udp://tracker.tiny-vps.com:6969/announce",
    "http://tracker.opentrackr.org:1337/announce",
    "https://tracker.tamersunion.org:443/announce",
    "http://tracker.bt4g.com:2095/announce",
    "http://tracker.files.fm:6969/announce",
    "https://tracker.gbitt.info:443/announce",
    "https://tracker.lilithraws.org:443/announce",
    "udp://tracker.bittor.pw:1337/announce",
    "udp://tracker.moeking.me:6969/announce",
    "udp://tracker.cyberia.is:6969/announce",
    "udp://retracker01-msk-virt.corbina.net:80/announce",
    "udp://tracker.tryhackx.org:6969/announce",
    "udp://bt.ktrackers.com:6666/announce",
)


def has_aria2c() -> bool:
    return shutil.which("aria2c") is not None


def has_libtorrent() -> bool:
    try:
        import libtorrent  # type: ignore[import-untyped] # noqa: F401
        return True
    except Exception:
        return False


def has_torrent_engine() -> bool:
    return has_libtorrent() or has_aria2c()


def _dht_file_path() -> Path:
    cache_dir = Path(os.environ.get("XDG_CACHE_HOME") or (Path.home() / ".cache")) / "aether-dl"
    cache_dir.mkdir(parents=True, exist_ok=True)
    return cache_dir / "aria2-dht.dat"


# ---------------- Pure-Python Bencode Parser ----------------

def _bdecode_next(buf: bytes, idx: int) -> tuple[Any, int]:
    if idx >= len(buf):
        raise ValueError("Unexpected end of bencoded data")
    ch = buf[idx : idx + 1]
    if ch == b"i":
        end = buf.index(b"e", idx + 1)
        return int(buf[idx + 1 : end]), end + 1
    if ch == b"l":
        idx += 1
        out: list[Any] = []
        while buf[idx : idx + 1] != b"e":
            val, idx = _bdecode_next(buf, idx)
            out.append(val)
        return out, idx + 1
    if ch == b"d":
        idx += 1
        out_d: dict[bytes, Any] = {}
        while buf[idx : idx + 1] != b"e":
            k, idx = _bdecode_next(buf, idx)
            v, idx = _bdecode_next(buf, idx)
            out_d[bytes(k)] = v
        return out_d, idx + 1
    if ch.isdigit():
        colon = buf.index(b":", idx)
        length = int(buf[idx:colon])
        start = colon + 1
        return buf[start : start + length], start + length
    raise ValueError(f"Invalid bencode token at {idx}: {ch!r}")


def bdecode(buf: bytes) -> Any:
    val, _ = _bdecode_next(buf, 0)
    return val


def _bencode_raw(val: Any) -> bytes:
    if isinstance(val, int):
        return f"i{val}e".encode("ascii")
    if isinstance(val, bytes):
        return f"{len(val)}:".encode("ascii") + val
    if isinstance(val, str):
        b = val.encode("utf-8")
        return f"{len(b)}:".encode("ascii") + b
    if isinstance(val, list):
        return b"l" + b"".join(_bencode_raw(x) for x in val) + b"e"
    if isinstance(val, dict):
        items = sorted(
            ((k if isinstance(k, bytes) else str(k).encode("utf-8")), v)
            for k, v in val.items()
        )
        return b"d" + b"".join(_bencode_raw(k) + _bencode_raw(v) for k, v in items) + b"e"
    raise TypeError(f"Unsupported bencode type: {type(val)}")


def parse_torrent_bytes(raw: bytes) -> dict[str, Any]:
    """Parse a .torrent file into name, info_hash, total_size, and file entries."""
    root = bdecode(raw)
    if not isinstance(root, dict) or b"info" not in root:
        raise ValueError("Invalid .torrent file (missing info dictionary)")
    info = root[b"info"]
    info_hash = hashlib.sha1(_bencode_raw(info)).hexdigest()
    name = sanitize_filename(
        (info.get(b"name") or b"torrent").decode("utf-8", errors="replace"),
        "torrent",
    )
    files_out: list[dict[str, Any]] = []
    if b"files" in info and isinstance(info[b"files"], list):
        total_size = 0
        for f in info[b"files"]:
            sz = int(f.get(b"length") or 0)
            parts = [p.decode("utf-8", errors="replace") for p in (f.get(b"path") or [])]
            files_out.append({"path": "/".join(parts) or name, "size": sz})
            total_size += sz
    else:
        total_size = int(info.get(b"length") or 0)
        files_out.append({"path": name, "size": total_size})
    return {
        "name": name,
        "info_hash": info_hash,
        "total_size": total_size,
        "files": files_out,
    }


def parse_magnet_url(url: str) -> dict[str, Any]:
    """Extract display name, infohash, and optional byte size from a magnet:? URI."""
    parsed = urlparse(url)
    qs = parse_qs(parsed.query)
    dn_raw = (qs.get("dn") or [""])[0]
    dn = sanitize_filename(unquote(dn_raw), "") if dn_raw else ""
    xt_list = qs.get("xt") or []
    info_hash = ""
    for xt in xt_list:
        if "urn:btih:" in xt.lower():
            info_hash = xt.split(":")[-1].strip()
            break
    xl_raw = (qs.get("xl") or ["0"])[0]
    size = int(xl_raw) if xl_raw.isdigit() else 0
    trackers: list[str] = []
    seen_tr: set[str] = set()
    for raw_tr in qs.get("tr") or []:
        clean_tr = unquote(raw_tr).strip()
        if clean_tr and clean_tr not in seen_tr:
            seen_tr.add(clean_tr)
            trackers.append(clean_tr)
    return {
        "name": dn or (f"torrent-{info_hash[:10]}" if info_hash else "Magnet Download"),
        "info_hash": info_hash,
        "size": size,
        "trackers": trackers,
    }


def inject_trackers_into_torrent(raw: bytes, extra_trackers: list[str] | None = None) -> bytes:
    """Merge extra + public trackers into a .torrent dict without altering its info hash bytes."""
    root = bdecode(raw)
    if not isinstance(root, dict) or b"info" not in root:
        return raw
    info = root[b"info"]
    is_private = bool(isinstance(info, dict) and info.get(b"private") == 1)

    merged: list[str] = []
    seen: set[str] = set()

    def _add(tr_str: str) -> None:
        clean = tr_str.strip()
        if clean and clean not in seen:
            seen.add(clean)
            merged.append(clean)

    ann = root.get(b"announce")
    if isinstance(ann, bytes):
        _add(ann.decode("utf-8", errors="ignore"))
    ann_list = root.get(b"announce-list")
    if isinstance(ann_list, list):
        for tier in ann_list:
            if isinstance(tier, list):
                for item in tier:
                    if isinstance(item, bytes):
                        _add(item.decode("utf-8", errors="ignore"))

    for t in extra_trackers or []:
        _add(t)
    if not is_private:
        for t in DEFAULT_PUBLIC_TRACKERS:
            _add(t)

    if merged:
        if not root.get(b"announce"):
            root[b"announce"] = merged[0].encode("utf-8")
        root[b"announce-list"] = [[t.encode("utf-8")] for t in merged]
    return _bencode_raw(root)


def _normalize_infohash_hex(info_hash: str) -> str:
    """Normalize a 40-char hex or 32-char base32 BT infohash into uppercase 40-char hex."""
    clean = (info_hash or "").strip()
    if len(clean) == 40 and all(c in "0123456789abcdefABCDEF" for c in clean):
        return clean.upper()
    if len(clean) == 32:
        try:
            decoded = base64.b32decode(clean.upper())
            if len(decoded) == 20:
                return decoded.hex().upper()
        except Exception:
            pass
    return ""


def fetch_magnet_torrent_bytes(info_hash: str, timeout: float = 3.0) -> bytes | None:
    """Resolve verified .torrent metadata for a magnet infohash via public metadata cache."""
    hex_hash = _normalize_infohash_hex(info_hash)
    if not hex_hash:
        return None
    cache_url = f"https://itorrents.org/torrent/{hex_hash}.torrent"
    try:
        with httpx.Client(
            follow_redirects=True,
            timeout=httpx.Timeout(timeout, connect=min(2.5, timeout)),
            headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"},
        ) as client:
            resp = client.get(cache_url)
            if resp.status_code != 200 or not resp.content:
                return None
            raw = resp.content
            meta = parse_torrent_bytes(raw)
            if str(meta.get("info_hash") or "").lower() != hex_hash.lower():
                return None
            return raw
    except Exception:
        return None


def analyze_torrent_source(url_or_path: str, raw_bytes: bytes | None = None) -> list[GrabbedItem]:
    """Create a staged GrabbedItem for a magnet:? URI or local .torrent file."""
    missing_err = (
        "BitTorrent requires python-libtorrent or aria2c. Install one via pip/package manager "
        "(e.g. sudo pacman -S aria2 / sudo dnf install aria2 / sudo apt install aria2)."
    )
    is_magnet = url_or_path.lower().startswith("magnet:")
    if is_magnet:
        meta = parse_magnet_url(url_or_path)
        fname = meta["name"]
        sz = meta["size"]
        resolved = url_or_path
        cat = infer_category(fname) if "." in fname else "archive"
        if meta.get("info_hash"):
            cached_raw = fetch_magnet_torrent_bytes(meta["info_hash"])
            if cached_raw:
                try:
                    cached_raw = inject_trackers_into_torrent(cached_raw, meta.get("trackers") or [])
                    t_meta = parse_torrent_bytes(cached_raw)
                    if t_meta.get("name"):
                        fname = t_meta["name"]
                    if int(t_meta.get("total_size") or 0) > 0:
                        sz = int(t_meta["total_size"])
                    b64 = base64.b64encode(cached_raw).decode("ascii")
                    resolved = f"torrent-b64://{b64}"
                    cat = infer_category(fname) if len(t_meta.get("files") or []) == 1 else "archive"
                except Exception:
                    pass
    else:
        if raw_bytes is None:
            raw_bytes = Path(url_or_path).read_bytes()
        meta = parse_torrent_bytes(raw_bytes)
        fname = meta["name"]
        sz = meta["total_size"]
        b64 = base64.b64encode(raw_bytes).decode("ascii")
        resolved = f"torrent-b64://{b64}"
        cat = infer_category(fname) if len(meta["files"]) == 1 else "archive"

    if not has_torrent_engine():
        return [
            GrabbedItem(
                url=url_or_path,
                resolved_url=resolved,
                filename=fname,
                package_name="BitTorrent",
                size_bytes=sz,
                engine="torrent",
                category=cat,
                selected=False,
                status="error",
                error=missing_err,
            )
        ]

    return [
        GrabbedItem(
            url=url_or_path,
            resolved_url=resolved,
            filename=fname,
            package_name="BitTorrent",
            size_bytes=sz,
            engine="torrent",
            category=cat,
            formats=[{"id": "best", "label": "BitTorrent P2P", "ext": "torrent"}],
            selected_format="best",
            supports_range=True,
            status="ready",
        )
    ]


# ---------------- Loopback aria2c JSON-RPC Daemon ----------------

def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class Aria2RpcManager:
    """Manages an isolated, loopback-only aria2c daemon for BitTorrent transfers."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._port = 0
        self._secret = secrets.token_hex(16)
        self._rpc_url = ""

    def ensure_running(
        self,
        dl_limit_kbps: int = 0,
        ul_limit_kbps: int = 0,
        seed_ratio: float = 0.0,
        seed_time_mins: int = 0,
        max_peers: int = 55,
        listen_port: int = 6881,
        enable_dht: bool = True,
        require_encryption: bool = False,
        sequential: bool = False,
    ) -> None:
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                return
            aria2_bin = shutil.which("aria2c")
            if not aria2_bin:
                raise RuntimeError(
                    "aria2c is not installed. Install aria2 with your package manager to download torrents."
                )
            self._port = _free_port()
            self._rpc_url = f"http://127.0.0.1:{self._port}/jsonrpc"
            ul_str = f"{int(ul_limit_kbps)}K" if ul_limit_kbps > 0 else "0"
            dl_str = f"{int(dl_limit_kbps)}K" if dl_limit_kbps > 0 else "0"
            ratio_str = f"{max(0.0, seed_ratio):.2f}" if seed_ratio >= 0 else "0.0"
            dht_str = "true" if enable_dht else "false"
            peers_n = max(10, min(200, int(max_peers)))
            lport = max(1024, min(65535, int(listen_port)))
            port_range = f"{lport}-{min(65535, lport + 10)}"
            trackers_csv = ",".join(DEFAULT_PUBLIC_TRACKERS)

            cmd = [
                aria2_bin,
                "--enable-rpc=true",
                f"--rpc-listen-port={self._port}",
                "--rpc-listen-all=false",
                f"--rpc-secret={self._secret}",
                "--quiet=true",
                f"--enable-dht={dht_str}",
                f"--bt-enable-lpd={dht_str}",
                f"--enable-peer-exchange={dht_str}",
                f"--bt-max-peers={peers_n}",
                f"--listen-port={port_range}",
                f"--dht-listen-port={port_range}",
                f"--bt-tracker={trackers_csv}",
                "--bt-tracker-connect-timeout=10",
                "--bt-tracker-timeout=10",
                "--bt-save-metadata=true",
                "--bt-load-saved-metadata=true",
                "--allow-overwrite=true",
                "--auto-file-renaming=false",
                f"--bt-require-crypto={'true' if require_encryption else 'false'}",
                f"--bt-min-crypto-level={'arc4' if require_encryption else 'plain'}",
                "--follow-torrent=true",
                "--continue=true",
                f"--max-overall-download-limit={dl_str}",
                f"--max-overall-upload-limit={ul_str}",
                f"--seed-ratio={ratio_str}",
                "--bt-stop-timeout=0",
            ]
            if enable_dht:
                cmd.append(f"--dht-entry-point={DEFAULT_DHT_ENTRY_POINT}")
                cmd.append(f"--dht-file-path={_dht_file_path()}")
            if sequential:
                cmd.append("--bt-prioritize-piece=head,tail")
            if seed_time_mins > 0:
                cmd.append(f"--seed-time={int(seed_time_mins)}")
            elif seed_ratio <= 0.0:
                cmd.append("--seed-time=0")

            self._proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )

            # Wait briefly for RPC endpoint to listen
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if self._proc.poll() is not None:
                    raise RuntimeError("aria2c RPC daemon exited unexpectedly")
                try:
                    self._call("aria2.getVersion")
                    return
                except Exception:
                    time.sleep(0.08)
            raise RuntimeError("Timed out waiting for aria2c RPC daemon")

    def _call(self, method: str, params: list[Any] | None = None) -> Any:
        payload = {
            "jsonrpc": "2.0",
            "id": "aether",
            "method": method,
            "params": [f"token:{self._secret}", *(params or [])],
        }
        with httpx.Client(timeout=6.0) as client:
            r = client.post(self._rpc_url, json=payload)
            r.raise_for_status()
            data = r.json()
        if "error" in data:
            raise RuntimeError(str(data["error"].get("message") or data["error"]))
        return data.get("result")

    def add_magnet(self, magnet_url: str, save_dir: str, sequential: bool = False) -> str:
        opts: dict[str, Any] = {
            "dir": save_dir,
            "bt-tracker": ",".join(DEFAULT_PUBLIC_TRACKERS),
        }
        if sequential:
            opts["bt-prioritize-piece"] = "head,tail"
        return str(self._call("aria2.addUri", [[magnet_url], opts]))

    def add_torrent_b64(self, torrent_b64: str, save_dir: str, sequential: bool = False) -> str:
        opts: dict[str, Any] = {
            "dir": save_dir,
            "bt-tracker": ",".join(DEFAULT_PUBLIC_TRACKERS),
        }
        if sequential:
            opts["bt-prioritize-piece"] = "head,tail"
        return str(self._call("aria2.addTorrent", [torrent_b64, [], opts]))

    def tell_status(self, gid: str) -> dict[str, Any]:
        keys = [
            "gid",
            "status",
            "totalLength",
            "completedLength",
            "uploadLength",
            "downloadSpeed",
            "uploadSpeed",
            "connections",
            "numSeeders",
            "errorMessage",
            "followedBy",
            "bittorrent",
            "files",
        ]
        return dict(self._call("aria2.tellStatus", [gid, keys]))

    def pause(self, gid: str) -> None:
        try:
            self._call("aria2.forcePause", [gid])
        except Exception:
            pass

    def unpause(self, gid: str) -> None:
        try:
            self._call("aria2.unpause", [gid])
        except Exception:
            pass

    def remove(self, gid: str) -> None:
        try:
            self._call("aria2.forceRemove", [gid])
        except Exception:
            pass
        try:
            self._call("aria2.removeDownloadResult", [gid])
        except Exception:
            pass

    def update_global_limits(
        self,
        dl_limit_kbps: int,
        ul_limit_kbps: int,
        max_peers: int | None = None,
    ) -> None:
        with self._lock:
            if self._proc is None or self._proc.poll() is not None:
                return
        dl_str = f"{int(dl_limit_kbps)}K" if dl_limit_kbps > 0 else "0"
        ul_str = f"{int(ul_limit_kbps)}K" if ul_limit_kbps > 0 else "0"
        opts: dict[str, str] = {
            "max-overall-download-limit": dl_str,
            "max-overall-upload-limit": ul_str,
        }
        if max_peers is not None:
            opts["bt-max-peers"] = str(max(10, min(200, int(max_peers))))
        try:
            self._call("aria2.changeGlobalOption", [opts])
        except Exception:
            pass

    def shutdown(self) -> None:
        with self._lock:
            proc = self._proc
            if proc is None:
                return
            try:
                if proc.poll() is None and self._rpc_url:
                    self._call("aria2.forceShutdown")
                    proc.wait(timeout=2.0)
            except Exception:
                try:
                    proc.terminate()
                    proc.wait(timeout=1.5)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
            self._proc = None


class LibtorrentSessionManager:
    """Native libtorrent BitTorrent session supporting uTP, UPnP/NAT-PMP, and multi-router DHT."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._ses: Any = None
        self._handles: dict[str, Any] = {}
        self._seq_counter = 0

    def ensure_running(
        self,
        dl_limit_kbps: int = 0,
        ul_limit_kbps: int = 0,
        seed_ratio: float = 0.0,
        seed_time_mins: int = 0,
        max_peers: int = 55,
        listen_port: int = 6881,
        enable_dht: bool = True,
        require_encryption: bool = False,
        sequential: bool = False,
    ) -> None:
        import libtorrent as lt  # type: ignore[import-untyped]

        with self._lock:
            lport = max(1024, min(65535, int(listen_port)))
            peers_n = max(10, min(200, int(max_peers)))
            dl_bps = int(dl_limit_kbps) * 1024 if dl_limit_kbps > 0 else 0
            ul_bps = int(ul_limit_kbps) * 1024 if ul_limit_kbps > 0 else 0
            settings: dict[str, Any] = {
                "listen_interfaces": f"0.0.0.0:{lport}",
                "enable_dht": bool(enable_dht),
                "enable_lsd": bool(enable_dht),
                "enable_upnp": True,
                "enable_natpmp": True,
                "dht_bootstrap_nodes": "router.bittorrent.com:6881,dht.transmissionbt.com:6881,router.utorrent.com:6881",
                "download_rate_limit": dl_bps,
                "upload_rate_limit": ul_bps,
                "connections_limit": peers_n,
            }
            if hasattr(lt, "enc_policy"):
                pol = lt.enc_policy.forced if require_encryption else lt.enc_policy.enabled
                settings["out_enc_policy"] = pol
                settings["in_enc_policy"] = pol

            if self._ses is None:
                self._ses = lt.session(settings)
            else:
                self._ses.apply_settings(settings)

    def add_magnet(self, magnet_url: str, save_dir: str, sequential: bool = False) -> str:
        import libtorrent as lt  # type: ignore[import-untyped]

        with self._lock:
            if self._ses is None:
                self.ensure_running()
            params = lt.parse_magnet_uri(magnet_url)
            params.save_path = save_dir
            existing = set(getattr(params, "trackers", []) or [])
            merged_tr = list(existing)
            for tr in DEFAULT_PUBLIC_TRACKERS:
                if tr not in existing:
                    merged_tr.append(tr)
            params.trackers = merged_tr
            handle = self._ses.add_torrent(params)
            if sequential and hasattr(handle, "set_sequential_download"):
                handle.set_sequential_download(True)
            self._seq_counter += 1
            gid = f"lt_{self._seq_counter}_{secrets.token_hex(4)}"
            self._handles[gid] = handle
            return gid

    def add_torrent_b64(self, torrent_b64: str, save_dir: str, sequential: bool = False) -> str:
        import libtorrent as lt  # type: ignore[import-untyped]

        raw = base64.b64decode(torrent_b64)
        raw = inject_trackers_into_torrent(raw)
        with self._lock:
            if self._ses is None:
                self.ensure_running()
            info_obj = lt.bdecode(raw)
            ti = lt.torrent_info(info_obj)
            handle = self._ses.add_torrent({"ti": ti, "save_path": save_dir})
            if sequential and hasattr(handle, "set_sequential_download"):
                handle.set_sequential_download(True)
            self._seq_counter += 1
            gid = f"lt_{self._seq_counter}_{secrets.token_hex(4)}"
            self._handles[gid] = handle
            return gid

    def tell_status(self, gid: str) -> dict[str, Any]:
        with self._lock:
            handle = self._handles.get(gid)
            if handle is None or not handle.is_valid():
                return {"status": "removed"}
            st = handle.status()
            err = str(getattr(st, "error", "") or "")
            if hasattr(st, "errc") and getattr(st.errc, "value", lambda: 0)():
                err = st.errc.message()
            if err:
                return {"status": "error", "errorMessage": err}

            total = int(getattr(st, "total_wanted", 0) or 0)
            done = int(getattr(st, "total_wanted_done", 0) or 0)
            ul_bytes = int(getattr(st, "total_payload_upload", 0) or 0)
            dl_bps = int(getattr(st, "download_rate", 0) or 0)
            ul_bps = int(getattr(st, "upload_rate", 0) or 0)
            peers = int(getattr(st, "num_peers", 0) or 0)
            seeders = int(getattr(st, "num_seeds", 0) or 0)
            paused = bool(getattr(st, "paused", False))
            is_finished = bool(getattr(st, "is_finished", False)) or (total > 0 and done >= total)
            bt_name = str(getattr(st, "name", "") or "")
            if not bt_name and handle.has_metadata():
                try:
                    bt_name = str(handle.torrent_file().name() or "")
                except Exception:
                    bt_name = ""

            if paused and not is_finished:
                a_status = "paused"
            elif is_finished:
                a_status = "active" if not paused else "complete"
            else:
                a_status = "active"

            return {
                "gid": gid,
                "status": a_status,
                "totalLength": str(total),
                "completedLength": str(done),
                "uploadLength": str(ul_bytes),
                "downloadSpeed": str(dl_bps),
                "uploadSpeed": str(ul_bps),
                "connections": str(peers),
                "numSeeders": str(seeders),
                "errorMessage": "",
                "followedBy": [],
                "bittorrent": {"info": {"name": bt_name}} if bt_name else {},
                "files": [{"path": bt_name}] if bt_name else [],
            }

    def pause(self, gid: str) -> None:
        with self._lock:
            handle = self._handles.get(gid)
            if handle is not None and handle.is_valid():
                try:
                    import libtorrent as lt  # type: ignore[import-untyped]

                    if hasattr(lt, "torrent_flags") and hasattr(handle, "unset_flags"):
                        handle.unset_flags(lt.torrent_flags.auto_managed)
                except Exception:
                    pass
                handle.pause()

    def unpause(self, gid: str) -> None:
        with self._lock:
            handle = self._handles.get(gid)
            if handle is not None and handle.is_valid():
                handle.resume()

    def remove(self, gid: str) -> None:
        with self._lock:
            handle = self._handles.pop(gid, None)
            if handle is not None and self._ses is not None and handle.is_valid():
                try:
                    self._ses.remove_torrent(handle)
                except Exception:
                    pass

    def update_global_limits(
        self,
        dl_limit_kbps: int,
        ul_limit_kbps: int,
        max_peers: int | None = None,
    ) -> None:
        with self._lock:
            if self._ses is None:
                return
            patch: dict[str, Any] = {
                "download_rate_limit": int(dl_limit_kbps) * 1024 if dl_limit_kbps > 0 else 0,
                "upload_rate_limit": int(ul_limit_kbps) * 1024 if ul_limit_kbps > 0 else 0,
            }
            if max_peers is not None:
                patch["connections_limit"] = max(10, min(200, int(max_peers)))
            try:
                self._ses.apply_settings(patch)
            except Exception:
                pass

    def shutdown(self) -> None:
        with self._lock:
            self._handles.clear()
            self._ses = None


def create_torrent_backend() -> LibtorrentSessionManager | Aria2RpcManager:
    """Return native libtorrent backend when installed, else loopback aria2c JSON-RPC."""
    if has_libtorrent():
        return LibtorrentSessionManager()
    return Aria2RpcManager()
