"""In-app package version checker and updater for AetherDL dependencies."""

from __future__ import annotations

import importlib.metadata
import json
import re
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable

import httpx


MANAGED_PACKAGES: list[dict[str, str]] = [
    {
        "name": "yt-dlp",
        "role": "Universal Media Extractor (1,000+ sites & playlists)",
    },
    {
        "name": "yt-dlp-ejs",
        "role": "YouTube JS Challenge Solver Scripts",
    },
    {
        "name": "deno",
        "role": "JavaScript Runtime for YouTube Extraction",
    },
    {
        "name": "httpx",
        "role": "Multi-Chunk HTTP/HTTPS Download Engine",
    },
    {
        "name": "beautifulsoup4",
        "role": "Deep Webpage Link Scraper",
    },
    {
        "name": "lxml",
        "role": "High-Speed HTML/XML Parser",
    },
    {
        "name": "cryptography",
        "role": "MEGA AES-CTR Streaming Decryption",
    },
    {
        "name": "certifi",
        "role": "TLS Root Certificates for Secure HTTPS",
    },
    {
        "name": "httpcore",
        "role": "Low-Level HTTP/1.1 & Connection Transport",
    },
]

MANAGED_PACKAGE_NAMES = {pkg["name"] for pkg in MANAGED_PACKAGES}


def parse_version_tuple(version_str: str | None) -> tuple[int, ...]:
    """Parse calver/semver strings like '2026.11.23' or '0.28.1rc1' into integer tuples."""
    if not version_str:
        return ()
    parts: list[int] = []
    for token in version_str.strip().split("."):
        match = re.match(r"^(\d+)", token)
        if match:
            parts.append(int(match.group(1)))
        else:
            break
    return tuple(parts)


def is_newer_version(latest: str | None, current: str | None) -> bool:
    """Return True if latest represents a strictly newer version than current."""
    if not latest or not current:
        return False
    try:
        from packaging.version import Version

        return Version(latest.strip()) > Version(current.strip())
    except Exception:
        pass
    lat_t = parse_version_tuple(latest)
    cur_t = parse_version_tuple(current)
    if not lat_t or not cur_t:
        return latest.strip() != current.strip()
    max_len = max(len(lat_t), len(cur_t))
    lat_pad = lat_t + (0,) * (max_len - len(lat_t))
    cur_pad = cur_t + (0,) * (max_len - len(cur_t))
    return lat_pad > cur_pad


def get_installed_versions() -> dict[str, str | None]:
    """Read installed versions from sys.executable environment via a fresh subprocess."""
    names = [p["name"] for p in MANAGED_PACKAGES]
    script = (
        "import importlib.metadata, json, sys; "
        "out = {}; "
        "for n in sys.argv[1:]:\n"
        "    try:\n"
        "        out[n] = importlib.metadata.version(n)\n"
        "    except Exception:\n"
        "        out[n] = None\n"
        "print(json.dumps(out))"
    )
    try:
        proc = subprocess.run(
            [sys.executable, "-c", script, *names],
            capture_output=True,
            text=True,
            timeout=6,
            check=True,
        )
        parsed = json.loads(proc.stdout.strip())
        if isinstance(parsed, dict):
            return {n: parsed.get(n) for n in names}
    except Exception:
        pass

    fallback: dict[str, str | None] = {}
    for n in names:
        try:
            fallback[n] = importlib.metadata.version(n)
        except Exception:
            fallback[n] = None
    return fallback


def fetch_latest_pypi_version(pkg_name: str, client: httpx.Client | None = None) -> str:
    """Fetch the latest published version of pkg_name from PyPI JSON API."""
    url = f"https://pypi.org/pypi/{pkg_name}/json"
    if client is not None:
        resp = client.get(url)
        resp.raise_for_status()
        return str(resp.json()["info"]["version"])

    with httpx.Client(timeout=httpx.Timeout(8.0, connect=5.0), follow_redirects=True) as c:
        resp = c.get(url)
        resp.raise_for_status()
        return str(resp.json()["info"]["version"])


def check_package_updates(
    fetch_fn: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """Compare installed managed packages against latest PyPI releases."""
    installed = get_installed_versions()
    results: list[dict[str, Any]] = []

    def check_one(pkg: dict[str, str], client: httpx.Client | None) -> dict[str, Any]:
        name = pkg["name"]
        current = installed.get(name)
        try:
            latest = fetch_fn(name) if fetch_fn is not None else fetch_latest_pypi_version(name, client)
            if current is None:
                status = "not_installed"
                update_avail = True
            elif is_newer_version(latest, current):
                status = "update_available"
                update_avail = True
            else:
                status = "up_to_date"
                update_avail = False
            return {
                "name": name,
                "role": pkg["role"],
                "current_version": current,
                "latest_version": latest,
                "update_available": update_avail,
                "status": status,
                "error": "",
            }
        except Exception as exc:
            return {
                "name": name,
                "role": pkg["role"],
                "current_version": current,
                "latest_version": None,
                "update_available": False,
                "status": "error",
                "error": str(exc)[:180],
            }

    with httpx.Client(timeout=httpx.Timeout(8.0, connect=5.0), follow_redirects=True) as client:
        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = [pool.submit(check_one, pkg, None if fetch_fn else client) for pkg in MANAGED_PACKAGES]
            for fut in futures:
                results.append(fut.result())

    updates_count = sum(1 for r in results if r["update_available"])
    return {
        "checked_at": time.time(),
        "updates_available": updates_count,
        "packages": results,
    }


_update_lock = threading.Lock()


def update_packages(package_names: list[str]) -> dict[str, Any]:
    """Upgrade one or more whitelisted managed packages using pip inside sys.executable."""
    if not package_names:
        raise ValueError("No packages specified for update")

    valid_names: list[str] = []
    for raw in package_names:
        name = str(raw).strip()
        if name not in MANAGED_PACKAGE_NAMES:
            raise ValueError(f"Package '{name}' is not in the managed package whitelist")
        if name not in valid_names:
            valid_names.append(name)

    if not _update_lock.acquire(blocking=False):
        check_res = check_package_updates()
        return {
            "ok": False,
            "updated_names": [],
            "restart_recommended": False,
            "output_tail": "",
            "error": "Another package update is already in progress",
            **check_res,
        }

    try:
        cmd = [sys.executable, "-m", "pip", "install", "--upgrade", *valid_names]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=180,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            check_res = check_package_updates()
            return {
                "ok": False,
                "updated_names": [],
                "restart_recommended": False,
                "output_tail": "",
                "error": f"Package update failed: {exc}",
                **check_res,
            }

        combined_output = "\n".join(
            line for line in [proc.stdout.strip(), proc.stderr.strip()] if line
        )
        tail = "\n".join(combined_output.splitlines()[-12:]) if combined_output else ""

        if proc.returncode != 0:
            check_res = check_package_updates()
            return {
                "ok": False,
                "updated_names": [],
                "restart_recommended": False,
                "output_tail": tail,
                "error": tail or f"pip exited with code {proc.returncode}",
                **check_res,
            }

        check_res = check_package_updates()
        return {
            "ok": True,
            "updated_names": valid_names,
            "restart_recommended": True,
            "output_tail": tail,
            "error": "",
            **check_res,
        }
    finally:
        _update_lock.release()
