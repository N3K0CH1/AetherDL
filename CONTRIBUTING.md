# Contributing to AetherDL

Thank you for your interest in improving **AetherDL**!

## Local Development Setup

1. Install the system GTK 4 + WebKitGTK 6.0 bindings for your distro (see [README.md](README.md#desktop-environments--requirements)).
2. Create a virtual environment that can see system PyGObject (`gi`) bindings and install Python dependencies:

```bash
python3 -m venv --system-site-packages .venv
.venv/bin/pip install -r requirements.txt
```

3. Launch the app from source:

```bash
./run.sh
```

## Running Tests & Verification

Before opening a pull request, please verify:

```bash
# 1. Bytecode compile check
.venv/bin/python -m compileall -q aether_dl tests

# 2. Shell script syntax check
bash -n run.sh install-desktop.sh scripts/build-release.sh

# 3. Full automated test suite
.venv/bin/python -m unittest discover -s tests -v
```

If you modified any JavaScript files under `aether_dl/ui/` or `aether_dl/capture/js/`, also validate JavaScript syntax across all standalone scripts with WebKit's JavaScriptCore (or `node --check`):

```bash
.venv/bin/python -c '
import pathlib, gi
gi.require_version("JavaScriptCore", "6.0")
from gi.repository import JavaScriptCore as JSC
ctx = JSC.Context()
for p in sorted(list(pathlib.Path("aether_dl/ui").rglob("*.js")) + list(pathlib.Path("aether_dl/capture/js").rglob("*.js"))):
    src = p.read_text(encoding="utf-8")
    res, ex = ctx.check_syntax(src, len(src.encode()), JSC.CheckSyntaxMode.SCRIPT, p.as_posix(), 1)
    assert int(res) == 0 and ex is None, (p, res, ex)
print("JavaScriptCore syntax OK")
'
```

## Modular Codebase Layout

- `aether_dl/engine/` — Core `DownloadManager` scheduler, 1–32 chunk HTTP & Stream-First engines, `ChunkPoolCoordinator`, protocol adapters, archive/WebKit stream coordination, and safe-gated IP reconnect (`aether_dl/downloader.py` re-export facade).
- `aether_dl/torrents/` — Pure-Python BitTorrent v1/v2 bencode/magnet parser, DHT bootstrap, and all 5 isolated BitTorrent backends (`aether_dl/torrent_engine.py` facade).
- `aether_dl/resolvers/` — 30+ cloud-share, file-hoster, code-forge, and Debrid resolvers (`aether_dl/host_resolvers.py` facade).
- `aether_dl/capture/` & `aether_dl/capture/js/` — Guided Browser Capture managers (Chromium/Edge CDP & WebKitGTK 6.0) and standalone linted JS/CSS scripts (`aether_dl/web_capture.py` facade).
- `aether_dl/fs_io.py` & `aether_dl/archives.py` — Shared Win32 `OVERLAPPED` / POSIX `pwrite` I/O, process-tree termination, encryption header detection, and multi-format archive extraction.
- `aether_dl/bridge.py` — Table-driven `@_rpc_action` RPC bridge between WebView UI and Python backend.
- `aether_dl/ui/` — Modular Liquid Glass frontend (`js/*.js`, `app.js`, `css/*.css`, `styles.css`, `i18n/*.js`, `i18n.js`).

## Guidelines

- Keep changes focused, modular, and covered by regression tests in `tests/`.
- Avoid blocking the GTK/WebView main thread in `app_window.py`, `win_window.py`, or `bridge.py`, and use public `DownloadManager` APIs rather than reaching into internal locks or maps.
- Test both **Dark Obsidian** and **Light Pearl** themes when changing UI styles in `aether_dl/ui/css/*.css` or `aether_dl/ui/styles.css`.
- Never commit API keys, cookies, or personal download histories.

## Licensing

AetherDL is licensed under the **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)**, with Additional Terms under **Section 5(d) & Section 7(b)/(c)** detailed in [NOTICE](NOTICE). By submitting a pull request or other contribution to this repository, you agree that your contribution is licensed under GNU GPL v3.0 or later (consistent with [LICENSE](LICENSE) and [NOTICE](NOTICE)).
