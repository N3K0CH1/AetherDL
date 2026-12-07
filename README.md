<div align="center">

<img src="assets/icons/128.png" alt="AetherDL Logo" width="96" height="96" />

# AetherDL

**A modern Liquid Glass universal download manager for Linux.**  
*Multi-chunk HTTP/HTTPS & FTP • `yt-dlp` 4K/Audio • Multi-Backend BitTorrent • Native MEGA AES-CTR • Unified Proxy Pool & Quota Rotation • 30+ File Hosters • 5 Debrid Providers • Guided Browser Capture • 12 Languages*

[![Latest Release](https://img.shields.io/github/v/release/N3K0CH1/AetherDL?style=for-the-badge&color=38bdf8&labelColor=0f172a)](https://github.com/N3K0CH1/AetherDL/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/N3K0CH1/AetherDL/ci.yml?branch=main&style=for-the-badge&label=Tests&labelColor=0f172a)](https://github.com/N3K0CH1/AetherDL/actions/workflows/ci.yml)
[![License: GPL v3](https://img.shields.io/github/license/N3K0CH1/AetherDL?style=for-the-badge&color=818cf8&labelColor=0f172a)](LICENSE)
[![Platform: Linux](https://img.shields.io/badge/Linux-GTK4%20%2B%20WebKitGTK%206.0-34d399?style=for-the-badge&labelColor=0f172a)](#desktop-environments--requirements)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-f472b6?style=for-the-badge&labelColor=0f172a)](#running-from-source)

[Features](#highlights) • [Screenshots](#screenshots) • [Installation](#installation) • [Engines & Hosters](#supported-engines--protocols) • [Shortcuts](#keyboard-shortcuts) • [Changelog](CHANGELOG.md)

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/hero-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/hero-light.png" />
  <img src="docs/screenshots/hero-dark.png" alt="AetherDL Downloads and Transfer Inspector" width="100%" />
</picture>

<sub>Adapts automatically to your GitHub theme — shown in <strong>Dark Obsidian</strong> or <strong>Light Pearl</strong>. Built natively on GTK4 + WebKitGTK 6.0 by <strong>N3K0CH1</strong> (v1.6.0).</sub>

</div>

---

## Highlights

- **Multi-Chunk HTTP/HTTPS & FTP Engine** — Parallel byte-range segmentation (1–16 chunks) with `ETag`/`Last-Modified` (`If-Range`) validation, O(1) EWMA throughput telemetry, pre-flight disk-space checks, automatic downshift on strict single-connection hosts, and `.aetherpart` pause/resume.
- **1,000+ Media Sites (`yt-dlp` + `ffmpeg` + `deno`)** — Playlists, livestreams (live or DVR *"From Start"*), bidirectional **Container (`MKV`/`MP4`/`WEBM`) × Resolution (`4K`–`360p`) × Codec (`AV1`/`VP9`/`H.264`)** picker with live size/bitrate estimates, plus lossless **FLAC** and **MP3 320 kbps** audio extraction.
- **Multi-Backend BitTorrent (`magnet:` & `.torrent`)** — Automatically detects and drives **libtorrent-rasterbar**, **qBittorrent (`qbittorrent-nox`)**, **Transmission**, **rTorrent**, or **aria2c** (or pick manually in Settings), with live seeders/peers/share-ratio telemetry, upload caps, target seed ratio & seed time, sequential piece mode, private-magnet protection, and Stop Seeding controls.
- **Native MEGA (`mega.nz` / `mega.co.nz`)** — Pure client-side file & folder resolution with seekable **AES-128-CTR** decryption, byte-range resume, and server-reported `HTTP 509` / `X-MEGA-Time-Left` quota awareness.
- **Unified Proxy Pool, Per-Route Quota Failover & Safe Reconnect** — Manage `http://`, `https://`, `socks5://`, and `socks5h://` proxies (with `{session}`/`{rand}` rotating gateway templates, 1-click **Tor `IsolateSOCKSAuth`**, local SOCKS5, and Mullvad WireGuard presets, plus a built-in RFC 1928/1929 `LocalSocksHttpRelay` for authenticated SOCKS5 in Chromium). Automatic per-`(host, route)` cooldown tracking seamlessly rotates exit IPs mid-download on `HTTP 429`/`509` (resuming exact byte offsets on MEGA, Pixeldrain, and Range filehosters without interrupting sibling transfers), quarantines dead proxies, enforces zero-Direct-leak `Always Proxy` isolation, bypasses Debrid & loopback RPCs, and supports an optional **Safe-Gated Reconnect** fallback.
- **30+ File Hosters, 5 Debrid Providers & Guided Browser Capture** — Dedicated resolvers for 30+ popular hosters, optional multi-hoster unrestriction via **AllDebrid**, **Real-Debrid**, **Debrid-Link**, **Premiumize**, and **TorBox**, plus a built-in **Verify in App** capture browser (Chromium CDP or WebKitGTK 6.0) with a **Guided Capture Flow Assistant** (automatic free-tier button/countdown progression, human CAPTCHA/Turnstile detection without interference, stall reveal, and sticky proxy-route affinity), Chromium CDP `Network.setBlockedURLs` ad/popunder/overlay shield, and zero-waste handoff to the native multi-chunk engine.
- **Transparent Host Quotas & Per-Route Timers** — Dedicated **Host Quotas** view tracking rolling local byte usage across 17 rate-limited hosts with per-route (`Direct` + active proxies) and `Global Cap` cooldown pills, live countdowns, per-route clear controls, and **Auto-Resume After Quota Reset**.
- **12-Language Live Localization & `Ctrl+K` Command Palette** — Instant zero-reload localization across **12 languages** (`Auto`, English, Deutsch, Español, Français, Português, Italiano, Русский, Polski, Türkçe, 日本語, 简体中文, 한국어), a bilingual **`Ctrl+K` Command Palette** for instant navigation, actions, theme, and language switching, grouped sidebar navigation, and a **Settings Category Filter Bar**.
- **Smart LinkGrabber Workflow** — Paste links, drop `.torrent` or `.txt` files anywhere, pass links/files via CLI (`aether-dl <url>`), expand numbered batch patterns (`archive.part[01-10].rar`), or enable **Clipboard Watch** (Wayland & X11 aware). Skip staging anytime with **Download Now** (`Ctrl+Shift+Enter`) or **Auto-Start Direct Links**.
- **Integrity, Archive Passwords & Automation** — Built-in **SHA-256** checksum verifier in the Transfer Inspector, zero-extra-request early encryption detection for password-protected `.zip` (including WinZip AES-256), `.rar` (RAR4/RAR5), and `.7z` archives with a saved **Archive Passwords** list and non-blocking password prompt modal, automatic extraction for `.zip`, `.tar.*`, `.7z`, `.rar`, and split archives (`.part1.rar`, `.7z.001`), native/Flatpak/Snap browser cookie import + custom `cookies.txt`, and a one-click **Package & Engine Updater**.
- **Liquid Glass UI** — Frameless native window with translucent glass refraction, ambient aurora backdrop, **Dark Obsidian** & **Light Pearl** themes, 4 glow presets (**None**, Subtle, Vivid, Ultra Neon), **Comfortable / Compact** card density, live bandwidth sparkline, and `prefers-reduced-motion` support.

---

## Screenshots

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/linkgrabber-dark.png" alt="LinkGrabber Staging with 4K YouTube & Debrid Packages" />
      <br />
      <sub><strong>LinkGrabber Staging</strong> — 4K container/codec pickers, collapsible packages, Debrid badges &amp; total size preview</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/quotas-dark.png" alt="Host Quotas and Cooldown Timers" />
      <br />
      <sub><strong>Host Quotas &amp; Timers</strong> — Rolling device usage bars, exact server cooldown countdowns &amp; Auto-Resume</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/hero-dark.png" alt="Dark Obsidian Theme" />
      <br />
      <sub><strong>Dark Obsidian</strong> — Active multi-chunk transfers, BitTorrent seeding, queue ranks &amp; live Transfer Inspector</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/hero-light.png" alt="Light Pearl Theme" />
      <br />
      <sub><strong>Light Pearl</strong> — Crisp translucent daylight theme with sapphire elevation &amp; high-contrast status chips</sub>
    </td>
  </tr>
</table>

---

## Installation

Grab the latest release from the [GitHub Releases](https://github.com/N3K0CH1/AetherDL/releases/latest) page (no `sudo` required).

### Option A — Single-File Linux Installer (Recommended)

```bash
curl -fLO https://github.com/N3K0CH1/AetherDL/releases/download/v1.6.0/AetherDL-1.6.0-linux-installer.run
chmod +x AetherDL-1.6.0-linux-installer.run
./AetherDL-1.6.0-linux-installer.run
```

- Installs cleanly into `~/.local/share/aether-dl/app` with an isolated Python `.venv` and atomic upgrade staging.
- Verifies GTK4 + WebKitGTK 6.0 system bindings and prints exact distro install commands if anything is missing.
- Creates `~/.local/bin/aether-dl` and registers **AetherDL** in your app launcher with `magnet:` & `.torrent` MIME associations.
- Uninstall cleanly anytime via `~/.local/share/aether-dl/uninstall.sh`.

### Option B — Portable Archive

```bash
curl -fLO https://github.com/N3K0CH1/AetherDL/releases/download/v1.6.0/AetherDL-1.6.0-linux.tar.gz
tar -xzf AetherDL-1.6.0-linux.tar.gz
cd AetherDL-1.6.0-linux
./install.sh
```

<details>
<summary><strong>Verify Release Checksum (SHA-256)</strong></summary>

```bash
curl -fLO https://github.com/N3K0CH1/AetherDL/releases/download/v1.6.0/AetherDL-1.6.0-SHA256SUMS.txt
sha256sum -c --ignore-missing AetherDL-1.6.0-SHA256SUMS.txt
```

</details>

### Option C — Running from Source

```bash
git clone https://github.com/N3K0CH1/AetherDL.git
cd AetherDL
python3 -m venv --system-site-packages .venv
.venv/bin/pip install -r requirements.txt
./run.sh
```

To build shareable `.run` and `.tar.gz` release packages locally:

```bash
./scripts/build-release.sh
```

---

## Supported Engines & Protocols

| Engine / Module | Supported Sources | Key Capabilities |
| :--- | :--- | :--- |
| **Multi-Chunk HTTP/HTTPS** | Any direct link, CDN, release asset, `data:` URI | 1–16 parallel byte-range chunks, `If-Range` resume, automatic strict-host downshift, disk pre-check |
| **yt-dlp + FFmpeg + Deno** | YouTube & 1,000+ streaming platforms, playlists, livestreams | Container/Resolution/Codec picker, live DVR recording, FLAC/MP3 extraction, EJS challenge solver |
| **BitTorrent (5 Backends)** | `magnet:` URIs & `.torrent` files | Auto-selects `libtorrent`, `qbittorrent-nox`, `transmission-daemon`, `rtorrent`, or `aria2c`; DHT/PEX/LPD, seed controls |
| **Native MEGA Engine** | `mega.nz` / `mega.co.nz` files & folders | Client-side API resolution, seekable AES-128-CTR decryption, `.aetherpart` resume, HTTP 509 quota timer |
| **File Hoster & Debrid** | 30+ file hosters + 5 Debrid services | Bounded streaming HTML resolvers, multi-hoster unrestriction, mirror speed ranking |
| **Browser Verify & Capture** | Cloudflare Turnstile, CAPTCHA & gated downloads | Chromium CDP & WebKitGTK 6.0 sessions, ad/popup blocking, zero-waste pre-intercept handoff |
| **Deep Webpage Scraper** | Release pages, Apache/Nginx directory indexes, galleries | BeautifulSoup4 asset extraction, `hxxps://` & Base64 URL decoding, `[01-10]` batch patterns |
| **FTP / FTPS** | `ftp://` & `ftps://` servers | Native `ftplib` transfers with `REST` resume fallback |

<details>
<summary><strong>View All 30+ Supported File Hosters &amp; 5 Debrid Providers</strong></summary>

- **Direct & Dedicated File Hosters:** MEGA, MediaFire (files & folders), Google Drive, GoFile, Pixeldrain, Archive.org, Yandex Disk, pCloud, SwissTransfer, Modrinth, Qiwi.gg, Krakenfiles, Workupload, FuckingFast, 1Fichier, Filebin, Catbox / Litterbox, `0x0.st`, Uguu, Pomf, AnonDrop, GitHub / GitLab / Codeberg, SourceForge, Buzzheavier, Bunkr / CyberDrop, HuggingFace, Dropbox, OneDrive, Box, Mail.ru Cloud, VikingFile, Send.cm, DataNodes, and Nextcloud / OwnCloud shares.
- **Debrid Providers:** AllDebrid, Real-Debrid, Debrid-Link, Premiumize, and TorBox (for Rapidgator, Nitroflare, Turbobit, Katfile, DDownload, Hitfile, Fikper, FileFactory, Uploady, and more).
- **Host Quotas Tracked:** MEGA, Pixeldrain, 1Fichier, Google Drive, GoFile, Krakenfiles, Buzzheavier, MediaFire, Yandex Disk, pCloud, Workupload, Send.cm, DataNodes, SwissTransfer, Dropbox, Box.

</details>

---

## Desktop Environments & Requirements

AetherDL runs natively on **GNOME**, **KDE Plasma**, **Hyprland**, **Sway**, **COSMIC**, **Cinnamon**, and **XFCE** (Wayland & X11). The frameless window provides native edge resizing, titlebar dragging, and `dev.n3k0ch1.AetherDL` icon/app-ID matching.

- **Required:** Python 3.9+, PyGObject (`gi`), GTK 4, and WebKitGTK 6.0.
- **Optional (auto-detected):** `ffmpeg` (4K merging & MP3/FLAC), any BitTorrent engine (`python3-libtorrent`, `qbittorrent-nox`, `transmission-daemon`, `rtorrent`, or `aria2`), `7z` / `unrar` (`.7z`/`.rar` extraction), `libnotify`, and Chrome/Chromium/Brave (strictest Cloudflare Turnstile pages).
- **Verified Distros:** Ubuntu 24.04, Debian 12, Fedora, and Arch Linux.

<details>
<summary><strong>System Package Commands by Distro</strong></summary>

| Distro | Required (GTK4 + WebKitGTK 6.0) | Recommended Optional Tools |
| :--- | :--- | :--- |
| **Debian / Ubuntu** | `sudo apt install python3-gi python3-venv gir1.2-gtk-4.0 gir1.2-webkit-6.0` | `sudo apt install ffmpeg aria2 p7zip-full unrar` |
| **Fedora / RHEL** | `sudo dnf install python3-gobject gtk4 webkitgtk6.0` | `sudo dnf install ffmpeg aria2 7zip unrar` |
| **Arch / Manjaro** | `sudo pacman -S python-gobject gtk4 webkitgtk-6.0` | `sudo pacman -S ffmpeg libtorrent-rasterbar aria2 7zip unrar` |
| **openSUSE** | `sudo zypper install python3-gobject typelib-1_0-Gtk-4_0 typelib-1_0-WebKit-6_0` | `sudo zypper install ffmpeg aria2 7zip unrar` |

</details>

---

## Keyboard Shortcuts

| Shortcut | Action |
| :--- | :--- |
| `Ctrl+K` | Open Command Palette (instant search across views, actions, themes & languages) |
| `/` or `Ctrl+F` | Focus search bar in active view |
| `Ctrl+N` | Focus Omnibar |
| `Enter` *(in Omnibar)* | Analyze links in LinkGrabber |
| `Ctrl+Shift+Enter` *(in Omnibar)* | Instant Download Now (skip staging) |
| `Ctrl+Shift+V` | Paste & analyze clipboard |
| `Ctrl+Enter` *(in LinkGrabber)* | Send selected staged items to Downloads |
| `Ctrl+B` | Open Batch Link Pattern Generator (`[01-10]`) |
| `Ctrl+I` | Import `.txt` link list or `.torrent` file |
| `Ctrl+M` | Toggle Clipboard Monitor |
| `Ctrl+O` | Open Downloads folder |
| `Ctrl+,` | Open Settings |
| `Ctrl+T` | Toggle Dark Obsidian / Light Pearl theme |
| `F5` / `F6` | Start All / Pause All transfers |
| `?` | Show Keyboard Shortcuts modal |
| `Esc` | Clear active search, close popover/modal/inspector |
| `Ctrl+Q` | Quit AetherDL |

---

## Testing & Contributing

AetherDL ships with a 178-test automated regression suite covering the HTTP/multi-chunk engine, unified proxy pool & mid-transfer failover, BitTorrent backends, MEGA crypto, password-protected archive detection/extraction, SQLite persistence, Debrid & file-host resolvers, guided browser capture, 12-language localization, and frontend integrity:

```bash
.venv/bin/python -m compileall -q aether_dl tests
.venv/bin/python -m unittest discover -s tests -v
```

Contributions, bug reports, and feature ideas are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).

## Contributors

- **[@N3K0CH1](https://github.com/N3K0CH1)** — Creator & Maintainer
- **[@flychscake](https://github.com/flychscake)** — Early archive encryption detection, Archive Passwords workflow & multi-chunk probing improvements

## License

AetherDL is free software released under the [GNU General Public License v3.0 or later](LICENSE) (`GPL-3.0-or-later`) — Copyright (C) 2026 N3K0CH1.

**Additional Terms (GNU GPL v3.0 Section 5(d) & Section 7(b)/(c)):** Pursuant to Section 7 of GNU GPL v3.0 (detailed in [NOTICE](https://github.com/N3K0CH1/AetherDL/blob/main/NOTICE)):
- **Section 7(b) — Preservation of Attribution:** All copies, redistributions, and modified or derivative works (in source or binary form, and within interactive user interfaces such as Help/About dialogs per Section 5(d)) must conspicuously preserve `Copyright (C) 2026 N3K0CH1` and attribution to `N3K0CH1` as the original author.
- **Section 7(c) — Marking of Modified Versions:** The origin of this software must not be misrepresented, and any modified versions must be clearly and conspicuously marked as modified versions distinct from official releases by `N3K0CH1`.

See [NOTICE](NOTICE) for full legal notices, third-party/contributor attribution, and prior-release licensing details.
