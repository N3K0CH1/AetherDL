<div align="center">

<img src="assets/icons/128.png" alt="AetherDL Logo" width="112" height="112" />

# AetherDL

**The Liquid Glass universal download manager for Linux & Windows 10/11.**  
Multi-chunk HTTP (up to 32 chunks with End-Game Tail Bisection), 4K media, BitTorrent, native MEGA and 30+ file hosters, with proxy rotation that switches routes for you when a host's quota runs out.

<br />

[![Latest Release](https://img.shields.io/github/v/release/N3K0CH1/AetherDL?style=for-the-badge&label=Release&color=38bdf8&labelColor=0f172a)](https://github.com/N3K0CH1/AetherDL/releases/latest)
[![CI Tests](https://img.shields.io/github/actions/workflow/status/N3K0CH1/AetherDL/ci.yml?branch=main&style=for-the-badge&label=Tests&labelColor=0f172a)](https://github.com/N3K0CH1/AetherDL/actions/workflows/ci.yml)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0--or--later-818cf8?style=for-the-badge&labelColor=0f172a)](#license)
[![Platform: Linux](https://img.shields.io/badge/Linux-GTK4%20%E2%80%A2%20WebKitGTK%206.0-34d399?style=for-the-badge&logo=linux&logoColor=white&labelColor=0f172a)](#cli-distros)
[![Platform: Windows](https://img.shields.io/badge/Windows%2010%2F11-Edge%20WebView2-0ea5e9?style=for-the-badge&logo=windows11&logoColor=white&labelColor=0f172a)](#quick-install)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-f472b6?style=for-the-badge&logo=python&logoColor=white&labelColor=0f172a)](#quick-install)
[![12 Languages](https://img.shields.io/badge/i18n-12%20Languages-8b5cf6?style=for-the-badge&labelColor=0f172a)](#languages)

**[Quick Install](#quick-install)** •
**[Why AetherDL](#why-aetherdl)** •
**[Visual Tour](#visual-tour)** •
**[Engines & Hosters](#engines-hosters)** •
**[Proxy & Quota Rotation](#proxy-quota-rotation)** •
**[CLI & Distros](#cli-distros)** •
**[Shortcuts](#shortcuts)** •
**[FAQ](#faq)** •
**[Changelog](CHANGELOG.md)**

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/hero-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/hero-light.png" />
  <img src="docs/screenshots/hero-dark.png" alt="AetherDL Downloads view with the docked Transfer Inspector, multi-chunk progress, proxy route chip and live throughput sparkline" width="100%" />
</picture>

<sub>This screenshot follows your GitHub theme: <strong>Dark Obsidian</strong> 🌙 in dark mode and <strong>Light Pearl</strong> ☀️ in light mode. Unified Liquid Glass UI on GTK4 + WebKitGTK 6.0 &amp; Windows Edge WebView2, <strong>v1.8.13</strong>.</sub>

</div>

<br />

<a id="quick-install"></a>

## ⚡ Quick Install

### 🐧 Linux (No `sudo` Required)

> **One command, per-user install.** Puts AetherDL in `~/.local/share/aether-dl` with its own Python `.venv`, checks your GTK4 + WebKitGTK 6.0 bindings, and registers desktop + `magnet:` / `.torrent` handlers.

```bash
curl -fLO https://github.com/N3K0CH1/AetherDL/releases/download/v1.8.13/AetherDL-1.8.13-linux-installer.run && chmod +x AetherDL-1.8.13-linux-installer.run && ./AetherDL-1.8.13-linux-installer.run
```

### 🪟 Windows 10 / 11 (x64 — No Admin / UAC Required)

> **Standalone native installer or portable ZIP.** Bundles Python, all download engines, and the frameless **Edge WebView2** shell with Windows 11 DWM rounded corners, Start Menu integration, single-instance CLI forwarding, and `magnet:` / `.torrent` associations.

- **Installer (`.exe`):** [**`AetherDL-1.8.13-windows-x64-setup.exe`**](https://github.com/N3K0CH1/AetherDL/releases/download/v1.8.13/AetherDL-1.8.13-windows-x64-setup.exe) *(installs per-user to `%LOCALAPPDATA%\Programs\AetherDL`, preserves `%LOCALAPPDATA%\aether-dl\aether.db` & downloads on upgrade/uninstall)*
- **Portable (`.zip`):** [**`AetherDL-1.8.13-windows-x64-portable.zip`**](https://github.com/N3K0CH1/AetherDL/releases/download/v1.8.13/AetherDL-1.8.13-windows-x64-portable.zip) *(extract anywhere and run `AetherDL.exe`)*

```powershell
# PowerShell one-liner to download & launch the Windows installer:
Invoke-WebRequest -Uri "https://github.com/N3K0CH1/AetherDL/releases/download/v1.8.13/AetherDL-1.8.13-windows-x64-setup.exe" -OutFile "AetherDL-1.8.13-windows-x64-setup.exe"; .\AetherDL-1.8.13-windows-x64-setup.exe
```

<table>
<tr>
<td width="33%" valign="top">

**🚀 Installs to**  
`~/.local/share/aether-dl` on Linux • `%LOCALAPPDATA%\Programs\AetherDL` on Windows

</td>
<td width="33%" valign="top">

**🔗 Registers**  
App launcher / Start Menu entry, single-instance CLI, and `magnet:` / `.torrent` handlers

</td>
<td width="33%" valign="top">

**🧹 Clean Uninstall**  
`~/.local/share/aether-dl/uninstall.sh` or Windows *Installed Apps* (your downloads & DB are kept)

</td>
</tr>
</table>

<details>
<summary><strong>📦 Linux Portable <code>.tar.gz</code> Archive</strong></summary>

<br />

```bash
curl -fLO https://github.com/N3K0CH1/AetherDL/releases/download/v1.8.13/AetherDL-1.8.13-linux.tar.gz
tar -xzf AetherDL-1.8.13-linux.tar.gz
cd AetherDL-1.8.13-linux
./install.sh            # ./install.sh --check only verifies system dependencies
```

</details>

<details>
<summary><strong>🔐 Verify the SHA-256 Checksum (Linux &amp; Windows)</strong></summary>

<br />

**Linux:**
```bash
curl -fLO https://github.com/N3K0CH1/AetherDL/releases/download/v1.8.13/AetherDL-1.8.13-SHA256SUMS.txt
sha256sum -c --ignore-missing AetherDL-1.8.13-SHA256SUMS.txt
```

**Windows (PowerShell):**
```powershell
Invoke-WebRequest -Uri "https://github.com/N3K0CH1/AetherDL/releases/download/v1.8.13/AetherDL-1.8.13-SHA256SUMS.txt" -OutFile "AetherDL-1.8.13-SHA256SUMS.txt"
Get-Content .\AetherDL-1.8.13-SHA256SUMS.txt
Get-FileHash .\AetherDL-1.8.13-windows-x64-setup.exe -Algorithm SHA256
```

</details>

<details>
<summary><strong>🛠️ Run or Build from Source (Linux &amp; Windows)</strong></summary>

<br />

**Linux:**
```bash
git clone https://github.com/N3K0CH1/AetherDL.git
cd AetherDL
python3 -m venv --system-site-packages .venv   # needs the system PyGObject (gi) bindings
.venv/bin/pip install -r requirements.txt
./run.sh
./scripts/build-release.sh                     # builds dist/*.run and dist/*.tar.gz
```

**Windows 10 / 11 (PowerShell):**
```powershell
git clone https://github.com/N3K0CH1/AetherDL.git
cd AetherDL
py -3 -m venv .venv
.\.venv\Scripts\pip install -r requirements-windows.txt
.\run.bat
pwsh -File scripts/build-windows.ps1           # builds dist/*-portable.zip & dist/*-setup.exe (Inno Setup 6)
```

</details>

> [!TIP]
> Missing GTK4 or WebKitGTK 6.0? The installer prints the exact package command for your distro. You can also look it up in [Distro Setup](#cli-distros).

---

<a id="why-aetherdl"></a>

## ✨ Why AetherDL?

<table>
<tr>
<td width="50%" valign="top">

### 🚄 32-Chunk End-Game Tail Bisection & Parallel MEGA

- **1–32 parallel chunks** over HTTP/HTTPS, with `If-Range` resume, work-stealing and **Dynamic End-Game Straggler Tail Bisection** (idle workers automatically bisect active chunks with `>= 4 MiB` remaining so a single slow TCP stream never stalls completion).
- **Stream-First splitting:** on unknown file hosters, the download starts as a single plain `GET` and only splits into chunks mid-stream once `Range` support is confirmed. Single-use tokens never get burned.
- **Lock-free parallel random-access I/O:** instant `fallocate(2)` + `pwrite` on Linux and 64-bit `OVERLAPPED` `WriteFile` + Defender-resilient atomic `.aetherpart` promotion on Windows, in adaptive `256 KiB → 1 MiB` slices with `TCP_NODELAY`.
- **Native MEGA AES-128-CTR:** up to 4–6 sockets download and decrypt in parallel with crash-safe prefix recovery.

</td>
<td width="50%" valign="top">

### 🛡️ Unified Proxy Pool & Safe Reconnect

- `http` / `https` / `socks5` / `socks5h` proxies, plus `{session}` / `{rand}` rotating gateways.
- 1-click presets for **Tor `IsolateSOCKSAuth`** and **Mullvad WireGuard**.
- **Mid-file failover** on `HTTP 429` / `509`, without touching your other running downloads.
- Dead proxies are quarantined. **`Always Proxy`** mode never falls back to a direct connection.
- Debrid and loopback traffic skip the proxy. Optional **VPN/router reconnect hook** that only runs when it's safe.

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 🧭 Guided Browser Capture: 30+ Hosters & 5 Debrid Services

- **AllDebrid**, **Real-Debrid**, **TorBox**, **Debrid-Link**, **Premiumize**.
- Built-in verification browser (**Edge / Chrome / Brave / Vivaldi / Opera CDP** on Windows & Linux, plus **WebKitGTK 6.0** on Linux) that **blocks ads, popunders and overlays**.
- **Clicks through free-tier buttons and countdowns for you** (never CAPTCHAs). If a human check appears, the window is shown so you can solve it yourself.
- **Sticky proxy affinity:** a captured link keeps the exit IP that created it. Authenticated SOCKS5 works in Chromium/Edge through the built-in `LocalSocksHttpRelay`.

</td>
<td width="50%" valign="top">

### 🎬 4K Media & 5 BitTorrent Engines

- **`yt-dlp` + `FFmpeg` + `Deno`:** pick any combination of container (`MKV`/`MP4`/`WEBM`), resolution (`4K`–`360p`) and codec (`AV1`/`VP9`/`H.264`), with a live bitrate and size preview.
- DVR livestream capture *(From Start)*, **FLAC** and **MP3 320k** extraction.
- BitTorrent through whichever engine you have: `libtorrent`, `qbittorrent-nox`, `transmission-daemon`, `rtorrent` or `aria2c` (detected automatically).
- **BitTorrent v2 / hybrid** support. **Private-tracker passkeys** are never written to your downloads folder.

</td>
</tr>
<tr>
<td colspan="2" valign="top">

### 🌍 Unified Linux + Windows Craftsmanship, 12 Languages & Smart Workflow

**Unified zero-fork Liquid Glass UI** across **Linux** (GTK4 + WebKitGTK 6.0) & **Windows 10/11** (frameless Edge WebView2 + Win11 DWM rounded corners) • **Full-window Drag-and-Drop Overlay** for URLs, `.torrent` & `.txt` lists • **Live Queue Summary Pill** (`Remaining: X GB • ~Ys`) • **Exact File-Manager Highlighting** (`explorer /select` & FreeDesktop `FileManager1`) • **12 languages** with instant switching • **`Ctrl+K` Command Palette** • Early **encrypted ZIP / RAR4 / RAR5 / 7z** detection & saved **Archive Passwords** • **SHA-256 verifier** • 100% WCAG AA contrast in Dark Obsidian & Light Pearl

</td>
</tr>
</table>

---

<a id="visual-tour"></a>

## 🖼️ Visual Tour

<table>
  <tr>
    <td width="50%" align="center" valign="top">
      <img src="docs/screenshots/linkgrabber-dark.png" alt="LinkGrabber with a 4K package and a multi-hoster package" />
      <br />
      <sub><strong>LinkGrabber 4K & Package Staging</strong><br />Container, resolution and codec pickers, Debrid and Fast Mirror badges, package size totals</sub>
    </td>
    <td width="50%" align="center" valign="top">
      <img src="docs/screenshots/proxies-dark.png" alt="Proxies and Capture settings with presets and healthy proxies" />
      <br />
      <sub><strong>Unified Proxy Pool & Guided Capture</strong><br />Auto-rotate mode, Tor and Mullvad presets, health and exit-IP badges</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center" valign="top">
      <img src="docs/screenshots/quotas-dark.png" alt="Host Quotas view with per-route cooldown timers" />
      <br />
      <sub><strong>Host Quotas & Per-Route Cooldowns</strong><br />Rolling usage bars, per-route countdowns for direct and proxy routes, Global Cap badges</sub>
    </td>
    <td width="50%" align="center" valign="top">
      <img src="docs/screenshots/command-palette-dark.png" alt="Ctrl+K Command Palette over the Downloads view" />
      <br />
      <sub><strong><code>Ctrl+K</code> Command Palette</strong><br />Search views, actions, proxy modes, themes and languages</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center" valign="top">
      <img src="docs/screenshots/i18n-deutsch-dark.png" alt="AetherDL in German with the Transfer Inspector open" />
      <br />
      <sub><strong>12-Language Live Localization</strong><br />Shown in German. Switching languages takes effect instantly, no restart.</sub>
    </td>
    <td width="50%" align="center" valign="top">
      <img src="docs/screenshots/hero-light.png" alt="Light Pearl theme with Downloads and Transfer Inspector" />
      <br />
      <sub><strong>Light Pearl Daylight Theme</strong><br />Translucent glass, sapphire accents, high-contrast status chips</sub>
    </td>
  </tr>
</table>

---

<a id="engines-hosters"></a>

## 🛠️ Supported Engines & Protocols

| Engine | Sources | Highlights |
| :--- | :--- | :--- |
| 🚄 **Multi-Chunk HTTP/HTTPS** | Direct links, CDNs, release assets, `data:` URIs | 1–32 chunks, Dynamic End-Game Tail Bisection, Stream-First splitting, `If-Range` resume |
| 🎬 **yt-dlp + FFmpeg + Deno** | YouTube & 1,000+ sites, playlists, livestreams | Container × resolution × codec picker, DVR recording, FLAC/MP3, EJS challenge solver |
| 🧲 **BitTorrent (5 engines)** | `magnet:` URIs & `.torrent` files | `libtorrent` / qBittorrent / Transmission / rTorrent / aria2c, v2/hybrid, DHT/PEX/LPD, seeding controls |
| 🔐 **Native MEGA** | `mega.nz` / `mega.co.nz` files & folders | Decrypts in your app (AES-128-CTR, up to 4 sockets), resumes, reads the `509` quota timer |
| 🗂️ **File Hosters & Debrid** | 30+ hosters + 5 Debrid services | Streaming HTML resolvers with size limits, Debrid unlocking, mirror speed ranking |
| 🧭 **Guided Browser Capture** | Gated, countdown & CAPTCHA download pages | Chromium CDP & WebKitGTK 6.0, ad shield, hands the captured link to the multi-chunk engine with nothing wasted |
| 🔎 **Deep Webpage Scraper** | Release pages, directory indexes, galleries | BeautifulSoup4 extraction, `hxxps://` & Base64 decoding, `[01-10]` batch patterns |
| 📡 **FTP / FTPS** | `ftp://` & `ftps://` | Native `ftplib` with `REST` resume |

<details>
<summary><strong>📋 All 30+ File Hosters, 5 Debrid Providers & 17 Tracked Quota Hosts</strong></summary>

<br />

**Dedicated file-hoster resolvers**  
MEGA • MediaFire (files & folders) • Google Drive • GoFile • Pixeldrain • Archive.org • Yandex Disk • pCloud • SwissTransfer • Modrinth • Qiwi.gg • Krakenfiles • Workupload • FuckingFast • 1Fichier • Filebin • Catbox / Litterbox • `0x0.st` • Uguu • Pomf • AnonDrop • GitHub / GitLab / Codeberg • SourceForge • Buzzheavier • Bunkr / CyberDrop • HuggingFace • Dropbox • OneDrive • Box • Mail.ru Cloud • VikingFile • Send.cm • DataNodes • Nextcloud / ownCloud shares

**Debrid providers**  
AllDebrid • Real-Debrid • Debrid-Link • Premiumize • TorBox. These also unlock Rapidgator, Nitroflare, Turbobit, Katfile, DDownload, Hitfile, Fikper, FileFactory, Uploady and many more.

**Host Quotas tracked (17)**

| Limited per IP address (a proxy or reconnect gives you a fresh quota) | Global cap (the limit is on the file or account, so changing IP doesn't help) |
| :--- | :--- |
| MEGA • Pixeldrain • 1Fichier • GoFile • Krakenfiles • Buzzheavier • MediaFire • Workupload • Rapidgator • Send.cm • DataNodes | Google Drive • Yandex Disk • pCloud • SwissTransfer • Dropbox • Box |

</details>

<a id="languages"></a>

### 🌍 Supported Interface Languages

<div align="center">

`Auto (OS locale)` • 🇬🇧 English • 🇩🇪 Deutsch • 🇪🇸 Español • 🇫🇷 Français • 🇵🇹 Português • 🇮🇹 Italiano • 🇷🇺 Русский • 🇵🇱 Polski • 🇹🇷 Türkçe • 🇯🇵 日本語 • 🇨🇳 简体中文 • 🇰🇷 한국어

<sub>552 keys × 12 languages = 6,624 strings, every key and placeholder translated in all 12 • change it under Settings → Interface or from <code>Ctrl+K</code></sub>

</div>

---

<a id="proxy-quota-rotation"></a>

## 🔀 Proxy & Quota Rotation

```mermaid
flowchart LR
    A["Download running on Route A"] -->|"HTTP 429 / 509 / quota page"| B{"Host limited per IP?"}
    B -->|"Yes"| C["Cool down host on Route A only"]
    C --> D["Pick next healthy route: Direct, Proxy or Tor"]
    D --> E["Resume at exact byte offset"]
    B -->|"No, Global Cap"| F["Pause and wait for reset"]
    F --> G["Auto-Resume when the quota resets"]
```

| Mode | Behavior |
| :--- | :--- |
| **Off** | Every download uses a direct connection. |
| **Auto-Rotate on Quota / Cooldown** *(recommended)* | Starts direct. When a host that limits by IP returns a cooldown, AetherDL switches to the next healthy proxy mid-download. |
| **Always Use Proxy Pool** | Rotates through your proxies one after another and **never** falls back to a direct connection. If no proxy is healthy, the download waits. |

- **Out-of-the-box Dual-Stack Direct Failover (`IPv4` ↔ `IPv6`):** Enabled by default even with zero proxies configured — when a dual-stack host (such as MEGA or 1Fichier) hits a per-IP quota on your primary address family, AetherDL automatically fails over to your alternate public IPv6/IPv4 address and resumes at the exact byte offset.
- **Automatic Local VPN & System Proxy Discovery:** Passively detects running local SOCKS5 VPN listeners (verified via RFC 1928 handshake: **Mullvad WireGuard `10.64.0.1:1080`**, **Clash / Mihomo `7890`/`7891`**, **v2rayN / sing-box `10808`**, **Cloudflare WARP `40000`**, **Tor `9050`/`9150`**) and OS system proxies (Windows WinINET Registry, GNOME `gsettings`, `ALL_PROXY`/`HTTPS_PROXY`).
- **Proxy formats:** `scheme://user:pass@host:port`, `host:port:user:pass` for bulk import, and gateway templates with `{session}` / `{rand}`.
- **Presets:** `Local Tor (9050)` with stream isolation, `Local SOCKS5 (1080)`, `Mullvad WireGuard (1080)`, `Clash / Mihomo (7890)`, `v2rayN / sing-box (10808)`, `Cloudflare WARP (40000)`.
- **Health checks** measure latency and exit IP. Dead proxies sit out for 120 s, then 300 s, then 900 s.
- **Credentials are never shown in clear text:** proxy passwords and API keys are redacted in logs, the UI, RPC messages and the SQLite database.
- **Debrid & localhost bypass** *(on by default)*: Debrid CDN streams and local BitTorrent RPC stay on the direct connection.
- **Safe-gated reconnect** *(optional)*: runs your own VPN/router reconnect command only when no download that can't resume is active, then checks that your public IP actually changed.

---

<a id="cli-distros"></a>
<a id="desktop-environments--requirements"></a>

## 💻 CLI Usage & Platforms (Linux & Windows 10/11)

```bash
# Linux (aether-dl) or Windows (AetherDL.exe):
aether-dl "https://example.com/file.iso"     # open a link in the LinkGrabber (focuses existing window if running)
aether-dl ~/Downloads/ubuntu.torrent          # add a .torrent file
aether-dl ~/links.txt                         # import a list of links
aether-dl "magnet:?xt=urn:btih:..."           # magnet links (also registered as the OS protocol handler)
```

- **Windows 10 / 11 (x64):** Native frameless **Microsoft Edge WebView2** shell with Windows 11 DWM rounded corners & dark immersive frame, native Win32 Aero Snap / Snap Layouts drag & 8-edge resize, zero-CPU `GetClipboardSequenceNumber` Clipboard Watch, single-instance localhost IPC handoff, `FOLDERID_Downloads` Known Folder integration, Explorer `/select,` file highlighting, WinRT Toast notifications, and automatic discovery of `WinGet` / `Scoop` / `Chocolatey` / `7-Zip` / `WinRAR` / `FFmpeg` / `Deno` / `qBittorrent` / `Transmission` / `aria2c` plus pre-installed Edge/Chrome/Brave CDP capture.
- **Linux Desktops:** GNOME • KDE Plasma • Hyprland • Sway • COSMIC • Cinnamon • XFCE, on **Wayland & X11**. Native GTK 4 + WebKitGTK 6.0 frameless window with edge resizing, titlebar dragging, Wayland/X11 Clipboard Watch, FreeDesktop `FileManager1` file reveal, and the `dev.n3k0ch1.AetherDL` app ID.
  - **Linux Required:** Python 3.9+, PyGObject (`gi`), GTK 4, WebKitGTK 6.0.
  - **Optional (detected automatically on Linux & Windows):** `ffmpeg`, a BitTorrent engine (`libtorrent`, `qbittorrent`, `transmission-daemon`, `rtorrent` on Linux, `aria2c`), `7z` / `unrar`, `deno` / `node` / `bun`, Edge / Chrome / Chromium / Brave.
  - **Verified on:** Windows 10 & Windows 11 (x64), Ubuntu 24.04, Debian 12, Fedora, Arch Linux.

<details>
<summary><strong>🐧 System Packages by Distro</strong></summary>

<br />

| Distro | Required (GTK4 + WebKitGTK 6.0) | Recommended Extras |
| :--- | :--- | :--- |
| **Debian / Ubuntu** | `sudo apt install python3-gi python3-venv gir1.2-gtk-4.0 gir1.2-webkit-6.0` | `sudo apt install ffmpeg aria2 p7zip-full unrar` |
| **Fedora / RHEL** | `sudo dnf install python3-gobject gtk4 webkitgtk6.0` | `sudo dnf install ffmpeg aria2 7zip unrar` |
| **Arch / Manjaro** | `sudo pacman -S python-gobject gtk4 webkitgtk-6.0` | `sudo pacman -S ffmpeg libtorrent-rasterbar aria2 7zip unrar` |
| **openSUSE** | `sudo zypper install python3-gobject typelib-1_0-Gtk-4_0 typelib-1_0-WebKit-6_0` | `sudo zypper install ffmpeg aria2 7zip unrar` |
| **NixOS** | `nix-shell -p python3 python3Packages.pygobject3 gobject-introspection gtk4 webkitgtk_6_0` | `nix-shell -p ffmpeg aria2 p7zip unrar` |

<sub>On NixOS, run from source inside the shell (<code>./run.sh</code>). The prebuilt <code>.run</code> installer expects a standard FHS layout.</sub>

</details>

---

<a id="shortcuts"></a>

## ⌨️ Keyboard Shortcuts

| Shortcut | Action | Shortcut | Action |
| :--- | :--- | :--- | :--- |
| `Ctrl+K` | **Command Palette** | `Ctrl+B` | Batch pattern generator (`[01-10]`) |
| `Ctrl+N` | Focus the link input bar | `Ctrl+I` | Import `.txt` or `.torrent` |
| `Enter` | Analyze links in the LinkGrabber | `Ctrl+M` | Toggle Clipboard Watch |
| `Ctrl+Shift+Enter` | Download now (skip the LinkGrabber) | `Ctrl+O` | Open Downloads folder |
| `Ctrl+Shift+V` | Paste & analyze clipboard | `Ctrl+,` | Settings |
| `Ctrl+Enter` | Send selected LinkGrabber items to Downloads | `Ctrl+T` | Switch Dark Obsidian / Light Pearl |
| `/` or `Ctrl+F` | Search the current view | `F5` / `F6` | Start all / Pause all |
| `Esc` | Close search, popover, dialog or inspector | `?` | Shortcuts overview |
| `Ctrl+Q` | Quit | | |

---

<a id="faq"></a>

## ❓ Architecture & FAQ

<details>
<summary><strong>How can AetherDL use multiple chunks on file hosters that "don't support" them?</strong></summary>

<br />

Many hosters give out **single-use download tokens**. A `HEAD` or `Range` probe before the download would use up the token. With **Stream-First**, connection 0 starts a normal `GET` from byte `0` right away. While it runs, connection 1 asks for the end of the file. If the server answers `206 Partial Content`, AetherDL splits the remaining bytes across parallel chunks and lets workers take over unclaimed chunks from each other. If the server refuses (`200`, `403`, `429`, `503`, or an HTML page), connection 1 stops quietly, connection 0 finishes the file, and AetherDL remembers that host's limit for 15 minutes.

</details>

<details>
<summary><strong>Do proxies help with every host's quota?</strong></summary>

<br />

No, and AetherDL knows which hosts they help with. Each of the 17 tracked hosts is marked **per IP** or **global cap**. Cooldowns are stored per host *and per route* (`Direct`, `Proxy A`, `Tor`…), so a `509` on MEGA over `Direct` doesn't block MEGA over a healthy proxy. **Global-cap** hosts (Google Drive, Dropbox, Box, pCloud, Yandex Disk, SwissTransfer) limit the file or the account, so switching IP gets you nothing. AetherDL shows them as **Global Cap** and can resume them automatically when the quota resets.

</details>

<details>
<summary><strong>Why does Debrid traffic skip my proxies by default?</strong></summary>

<br />

Debrid services such as Real-Debrid and AllDebrid **flag accounts used from many IP addresses** as account sharing and can suspend them. Sending Debrid API calls and downloads through rotating proxies would trigger exactly that. Debrid traffic therefore uses your direct connection by default (`proxy_bypass_debrid`), and local loopback RPC (for the BitTorrent engines) never goes through a proxy either. You can change this in Settings → Proxies & Capture.

</details>

<details>
<summary><strong>Does AetherDL solve CAPTCHAs?</strong></summary>

<br />

**No.** The Guided Capture assistant only clicks the regular free-download buttons and waits out countdowns. When it finds Cloudflare Turnstile, hCaptcha or reCAPTCHA, it **never interacts with the challenge**. It shows the capture window so you can complete the check yourself, then passes the resulting link to the native engine.

</details>

<details>
<summary><strong>How is the codebase organized? (Modular v1.8.13 Architecture)</strong></summary>

<br />

AetherDL is organized into focused, cleanly encapsulated packages across both the Python backend and the WebView frontend:

- **`aether_dl/engine/`** (`manager.py`, `http_single.py`, `http_multichunk.py`, `chunk_coordinator.py`, `adapters.py`, `archive_webkit.py`, `reconnect.py`, `limiter.py`, `hooks.py`, `constants.py`): Queue scheduler, 1–32 chunk HTTP/HTTPS & Stream-First engines unified on `ChunkPoolCoordinator`, protocol adapters (MEGA, BitTorrent, FTP/FTPS, `yt-dlp`, `data:`), and safe-gated IP reconnect.
- **`aether_dl/torrents/`** (`common.py`, `bencode.py`, `discovery.py`, `hooks.py`, `libtorrent_backend.py`, `qbittorrent.py`, `transmission.py`, `rtorrent.py`, `aria2.py`): Pure-Python BitTorrent v1/v2 bencode & magnet codec, DHT bootstrap, and all 5 isolated BitTorrent backends.
- **`aether_dl/resolvers/`** (`common.py`, `cloud_shares.py`, `filehosters.py`, `direct_and_code.py`, `dispatch.py`): 30+ cloud-share, file-hoster, code-forge, and Debrid resolvers with `ContextVar` dual-stack binding.
- **`aether_dl/capture/`** (`session_manager.py`, `policy.py`, `hooks.py`, `cdp_client.py`, `chromium_manager.py`, `webkit_manager.py`, `js_loader.py`, `js/*.js`, `js/*.css`): Cross-platform `CaptureSessionManager`, background-first Guided Capture Flow Assistant, stdlib RFC 6455 CDP WebSocket client, WebKitGTK 6.0 & Chromium/Edge managers, and prelude-deduplicated standalone JS/CSS capture scripts.
- **`aether_dl/fs_io.py` & `aether_dl/archives.py`**: Cross-platform Win32 `OVERLAPPED` / POSIX `pwrite` random-access I/O, Windows Defender retry helpers, process-tree termination, encryption header inspection, and multi-format archive auto-extraction.
- **`aether_dl/bridge.py`, `aether_dl/window_common.py`, `aether_dl/app_window.py`, `aether_dl/win_window.py`**: Table-driven `@_rpc_action` O(1) RPC bridge, shared bounded link/torrent importers & capture session routing, and unified Linux GTK4/WebKitGTK 6.0 + Windows 10/11 Edge WebView2 shells.
- **`aether_dl/ui/`** (`index.html`, `js/*.js`, `app.js`, `css/*.css`, `styles.css`, `i18n/*.js`, `i18n.js`): Zero-build modular Liquid Glass frontend and 12-language localization bundle (`file://` and loopback-HTTP compatible).

</details>

---

## 🧪 Testing & Contributing

AetherDL ships with a **353-test dual-OS regression suite that passes with zero warnings** on both **Ubuntu Linux** (`xvfb-run` GTK4 + WebKitGTK 6.0) and **Microsoft Windows** (`windows-latest`). It covers 1–32 chunk HTTP & Dynamic End-Game Tail Bisection, Stream-First splitting, 64-bit Win32 `OVERLAPPED` & POSIX `pwrite` random-access I/O, Windows Edge WebView2 frameless IPC & PyInstaller packaging, out-of-the-box Dual-Stack `IPv4` ↔ `IPv6` Direct Failover & RFC 1928 local VPN/proxy auto-discovery, real local SOCKS5 and HTTP-CONNECT proxy servers, mid-file failover and MEGA AES-CTR crash-safe prefix truncation, BitTorrent engines across Linux & Windows, cross-platform archive auto-extraction & encryption detection, SQLite tombstone & transaction atomicity, resolvers and Debrid, background-first Guided Capture Flow Assistant & CDP trusted clicks, and 12-language workflow fuzzing across **JavaScriptCore 6.0** and headless **GTK4 + WebKitGTK 6.0**.

```bash
.venv/bin/python -W error -m compileall -q aether_dl tests
bash -n run.sh install-desktop.sh scripts/build-release.sh
.venv/bin/python -m unittest discover -s tests -v
```

Bug reports, hoster fixes and feature ideas are welcome. Please use the [issue forms](https://github.com/N3K0CH1/AetherDL/issues/new/choose) and read [CONTRIBUTING.md](CONTRIBUTING.md) first. To report a security issue privately, see [SECURITY.md](SECURITY.md).

## 👥 Contributors

<table>
<tr>
<td align="center" width="50%">
<a href="https://github.com/N3K0CH1"><img src="https://github.com/N3K0CH1.png?size=96" width="64" height="64" alt="N3K0CH1" /><br /><strong>@N3K0CH1</strong></a><br />
<sub>Creator & Maintainer</sub>
</td>
<td align="center" width="50%">
<a href="https://github.com/flychscake"><img src="https://github.com/flychscake.png?size=96" width="64" height="64" alt="flychscake" /><br /><strong>@flychscake</strong></a><br />
<sub>Early archive encryption detection, Archive Passwords & multi-chunk probing</sub>
</td>
</tr>
</table>

## License

AetherDL is free software released under the [GNU General Public License v3.0 or later](LICENSE) (`GPL-3.0-or-later`) — Copyright (C) 2026 N3K0CH1.

**Additional Terms (GNU GPL v3.0 Section 5(d) & Section 7(b)/(c)):** Pursuant to Section 7 of GNU GPL v3.0 (detailed in [NOTICE](https://github.com/N3K0CH1/AetherDL/blob/main/NOTICE)):
- **Section 7(b) — Preservation of Attribution:** All copies, redistributions, and modified or derivative works (in source or binary form, and within interactive user interfaces such as Help/About dialogs per Section 5(d)) must conspicuously preserve `Copyright (C) 2026 N3K0CH1` and attribution to `N3K0CH1` as the original author.
- **Section 7(c) — Marking of Modified Versions:** The origin of this software must not be misrepresented, and any modified versions must be clearly and conspicuously marked as modified versions distinct from official releases by `N3K0CH1`.

See [NOTICE](NOTICE) for full legal notices, third-party/contributor attribution, and prior-release licensing details.
