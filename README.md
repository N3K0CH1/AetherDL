<div align="center">

<img src="assets/icons/128.png" alt="AetherDL Logo" width="112" height="112" />

# AetherDL

**The Liquid Glass universal download manager for Linux & Windows 10/11.**  
Multi-chunk HTTP (up to 32 chunks with End-Game Tail Bisection), 4K media, BitTorrent, native MEGA and 30+ file hosters, with proxy rotation that switches routes for you when a host's quota runs out.

<br />

[![Latest Release](https://img.shields.io/github/v/release/N3K0CH1/AetherDL?style=for-the-badge&label=Release&color=38bdf8&labelColor=0f172a)](https://github.com/N3K0CH1/AetherDL/releases/latest)
[![CI Tests](https://img.shields.io/github/actions/workflow/status/N3K0CH1/AetherDL/ci.yml?branch=main&style=for-the-badge&label=Tests&labelColor=0f172a)](https://github.com/N3K0CH1/AetherDL/actions/workflows/ci.yml)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0--or--later-818cf8?style=for-the-badge&labelColor=0f172a)](#license)
[![Platform: Linux](https://img.shields.io/badge/Linux-Native%20Rust%20%E2%80%A2%20Slint-34d399?style=for-the-badge&logo=linux&logoColor=white&labelColor=0f172a)](#cli-distros)
[![Platform: Windows](https://img.shields.io/badge/Windows%2010%2F11-Native%20Rust%20%E2%80%A2%20Slint-0ea5e9?style=for-the-badge&logo=windows11&logoColor=white&labelColor=0f172a)](#quick-install)
[![Rust 2024 + Slint](https://img.shields.io/badge/Built%20with-Rust%20%2B%20Slint-f472b6?style=for-the-badge&logo=rust&logoColor=white&labelColor=0f172a)](#quick-install)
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

<sub>This screenshot follows your GitHub theme: <strong>Dark Obsidian</strong> 🌙 in dark mode and <strong>Light Pearl</strong> ☀️ in light mode. Native <strong>Rust + Slint</strong> Liquid Glass UI on Linux &amp; Windows, <strong>v2.1.1</strong>.</sub>

</div>

<br />

<a id="quick-install"></a>

## ⚡ Quick Install

### 🐧 Linux (No `sudo` Required — Zero Runtime Dependencies)

> **One command, single native binary.** Installs the compiled Rust + Slint executable to `~/.local/share/aether-dl` (no Python, GTK, or WebKitGTK required), preserves your existing `aether.db` from v1.8.x, and registers desktop + `magnet:` / `.torrent` handlers.

```bash
curl -fLO https://github.com/N3K0CH1/AetherDL/releases/download/v2.1.1/AetherDL-2.1.1-linux-installer.run && chmod +x AetherDL-2.1.1-linux-installer.run && ./AetherDL-2.1.1-linux-installer.run
```

### 🪟 Windows 10 / 11 (x64 — No Admin / UAC Required)

> **Standalone native installer or portable ZIP.** Single compiled **Rust + Slint** executable with zero Python or WebView2 runtime overhead, native Windows 11 styling, Start Menu integration, single-instance CLI forwarding, and `magnet:` / `.torrent` associations.

- **Installer (`.exe`):** [**`AetherDL-2.1.1-windows-x64-setup.exe`**](https://github.com/N3K0CH1/AetherDL/releases/download/v2.1.1/AetherDL-2.1.1-windows-x64-setup.exe) *(installs per-user to `%LOCALAPPDATA%\Programs\AetherDL`, preserves `%LOCALAPPDATA%\aether-dl\aether.db` & downloads on upgrade/uninstall)*
- **Portable (`.zip`):** [**`AetherDL-2.1.1-windows-x64-portable.zip`**](https://github.com/N3K0CH1/AetherDL/releases/download/v2.1.1/AetherDL-2.1.1-windows-x64-portable.zip) *(extract anywhere and run `AetherDL.exe`)*

```powershell
# PowerShell one-liner to download & launch the Windows installer:
Invoke-WebRequest -Uri "https://github.com/N3K0CH1/AetherDL/releases/download/v2.1.1/AetherDL-2.1.1-windows-x64-setup.exe" -OutFile "AetherDL-2.1.1-windows-x64-setup.exe"; .\AetherDL-2.1.1-windows-x64-setup.exe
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
curl -fLO https://github.com/N3K0CH1/AetherDL/releases/download/v2.1.1/AetherDL-2.1.1-linux.tar.gz
tar -xzf AetherDL-2.1.1-linux.tar.gz
cd AetherDL-2.1.1-linux
./install.sh            # ./install.sh --check verifies optional companion tools
```

</details>

<details>
<summary><strong>🔐 Verify the SHA-256 Checksum (Linux &amp; Windows)</strong></summary>

<br />

**Linux:**
```bash
curl -fLO https://github.com/N3K0CH1/AetherDL/releases/download/v2.1.1/SHA256SUMS-linux.txt
sha256sum -c --ignore-missing SHA256SUMS-linux.txt
```

**Windows (PowerShell):**
```powershell
Invoke-WebRequest -Uri "https://github.com/N3K0CH1/AetherDL/releases/download/v2.1.1/SHA256SUMS-windows.txt" -OutFile "SHA256SUMS-windows.txt"
Get-Content .\SHA256SUMS-windows.txt
Get-FileHash .\AetherDL-2.1.1-windows-x64-setup.exe -Algorithm SHA256
```

</details>

<details>
<summary><strong>🛠️ Run or Build from Source (Linux &amp; Windows)</strong></summary>

<br />

**Linux (requires Rust stable, `cmake`, `clang`/`libclang`, `pkg-config`, and X11/Wayland/OpenGL dev headers):**
```bash
git clone https://github.com/N3K0CH1/AetherDL.git
cd AetherDL
./run.sh                         # builds & runs target/release/aether-dl
./scripts/build-release.sh       # builds dist/*.run, dist/*.tar.gz & SHA256SUMS-linux.txt
```

**Windows 10 / 11 (PowerShell — requires Rust stable, MSVC Build Tools, LLVM/libclang, and NASM):**
```powershell
git clone https://github.com/N3K0CH1/AetherDL.git
cd AetherDL
.\run.bat                                # builds & runs target\release\aether-dl.exe
pwsh -File scripts/build-windows.ps1     # builds dist/*-portable.zip, dist/*-setup.exe & SHA256SUMS-windows.txt
```

</details>

> [!TIP]
> Prebuilt Linux & Windows releases are completely self-contained native binaries with no Python, GTK, or WebView2 runtime dependencies. See [CLI & Distros](#cli-distros) for optional companion tools (`yt-dlp`, `ffmpeg`, `deno`, `7z`, `unrar`, external BitTorrent daemons).

---

<a id="why-aetherdl"></a>

## ✨ Why AetherDL?

<table>
<tr>
<td width="50%" valign="top">

### 🚄 32-Chunk End-Game Tail Bisection & Parallel MEGA

- **1–32 parallel chunks** over dedicated per-worker HTTP/1.1 TCP sockets (bypassing HTTP/2 single-socket CDN multiplexing), with `If-Range` resume, `<1 ms` instant Pause/Cancel, work-stealing and **Dynamic End-Game Straggler Tail Bisection** (idle workers automatically bisect active chunks with `>= 1 MiB` remaining — and down to `256 KiB` for slow stragglers or `64 KiB` for stalled streams — so a single slow TCP stream never stalls completion).
- **Stream-First splitting:** on unknown file hosters, the download starts as a single plain `GET` and only splits into chunks mid-stream once `Range` support is confirmed. Single-use tokens never get burned.
- **Lock-free async parallel random-access I/O:** instant `fallocate(2)` + `pwrite` on Linux, native `F_PREALLOCATE` on macOS, and 64-bit `OVERLAPPED` `WriteFile` + Defender-resilient atomic `.aetherpart` promotion on Windows, in adaptive `256 KiB → 1 MiB` slices with `TCP_NODELAY`.
- **Native MEGA AES-128-CTR:** up to 6 dedicated sockets download and decrypt in parallel with crash-safe prefix recovery.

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
- Built-in verification browser (**Edge / Chrome / Chromium / Brave / Vivaldi / Opera CDP** on Windows & Linux) that **blocks ads, popunders and overlays** and runs probes inside cached isolated V8 worlds.
- **Clicks through free-tier buttons and countdowns for you** (never CAPTCHAs). If a human check appears, the window is shown so you can solve it yourself.
- **Sticky proxy affinity:** a captured link keeps the exit IP that created it. Authenticated SOCKS5 works in Chromium/Edge through the built-in authenticated `LocalSocksHttpRelay`.

</td>
<td width="50%" valign="top">

### 🎬 4K Media & 5 BitTorrent Engines

- **`yt-dlp` + `FFmpeg` + `Deno`:** pick any combination of container (`MKV`/`MP4`/`WEBM`), resolution (`4K`–`360p`) and codec (`AV1`/`VP9`/`H.264`), with a live bitrate and size preview.
- DVR livestream capture *(From Start)*, **FLAC** and **MP3 320k** extraction.
- **Built-in pure-Rust BitTorrent (`librqbit`)** ready out of the box with fast-resume, selective file downloads, BEP-15 tracker scraping, and fail-closed encryption, plus automatic detection of `qbittorrent-nox`, `transmission-daemon`, `rtorrent` and `aria2c`.
- **BitTorrent v2 / hybrid** support. **Private-tracker passkeys** are never written to your downloads folder, and private torrents use an isolated no-DHT/no-LSD session.

</td>
</tr>
<tr>
<td colspan="2" valign="top">

### 🌍 Native Rust + Slint Craftsmanship, 12 Languages & Smart Workflow

**Unified zero-runtime Liquid Glass UI** compiled natively with **Rust + Slint** (lean GPU `backdrop-blur`, HiDPI sparkline, native `SystemTrayIcon` with close/minimize-to-tray, persistent window geometry, low RAM footprint) across **Linux (Wayland & X11)** and **Windows 10/11** • **Multi-select Batch Actions & Queue Reordering** • **LinkGrabber Video Thumbnails** • **Full-window Drag-and-Drop Overlay** for URLs, `.torrent` & `.txt` lists • **Active-Download OS Sleep Inhibition** & **SHA-256-Verified In-App Updater** • **Exact File-Manager Highlighting** (Win32 `SHOpenFolderAndSelectItems` & FreeDesktop `FileManager1`) • **12 languages** (725 keys, lazy per-locale loading) • **`Ctrl+K` Command Palette** • Early **encrypted ZIP / RAR4 / RAR5 / 7z** detection, zero-copy `.001` multi-volume extraction, optional delete-after-extract & saved **Archive Passwords** • **SHA-256 verifier** • 100% WCAG AA contrast in Dark Obsidian & Light Pearl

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
| 🚄 **Multi-Chunk HTTP/HTTPS** | Direct links, CDNs, release assets, `data:` URIs | 1–32 per-worker HTTP/1.1 TCP sockets, Dynamic End-Game Tail Bisection, Stream-First splitting, BoringSSL Chrome-TLS (`wreq`), `<1 ms` Pause/Cancel, `If-Range` resume |
| 🎬 **yt-dlp + FFmpeg + Deno** | YouTube & 1,000+ sites, playlists, livestreams | Container × resolution × codec picker, video thumbnails, DVR recording, FLAC/MP3, EJS challenge solver, built-in `yt-dlp -U` updates |
| 🧲 **BitTorrent (5 engines)** | `magnet:` URIs & `.torrent` files | Built-in `librqbit` (fast-resume & selective files) + qBittorrent / Transmission / rTorrent / aria2c, v2/hybrid, fail-closed encryption, private-mode DHT/LSD isolation, BEP-15 scrape |
| 🔐 **Native MEGA** | `mega.nz` / `mega.co.nz` files & folders | Pure-Rust AES-128-CTR parallel decryption (up to 6 sockets), crash-safe resume, `509` quota countdown |
| 🗂️ **File Hosters & Debrid** | 30+ hosters + 5 Debrid services | Streaming HTML resolvers with SSRF-safe DNS, Debrid unlocking, mirror speed ranking |
| 🧭 **Guided Browser Capture** | Gated, countdown & CAPTCHA download pages | Chromium/Edge CDP with isolated-world probes & ad shield, hands captured links directly to the multi-chunk engine |
| 🔎 **Deep Webpage Scraper** | Release pages, directory indexes, galleries | Native Rust `scraper` extraction, `hxxps://` & Base64 decoding, `[01-10]` batch patterns |
| 📡 **FTP / FTPS** | `ftp://` & `ftps://` | Pure-Rust async FTP/FTPS (`tokio-rustls`) with `REST` resume |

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

<sub>725 keys × 12 languages = 8,700 strings (lazy per-locale loading), every key and placeholder verified across all 12 • change it under Settings → Interface or from <code>Ctrl+K</code></sub>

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
- **Automatic Local VPN & Proxy Auto-Discovery:** Passively probes common local SOCKS5/HTTP listeners (verified via RFC 1928 / HTTP probe: **Mullvad WireGuard `10.64.0.1:1080`**, **Local SOCKS5 `1080`**, **Clash / Mihomo `7890`**, **Privoxy `8118`**, **v2rayN / sing-box `10808`**, **Cloudflare WARP `40000`**, and **Tor `9050`/`9150`**). Ambient OS/shell proxy environment variables are deliberately ignored so proxy routing stays deterministic and fail-closed.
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

- **Windows 10 / 11 (x64):** Single native **Rust + Slint** executable with frameless Liquid Glass UI, `<longPathAware>` & `PerMonitorV2` HiDPI manifest, native `SystemTrayIcon`, single-instance Mutex & localhost IPC handoff, `FOLDERID_Downloads` Known Folder integration, Win32 `SHOpenFolderAndSelectItems` file highlighting, coalesced WinRT Toast notifications with AUMID registration, and automatic discovery of `WinGet` / `Scoop` / `Chocolatey` / `yt-dlp` / `FFmpeg` / `Deno` / `7-Zip` / `WinRAR` / `qBittorrent` / `Transmission` / `aria2c` plus pre-installed Edge/Chrome/Brave CDP capture.
- **Linux Desktops:** GNOME • KDE Plasma • Hyprland • Sway • COSMIC • Cinnamon • XFCE, on **Wayland & X11**. Single native **Rust + Slint** executable (`winit` + FemtoVG GPU / software fallback) with `dev.n3k0ch1.AetherDL` XDG app ID, D-Bus `StatusNotifierWatcher` tray detection & close/minimize-to-tray preferences, native Wayland `wayland-data-control` zero-idle-CPU clipboard actor, Secret Service / KWallet 5/6 browser cookie decryption, FreeDesktop `FileManager1` file reveal, and zero Python/GTK/WebKitGTK runtime dependencies.
  - **Built-in out of the box:** Multi-chunk HTTP/HTTPS, BitTorrent (`librqbit`), native MEGA, FTP/FTPS, ZIP / 7z / tar.gz / tar.xz / tar.zst / tar.bz2 extraction.
  - **Optional companion tools (detected automatically on Linux & Windows):** `yt-dlp`, `ffmpeg`, `deno` / `node` / `bun`, `unrar` / `7z` (for RAR archives), external BitTorrent daemons (`qbittorrent-nox`, `transmission-daemon`, `rtorrent`, `aria2c`), and Edge / Chrome / Chromium / Brave (for Guided Browser Capture).
  - **Verified on:** Windows 10 & Windows 11 (x64), Ubuntu 24.04, Debian 12, Fedora / Bazzite, Arch Linux.

<details>
<summary><strong>🐧 Optional Companion Packages by Distro</strong></summary>

<br />

| Distro | Prebuilt Binary Runtime Needs | Recommended Optional Extras |
| :--- | :--- | :--- |
| **Debian / Ubuntu** | None (standard desktop X11/Wayland/OpenGL) | `sudo apt install yt-dlp ffmpeg p7zip-full unrar aria2` |
| **Fedora / RHEL** | None (standard desktop X11/Wayland/OpenGL) | `sudo dnf install yt-dlp ffmpeg 7zip unrar aria2` |
| **Arch / Manjaro** | None (standard desktop X11/Wayland/OpenGL) | `sudo pacman -S yt-dlp ffmpeg 7zip unrar aria2` |
| **openSUSE** | None (standard desktop X11/Wayland/OpenGL) | `sudo zypper install yt-dlp ffmpeg 7zip unrar aria2` |
| **NixOS** | Build from source via `cargo` | `nix-shell -p yt-dlp ffmpeg p7zip unrar aria2` |

<sub>For building from source on Linux, install `cmake`, `clang`, `libclang-dev`, `pkg-config`, and X11/Wayland/fontconfig/OpenGL dev headers (see `.github/workflows/ci.yml`).</sub>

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
<summary><strong>How is the codebase organized? (Modular v2.1.1 Rust + Slint Workspace)</strong></summary>

<br />

AetherDL v2.1 is a clean 7-crate **Rust 2024 + Slint** workspace:

- **`crates/aether-core/`** (`models.rs`, `security.rs`, `platform.rs`, `fs_io.rs`, `database.rs`, `quotas.rs`, `proxy.rs`): Shared models, SSRF & credential-redaction primitives, cross-platform IPC/Win32/FreeDesktop helpers, lock-free `pwrite`/`OVERLAPPED`/`F_PREALLOCATE` disk I/O, v1.8-compatible SQLite WAL database, cached 39-host quota tracker, and unified proxy pool (`LocalSocksHttpRelay`, dual-stack IPv4/IPv6, Tor/Mullvad presets).
- **`crates/aether-i18n/`** (`lib.rs`, `locales/*.json`): Embedded 12-language localization catalog (725 keys × 12 languages = 8,700 verified strings, lazy per-locale loading) with OS locale auto-detection.
- **`crates/aether-net/`** (`client.rs`, `limiter.rs`, `chunk_pool.rs`, `http_engine.rs`, `mega.rs`, `archives.rs`, `adapters.rs`, `reconnect.rs`, `updater.rs`): Pooled BoringSSL Chrome-TLS client (`wreq`) with single-flight 60 s LRU DNS cache, per-worker HTTP/1.1 multi-chunk TCP sockets, reservation `TokenBucketLimiter`, 3-tier End-Game Tail Bisection `ChunkPoolCoordinator`, Mode A/B/C multi-chunk & Stream-First HTTP engines, native AES-128-CTR MEGA engine, zero-copy `.001` & native/external archive extraction, `yt-dlp`/FTP/FTPS/`data:` adapters, safe-gated IP reconnect, and SHA-256-verified GitHub/`yt-dlp` updater.
- **`crates/aether-capture/`** (`policy.rs`, `cdp.rs`, `chromium.rs`, `cookies.rs`, `assets/js/*`): Guided Browser Capture over Chromium/Edge CDP (`tokio-tungstenite`) with decoupled async pump & broadcast filtering, cached isolated-world probes, hardened JS/CSS flow-assistant & ad-shield scripts, and Secret Service / KWallet / DPAPI / Keychain browser cookie importers.
- **`crates/aether-resolvers/`** (`debrid.rs`, `filehosters.rs`, `cloud_shares.rs`, `direct_code.rs`, `analyzer.rs`, `bencode.rs`, `torrent_native.rs`, `torrent_rpc.rs`): 30+ hoster/cloud/code resolvers, 5 Debrid providers, 16-step `LinkAnalyzer`, BitTorrent v1/v2/hybrid bencode parser & BEP-15 tracker scrape, built-in `librqbit` native BitTorrent engine with fast-resume, and authenticated RPC bridges for qBittorrent, Transmission, rTorrent, and aria2c.
- **`crates/aether-engine/`** (`lib.rs`, `manager.rs`, `worker.rs`, `archives_ctrl.rs`, `grabber.rs`, `capture_bridge.rs`): Async `DownloadManager` queue scheduler with OS sleep inhibition, worker lifecycle orchestration, LinkGrabber staging, archive extraction controller, and capture bridge.
- **`crates/aether-app/`** (`src/*`, `ui/*.slint`): Native Slint Liquid Glass desktop UI with optimized GPU `backdrop-blur`, HiDPI sparkline, native `SystemTrayIcon`, Wayland/X11/Win32 clipboard actor, keyboard shortcuts, accessibility annotations, and reactive engine controller.

</details>

---

## 🧪 Testing & Contributing

AetherDL ships with a zero-warning dual-OS Rust test suite verified in CI on both **Ubuntu Linux** and **Microsoft Windows** (`cargo clippy --workspace --all-targets -- -D warnings` + `cargo nextest run --workspace --no-fail-fast`). It covers 1–32 chunk HTTP & Dynamic End-Game Tail Bisection, Stream-First splitting, lock-free `pwrite` & Win32 `OVERLAPPED` I/O, SSRF/DNS-rebinding guards, authenticated `LocalSocksHttpRelay` and proxy rotation, native AES-128-CTR MEGA, pure-Rust BitTorrent bencode & private-mode isolation, archive encryption detection & symlink protection, SQLite WAL migrations & tombstones, 30+ hoster resolvers, CDP isolated-world capture policies, engine orchestration, and 12-language i18n key/placeholder parity.

```bash
bash -n run.sh install-desktop.sh scripts/build-release.sh
cargo clippy --workspace --all-targets -- -D warnings
AETHER_DISABLE_STARTUP_PROXY_SCAN=1 cargo nextest run --workspace --no-fail-fast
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

AetherDL is free software released under the [GNU General Public License v3.0 or later](LICENSE) (`GPL-3.0-or-later`) — Copyright (C) 2026 N3K0CH1. The native UI uses the Slint toolkit under its GNU GPL v3.0 (`GPL-3.0-only`) license option, so combined compiled binaries distributed with Slint are governed by GNU GPL v3.0 while AetherDL's own source remains `GPL-3.0-or-later`.

**Additional Terms (GNU GPL v3.0 Section 5(d) & Section 7(b)/(c)):** Pursuant to Section 7 of GNU GPL v3.0 (detailed in [NOTICE](https://github.com/N3K0CH1/AetherDL/blob/main/NOTICE)):
- **Section 7(b) — Preservation of Attribution:** All copies, redistributions, and modified or derivative works (in source or binary form, and within interactive user interfaces such as Help/About dialogs per Section 5(d)) must conspicuously preserve `Copyright (C) 2026 N3K0CH1` and attribution to `N3K0CH1` as the original author.
- **Section 7(c) — Marking of Modified Versions:** The origin of this software must not be misrepresented, and any modified versions must be clearly and conspicuously marked as modified versions distinct from official releases by `N3K0CH1`.

See [NOTICE](NOTICE) for full legal notices, third-party/contributor attribution, and prior-release licensing details.
