# AetherDL

**Version 1.1.0** • Developer: **N3K0CH1**

A modern Linux desktop download manager inspired by JDownloader, featuring a **Liquid Glass** interface with dynamic glowing effects, **Dark Obsidian** and **Light Pearl** themes, and universal link support.

## Highlights

- **Universal Link Support**:
  - **Multi-Chunk HTTP/HTTPS Engine** (up to 16 parallel byte-range connections with pause/resume).
  - **`yt-dlp` + `ffmpeg` + `deno` Integration** for 1,000+ video/audio platforms, playlists, livestreams (live or finished, with optional DVR "From Start"), dynamic Container/Resolution/Codec/Bitrate selection, and MP3/FLAC extraction.
  - **Deep Webpage Link Scraper** (BeautifulSoup4) for release pages, directory listings, and embedded media.
- **LinkGrabber Workflow**: Paste URLs, drop `.txt` lists anywhere, pass URLs via CLI (`aether-dl <url>`), or let the **Wayland-aware Clipboard Monitor** auto-capture copied links.
- **Instant Download Mode**: Use **Download Now** (`Ctrl+Shift+Enter`) or enable **Auto-Start Direct Links** in Settings to skip staging for single direct files.
- **File Hosting & Obfuscated Links**: Dedicated resolvers for MediaFire (files & folders), Google Drive (with virus-scan confirmation), GoFile, Pixeldrain, Archive.org, Krakenfiles, Workupload, FuckingFast, 1Fichier, Filebin, Catbox/Litterbox/0x0.st, GitHub Releases & `/blob/`, GitLab/Codeberg, SourceForge, Buzzheavier, Bunkr/CyberDrop, HuggingFace, Dropbox, and OneDrive; FTP/FTPS, `data:` URIs, `hxxps://` and Base64-encoded URLs are understood.
- **Batch Patterns** (`Ctrl+B`, Tools menu): expand `file[01-10].zip` into many links.
- **Organisation**: category filters (Video, Audio, Archives, Software, Documents), collapsible LinkGrabber packages, right-click context menus, move-to-top / force-start.
- **Integrity & Access**: SHA-256 verifier in the Transfer Inspector; browser cookies (native/Flatpak/Snap + custom `cookies.txt`) with integrated Deno EJS solver.
- **Built-in Updater** (Tools → Package & Engine Updater): shows installed vs. latest version of yt-dlp, yt-dlp-ejs, deno, httpx, beautifulsoup4, lxml with one-click update.
- **Auto-Extract Archives**: Automatically unpacks `.zip`, `.tar.gz`, `.tar.xz`, `.7z`, and `.rar` files.
- **Liquid Glass UI**: Frosted translucent glass surfaces, interactive specular light sheen, category-colored breathing glows (with **None**, Subtle, Vivid, and Ultra Neon modes), live speed sparkline, disk telemetry footer, and Dark/Light themes.

## Installing on Any Linux Distro (Shareable Release)

Share either `dist/AetherDL-1.1.0-linux-installer.run` or `dist/AetherDL-1.1.0-linux.tar.gz`:

### Option A — Single-File Installer (Recommended)
```bash
chmod +x AetherDL-1.1.0-linux-installer.run
./AetherDL-1.1.0-linux-installer.run
```
- Installs cleanly under `~/.local/share/aether-dl/app` without `sudo`.
- Checks GTK4 + WebKitGTK 6.0 bindings (and prints the exact install command for your distro — Debian/Ubuntu, Fedora/RHEL, Arch, openSUSE, Alpine, Void, NixOS — if something is missing).
- Creates `~/.local/bin/aether-dl` and adds **AetherDL** to your Linux app menu.
- Uninstall anytime with `~/.local/share/aether-dl/uninstall.sh`.

### Option B — Portable Archive
```bash
tar -xzf AetherDL-1.1.0-linux.tar.gz
cd AetherDL-1.1.0-linux
./install.sh
```

### Building Release Artifacts Yourself
```bash
./scripts/build-release.sh
```

## Desktop Environments

Built on plain GTK4 + WebKitGTK 6.0, so it runs on **GNOME**, **KDE Plasma**, and other Wayland/X11 desktops. The window is frameless with its own minimize/maximize/close buttons, native edge resizing and drag-to-move, and the app icon is matched via the `dev.n3k0ch1.AetherDL` app id. 

### Requirements & tested distros

Python 3.9+, PyGObject, GTK 4 and WebKitGTK 6.0 (from your distro). Optional: `ffmpeg` (HD merging, MP3/FLAC), 7-Zip / `unrar` (.7z/.rar), libnotify. Without ffmpeg the app falls back to single-file formats. Install and launch were verified in clean containers on **Ubuntu 24.04, Debian 12 (older GTK 4.8), Fedora and Arch**; file dialogs, notifications, folder opening, Downloads path and archive tools adapt to what the system provides (XDG paths, Flatpak/Snap browsers for cookies, `7z`/`7zz`/`7za`).

## Running from Source

```bash
./run.sh
```

## Shortcuts

- `Ctrl+N` — Focus Omnibar
- `Ctrl+Shift+Enter` — Instant Download Now
- `Ctrl+I` — Import `.txt` link list
- `Ctrl+M` — Toggle Clipboard Monitor
- `Ctrl+O` — Open Downloads folder
- `Ctrl+T` — Toggle Dark / Light theme
- `F5` / `F6` — Start All / Pause All
- `Ctrl+Enter` — Send selected LinkGrabber items to Downloads
- `Ctrl+Q` — Quit
