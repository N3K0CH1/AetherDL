# Contributing to AetherDL

Thank you for your interest in improving **AetherDL**!

## Local Development Setup

AetherDL v2.0+ is a native **Rust 2024 + Slint** 7-crate workspace with zero Python, GTK, or WebView2 runtime dependencies.

1. Install the Rust stable toolchain (`rustup`, `cargo`, `clippy`, `rustfmt`), plus `cmake`, `clang`/`libclang`, and `pkg-config` (on Linux also install X11/Wayland/OpenGL/fontconfig dev headers; on Windows install NASM + LLVM).
2. Build and launch the app from source:

```bash
./run.sh          # Linux
# or on Windows:
.\run.bat
# or directly via Cargo:
cargo run -p aether-app
```

## Running Tests & Verification

Before opening a pull request, please verify:

```bash
# 1. Shell script syntax check
bash -n run.sh install-desktop.sh scripts/build-release.sh

# 2. Zero-warning Clippy lint across all 7 workspace crates & targets
cargo clippy --workspace --all-targets -- -D warnings

# 3. Full automated test suite
AETHER_DISABLE_STARTUP_PROXY_SCAN=1 cargo test --workspace
```

## Modular 7-Crate Workspace Layout

- `crates/aether-core/` — Shared `DownloadItem`/`AppSettings` models, SSRF & secret-redaction security primitives, cross-platform paths/IPC/Win32 & FreeDesktop helpers, lock-free `pwrite`/`OVERLAPPED` disk I/O, SQLite WAL persistence, 39-host quota tracker, and unified proxy pool (`LocalSocksHttpRelay`, dual-stack IPv4/IPv6, Tor/Mullvad presets).
- `crates/aether-i18n/` — Embedded 12-language localization catalog (642 keys × 12 languages = 7,704 verified strings) with OS locale auto-detection and placeholder parity tests.
- `crates/aether-net/` — BoringSSL Chrome-TLS HTTP/2 client (`wreq`), reservation `TokenBucketLimiter` & EWMA `SpeedMeter`, 3-tier End-Game Tail Bisection `ChunkPoolCoordinator`, Mode A/B/C multi-chunk & Stream-First HTTP engines, native AES-128-CTR parallel MEGA engine, native + external archive extraction with encryption pre-detection, `yt-dlp`/FTP/FTPS/`data:` adapters, safe-gated IP reconnect, and GitHub release updater.
- `crates/aether-capture/` — Guided Browser Capture over Chromium/Edge CDP (`tokio-tungstenite`), isolated-world probe caching, hardened JS/CSS flow-assistant & ad-shield scripts (`assets/js/`), and Firefox/Chromium/Netscape cookie importers.
- `crates/aether-resolvers/` — 30+ cloud-share, file-hoster, code-forge, and 5 Debrid resolvers, 16-step `LinkAnalyzer`, pure-Rust BitTorrent v1/v2/hybrid bencode parser, built-in `librqbit` native BitTorrent engine, and authenticated RPC bridges for qBittorrent, Transmission, rTorrent, and aria2c.
- `crates/aether-engine/` — Async `DownloadManager` queue scheduler, worker lifecycle orchestration, LinkGrabber package staging, archive extraction controller, and capture-to-engine bridge.
- `crates/aether-app/` — Native Slint Liquid Glass desktop UI (`ui/*.slint`), native `SystemTrayIcon`, single-instance IPC, persistent clipboard actor, keyboard shortcuts, and controller wiring.

## Guidelines

- Keep changes focused, modular, and covered by regression tests in the appropriate crate.
- Never block the Slint UI thread — dispatch I/O, hashing, and network calls onto the Tokio runtime and marshal UI updates back via `slint::invoke_from_event_loop`.
- Test both **Dark Obsidian** and **Light Pearl** themes (and narrow responsive layouts) when changing `crates/aether-app/ui/*.slint`.
- Keep all 12 locale files in `crates/aether-i18n/locales/*.json` synchronized with matching keys and `{placeholder}` variables.
- Never commit API keys, cookies, or personal download histories.

## Licensing

AetherDL is licensed under the **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)**, with Additional Terms under **Section 5(d) & Section 7(b)/(c)** detailed in [NOTICE](NOTICE) (Slint is used under `GPL-3.0-only`). By submitting a pull request or other contribution to this repository, you agree that your contribution is licensed under GNU GPL v3.0 or later (consistent with [LICENSE](LICENSE) and [NOTICE](NOTICE)).
