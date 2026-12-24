# Security Policy

AetherDL handles proxy credentials, Debrid API keys, browser cookies, private-tracker passkeys and archive passwords. Security reports are welcome and taken seriously.

## Supported Versions

| Version | Supported |
| :--- | :---: |
| **2.0.x** (latest, Rust + Slint) | ✅ Security fixes & patch releases |
| 1.8.x (legacy Python) | ❌ Please upgrade to the [latest release](https://github.com/N3K0CH1/AetherDL/releases/latest) |
| < 1.8 | ❌ Unsupported |

To upgrade AetherDL, run the latest Linux `.run` installer or Windows `setup.exe` installer. Both upgrade in place and preserve your existing downloads, settings and SQLite database (`aether.db`, 100% schema-compatible with v1.8.x).

## Reporting a Vulnerability

> [!IMPORTANT]
> **Do not open a public issue, discussion or pull request for security vulnerabilities.**

Report privately through **GitHub Private Vulnerability Reporting**:

1. Open the repository's [**Security** tab](https://github.com/N3K0CH1/AetherDL/security).
2. Click [**Report a vulnerability**](https://github.com/N3K0CH1/AetherDL/security/advisories/new).
3. Include:
   - The AetherDL version (`Help → About AetherDL` or `aether-dl --version`), OS (`Windows 10/11` or Linux distro, desktop environment and Wayland/X11).
   - The affected crate/component (e.g. `aether-core/proxy.rs`, `aether-capture/chromium.rs`, `aether-resolvers/torrent_native.rs`, `aether-net/archives.rs`, or `aether-app`).
   - A minimal proof of concept or reproduction steps, and the impact you observed (credential leak, path escape, code execution, SSRF, bypass of proxy isolation, etc.).
   - **Redacted** logs only. Never include real proxy passwords, Debrid API keys, cookies, passkeys or private download links.

### What to expect

| Stage | Target |
| :--- | :--- |
| Acknowledgement | within **72 hours** |
| Initial assessment & severity (CVSS) | within **7 days** |
| Fix for confirmed High/Critical issues | as fast as possible, usually within **14–30 days** |
| Disclosure | coordinated GitHub Security Advisory (and a CVE where applicable) after a fixed release is available |

Reporters are credited in the advisory and the [CHANGELOG](CHANGELOG.md) unless they prefer to stay anonymous.

## Scope

**In scope:**
- Leaks of proxy credentials, Debrid API keys, cookies, archive passwords or tracker passkeys (in logs, UI snapshots, error toasts, SQLite, crash output or files on disk).
- Traffic leaving outside the proxy (direct-IP exposure) in `Always Use Proxy Pool` mode, or DNS leaks with `socks5h://`.
- SSRF / DNS rebinding against loopback, RFC 1918 LAN, IPv6 ULA/link-local/6to4, or cloud metadata endpoints.
- Path traversal or writes outside the target folder through crafted filenames, `Content-Disposition`, archive entries (including symlinks), torrent file trees or MEGA attributes.
- Cookie/credential forwarding across sites or from HTTPS to HTTP.
- Command or argument injection (e.g. reconnect hook handling, external extractors, BitTorrent daemons, `yt-dlp`, OS notifications).
- Malicious pages escaping the capture browser sandbox or abusing subframe/host-family checks.
- Integrity issues in the release installers (`.run` / `setup.exe`), `install.sh`, `installer.iss`, or the release updater.

**Out of scope:**
- Vulnerabilities in third-party hosters, Debrid services, `yt-dlp`, FFmpeg, BitTorrent daemons, Chromium/Edge, or upstream Rust/Slint crates themselves. Please report those upstream. We do want to hear how AetherDL is *exposed* to them.
- Account bans, rate limits or ToS enforcement by file hosters or Debrid providers.
- Issues that need an attacker who already controls your user account or local machine.
- Bypassing CAPTCHA or anti-bot systems. AetherDL deliberately never interacts with human verification challenges.

## Security Architecture Highlights

AetherDL v2.0 is written in memory-safe Rust with defense-in-depth across networking, capture, storage, and process boundaries.

### 🔑 Credential & secret redaction
- Proxy credentials (`user:pass@host`, passwords containing `@`, percent-encoded URLs, and `host:port:user:pass` forms) are replaced with redacted URLs by `redact_proxy_secrets()` before reaching **logs, UI state, error toasts, or SQLite**.
- Raw and URL-encoded **Debrid API keys** are redacted from every Debrid error message.
- **Archive passwords** are masked in Settings and stripped from external extractor stderr output (`7z`, `unrar`, `bsdtar`).
- Auth headers, `extra_headers`, and `torrent-b64://` blobs are stripped from UI/Grabber snapshots.

### 🛡️ Proxy isolation & SSRF defense (`Always Use Proxy Pool`)
- In **`Always Use Proxy Pool`** mode, the route selector **never falls back to a direct connection** (including Debrid tests, auto-reconnect IP probes, and GitHub release checks). If no healthy proxy is available, operations fail closed instead of leaking your IP.
- `wreq` HTTP clients install an SSRF-safe DNS resolver (`SsrfSafeResolver`) that validates every resolved IP against loopback, RFC 1918, CGNAT, link-local, ULA, 6to4, and IPv4-mapped IPv6 ranges at connection time, preventing DNS rebinding.
- `LocalSocksHttpRelay` enforces per-instance Basic authentication, bounded header/line limits, strict `http://` scheme checks, and connect/handshake timeouts, while stripping `Proxy-*` headers upstream.
- Captured CDN links remain pinned to the exit IP (or rotating `{session}` token) that minted them.
- Loopback BitTorrent RPC clients bypass ambient environment proxies so local daemon traffic is never redirected.

### 🧲 Private tracker passkey isolation
- Built-in `librqbit` uses a dedicated **private session** (`disable_dht`, `disable_local_service_discovery`, no UPnP) for private `.torrent`/magnet transfers so infohashes never leak to public DHT/LSD.
- Managed external daemons (`qBittorrent`, `Transmission`, `aria2c`) use per-launch authentication stored in `0o600` temp configs (never passed in `argv`), skip public tracker enrichment in private mode, and never write passkey-bearing `.torrent` files into `~/Downloads`.

### 🍪 Cookie scoping & downgrade scrubbing
- Cookies are exported only when domain, path, expiry, and `Secure` match RFC 6265 rules (IPv4/IPv6 and multi-label/shared-hosting suffix aware).
- `Cookie` headers are **removed on cross-site redirects and on HTTPS → HTTP downgrades**. `Secure` cookies are never transmitted over plaintext.

### 📁 Filesystem & archive safety
- Server-supplied filenames (`Content-Disposition`, Debrid/hoster metadata, MEGA attributes, torrent file trees) are sanitized against `..`, absolute paths, Windows reserved device names (`CON .txt`), and control characters.
- External archive extractors (`7z`, `unrar`, `bsdtar`) pre-inspect member listings to reject symlinks and escaping paths before extraction, stage into isolated temp trees, and pass `--` argument terminators.
- Partial downloads use `.aetherpart` files written via atomic lock-free I/O before SQLite marks completion; SQLite uses WAL mode with `0o600` permissions on Unix.

### 🌐 Browser capture isolation
- Guided Browser Capture runs CDP probes inside cached isolated V8 worlds (never main-world fallback), blocks ad/popunder/overlay origins, blocks internal-network capture targets, validates `frameId` and shared-hosting host-family boundaries, and enforces session-sequence guards.

## Hardening Tips for Users

- Use **`socks5h://`** (not `socks5://`) when DNS privacy matters, and **`Always Use Proxy Pool`** if a direct connection must never be used.
- Use the **Local Tor (9050)** preset with `IsolateSOCKSAuth` to get a separate Tor circuit per route.
- Don't paste unredacted logs or private links into public issues.
- Verify Linux downloads with `sha256sum -c SHA256SUMS-linux.txt` and Windows downloads against `SHA256SUMS-windows.txt`.

Thank you for helping keep AetherDL and its users safe. 💜
