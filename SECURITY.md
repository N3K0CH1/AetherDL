# Security Policy

AetherDL handles proxy credentials, Debrid API keys, browser cookies, private-tracker passkeys and archive passwords. Security reports are welcome and taken seriously.

## Supported Versions

| Version | Supported |
| :--- | :---: |
| **1.7.x** (latest) | ✅ Security fixes & patch releases |
| 1.6.x | ⚠️ Critical fixes only |
| < 1.6 | ❌ Please upgrade to the [latest release](https://github.com/N3K0CH1/AetherDL/releases/latest) |

To upgrade AetherDL, run the latest Linux `.run` installer or Windows `setup.exe` installer. Both upgrade in place and keep your downloads, settings and database. On Linux/source installs, the in-app **Package & Engine Updater** (Tools → Package & Engine Updater…) also keeps `yt-dlp` and the other Python engine packages up to date.

## Reporting a Vulnerability

> [!IMPORTANT]
> **Do not open a public issue, discussion or pull request for security vulnerabilities.**

Report privately through **GitHub Private Vulnerability Reporting**:

1. Open the repository's [**Security** tab](https://github.com/N3K0CH1/AetherDL/security).
2. Click [**Report a vulnerability**](https://github.com/N3K0CH1/AetherDL/security/advisories/new).
3. Include:
   - The AetherDL version (`Help → About`), OS (`Windows 10/11` or Linux distro, desktop environment and Wayland/X11).
   - The affected component (e.g. `proxy_manager.py`, `web_capture.py`, `torrent_engine.py`, the archive extractor or the bridge RPC).
   - A minimal proof of concept or reproduction steps, and the impact you observed (credential leak, path escape, code execution, bypass of proxy isolation, etc.).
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
- Leaks of proxy credentials, Debrid API keys, cookies, archive passwords or tracker passkeys (in logs, UI, RPC payloads, SQLite, crash output or files on disk).
- Traffic leaving outside the proxy (direct-IP exposure) in `Always Use Proxy Pool` mode, or DNS leaks with `socks5h://`.
- Path traversal or writes outside the target folder through crafted filenames, `Content-Disposition`, archive entries, torrent file trees or MEGA attributes.
- Cookie/credential forwarding across sites or from HTTPS to HTTP.
- Command or argument injection (e.g. reconnect hook handling, external extractors, BitTorrent daemons, `yt-dlp`).
- Malicious pages escaping the capture browser sandbox, or unsafe bridge RPC (`callBackend`) handling from WebKit content.
- Integrity issues in the release installers (`.run` / `setup.exe`), `install.sh`, `installer.iss` or the updater.

**Out of scope:**
- Vulnerabilities in third-party hosters, Debrid services, `yt-dlp`, FFmpeg, BitTorrent daemons, GTK or WebKitGTK themselves. Please report those upstream. We do want to hear how AetherDL is *exposed* to them.
- Account bans, rate limits or ToS enforcement by file hosters or Debrid providers.
- Issues that need an attacker who already controls your user account or local machine.
- Bypassing CAPTCHA or anti-bot systems. AetherDL deliberately never interacts with human verification challenges.

## Security Architecture Highlights

AetherDL is designed so that secrets stay local, traffic goes where you configured it, and downloads cannot write outside their target folder.

### 🔑 Credential & secret redaction
- Proxy credentials (`user:pass@host`, percent-encoded URLs and `host:port:user:pass` forms) are replaced with redacted URLs by `redact_proxy_secrets()` before they reach **logs, UI payloads, bridge RPC replies, error toasts or the SQLite database**.
- Raw and URL-encoded **Debrid API keys** are redacted from every Debrid error message.
- **Archive passwords** are hidden by default in Settings and removed from subprocess error output from `7z`, `unrar` and `bsdtar`.
- Auth headers, `extra_headers` and `torrent-b64://` blobs are stripped from UI snapshots.

### 🛡️ Proxy isolation (`Always Use Proxy Pool`)
- In **`Always Use Proxy Pool`** mode the route selector **never falls back to a direct connection** (including auto-reconnect public-IP probes, PyPI update checks and `pip` engine upgrades, which tunnel SOCKS5/Tor through `LocalSocksHttpRelay` and strip ambient proxy environment variables). If no healthy proxy is available, operations fail closed (`NoHealthyProxyError`) instead of leaking your IP.
- `socks5h://` resolves DNS remotely. Chromium capture sessions use `--proxy-server` together with a loopback-only bypass list. WebKitGTK uses isolated ephemeral `WebKit.NetworkSession` instances with `WebKit.NetworkProxySettings`. Authenticated SOCKS5 in Chromium goes through a loopback-only RFC 1928/1929 `LocalSocksHttpRelay` that strips `Proxy-*` headers on plain-HTTP requests.
- Captured CDN links stay pinned to the exit IP (or rotating `{session}` token) that created them.
- Loopback BitTorrent RPC clients use `trust_env=False`, so environment proxy variables can never redirect local daemon traffic.
- All credential-redaction, proxy-isolation, cookie-scoping (`0o600`/`0o700`), and XSS/attribute-escaping invariants across all 12 languages are continuously verified by the **347-test** zero-warning dual-OS regression suite in CI.

### 🧲 Private tracker passkey isolation
- Private `.torrent` / magnet downloads turn off DHT, PEX and LPD.
- `aria2c` runs with `--rpc-save-upload-metadata=false`, so passkey-bearing `.torrent` files are **never written to `~/Downloads`**.
- Cached `.torrent` files are stored privately under `$XDG_DATA_HOME/aether-dl/torrents/` (Linux) or `%LOCALAPPDATA%\aether-dl\torrents\` (Windows) and removed with the download.

### 🍪 Cookie scoping & downgrade scrubbing
- Cookies are exported only when domain, path, expiry and `Secure` all match (RFC 6265 boundaries, IPv4/IPv6 and multi-label TLD aware).
- `Cookie` headers are **removed on cross-site redirects and on same-site HTTPS → HTTP downgrades**. `Secure` cookies are never sent over plaintext.
- Capture-session cookie files (`ck-cap-*`) are kept separate from normal runs and pruned on clear.

### 📁 Filesystem & path safety
- Server-supplied filenames (`Content-Disposition`, Debrid/hoster metadata, MEGA attributes, torrent file trees) are sanitized against `..`, absolute paths and separators.
- Archive extraction and multi-file torrent deletion refuse parent or escaping paths.
- Partial downloads use `.aetherpart` files, written to disk before the database records them, so a crash never marks zero-filled data as complete.

### 🌐 Browser capture & bridge
- The capture browser blocks ad, popunder and overlay domains (CDP `Network.setBlockedURLs`), and guards `Fetch.authRequired` against loops caused by wrong credentials.
- Capture sessions are isolated with session-sequence guards. Bridge RPC actions are allow-listed and every frontend call has an error handler that redacts secrets.

## Hardening Tips for Users

- Use **`socks5h://`** (not `socks5://`) when DNS privacy matters, and **`Always Use Proxy Pool`** if a direct connection must never be used.
- Use the **Local Tor (9050)** preset with `IsolateSOCKSAuth` to get a separate Tor circuit per route.
- Don't paste unredacted logs or private links into public issues. The issue forms remind you of this.
- Verify release downloads with `sha256sum -c AetherDL-<version>-SHA256SUMS.txt`.

Thank you for helping keep AetherDL and its users safe. 💜
