# Changelog

All notable changes to **AetherDL** are documented in this file.

## [1.4.1] — 2026-12-06

### Post-1.4.0 Reliability Hardening, Security Fixes & Reworked Test Suite

#### Core HTTP Engine, Archives & Database
- **Stream-First → Multi-Chunk Handoff & `If-Range` Refresh (`downloader.py`):** Moved Stream-First multi-chunk and single-stream handoffs outside `_run_stream_first_dynamic_http`'s `O_TRUNC` retry loop so `_DownshiftToSingleStream` cleanly falls back without wiping `.aetherpart` or failing with an empty error string; refreshed `total_bytes`, `ETag`, and `Last-Modified` on `If-Range` `200 OK` mismatches so growing or shrinking remote files never silently truncate or fail with `"Incomplete chunk"`.
- **Single-Stream HTTP `416`, `curl_cffi` Cookies & `yt-dlp` Stall Decay (`downloader.py`, `net_utils.py`):** Required exact size match (`existing == tot416`) on HTTP `416` (wiping & restarting oversized stale `.aetherpart` files cleanly); forwarded `CookieJar` cookies with strict `Secure`/domain/path checks into `_try_curl_cffi_stream()`; updated `_last_progress_ts` inside `_download_ytdlp()` so stall-speed decay works; and preserved `has_content_disposition` when merging `Range: bytes=0-0` probes.
- **Debrid Re-Download Resolution (`downloader.py`, `bridge.py`):** Re-resolved `Debrid Direct` re-downloads via `unrestrict_link()` even for the 70+ Debrid-supported hosters outside `FILE_HOST_DOMAINS` (preventing raw HTML from being saved as the binary file), and included `"extracting"` in active torrent re-download guards.
- **ZIP Encryption Detection & Multi-Part/Directory Extraction (`downloader.py`, `database.py`):** Eliminated ZIP Local File Header false positives on unencrypted ZIPs containing nested `.zip`/`.docx`/`.jar`/`.apk` payloads (authoritative Central Directory inspection on disk + data-descriptor-only forward walk on stream); fixed concurrent multi-part archive completion race atomically via `_downloaded_ready_ids`; extracted all top-level archives in multi-file torrent folders and added safe directory target support + duplicate-extraction guards + legacy `.rar`/`.r00` detection in `set_archive_password()`; honored `cancel_check` in `extract_archive()` so removing a download aborts immediately without respawning fallback tools; fixed `_download_mega` early encryption retry; and widened startup `_recover_interrupted()` to recover interrupted multi-file torrent directory extractions.

#### BitTorrent Multi-Backend Engine
- **Per-Request RPC Timeouts & Safe Client Pool Shutdown (`torrent_engine.py`):** Wrapped pooled `httpx.Client` calls in `_RpcClientProxy` across `Aria2RpcManager`, `TransmissionRpcManager`, and `QBittorrentRpcManager` so per-request timeouts (`8.0s`/`6.0s`/`5.0s`) are never pinned to the initial `2.0s` startup poll; added reference-counted deferred closing on `shutdown()` and ensured `Aria2RpcManager.shutdown()` closes `_http_client` even when `_proc is None`.
- **rTorrent Multi-File Deletion, PTY `select.poll()` & Status Guards (`torrent_engine.py`):** Tracked parent `save_dir` in `RtorrentSessionManager._save_dirs` (with `d.name` verification fallback for resumed multi-file torrents) so `remove(delete_files=True)` deletes multi-file torrents safely while refusing parent/escape paths; switched PTY draining to single-owner FD cleanup using `select.poll()` (safe above `FD_SETSIZE=1024`, zero ABA FD-reuse race or join deadlock); added `hashing == 0` guard and expanded fatal storage error tokens.
- **Seeding Races, Stall Backoff & Torrent Cleanup (`downloader.py`, `torrent_engine.py`):** Fixed `stop_seeding()` races with `remove(delete_file=True)`, `pause()`, and `shutdown()`; preserved immutable `added_at` while resetting stall-reannounce backoff on peer recovery with the full `15s → 20s → 40s → 80s → 160s → 300s` progression; added double-checked `sys.modules` guard inside `_import_libtorrent()`; cleaned orphaned `torrent-file://` cache files under `self._lock` in `clear_completed()` and `remove()`; deduplicated `.torrent` infohashes before writing to disk and enforced infohash dedup across `resume()`, `retry()`, `force_start()`, `start_all()`, and `retry_failed()`; and surfaced a clear error if a cached `.torrent` file is missing.

#### Resolvers, Debrid, Capture, Cookies, Updater & Bridge
- **Streaming `httpx.ResponseNotRead` & Cookie Isolation (`host_resolvers.py`, `link_analyzer.py`, `models.py`):** Guarded mock `.text` fallbacks with `not isinstance(resp, httpx.Response)` so 0-byte streaming `403`/`404`/`503` responses never raise `httpx.ResponseNotRead`; fixed `_resolve_fuckingfast()` domain typo (`"fuckingfast.co"` instead of `"buzzheavier.com"`); tightened `_export_client_cookies()` to fail closed on empty hosts and enforce domain, expiry, `Secure`, and RFC 6265 path boundaries; and stripped `extra_headers` in `GrabbedItem.to_dict(for_ui=True)`.
- **Modrinth, GitHub, Debrid & Media Catalog (`host_resolvers.py`, `debrid.py`, `link_analyzer.py`):** Added `/v2/project/{slug}/version/{number}` fallback for Modrinth version numbers without silently falling back to latest on missing versions; prevented double-encoding percent-escaped GitHub release tags; redacted raw and URL-encoded API keys in `debrid.py`; and improved `extract_media_catalog()` height inference for high-FPS notes (`1080p60`, `2160p60 HDR`).
- **Browser Capture, Cookies & Updater (`web_capture.py`, `cookies.py`, `bridge.py`):** Protected `"probing"` downloads and newer verification sessions (`_session_seq`) from premature Chromium auto-close; dispatched `_chromium.close_window()` off the GTK main thread on shortener unwrap; tightened WebKitGTK `unwrap_mode` popup filtering against unlisted popunder ads; overrode generic `"capture_download"` names with probed filenames; isolated capture run-cookie files (`ck-cap-*`) from non-capture runs (`ck-src-*`); preserved Updater modal package rows on error payloads and respected `restart_recommended`; and closed `_grab_generation` races in `bridge.py`.

#### Frontend UI/UX, GTK4 Shell & Installer Packaging
- **Context Menu, Keyboard & Password Chip Fixes (`app.js`, `styles.css`):** Scoped right-click text-selection deferral to clicks inside the selection range (`isTargetInsideSelection`) so unrelated selections never disable card context menus; stopped `Escape` propagation in `#glass-select-portal` so closing a dropdown never closes an open Modal or Transfer Inspector; hid clickable `🔒 Password` buttons on completed & already-extracted archives while keeping them visible for multi-part archives awaiting sibling volumes; prevented duplicate password-modal toast flash; fixed Settings masonry focus/caret preservation and `ResizeObserver` oscillation; updated badges on LinkGrabber `"Clear Search"`; batched filtered `"Select Visible"` into a single `grabber_set_selected_batch` IPC call; flushed pending inline filename edits across single, selected, and package start buttons; and aligned `#set-archive-pw-input` height and flex button layout.
- **GTK4 Window & Installer Shebang Rewriting (`app_window.py`, `scripts/build-release.sh`):** Added `.fullscreen > contents` and `.tiled > contents` zero-radius CSS; guarded `_on_active_changed` with `clipboard.is_local()`; deduplicated `window_state_changed` events; synchronized CLI `_pending_view` / `_ui_initialized` across threads; and updated `REWRITE_SHEBANGS` in `build-release.sh` to rewrite two-line `#!/bin/sh` + `'''exec'` pip/distlib wrappers for install paths containing spaces or exceeding 127 bytes.

#### Reworked Modular Automated Test Suite
- Added 6 focused integration & behavioral test modules (`test_http_engine_integration.py`, `test_archives_and_concurrency.py`, `test_torrent_engines_reliability.py`, `test_resolvers_debrid_capture.py`, `test_frontend_jsc.py`, `test_packaging_and_scripts.py`) plus shared fixtures (`tests/helpers.py`), bringing automated coverage to **99 tests** — including real loopback HTTP servers, barrier-synchronized multi-part concurrency tests, real `httpx.MockTransport` tests, real **JavaScriptCore 6.0** execution of `app.js` hydrated with `index.html`, and real subprocess execution of the installer's `REWRITE_SHEBANGS` routine.

---

## [1.4.0] — 2026-12-06

### Full-Codebase Reliability, Performance & UX Overhaul

#### Core HTTP, MEGA, Archive Extraction & Quotas
- **MEGA Engine Fixes (`mega_engine.py`):** Fixed missing `import time` crash on retry backoff, preserved literal `%xx` filenames when decoding MEGA attributes, checked HTTP status / `509` on folder API calls, resolved true root folder titles before applying the 150-item cap, and flushed the first 8 KiB to disk before encryption-header inspection.
- **Stream-First & Multi-Chunk HTTP Hardening (`downloader.py`, `net_utils.py`):** Sent `Accept-Encoding: identity` on HTTP probes and transfers to prevent gzip length mismatches; added plain streaming `GET` fallback in `probe_http()` when both `HEAD` and `Range: bytes=0-0` fail; immediately closed Connection 0's socket in Stream-First before work-stealing; handed off mid-transfer Stream-First errors cleanly to `_run_multi_chunk_http()` without truncating `.aetherpart`; fixed worker-steal TOCTOU races and avoided poisoning host caps on user pause/timeout or `If-Range` `200 OK`; checked expired URL refresh and `curl_cffi` fallback before unlinking `.aetherpart` on single-stream `403`/`416`/`503`; preserved `.aetherpart` progress on `retry()`/`retry_failed()`; and escaped `%` as `%%` in `yt-dlp` output templates.
- **Multi-Part & Encrypted Archive Reliability:** Fixed `_find_ready_multipart_volume1()` self-blocking race (now excludes the finishing download and claims split sets atomically), added `.rar` + `.r00` legacy split support, walked folder-first ZIP/RAR headers for encryption detection, recognized wrong-password stderr messages on unflagged archives, keyed active extractor process groups per download ID for instant kill on remove, preserved intentional spaces in per-archive passwords, and fixed `set_archive_password()` edge cases.
- **SQLite, Models & Updater:** Replaced full-table rolling quota scans with indexed SQL `GROUP BY`/`SUM`, added generation-counter race protection in `QuotaTracker`, eliminated `dataclasses.asdict()` overhead on 250ms UI snapshots while stripping `torrent-b64://` and auth headers from UI payloads, fixed Fedora/RHEL `lib64` `EXTERNALLY-MANAGED` detection via `sysconfig.get_path("stdlib")`, and avoided misleading restart banners when no package version changed.

#### BitTorrent Multi-Backend Engine
- **Eliminated Daemon Termination on Worker Exit (`torrent_engine.py`):** Removed `PR_SET_PDEATHSIG` `preexec_fn` from per-download worker thread spawns (which on Linux SIGTERMed shared daemons the moment the first download thread exited and risked fork deadlocks in multi-threaded GTK apps), relying on `atexit`, `DownloadManager.shutdown()`, and `aria2c --stop-with-process`.
- **Resilient Startup, Connection Pooling & Disk-Backed `.torrent` Storage:** Separated `_cleanup_failed_start()` from permanent `shutdown()` so a transient startup timeout never permanently bricks a backend; added persistent loopback `httpx.Client` pooling; offloaded `.torrent` blobs from SQLite to `<XDG_DATA_HOME>/aether-dl/torrents/<infohash>.torrent` (`torrent-file://`) with infohash deduplication and automatic cleanup on remove.
- **Backend & Seeding Polish (`torrent_engine.py`, `downloader.py`):** Guarded `rTorrent` `remove(delete_files=True)` against deleting parent download folders during metadata resolution, fixed PTY master FD double-close race, queried `d.hashing` and filtered non-fatal paused messages, and widened port range; disabled Transmission `.part` renaming (`rename-partial-files: false`); enforced `disable_dht | disable_pex | disable_lsd` flags on private `libtorrent` magnets; broadened private tracker passkey detection and added exponential stall-reannounce backoff; excluded seeding items from `max_concurrent` download slots; fixed `stop_seeding()` so it cleanly runs auto-extraction, file-size finalization, and notifications; and enabled auto-extraction of top-level archives inside completed multi-file torrent folders.

#### Browser Capture, Host Resolvers, Link Analyzer, Debrid, Cookies & Bridge
- **Browser Capture (`web_capture.py`):** Whitelisted filehoster domains (`clicknupload.click`, etc.) from ad-domain regex, guarded OAuth/SSO callbacks from pre-intercept, evaluated Chromium `SingletonLock` liveness once before deleting live sockets, preserved Chromium/WebKit `suggestedFilename` when probe lacks `Content-Disposition`, fixed ad-shortener unwrap in popups/new tabs, closed minimized Chromium cleanly when all browser streams are cancelled, and fixed early-second throughput calculation.
- **Host Resolvers & Link Analyzer (`host_resolvers.py`, `link_analyzer.py`):** Fixed GitHub `/releases/download/<tag>/<asset>` hijacking and Modrinth `/version/<id>` paths; routed `Bunkr`/`CyberDrop`/`Send.cm`/`DataNodes`/`Box`/`Mail.ru`/`VikingFile`/`GDrive`/shorteners/page-scraping through bounded streaming reads to prevent binary OOM; exported session cookies to CDN probes; unwrapped `l.facebook.com`, `l.instagram.com`, and `out.reddit.com` redirects; retained progressive `yt-dlp` formats with `None` codecs; short-circuited dead HTTP `404`/`410`/`500` responses before spawning `yt-dlp`; fixed GoFile `wt` caching, pCloud EU redirect host, Krakenfiles protocol-relative URLs, and Debrid fallback skipping permanent 404 errors.
- **Debrid, Cookies, Platform & Bridge (`debrid.py`, `cookies.py`, `platform_utils.py`, `bridge.py`):** Fixed TorBox filename operator precedence, redacted API keys from error messages, added `katfile.cc`; moved blocking browser keyring reads outside the global cookie lock, validated Netscape column format, pruned expired capture cookies and `runs/ck-*.txt` on clear; added `~/.deno/bin`, `~/.bun/bin`, and `~/.local/bin` to `detect_js_runtimes()`; wrapped async file/paste bridge handlers in error replies, added `grabber_clear` generation guards, fixed `download_redownload` for `webkit`/Debrid items, and navigated to LinkGrabber on CLI/MIME opens.

#### Frontend UI/UX, GTK4 Shell & Linux Packaging
- **GTK4 Shell (`app_window.py`):** Ignored local clipboard copies (`clipboard.is_local()`) and reset hash when cleared, stripped 20px border-radius on tiled & fullscreen windows, restored native Cut/Copy/Paste context menus inside editable fields & text selections, and fixed titlebar double-click maximize vs `begin_move` race.
- **UI/UX Polish (`app.js`, `index.html`, `styles.css`):** Added `ResizeObserver` + focus-preserving Settings masonry rebalancing, 1-click quick-start buttons on LinkGrabber rows & packages, filter-scoped LinkGrabber Select/Start controls, proportional multi-chunk strips with per-chunk hover tooltips, Archive Password badges & warnings on Completed cards + `Clear All?` confirmation + auto-dismissing password toasts, keyboard navigation (`ArrowUp`/`ArrowDown`/`Enter`/`Escape`) in custom glass selects, `1440p`/`480p`/`360p` default quality options, accurate `inEditable` shortcut gating, and URL scheme validation in the Batch Pattern Generator.
- **Packaging (`scripts/build-release.sh`, `run.sh`):** Rewrote `.venv/bin/*` entry-point shebangs after atomic swap with rollback on failure, made `deno` wheel install best-effort for musl/Alpine systems, eliminated `.run` self-extractor `SIGPIPE`, cleaned `icon-theme.cache` & `kbuildsycoca6` on uninstall, and warned gracefully in `run.sh` if `.venv/bin/python` becomes a broken symlink after a distro Python upgrade.

---

## [1.3.5] — 2026-12-06

### Stream-First Dynamic Multi-Chunk Engine & Work-Stealing
- **Stream-First Dynamic Mid-Stream Splitting (`_run_stream_first_dynamic_http`):** Eliminated the 26-host static `SINGLE_CONNECTION_HOSTS` chunk blacklist and pre-flight `HEAD`/`Range` probes on unverified/captured downloads. Connection 0 immediately starts with a single virgin `GET` from byte `0` (so single-use tokens can never be burned), then probes Connection 1 on the tail range mid-stream. If `206 Partial Content` is proven, AetherDL dynamically partitions the remaining bytes into parallel chunks — automatically unlocking multi-chunk on hosters such as `dailyuploads.net`, `usersdrive.com`, `katfile`, `1fichier`, and any unknown hoster with zero extra settings. If the server rejects `Range` or parallel connections (`503`/`429`/`403`/`200`/HTML), Connection 1 exits silently while Connection 0 finishes the file uninterrupted and caches a 15-minute host cap of `1`.
- **Per-Worker Work-Stealing with Keep-Alive Connection Reuse:** Both `_run_multi_chunk_http` and `_run_stream_first_dynamic_http` now reuse persistent HTTP Keep-Alive clients per worker and dynamically steal unclaimed chunks when a host enforces a lower concurrency cap (e.g., `limit_conn 2` when `8` chunks were requested), settling cleanly at the server's exact maximum concurrency with zero restarts and learning the exact cap (15-min TTL).
- **Improved Browser Capture Handoff & Pre-Intercept Coverage:** Removed blanket `DEBRID_ONLY_DOMAINS` blocking from `should_keep_browser_stream()` (retaining only the minimal non-preintercepted browser-stream guard for Rapidgator & Nitroflare unless `premium_multi_chunk` is enabled), routed all pre-intercepted virgin URLs through Stream-First dynamic splitting, skipped redundant `resolve_file_host()` re-resolution on already-captured CDN URLs, and added pre-intercept recognition for IP-based XFS storage nodes (`http(s)://<ip>/d/...`) and split archives (`.001`, `.r00`).

---

## [1.3.4] — 2026-12-06

### Multi-Chunk Engine & Filehoster Reliability
- **Universal Range & Size Probing (`probe_http` & `_download_http`):** Added automatic `Range: bytes=0-0` fallback in `probe_http()` when `HEAD` returns `200 OK` without `Accept-Ranges` (while still respecting explicit `Accept-Ranges: none`), omits `Content-Length`, or rejects `HEAD` with `404`/`500`/`502`/`503`. Captured downloads from CDNs that omit `Accept-Ranges` on `HEAD` now cleanly hand off from the browser stream to the multi-chunk HTTP engine.
- **Adaptive Chunk Step-Down & TTL Host Caps:** Replaced instant `N → 1` permanent session blacklisting on `503`/`502`/`429`/`403` with graceful halving (`8 → 4 → 2 → 1`) that preserves contiguous downloaded bytes, learns per-host concurrency limits with an automatic 15-minute TTL, and refreshes expired temporary CDN URLs (`403`/`410`) without stepping down or poisoning host caps.
- **Fixed `premium_multi_chunk` ("Multi-Chunk for Premium Hoster Accounts"):** Wired `premium_multi_chunk` into `should_keep_browser_stream()` and pre-download probe gating so paid Rapidgator, Katfile, and 1Fichier accounts captured or queued in-app actually probe `HEAD`/`Range` and unlock parallel chunks when supported.
- **Domain-Boundary Host Matching, Soft Caps & Expanded Debrid CDNs:** Replaced raw substring matching on `SINGLE_CONNECTION_HOSTS` with DNS domain-boundary matching (preventing false positives such as `rg.to` matching `org.today`), moved multi-connection-capable hosters (`workupload`, `vikingfile`, `datanodes`, `send.cm`, `send.now`, `uploady`, `clicknupload`) to soft 2–4 chunk caps with adaptive step-down, expanded `DEBRID_CDN_HINTS` (`debrid.link`, `tb-cdn`), and reset stale `Captured`/`Stream` labels on filehoster re-downloads.
- **Concurrent Fragment Downloads for `yt-dlp`:** Enabled `concurrent_fragment_downloads` (capped at `min(chunks_per_download, 4)`) for non-live HLS/DASH media streams.

---

## [1.3.3] — 2026-12-06

### New Features & Contributors
- **Early Archive Encryption Detection & Archive Passwords** *(contributed by [@flychscake](https://github.com/flychscake) in [#2](https://github.com/N3K0CH1/AetherDL/pull/2))*:
  - Zero-extra-request incoming stream header/tail inspection for password-protected **ZIP** (LFH + Central Directory), **RAR4**, **RAR5**, and **7z** (`7zAES`) archives across HTTP, FTP, and MEGA.
  - Dedicated **Archive Passwords** card in Settings (supports single entry or multi-line paste, individual removal, clear all, and SQLite persistence).
  - Clickable **`🔒 Password`** chip on download cards, Transfer Inspector encryption controls, persistent toasts with `×` dismiss, and a non-blocking password prompt modal with immediate extraction when submitted late.
  - Full password-protected extraction including **WinZip AES-256 ZIP** via `7z` / `bsdtar`, non-blocking `start_new_session=True`, redacted subprocess errors, automatic `auto_extract` enable on in-progress modal submit, and cleanup of failed newly created extraction folders.

### Engine & UI/UX Improvements
- **Gap-Free Balanced Masonry Settings Layout:** Replaced CSS Grid row-height stretching in Settings with a responsive 2-column balanced masonry stack (`.settings-col`) so cards of differing heights pack tightly with uniform 14px vertical spacing and zero dead gaps.
- **Immediate Chunk Strip & Safe Range Probing** *(cherry-picked from [@flychscake](https://github.com/flychscake)'s [#1](https://github.com/N3K0CH1/AetherDL/pull/1))*:
  - Emits an immediate UI update (`_emit_update(force=True)`) as soon as multi-chunk segments are initialized so the chunk progress bar appears right away.
  - Falls back to a safe `Range: bytes=0-0` probe when a normal (non-`Captured`, non-single-connection) `200 OK` `HEAD` omits `Accept-Ranges`, unlocking multi-chunk transfers on CDNs that omit the header.
- Collapsed empty `[data-role="lock-chip-wrap"]:empty` spans on unencrypted download cards to eliminate extra flex spacing.

---

## [1.3.2] — 2026-12-06

### Core Engine, Packaging & Persistence
- **CLI Launcher & Installer:** `run.sh` resolves symlinks via `readlink -f`, preserves the caller's working directory for relative `.torrent`/`.txt` paths, and falls back gracefully to system `python3`. `scripts/build-release.sh` reads `APP_VERSION` dynamically from `aether_dl/__init__.py`, cleans temporary extraction directories on exit, stages `.venv` upgrades atomically, and registers `magnet:` / `.torrent` MIME handlers in the desktop entry.
- **HTTP, Multi-Chunk & Disk Safety:** Added O(1) EWMA `SpeedMeter`, pre-flight disk-space checks before downloads and archive extractions, `ETag`/`Last-Modified` (`If-Range`) validation, verified `Content-Range` offsets, expired CDN URL refresh on `403`/`410`, contiguous prefix preservation on multi-chunk downshift with automatic fallback when strict hosts reject mid-file `Range` resumes, split-archive detection (`.part1.rar`, `.7z.001`, `.zip.001`, `.r00`), and non-fatal extraction warnings.
- **yt-dlp, MEGA & SQLite:** Fixed `yt-dlp` multi-stream progress accumulation, version-dot-safe unique output stems, postprocessor cancellation, and temp file cleanup; added MEGA `-17` quota detection, true root folder lookup, verified `206` offsets, and interruptible retries; added SQLite `busy_timeout=5000`, `idx_quota_ts` index, `_closed` guards, and interrupted `'extracting'` recovery.

### BitTorrent, Link Analyzer, Debrid & Web Capture
- **BitTorrent Multi-Backend Engine:** Added Linux `PR_SET_PDEATHSIG` + `atexit` cleanup, private-magnet tracker/cache protection, `delete_files` support across all 5 backends, `aria2c` `--seed-ratio=0.0`, `libtorrent`/`Transmission` checking/metadata guards, and `rTorrent` metadata handoff grace window.
- **Link Analysis, Resolvers & Debrid:** Fixed `ftp://` dispatch (`_analyze_ftp`), scoped query-redirect unwrapping away from normal host URLs, prevented `[01-05]` expansion inside `magnet:`/`data:`, fixed audio-only `yt-dlp` selection, switched 8 HTML host resolvers to bounded streaming inspection, anchored Nextcloud `/s/<id>` detection, improved AllDebrid/Premiumize/TorBox/429 handling, and excluded Debrid from free-host quotas.
- **Browser Capture:** Eliminated the Chromium CDP startup race (`--app=about:blank` → arm hooks → `Page.navigate`), cleaned stale `SingletonLock` and `.crdownload` leftovers, tightened pre-intercept subdomain rules (`box.com -> app.box.com` / `pcloud.com -> my.pcloud.com`), allowed CDN download popups, and synchronized WebKitGTK capture progress.

### UI/UX & Visual Design
- Added `Queued #1/#2` rank badges, hover-revealed Move-to-Top (`↑`) buttons, compact sort selectors in Downloads & Completed, full Pause/Resume/Retry/Stop Seeding controls in the Transfer Inspector, and narrow-viewport Inspector backdrop dismissal.
- Added LinkGrabber selected size + low-disk warning CTA, indeterminate partial package checkboxes, per-package Remove (`×`), staged-link filter, `Clear Errors`, and 2-step multi-item Clear confirmation.
- Added Adaptive Omnibar (`Paste & Grab` when empty; `×` clear + multi-line count badge while typing), dismissible active category filter chips, `/` quick-search shortcut, modal `Tab` focus trap, diff-guarded Completed/Quotas patching, Light Pearl elevation shadows, full Compact Density scaling, and `prefers-reduced-motion` support.

---

## [1.3.1] — 2026-12-06
- Fixed low-rate `TokenBucket` throttling, safe `AppSettings` coercion, zip-slip archive protection, DB seeding recovery, torrent bencode/magnet/qB/rTorrent edge cases, capture host aliases & RFC 6265 cookie path boundaries, and balanced URL parenthesis extraction.
- Added compact density option, sidebar scrolling, hairline border tokens, and responsive floating Transfer Inspector below `1180px`.

## [1.3.0] — 2026-12-05
- Added grouped Settings tabs (`General`, `Browser & Cookies`, `Debrid`, `BitTorrent`, `Appearance`), `Paused` filter pill, `Retry Failed` action, telemetry Debrid/Quota indicators, MKV `merge_output_format`, `force_start` seeding guard, and instant `paste_and_grab`.

## [1.2.10] — 2026-12-05
- Added **Debrid-Link** and **Premiumize** alongside AllDebrid, Real-Debrid, and TorBox; added TorBox polling, LinkGrabber `Fastest First` mirror priority sorting, and multi-chunk premium hoster toggle.

## [1.2.9] — 2026-12-05
- Moved clipboard monitoring and browser capture handoffs fully off the GTK main thread for zero UI stalls.

## [1.2.5] – [1.2.8] — 2026-12-05
- Introduced real system Chromium/Chrome/Brave CDP capture mode with zero-waste pre-intercept handoff (`Fetch.requestPaused`) and single-use browser stream support.

## [1.2.0] – [1.2.4] — 2026-12-05
- Introduced the 5-backend BitTorrent architecture (`libtorrent-rasterbar`, `qbittorrent-nox`, `transmission-daemon`, `rtorrent`, `aria2c`) with parallel multi-tier tracker announcing, adaptive chunk downshifting, and bidirectional YouTube Container × Resolution × Codec selection.

## [1.1.3] – [1.1.7] — 2026-12-05
- Added built-in WebKitGTK 6.0 Verify & Capture browser with ad/popup blocking, hidden-first probe mode, native MEGA AES-128-CTR decryption, and the dedicated Host Quotas tab.
