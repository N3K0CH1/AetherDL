/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 N3K0CH1
 * Portions contributed by flychscake under the MIT License — see LICENSE and NOTICE.
 * Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply to N3K0CH1's work — see NOTICE.
 */

/* ============================================================================
   AetherDL Frontend Controller & Native WebKitGTK6 Bridge
   ============================================================================ */

(() => {
  "use strict";

  // ---------------- Native Bridge Client ----------------
  let reqSeq = 1;
  const pending = new Map();

  function callBackend(action, payload = {}) {
    return new Promise((resolve, reject) => {
      const reqId = `req_${reqSeq++}`;
      pending.set(reqId, { resolve, reject });
      const msg = JSON.stringify({ reqId, action, payload });
      if (window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.aether) {
        window.webkit.messageHandlers.aether.postMessage(msg);
      } else {
        pending.delete(reqId);
        reject(new Error("Native WebKit bridge unavailable"));
      }
    });
  }

  window.AetherBridge = {
    onResponse(reqId, ok, data, error) {
      const entry = pending.get(reqId);
      if (!entry) return;
      pending.delete(reqId);
      if (ok) entry.resolve(data);
      else entry.reject(new Error(error || "Request failed"));
    },
    onEvent(name, payload) {
      handleBackendEvent(name, payload);
    },
  };

  // ---------------- Application State ----------------
  const state = {
    app: {
      name: "AetherDL",
      version: "1.7.2",
      platform: "linux",
      developer: "N3K0CH1",
      tagline: "",
      license: "GPL-3.0-or-later",
      copyright: "Copyright (C) 2026 N3K0CH1",
    },
    settings: {
      language: "auto",
      download_dir: "",
      max_concurrent: 3,
      chunks_per_download: 3,
      speed_limit_kbps: 0,
      theme: "dark",
      glow_intensity: "vivid",
      card_density: "comfortable",
      clipboard_monitor: true,
      auto_extract: true,
      archive_passwords: [],
      deep_page_scan: true,
      auto_start_direct: false,
      auto_open_capture: false,
      capture_browser: "auto",
      capture_auto_advance: true,
      default_quality: "best",
      cookies_browser: "none",
      show_speed_graph: true,
      notifications: true,
      debrid_provider: "none",
      debrid_api_key: "",
      premium_multi_chunk: false,
      quota_auto_resume: true,
      proxy_mode: "off",
      proxy_bypass_debrid: true,
      proxy_capture_affinity: true,
      proxy_hosts_filter: "",
      dual_stack_failover: true,
      auto_discover_local_proxies: true,
      reconnect_enabled: false,
      reconnect_command: "",
      reconnect_wait_for_active: true,
      torrent_engine: "auto",
      torrent_upload_limit_kbps: 0,
      torrent_seed_ratio: 0.0,
      torrent_seed_time_mins: 0,
      torrent_max_peers: 100,
      torrent_listen_port: 6881,
      torrent_enable_dht: true,
      torrent_require_encryption: false,
      torrent_sequential: false,
    },
    proxies: [],
    proxySummary: { mode: "off", total_proxies: 0, enabled_proxies: 0, healthy_proxies: 0 },
    testingProxyIds: new Set(),
    testingAllProxies: false,
    scanningLocalProxies: false,
    reconnectingTest: false,
    clearProxiesConfirmUntil: 0,
    clearProxiesConfirmCount: 0,
    cmdPaletteOpen: false,
    cmdPaletteQuery: "",
    cmdPaletteIndex: 0,
    cmdPaletteOpenerEl: null,
    cmdPaletteFiltered: [],
    lastAppliedEffLang: "en",
    booted: false,
    downloads: [],
    grabbed: [],
    quotas: { hosts: [], active_cooldowns: 0, next_reset_seconds: 0 },
    quotaFilter: "all",
    searchQuotas: "",
    collapsedPackages: new Set(),
    dismissedPasswordPackages: new Set(),
    grabberRenderDeferred: false,
    clearDoneConfirmUntil: 0,
    clearDoneConfirmBtnId: null,
    clearDoneConfirmCount: 0,
    clearArchivePwConfirmUntil: 0,
    grabberClearConfirmUntil: 0,
    grabberClearConfirmCount: 0,
    showArchivePasswords: false,
    removeConfirmId: null,
    removeConfirmTimer: null,
    deleteConfirmTimer: null,
    modalOpenerEl: null,
    telemetryPopMode: null,
    telemetryPopAnchor: null,
    internalDragging: false,
    dragEnterDepth: 0,
    cookiesBrowsers: [],
    analyzingCount: 0,
    totalSpeedBps: 0,
    peakSpeedBps: 0,
    activeCount: 0,
    queuedCount: 0,
    diskFreeBytes: 0,
    diskTotalBytes: 0,
    speedHistory: new Array(60).fill(0),
    engines: [],
    torrentEngines: null,
    captureBrowsers: null,
    installedPackages: {},
    updaterData: null,
    updaterChecking: false,
    updatingNames: new Set(),
    updaterRestartBanner: false,
    updaterModalOpen: false,
    activeView: "downloads",
    settingsGroup: "all",
    filterStatus: "all",
    filterCategory: "all",
    sortDownloads: "queue",
    sortHistory: "newest",
    searchDownloads: "",
    searchGrabber: "",
    searchHistory: "",
    inspectedId: null,
    deleteConfirmId: null,
    shaExpected: "",
    shaComputingId: null,
    renderedDownloadIds: [],
    renderedHistorySig: "",
    renderedQuotaKeys: [],
    renderedInspectorId: null,
    renderedInspectorStatus: null,
    renderedInspectorCanVerify: false,
    renderedInspectorHasSha: false,
  };

  // ---------------- Helpers ----------------
  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function cssEsc(val) {
    const s = String(val ?? "");
    if (typeof CSS !== "undefined" && CSS && typeof CSS.escape === "function") {
      return CSS.escape(s);
    }
    return s.replace(/["\\]/g, "\\$&");
  }

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatFallback(template, vars) {
    const str = String(template ?? "");
    if (!vars || typeof vars !== "object") return str;
    return str.replace(/\{([a-zA-Z0-9_]+)\}/g, (match, token) =>
      Object.prototype.hasOwnProperty.call(vars, token) && vars[token] !== undefined && vars[token] !== null
        ? String(vars[token])
        : match
    );
  }

  const t = (key, fallback, vars) =>
    window.AetherI18n
      ? window.AetherI18n.t(key, vars, fallback)
      : formatFallback(fallback !== undefined ? fallback : key, vars);

  function redactProxyDisplay(raw) {
    return String(raw ?? "")
      .replace(/([a-zA-Z][a-zA-Z0-9+.-]*%3[aA]%2[fF]%2[fF])([^/\s]+?)%40/g, "$1***%40")
      .replace(/([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^/\s]+)@/g, "$1***@")
      .replace(/(^|[\s(["',;])([^/\s:@]+:[^/\s]+)@(?=[A-Za-z0-9.\[-])/g, "$1***@")
      .replace(/(^|[\s(["',;/])(\[[0-9a-fA-F:.]+\]|(?:\d{1,3}\.){3}\d{1,3}|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}|[A-Za-z][A-Za-z0-9_-]*):(\d{2,5}):([^\s:]+):([^\s]+)/g, "$1$2:$3:***");
  }

  function routeChipHtml(item) {
    if (!item || !item.route_label || !String(item.route_label).trim()) return "";
    if ((item.route_id || "direct") === "direct") return "";
    const cleanLabel = redactProxyDisplay(String(item.route_label).trim());
    const labelTxt = t("dl.card.via_route", "Via: {route}", { route: cleanLabel });
    return `<span class="chip chip-route" title="${esc(labelTxt)}">${esc(labelTxt)}</span>`;
  }

  function finiteNonNeg(val) {
    const n = Number(val);
    return Number.isFinite(n) && n > 0 ? n : 0;
  }

  function formatBytes(bytes) {
    const n = Number(bytes);
    if (!Number.isFinite(n) || n <= 0) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB"];
    let idx = 0;
    let val = n;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx++;
    }
    return `${val.toFixed(idx === 0 ? 0 : val >= 100 ? 0 : 1)} ${units[idx]}`;
  }

  function formatSpeed(bps) {
    return `${formatBytes(bps)}/s`;
  }

  function formatBitrate(kbps) {
    const n = Number(kbps);
    if (!Number.isFinite(n) || n <= 0) return "";
    if (n >= 1000) return `${(n / 1000).toFixed(1)} Mbps`;
    return `${Math.round(n)} kbps`;
  }

  function formatEta(secs) {
    const raw = Number(secs);
    if (!Number.isFinite(raw) || raw <= 0) return "--";
    const s = Math.floor(raw);
    if (s <= 0) return "--";
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const sec = s % 60;
    if (h > 0) return `${h}h ${m}m`;
    if (m > 0) return `${m}m ${sec}s`;
    return `${sec}s`;
  }

  function formatCountdown(secs) {
    const raw = Number(secs);
    const s = Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : 0;
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const sec = s % 60;
    const pad = (n) => String(n).padStart(2, "0");
    return h > 0 ? `${pad(h)}:${pad(m)}:${pad(sec)}` : `${pad(m)}:${pad(sec)}`;
  }

  const MAX_TORRENT_DROP_BYTES = 32 * 1024 * 1024;
  const MAX_TEXT_DROP_BYTES = 16 * 1024 * 1024;
  const UNSUPPORTED_BINARY_DROP_EXT_RE =
    /\.(iso|img|dmg|vhd|vhdx|qcow2|zip|rar|7z|tar|gz|tgz|bz2|tbz2|xz|txz|zst|lz4|cab|arj|mp4|mkv|webm|avi|mov|wmv|flv|m4v|ts|mts|m2ts|mpg|mpeg|mp3|flac|wav|m4a|ogg|opus|aac|wma|aiff|exe|msi|msix|deb|rpm|apk|aab|appimage|flatpak|snap|bin|run|pkg|dll|so|dylib|sys|pdf|epub|mobi|djvu|docx|xlsx|pptx|odt|ods|odp|sqlite|sqlite3|db|parquet|safetensors|gguf|onnx|pt|pth|whl|jar|war|png|jpe?g|gif|webp|bmp|tiff?|ico|psd|ai|heic|avif)$/i;
  const SUPPORTED_TEXT_DROP_EXT_RE = /\.(txt|urls|list|m3u8?|csv|tsv|html?|xhtml|md|markdown|log)$/i;

  function classifyDroppedFile(f) {
    const rawName = String((f && f.name) || "").trim();
    const lowName = rawName.toLowerCase();
    const rawSize = f && f.size !== undefined ? Number(f.size) : NaN;
    const hasValidSize = Number.isFinite(rawSize) && rawSize >= 0;
    const safeSize = hasValidSize ? rawSize : 0;
    const mime = String((f && f.type) || "").trim().toLowerCase();

    if (lowName.endsWith(".torrent") || mime === "application/x-bittorrent") {
      if (!hasValidSize || rawSize > MAX_TORRENT_DROP_BYTES) {
        return {
          kind: "too_large",
          limitBytes: MAX_TORRENT_DROP_BYTES,
          sizeBytes: safeSize,
          filename: rawName || "download.torrent",
        };
      }
      return {
        kind: "torrent",
        sizeBytes: safeSize,
        filename: rawName || "download.torrent",
      };
    }

    if (UNSUPPORTED_BINARY_DROP_EXT_RE.test(lowName)) {
      return {
        kind: "unsupported_binary",
        sizeBytes: safeSize,
        filename: rawName || "file",
      };
    }

    if (
      mime.startsWith("video/") ||
      mime.startsWith("audio/") ||
      mime.startsWith("image/") ||
      mime === "application/pdf" ||
      mime === "application/zip" ||
      mime === "application/x-rar-compressed" ||
      mime === "application/x-7z-compressed" ||
      mime === "application/x-iso9660-image" ||
      mime === "application/x-msdownload" ||
      mime === "application/x-executable"
    ) {
      return {
        kind: "unsupported_binary",
        sizeBytes: safeSize,
        filename: rawName || "file",
      };
    }

    const hasKnownTextExt = SUPPORTED_TEXT_DROP_EXT_RE.test(lowName);
    const hasAnyExt = /\.[a-z0-9]{1,12}$/i.test(lowName);
    const isTextMime = mime.startsWith("text/") || mime === "application/x-mpegurl" || mime === "application/vnd.apple.mpegurl";
    if (!hasKnownTextExt && !(isTextMime && (!hasAnyExt || !UNSUPPORTED_BINARY_DROP_EXT_RE.test(lowName)))) {
      return {
        kind: "unsupported_binary",
        sizeBytes: safeSize,
        filename: rawName || "file",
      };
    }

    if (!hasValidSize || rawSize > MAX_TEXT_DROP_BYTES) {
      return {
        kind: "too_large",
        limitBytes: MAX_TEXT_DROP_BYTES,
        sizeBytes: safeSize,
        filename: rawName || "links.txt",
      };
    }

    return {
      kind: "text",
      sizeBytes: safeSize,
      filename: rawName || "links.txt",
    };
  }

  async function readDroppedTextFile(f) {
    if (f && typeof f.arrayBuffer === "function" && typeof TextDecoder === "function") {
      const ab = await f.arrayBuffer();
      const buf = new Uint8Array(ab);
      if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
        return new TextDecoder("utf-16le").decode(buf);
      }
      if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
        return new TextDecoder("utf-16be").decode(buf);
      }
      const probeLen = Math.min(buf.length, 8192);
      for (let i = 0; i < probeLen; i++) {
        if (buf[i] === 0) return "\u0000";
      }
      return new TextDecoder("utf-8").decode(buf);
    }
    if (f && typeof f.text === "function") {
      return await f.text();
    }
    return await new Promise((resolve) => {
      try {
        const reader = new FileReader();
        reader.onload = () => resolve(typeof reader.result === "string" ? reader.result : "");
        reader.onerror = () => resolve("");
        reader.readAsText(f, "UTF-8");
      } catch (_) {
        resolve("");
      }
    });
  }

  function safeNumInput(el, min, max, fallback) {
    const raw = el ? String(el.value ?? "").trim() : "";
    if (!raw) {
      if (el) el.value = fallback;
      return fallback;
    }
    const n = Number(raw);
    if (!Number.isFinite(n)) {
      if (el) el.value = fallback;
      return fallback;
    }
    const clamped = Math.max(min, max !== null && max !== undefined ? Math.min(max, n) : n);
    if (el && Number(el.value) !== clamped) el.value = clamped;
    return clamped;
  }

  function setInputIfUnfocused(sel, val) {
    const el = $(sel);
    if (el && document.activeElement !== el) {
      el.value = val;
    }
  }

  function syncCookiesBrowserLabels() {
    const sel = $("#set-cookies-browser");
    if (!sel || !Array.isArray(state.cookiesBrowsers) || !state.cookiesBrowsers.length) return;
    const foundIds = new Set(state.cookiesBrowsers.map((b) => (typeof b === "string" ? b : b.id)));
    Array.from(sel.options).forEach((opt) => {
      if (opt.value === "none" || opt.value === "file") return;
      if (!opt.dataset.baseLabel) opt.dataset.baseLabel = opt.textContent;
      opt.textContent = foundIds.has(opt.value)
        ? t("settings.browser.detected", "{browser} (Detected)", { browser: opt.dataset.baseLabel })
        : opt.dataset.baseLabel;
    });
    if (sel._syncCustomLabel) sel._syncCustomLabel();
  }

  function formatDate(ts) {
    if (!ts) return "";
    return new Date(ts * 1000).toLocaleString();
  }

  function renderThumb(item) {
    if (item && item.thumbnail) {
      return `<img src="${esc(item.thumbnail)}" referrerpolicy="no-referrer" alt="" onerror="this.style.display='none';if(this.nextElementSibling)this.nextElementSibling.style.display='grid'" /><span class="thumb-fallback" style="display:none">${categoryIcon(item.category)}</span>`;
    }
    return categoryIcon(item ? item.category : "other");
  }

  function categoryIcon(cat) {
    switch (cat) {
      case "video":
        return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="5" width="14" height="14" rx="2"/><path d="m17 10 4-2.5v9L17 14"/></svg>`;
      case "audio":
        return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 18V5l12-2v13"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/></svg>`;
      case "archive":
        return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 7h16v12a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V7Z"/><path d="M3 7V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v2"/><path d="M10 12h4"/></svg>`;
      case "software":
        return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="m12 3 9 4.5-9 4.5-9-4.5L12 3Z"/><path d="m3 12 9 4.5 9-4.5"/><path d="m3 16.5 9 4.5 9-4.5"/></svg>`;
      case "image":
        return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="8.5" cy="9.5" r="1.5"/><path d="m21 15-5-5-11 10"/></svg>`;
      case "document":
        return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z"/><path d="M14 2v6h6M8 13h8M8 17h6"/></svg>`;
      default:
        return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 3v12m0 0-4-4m4 4 4-4"/><path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"/></svg>`;
    }
  }

  function canVerifyInApp(d) {
    if (!d) return false;
    if (d.engine === "http" || d.engine === "webkit") return true;
    if (d.engine === "ytdlp") {
      return /sign\s*in|bot|cookie|403|429|cloudflare|captcha|verify|login|challenge|human/i.test(String(d.error || ""));
    }
    return false;
  }

  function joinSavePath(saveDir, filename) {
    const dir = String(saveDir ?? "");
    const file = String(filename ?? "").replace(/^[\\/]+/, "");
    if (!dir) return file;
    if (!file) return dir;
    const isWin =
      dir.includes("\\") ||
      /^[A-Za-z]:/.test(dir) ||
      (state.app && state.app.platform === "windows");
    const sep = isWin ? "\\" : "/";
    if (/^[A-Za-z]:[\\/]*$/.test(dir)) {
      return `${dir.slice(0, 2)}\\${file}`;
    }
    if (/^\/+$/.test(dir)) {
      return `/${file}`;
    }
    const cleanDir = dir.replace(/[\\/]+$/, "");
    return `${cleanDir}${sep}${file}`;
  }

  function normalizeSaveDirForCompare(rawPath) {
    const raw = String(rawPath ?? "").trim();
    if (!raw) return "";
    const isWin =
      raw.includes("\\") ||
      /^[A-Za-z]:/.test(raw) ||
      (state.app && state.app.platform === "windows");
    if (isWin) {
      const unified = raw.replace(/\//g, "\\");
      const trimmed = /^[A-Za-z]:\\+$/.test(unified)
        ? `${unified.slice(0, 2)}\\`
        : unified.replace(/\\+$/, "");
      return trimmed.toLowerCase();
    }
    return /^\/+$/.test(raw) ? "/" : raw.replace(/\/+$/, "");
  }

  function sameSaveDir(a, b) {
    return normalizeSaveDirForCompare(a) === normalizeSaveDirForCompare(b);
  }

  function downloadFolderTarget(item) {
    if (!item) return state.settings.download_dir || "";
    if ((item.status === "completed" || item.status === "seeding") && item.save_dir && item.filename) {
      return joinSavePath(item.save_dir, item.filename);
    }
    return item.save_dir || state.settings.download_dir || "";
  }

  function primaryActionButtonHtml(d) {
    if (d.status === "extracting") {
      return "";
    }
    if (d.status === "seeding") {
      return `<button class="glass-btn subtle compact-btn" data-dl-act="stop-seeding" data-id="${esc(d.id)}" title="Finish torrent and stop seeding">${esc(t("dl.card.stop_seeding", "Stop Seeding"))}</button>`;
    }
    if (d.status === "downloading" || d.status === "queued") {
      const moveTopBtn = d.status === "queued"
        ? `<button class="icon-btn dl-move-top-btn" data-dl-act="move-top" data-id="${esc(d.id)}" title="${esc(t("ctx.move_top", "Move to Top of Queue"))}">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M12 19V5m0 0-5 5m5-5 5 5" stroke-linecap="round" stroke-linejoin="round"/></svg>
          </button>`
        : "";
      return `${moveTopBtn}<button class="icon-btn" data-dl-act="pause" data-id="${esc(d.id)}" title="${esc(t("inspector.pause", "Pause"))}">
        <svg viewBox="0 0 24 24" fill="currentColor"><rect x="6" y="5" width="4" height="14" rx="1"/><rect x="14" y="5" width="4" height="14" rx="1"/></svg>
      </button>`;
    }
    if (d.status === "paused") {
      if (d.engine === "webkit") {
        return `<button class="glass-btn subtle compact-btn" data-dl-act="verify-app" data-id="${esc(d.id)}" title="Re-verify &amp; capture inside AetherDL browser window">${esc(t("dl.card.verify_in_app", "Verify in App"))}</button>`;
      }
      return `<button class="icon-btn" data-dl-act="resume" data-id="${esc(d.id)}" title="${esc(t("inspector.resume", "Resume"))}">
        <svg viewBox="0 0 24 24" fill="currentColor"><path d="M8 5v14l11-7z"/></svg>
      </button>`;
    }
    if (d.status === "failed") {
      const capBtn = canVerifyInApp(d)
        ? `<button class="glass-btn subtle compact-btn" data-dl-act="verify-app" data-id="${esc(d.id)}" title="Verify / capture inside AetherDL browser window">${esc(t("dl.card.verify_in_app", "Verify in App"))}</button>`
        : "";
      const retryBtn = d.engine !== "webkit"
        ? `<button class="icon-btn" data-dl-act="retry" data-id="${esc(d.id)}" title="${esc(t("inspector.retry", "Retry"))}">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/></svg>
          </button>`
        : "";
      return `${capBtn}${retryBtn}`;
    }
    return `<button class="icon-btn" data-dl-act="open-file" data-id="${esc(d.id)}" title="${esc(t("inspector.open_file", "Open File"))}">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 3h7v7m0-7L10 14"/><path d="M19 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2h6"/></svg>
    </button>`;
  }

  const activeToastDismissers = new Map();
  const ephemeralToasts = [];

  function dismissToastByKey(key) {
    if (!key) return;
    const fn = activeToastDismissers.get(key);
    if (fn) {
      activeToastDismissers.delete(key);
      fn();
    }
  }

  function showToast(title, message = "", type = "info", opts = null) {
    const stack = $("#toast-stack");
    if (!stack) return;
    const toastKey = opts && opts.key ? String(opts.key) : "";
    if (toastKey) dismissToastByKey(toastKey);
    const el = document.createElement("div");
    const onClick = opts && typeof opts.onClick === "function" ? opts.onClick : null;
    const hint = opts && opts.hint ? opts.hint : "";
    const persistent = !!(opts && opts.persistent);
    const dismissOnClick = opts && opts.dismissOnClick !== undefined ? !!opts.dismissOnClick : !persistent;
    const safeMsg = message ? redactProxyDisplay(message) : "";
    el.className = `toast ${type}${onClick ? " clickable" : ""}${persistent ? " persistent" : ""}`;
    el.innerHTML = `
      <div class="toast-head">
        <div class="toast-title">${esc(redactProxyDisplay(title))}</div>
        ${persistent ? `<button type="button" class="toast-close" title="Dismiss">×</button>` : ""}
      </div>
      ${safeMsg ? `<div class="toast-msg">${esc(safeMsg)}</div>` : ""}
      ${hint ? `<div class="toast-hint">${esc(hint)}</div>` : ""}`;
    let dismissed = false;
    let dismissTimer = null;
    let remainingMs = onClick ? 4800 : 3600;
    let timerStartedAt = 0;
    const epEntry = { dismiss: null, hovered: false };
    const dismiss = () => {
      if (dismissed) return;
      dismissed = true;
      if (dismissTimer) {
        clearTimeout(dismissTimer);
        dismissTimer = null;
      }
      const epIdx = ephemeralToasts.indexOf(epEntry);
      if (epIdx !== -1) ephemeralToasts.splice(epIdx, 1);
      if (toastKey && activeToastDismissers.get(toastKey) === dismiss) {
        activeToastDismissers.delete(toastKey);
      }
      el.style.opacity = "0";
      el.style.transform = "translateY(8px)";
      el.style.transition = "all 0.25s ease";
      setTimeout(() => el.remove(), 260);
    };
    epEntry.dismiss = dismiss;
    if (toastKey) activeToastDismissers.set(toastKey, dismiss);
    const closeBtn = el.querySelector(".toast-close");
    if (closeBtn) {
      closeBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        dismiss();
      });
    }
    if (onClick) {
      el.addEventListener("click", () => {
        onClick();
        if (dismissOnClick) dismiss();
      });
    }
    if (!persistent) {
      while (ephemeralToasts.length >= 4) {
        const evictIdx = ephemeralToasts.findIndex((item) => !item.hovered);
        const [evicted] = ephemeralToasts.splice(evictIdx !== -1 ? evictIdx : 0, 1);
        if (evicted && evicted.dismiss) evicted.dismiss();
      }
      ephemeralToasts.push(epEntry);
      const startTimer = () => {
        timerStartedAt = Date.now();
        dismissTimer = setTimeout(dismiss, Math.max(400, remainingMs));
      };
      el.addEventListener("mouseenter", () => {
        epEntry.hovered = true;
        if (dismissTimer) {
          clearTimeout(dismissTimer);
          dismissTimer = null;
          remainingMs = Math.max(800, remainingMs - (Date.now() - timerStartedAt));
        }
      });
      el.addEventListener("mouseleave", () => {
        epEntry.hovered = false;
        if (!dismissed && !dismissTimer) startTimer();
      });
      startTimer();
    }
    stack.appendChild(el);
  }

  // ---------------- Custom Liquid Glass Popover Select System ----------------
  let activeSelectTrigger = null;

  function closeSelectPortal() {
    const portal = $("#glass-select-portal");
    if (portal) portal.classList.add("hidden");
    if (activeSelectTrigger) {
      activeSelectTrigger.classList.remove("open");
      activeSelectTrigger = null;
    }
  }

  function syncCookiesUi() {
    const src = state.settings.cookies_browser || "none";
    $("#cookies-file-row").classList.toggle("hidden", src !== "file");
    $("#cookies-test-row").classList.toggle("hidden", src === "none");
  }

  function engineLabel(item) {
    switch (item.engine) {
      case "torrent":
        return "BitTorrent Engine";
      case "mega":
        return "Native MEGA AES-CTR";
      case "ytdlp":
        return "yt-dlp Media Engine";
      case "ftp":
        return "FTP / FTPS Engine";
      case "data":
        return "Data URI Decoder";
      case "webkit":
        return "Browser Capture Stream";
      default:
        return item.quality_label === "Debrid Direct"
          ? "Debrid Multi-Chunk"
          : item.supports_range
            ? "Multi-Chunk HTTP"
            : "HTTP Stream";
    }
  }

  function syncDebridUi() {
    const prov = state.settings.debrid_provider || "none";
    const row = $("#debrid-key-row");
    if (row) row.classList.toggle("hidden", prov === "none");
    const keyInput = $("#set-debrid-api-key");
    if (keyInput) {
      const placeholders = {
        alldebrid: "Paste AllDebrid API key (alldebrid.com/apikeys)…",
        realdebrid: "Paste Real-Debrid API token (real-debrid.com/apitoken)…",
        debridlink: "Paste Debrid-Link API key (debrid-link.com/webapp/apikey)…",
        premiumize: "Paste Premiumize API key (premiumize.me/account)…",
        torbox: "Paste TorBox API key (torbox.app/settings)…",
      };
      keyInput.placeholder = placeholders[prov] || "Paste API key…";
    }
  }

  function setCookiesStatus(text, kind) {
    const el = $("#cookies-status");
    el.textContent = text;
    el.style.color = kind === "ok" ? "var(--accent-emerald)" : kind === "bad" ? "var(--accent-rose)" : "";
  }

  function testCookies() {
    setCookiesStatus(t("settings.browser.reading_cookies", "Reading cookies…"), "");
    callBackend("cookies_test", { source: state.settings.cookies_browser, file: state.settings.cookies_file || "" })
      .then((res) => setCookiesStatus(res.message, res.ok ? "ok" : "bad"))
      .catch((err) => setCookiesStatus(redactProxyDisplay(err.message), "bad"));
  }

  function enhanceSelect(selectEl) {
    if (!selectEl || selectEl.dataset.enhanced === "1") return;
    selectEl.dataset.enhanced = "1";
    selectEl.classList.add("native-enhanced");
    selectEl.tabIndex = -1;
    selectEl.setAttribute("aria-hidden", "true");

    const trigger = document.createElement("button");
    trigger.type = "button";
    const isCompact = selectEl.dataset.compact === "true";
    trigger.className = `custom-select-trigger${isCompact ? " compact" : ""}`;
    if (selectEl.classList.contains("hidden")) trigger.classList.add("hidden");
    const baseTitle = selectEl.title || "";
    trigger.title = baseTitle;

    const updateLabel = () => {
      const opt = selectEl.options[selectEl.selectedIndex] || selectEl.options[0];
      const optText = opt ? opt.textContent : "";
      trigger.textContent = optText;
      trigger.title = selectEl.title || baseTitle || optText;
      const isHidden = selectEl.classList.contains("hidden");
      trigger.classList.toggle("hidden", isHidden);
      if (isHidden && activeSelectTrigger === trigger) {
        closeSelectPortal();
      }
    };
    updateLabel();
    selectEl._syncCustomLabel = updateLabel;

    trigger.addEventListener("click", (e) => {
      e.stopPropagation();
      closeContextMenu();
      closeAllMenus();
      closeTelemetryPopover();
      const portal = $("#glass-select-portal");
      if (activeSelectTrigger === trigger && !portal.classList.contains("hidden")) {
        closeSelectPortal();
        return;
      }
      closeSelectPortal();
      activeSelectTrigger = trigger;
      trigger.classList.add("open");

      portal.innerHTML = Array.from(selectEl.options)
        .filter((o) => o.value !== "")
        .map((o) => `
          <button type="button" class="portal-opt ${o.value === selectEl.value ? "selected" : ""} ${o.disabled ? "disabled" : ""}" data-val="${esc(o.value)}" ${o.disabled ? `disabled title="${esc(o.title || t("common.unavailable", "Not available"))}"` : ""}>
            <span>${esc(o.textContent)}</span>
            ${o.value === selectEl.value ? "<span>✓</span>" : o.disabled ? `<span class="opt-note">${esc((o.dataset && o.dataset.disabledLabel) || t("common.unavailable", "Unavailable"))}</span>` : ""}
          </button>`)
        .join("");

      portal.style.left = "0px";
      portal.style.top = "0px";
      portal.scrollTop = 0;
      portal.classList.remove("hidden");
      const shellRect = $("#window-shell").getBoundingClientRect();
      const rect = trigger.getBoundingClientRect();
      const minPopW = trigger.classList.contains("compact") ? 120 : 196;
      const pWidth = Math.max(rect.width, minPopW);
      portal.style.minWidth = `${pWidth}px`;
      const actualW = Math.max(pWidth, portal.offsetWidth || pWidth);
      let left = rect.left - shellRect.left;
      if (left + actualW > shellRect.width - 12) left = shellRect.width - actualW - 12;
      let top = rect.bottom - shellRect.top + 6;
      const pHeight = portal.offsetHeight || 220;
      if (top + pHeight > shellRect.height - 12) {
        top = Math.max(12, rect.top - shellRect.top - pHeight - 6);
      }
      portal.style.left = `${Math.max(12, left)}px`;
      portal.style.top = `${top}px`;

      portal.querySelectorAll(".portal-opt").forEach((btn) => {
        btn.addEventListener("click", (ev) => {
          ev.stopPropagation();
          selectEl.value = btn.dataset.val;
          updateLabel();
          closeSelectPortal();
          trigger.focus();
          selectEl.dispatchEvent(new Event("change", { bubbles: true }));
        });
      });
      const enabledOpts = Array.from(portal.querySelectorAll(".portal-opt:not(:disabled)"));
      const curIdx = Math.max(0, enabledOpts.findIndex((b) => b.classList.contains("selected")));
      if (enabledOpts[curIdx]) {
        enabledOpts[curIdx].classList.add("kb-active");
        enabledOpts[curIdx].focus();
      }
    });

    trigger.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown" || e.key === "ArrowUp" || e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        trigger.click();
      }
    });

    selectEl.insertAdjacentElement("afterend", trigger);
    selectEl._customTrigger = trigger;
  }

  function syncAllCustomSelects() {
    $$("select[data-custom-select='true']").forEach((sel) => {
      enhanceSelect(sel);
      if (sel._syncCustomLabel) sel._syncCustomLabel();
    });
  }

  // ---------------- Custom Liquid Glass Context Menu ----------------
  function closeContextMenu() {
    const cm = $("#context-menu");
    if (cm) cm.classList.add("hidden");
  }

  function showContextMenu(x, y, items) {
    closeAllMenus();
    closeSelectPortal();
    closeTelemetryPopover();
    const cm = $("#context-menu");
    cm.innerHTML = items
      .map((it) =>
        it.sep
          ? `<div class="menu-sep"></div>`
          : `<button type="button" class="ctx-item ${it.danger ? "danger" : ""}" data-ctx-idx="${it.idx}">
               <span>${esc(it.label)}</span>
               ${it.hint ? `<span style="font-size:11px;color:var(--text-muted)">${esc(it.hint)}</span>` : ""}
             </button>`
      )
      .join("");
    cm.style.left = "0px";
    cm.style.top = "0px";
    cm.scrollTop = 0;
    cm.classList.remove("hidden");

    const shellRect = $("#window-shell").getBoundingClientRect();
    const w = cm.offsetWidth || 210;
    const h = cm.offsetHeight || 200;
    const left = Math.min(x - shellRect.left, shellRect.width - w - 12);
    const top = Math.min(y - shellRect.top, shellRect.height - h - 12);
    cm.style.left = `${Math.max(10, left)}px`;
    cm.style.top = `${Math.max(10, top)}px`;

    const ctxBtns = Array.from(cm.querySelectorAll("[data-ctx-idx]"));
    ctxBtns.forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        const idx = Number(btn.dataset.ctxIdx);
        closeContextMenu();
        const entry = items.find((i) => i.idx === idx);
        if (entry && entry.run) entry.run();
      });
    });
    if (ctxBtns[0] && typeof ctxBtns[0].focus === "function") {
      try {
        ctxBtns[0].focus({ preventScroll: true });
      } catch (_) {}
    }
  }

  // ---------------- Telemetry Inline Quick Popover ----------------
  function closeTelemetryPopover(restoreFocus = false) {
    const prevAnchor = state.telemetryPopAnchor;
    state.telemetryPopMode = null;
    state.telemetryPopAnchor = null;
    const pop = $("#telemetry-popover");
    if (pop) pop.classList.add("hidden");
    if (restoreFocus && prevAnchor && prevAnchor.isConnected !== false && prevAnchor.offsetParent !== null && typeof prevAnchor.focus === "function") {
      try {
        prevAnchor.focus({ preventScroll: true });
      } catch (_) {}
    }
  }

  function openTelemetryPopover(mode, anchorEl) {
    const pop = $("#telemetry-popover");
    if (!pop || !anchorEl) return;
    if (state.telemetryPopMode === mode && !pop.classList.contains("hidden")) {
      closeTelemetryPopover();
      return;
    }
    closeAllMenus();
    closeSelectPortal();
    closeContextMenu();
    state.telemetryPopMode = mode;
    state.telemetryPopAnchor = anchorEl;

    if (mode === "speed") {
      const curKbps = Number(state.settings.speed_limit_kbps || 0);
      const presets = [
        [0, t("common.unlimited", "Unlimited")],
        [20480, "20 MB/s"],
        [10240, "10 MB/s"],
        [5120, "5 MB/s"],
        [2048, "2 MB/s"],
        [1024, "1 MB/s"],
      ];
      pop.innerHTML = `
        <div class="telemetry-pop-title">${esc(t("tpop.speed_title", "Global Speed Limit"))}</div>
        <div class="telemetry-pop-grid">
          ${presets.map(([kbps, lbl]) => `<button type="button" class="menu-pill${curKbps === kbps ? " active" : ""}" data-tpop-speed="${kbps}">${esc(lbl)}</button>`).join("")}
        </div>
        <div class="telemetry-pop-custom">
          <input type="number" id="tpop-custom-kbps" class="glass-input" min="0" step="256" placeholder="${esc(t("tpop.custom_placeholder", "Custom KB/s (0 = max)"))}" value="${curKbps > 0 ? curKbps : ""}" />
          <button type="button" class="glass-btn subtle compact-btn" id="btn-tpop-apply-speed">${esc(t("tpop.apply", "Apply"))}</button>
        </div>
        <div class="telemetry-pop-foot">
          <button type="button" class="telemetry-link" id="btn-tpop-open-settings">${esc(t("tpop.all_speed", "All Speed Settings →"))}</button>
        </div>`;
    } else if (mode === "slots") {
      const curSlots = Number(state.settings.max_concurrent || 3);
      const presets = [1, 2, 3, 4, 6, 8, 10];
      pop.innerHTML = `
        <div class="telemetry-pop-title">${esc(t("settings.speed.max_concurrent", "Max Concurrent Downloads"))}</div>
        <div class="telemetry-pop-grid">
          ${presets.map((n) => `<button type="button" class="menu-pill${curSlots === n ? " active" : ""}" data-tpop-slots="${n}">${n}</button>`).join("")}
        </div>
        <div class="telemetry-pop-foot">
          <button type="button" class="telemetry-link" id="btn-tpop-open-settings">${esc(t("tpop.all_slots", "All Queue Settings →"))}</button>
        </div>`;
    }

    pop.style.left = "0px";
    pop.style.top = "0px";
    pop.classList.remove("hidden");
    const shellRect = $("#window-shell").getBoundingClientRect();
    const rect = anchorEl.getBoundingClientRect();
    const pW = pop.offsetWidth || 260;
    const pH = pop.offsetHeight || 150;
    let left = rect.left - shellRect.left;
    if (left + pW > shellRect.width - 12) left = shellRect.width - pW - 12;
    const top = Math.max(12, rect.top - shellRect.top - pH - 8);
    pop.style.left = `${Math.max(12, left)}px`;
    pop.style.top = `${top}px`;

    const firstPopCtrl = pop.querySelector(".menu-pill.active, .menu-pill, input, button");
    if (firstPopCtrl && typeof firstPopCtrl.focus === "function") {
      try {
        firstPopCtrl.focus({ preventScroll: true });
      } catch (_) {}
    }

    pop.querySelectorAll("[data-tpop-speed]").forEach((btn) => {
      btn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        updateSetting({ speed_limit_kbps: Number(btn.dataset.tpopSpeed) });
        closeTelemetryPopover(true);
      });
    });
    pop.querySelectorAll("[data-tpop-slots]").forEach((btn) => {
      btn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        updateSetting({ max_concurrent: Number(btn.dataset.tpopSlots) });
        closeTelemetryPopover(true);
      });
    });
    const customIn = $("#tpop-custom-kbps");
    const applyBtn = $("#btn-tpop-apply-speed");
    if (applyBtn && customIn) {
      const applyCustom = () => {
        updateSetting({ speed_limit_kbps: safeNumInput(customIn, 0, null, 0) });
        closeTelemetryPopover(true);
      };
      applyBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        applyCustom();
      });
      customIn.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter") {
          ev.preventDefault();
          applyCustom();
        }
      });
    }
    const openSetBtn = $("#btn-tpop-open-settings");
    if (openSetBtn) {
      openSetBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        const targetSel = mode === "slots" ? "#set-max-concurrent" : "#set-speed-limit";
        closeTelemetryPopover();
        switchView("settings");
        setSettingsGroup("general");
        const target = $(targetSel);
        if (target && typeof target.focus === "function") target.focus();
      });
    }
  }

  // ---------------- Theme, Language & Visual Settings ----------------
  function syncMaximizeButtonLabel() {
    const maxBtn = $("#btn-win-max");
    if (!maxBtn) return;
    const isMax = document.documentElement.classList.contains("is-maximized");
    const label = isMax ? t("win.restore", "Restore") : t("win.maximize", "Maximize");
    maxBtn.title = label;
    maxBtn.setAttribute("aria-label", label);
  }

  function applyLanguageIfChanged(forceDom = false) {
    if (!window.AetherI18n) return false;
    const wanted = state.settings.language || "auto";
    const prevSetting = window.AetherI18n.getLanguage();
    const prevEff = state.lastAppliedEffLang;
    if (!forceDom && prevEff && wanted === prevSetting) {
      return false;
    }
    const nextEff = window.AetherI18n.setLanguage(wanted);
    const changed = nextEff !== prevEff || wanted !== prevSetting || forceDom;
    state.lastAppliedEffLang = nextEff;
    syncMaximizeButtonLabel();
    return changed;
  }

  function applyVisualSettings() {
    const langChanged = applyLanguageIfChanged(false);
    const html = document.documentElement;
    syncPlatformDataset();
    const nextTheme = state.settings.theme || "dark";
    const nextGlow = state.settings.glow_intensity || "vivid";
    const nextDensity = state.settings.card_density || "comfortable";
    if (html.getAttribute("data-theme") !== nextTheme) html.setAttribute("data-theme", nextTheme);
    if (html.getAttribute("data-glow") !== nextGlow) html.setAttribute("data-glow", nextGlow);
    if (html.getAttribute("data-density") !== nextDensity) html.setAttribute("data-density", nextDensity);

    const isDark = nextTheme !== "light";
    const nextThemeLabel = isDark ? t("theme.dark_short", "Dark") : t("theme.light_short", "Light");
    const themeLblEl = $("#theme-label-text");
    if (themeLblEl && themeLblEl.textContent !== nextThemeLabel) themeLblEl.textContent = nextThemeLabel;
    const themeIconSlot = $("#theme-icon-slot");
    const iconKind = isDark ? "dark" : "light";
    if (themeIconSlot && themeIconSlot.dataset && themeIconSlot.dataset.iconKind !== iconKind) {
      themeIconSlot.dataset.iconKind = iconKind;
      themeIconSlot.innerHTML = isDark
        ? `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>`
        : `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2M4.93 19.07l1.41-1.41m11.32-11.32 1.41-1.41"/></svg>`;
    } else if (themeIconSlot && !themeIconSlot.dataset) {
      themeIconSlot.innerHTML = isDark
        ? `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>`
        : `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2M4.93 19.07l1.41-1.41m11.32-11.32 1.41-1.41"/></svg>`;
    }

    $("#menu-check-extract").classList.toggle("on", !!state.settings.auto_extract);
    $("#menu-check-clip").classList.toggle("on", !!state.settings.clipboard_monitor);
    $("#menu-check-deep").classList.toggle("on", !!state.settings.deep_page_scan);
    $("#menu-check-autodirect").classList.toggle("on", !!state.settings.auto_start_direct);
    $("#menu-check-graph").classList.toggle("on", !!state.settings.show_speed_graph);

    $$("[data-speed]").forEach((btn) => {
      btn.classList.toggle("active", Number(btn.dataset.speed) === Number(state.settings.speed_limit_kbps));
    });
    $$("[data-glow-opt]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.glowOpt === state.settings.glow_intensity);
    });
    $$("[data-density-opt]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.densityOpt === state.settings.card_density);
    });
    $$("[data-theme-pick]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.themePick === state.settings.theme);
    });

    $("#clip-indicator").classList.toggle("on", !!state.settings.clipboard_monitor);
    const clipPill = $("#clip-switch-pill");
    if (clipPill) clipPill.classList.toggle("on", !!state.settings.clipboard_monitor);
    $("#clip-status-label").textContent = state.settings.clipboard_monitor
      ? t("sidebar.clip_active", "Active")
      : t("sidebar.clip_paused", "Paused");
    $("#speed-widget").classList.toggle("hidden", !state.settings.show_speed_graph);

    syncSettingsForm();
    renderTelemetry();

    if (langChanged && state.booted) {
      // data-i18n DOM re-translation overwrites armed "Confirm…?" labels; disarm so state never desyncs from UI.
      resetAllArmedConfirms();
      state.renderedDownloadIds = [];
      state.renderedHistorySig = "";
      state.renderedQuotaKeys = [];
      state.renderedInspectorId = null;
      syncOmnibarEmptyState();
      renderThroughput();
      updateBadges();
      renderDownloads();
      renderGrabber(true);
      renderHistory();
      renderQuotasView();
      if (state.inspectedId) renderInspector(true);
      if (state.cmdPaletteOpen) renderCommandPalette();
      if (state.activeView === "settings") rebalanceSettingsMasonry();
    }
  }

  function normalizePlatform(raw) {
    const s = String(raw || "").trim().toLowerCase();
    return s === "windows" || s === "win32" ? "windows" : "linux";
  }

  function syncPlatformDataset() {
    const plat = normalizePlatform(state.app && state.app.platform);
    if (state.app) state.app.platform = plat;
    if (typeof document !== "undefined" && document.documentElement && document.documentElement.dataset) {
      if (document.documentElement.dataset.platform !== plat) {
        document.documentElement.dataset.platform = plat;
      }
    }
    return plat;
  }

  function syncTorrentEngineUi() {
    const sel = $("#set-torrent-engine");
    const sub = $("#torrent-engine-sub");
    const badge = $("#torrent-engine-badge");
    const info = state.torrentEngines;
    if (!info || !Array.isArray(info.engines)) {
      if (badge) {
        const btEng = (state.engines || []).find((e) => (e.name || "").includes("BitTorrent Engine"));
        if (btEng) {
          const shortBt = btEng.name.replace("BitTorrent Engine (", "").replace(")", "");
          badge.textContent = btEng.available
            ? t("settings.torrent.ready_badge", "{name} ready", { name: shortBt })
            : t("settings.torrent.missing_badge", "Engine missing");
          badge.className = `engine-mini-pill ${btEng.available ? "ready" : "missing"}`;
        }
      }
      return;
    }

    const list = info.engines;
    const avail = list.filter((e) => e.available);
    const unavail = list.filter((e) => !e.available);
    const bestObj = list.find((e) => e.id === info.best_engine);
    const activeObj = list.find((e) => e.id === info.active_engine);

    if (sel) {
      sel.innerHTML = "";
      const autoOpt = document.createElement("option");
      autoOpt.value = "auto";
      autoOpt.textContent = bestObj
        ? t("settings.browser.auto_named", "Auto — {name}", { name: bestObj.short_name })
        : t("settings.torrent.auto_no_engine", "Auto (No engine installed)");
      sel.appendChild(autoOpt);

      avail.forEach((eng) => {
        const opt = document.createElement("option");
        opt.value = eng.id;
        opt.textContent = `${eng.name}${eng.recommended ? t("settings.browser.best_tag", " (Best)") : ""}`;
        opt.title = `${eng.version} — ${eng.note || ""}`;
        sel.appendChild(opt);
      });

      unavail.forEach((eng) => {
        const opt = document.createElement("option");
        opt.value = eng.id;
        opt.disabled = true;
        opt.dataset.disabledLabel = t("updater.not_installed", "Not installed");
        opt.textContent = eng.name;
        opt.title = eng.note || eng.install_hint || t("updater.not_installed", "Not installed on this machine");
        sel.appendChild(opt);
      });

      const wanted = state.settings.torrent_engine || "auto";
      const canUseWanted = wanted === "auto" || avail.some((e) => e.id === wanted);
      sel.value = canUseWanted ? wanted : "auto";
      if (sel._syncCustomLabel) sel._syncCustomLabel();
    }

    if (badge) {
      if (activeObj && activeObj.available) {
        badge.textContent = t("settings.torrent.ready_badge", "{name} ready", { name: activeObj.short_name });
        badge.className = "engine-mini-pill ready";
      } else {
        badge.textContent = t("settings.torrent.missing_badge", "Engine missing");
        badge.className = "engine-mini-pill missing";
      }
    }

    if (sub) {
      const sysLibs = info.system_libs || {};
      if (activeObj && activeObj.available) {
        let extra = "";
        if (sysLibs.rasterbar_so && activeObj.id !== "libtorrent" && !avail.some((e) => e.id === "libtorrent")) {
          extra = " • libtorrent-rasterbar C++ lib detected (install python3-libtorrent to use directly)";
        } else if (sysLibs.rakshasa_so && !avail.some((e) => e.id === "rtorrent")) {
          extra = " • libtorrent-rakshasa C++ lib detected (install rtorrent to use)";
        }
        const baseActive = window.AetherI18n
          ? t("settings.torrent.active_sub", "Active: {name} ({ver}) • {count} engine(s) installed", {
              name: activeObj.short_name,
              ver: activeObj.version,
              count: avail.length,
            })
          : `Active: ${activeObj.short_name} (${activeObj.version}) • ${avail.length} engine${avail.length > 1 ? "s" : ""} installed`;
        sub.textContent = `${baseActive}${extra}`;
      } else {
        sub.textContent = syncPlatformDataset() === "windows"
          ? t("settings.torrent.none_sub_win", "No BitTorrent engine found — install qBittorrent, Transmission, or aria2 (winget install Aria2.Aria2)")
          : t("settings.torrent.none_sub", "No BitTorrent engine found — install libtorrent, qBittorrent, Transmission, rTorrent, or aria2");
      }
    }
  }

  function syncCaptureBrowserUi() {
    const info = state.captureBrowsers;
    const sel = $("#set-capture-browser");
    const sub = $("#capture-browser-sub");
    if (!info || !Array.isArray(info.browsers)) {
      if (sel && sel._syncCustomLabel) sel._syncCustomLabel();
      return;
    }
    const browsers = info.browsers;
    const avail = browsers.filter((b) => b.available);
    const unavail = browsers.filter((b) => !b.available);
    const bestObj = browsers.find((b) => b.id === info.best_browser);
    const activeObj = browsers.find((b) => b.id === info.active_browser);

    if (sel) {
      sel.innerHTML = "";
      const autoOpt = document.createElement("option");
      autoOpt.value = "auto";
      autoOpt.textContent = bestObj
        ? t("settings.browser.auto_named", "Auto — {name}", { name: bestObj.short_name })
        : t("settings.browser.auto_best", "Auto (Best Available)");
      sel.appendChild(autoOpt);

      avail.forEach((br) => {
        const opt = document.createElement("option");
        opt.value = br.id;
        opt.textContent = `${br.name}${br.recommended && br.id !== "webkit" ? t("settings.browser.best_tag", " (Best)") : ""}`;
        opt.title = br.note || "";
        sel.appendChild(opt);
      });

      unavail.forEach((br) => {
        const opt = document.createElement("option");
        opt.value = br.id;
        opt.disabled = true;
        opt.dataset.disabledLabel = t("updater.not_installed", "Not installed");
        opt.textContent = br.name;
        opt.title = br.note || t("updater.not_installed", "Not installed");
        sel.appendChild(opt);
      });

      const wanted = state.settings.capture_browser || "auto";
      const canUse = wanted === "auto" || avail.some((b) => b.id === wanted);
      sel.value = canUse ? wanted : "auto";
      if (sel._syncCustomLabel) sel._syncCustomLabel();
    }

    if (sub && activeObj) {
      if (activeObj.id !== "webkit") {
        sub.textContent = t(
          "settings.browser.active_chromium_sub",
          "Active: {name} • Full Cloudflare Turnstile support; closes automatically once download starts",
          { name: activeObj.name }
        );
      } else {
        sub.textContent = t(
          "settings.browser.active_webkit_sub",
          "Active: Built-in WebKitGTK • Install Chrome, Chromium, or Brave for strictest Cloudflare sites"
        );
      }
    }
  }

  function renderArchivePasswordsList() {
    const listEl = $("#archive-pw-list");
    const countEl = $("#archive-pw-count");
    const clearBtn = $("#btn-clear-archive-pw");
    const maskBtn = $("#btn-toggle-archive-pw-mask");
    if (!listEl) return;
    const pwds = Array.isArray(state.settings.archive_passwords) ? state.settings.archive_passwords : [];
    if (!pwds.length) {
      state.showArchivePasswords = false;
      resetClearArchivePwConfirm();
    }
    if (countEl) countEl.textContent = t("settings.pw.saved_count", "{count} saved", { count: pwds.length });
    if (clearBtn) clearBtn.classList.toggle("hidden", pwds.length === 0);
    if (maskBtn) {
      maskBtn.classList.toggle("hidden", pwds.length === 0);
      maskBtn.textContent = state.showArchivePasswords ? t("common.hide", "Hide") : t("common.show", "Show");
    }
    if (!pwds.length) {
      listEl.innerHTML = `<div class="archive-pw-empty">${esc(t("settings.pw.empty", "No archive passwords saved yet."))}</div>`;
      return;
    }
    listEl.innerHTML = pwds
      .map(
        (pw, idx) => `
          <span class="archive-pw-chip">
            <span class="archive-pw-text" title="${state.showArchivePasswords ? esc(pw) : "Click Show to reveal saved passwords"}">${state.showArchivePasswords ? esc(pw) : "••••••"}</span>
            <button type="button" class="archive-pw-rm" data-rm-pw-idx="${idx}" title="Remove password">×</button>
          </span>`
      )
      .join("");
    listEl.querySelectorAll("[data-rm-pw-idx]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const idx = Number(btn.dataset.rmPwIdx);
        const cur = Array.isArray(state.settings.archive_passwords) ? state.settings.archive_passwords : [];
        const next = cur.filter((_, i) => i !== idx);
        updateSetting({ archive_passwords: next });
      });
    });
  }

  function addArchivePasswordsFromInput() {
    const inp = $("#set-archive-pw-input");
    if (!inp) return;
    const raw = inp.value || "";
    const parts = /[\r\n]/.test(raw)
      ? raw.split(/\r?\n/).filter((s) => s.length > 0 && s.trim().length > 0)
      : (raw.trim().length > 0 ? [raw] : []);
    if (!parts.length) return;
    const cur = Array.isArray(state.settings.archive_passwords) ? state.settings.archive_passwords.slice() : [];
    const seen = new Set(cur);
    let added = 0;
    for (const p of parts) {
      if (!seen.has(p)) {
        seen.add(p);
        cur.push(p);
        added++;
      }
    }
    inp.value = "";
    inp.style.height = "";
    if (added > 0) {
      updateSetting({ archive_passwords: cur });
    } else {
      showToast("Already Saved", "Entered archive password is already in your list.", "info");
    }
  }

  function resetClearArchivePwConfirm() {
    state.clearArchivePwConfirmUntil = 0;
    const clearPwBtn = $("#btn-clear-archive-pw");
    if (clearPwBtn) {
      clearPwBtn.textContent = t("grabber.clear", "Clear");
      clearPwBtn.classList.remove("btn-danger-outline");
    }
  }

  function syncSettingsForm() {
    if ($("#set-language")) $("#set-language").value = state.settings.language || "auto";
    $("#set-download-dir").value = state.settings.download_dir || "";
    $("#set-auto-extract").checked = !!state.settings.auto_extract;
    renderArchivePasswordsList();
    $("#set-max-concurrent").value = state.settings.max_concurrent;
    if ($("#val-max-concurrent")) $("#val-max-concurrent").textContent = state.settings.max_concurrent;
    if ($("#pill-max-concurrent")) $("#pill-max-concurrent").textContent = state.settings.max_concurrent;
    const clampedChunks = Math.max(1, Math.min(32, Math.round(Number(state.settings.chunks_per_download) || 3)));
    $("#set-chunks").value = clampedChunks;
    if ($("#val-chunks")) $("#val-chunks").textContent = clampedChunks;
    if ($("#pill-chunks")) $("#pill-chunks").textContent = clampedChunks;
    setInputIfUnfocused("#set-speed-limit", state.settings.speed_limit_kbps);
    $("#set-clipboard-monitor").checked = !!state.settings.clipboard_monitor;
    $("#set-deep-scan").checked = !!state.settings.deep_page_scan;
    $("#set-auto-start-direct").checked = !!state.settings.auto_start_direct;
    if ($("#set-auto-open-capture")) $("#set-auto-open-capture").checked = !!state.settings.auto_open_capture;
    if ($("#set-capture-browser")) $("#set-capture-browser").value = state.settings.capture_browser || "auto";
    if ($("#set-capture-auto-advance")) $("#set-capture-auto-advance").checked = state.settings.capture_auto_advance !== false;
    if ($("#set-proxy-mode")) $("#set-proxy-mode").value = state.settings.proxy_mode || "off";
    if ($("#set-dual-stack-failover")) $("#set-dual-stack-failover").checked = state.settings.dual_stack_failover !== false;
    if ($("#set-auto-discover-proxies")) $("#set-auto-discover-proxies").checked = state.settings.auto_discover_local_proxies !== false;
    if ($("#set-proxy-bypass-debrid")) $("#set-proxy-bypass-debrid").checked = state.settings.proxy_bypass_debrid !== false;
    if ($("#set-proxy-capture-affinity")) $("#set-proxy-capture-affinity").checked = state.settings.proxy_capture_affinity !== false;
    setInputIfUnfocused("#set-proxy-hosts-filter", state.settings.proxy_hosts_filter || "");
    if ($("#set-reconnect-enabled")) $("#set-reconnect-enabled").checked = !!state.settings.reconnect_enabled;
    if ($("#set-reconnect-wait-active")) $("#set-reconnect-wait-active").checked = state.settings.reconnect_wait_for_active !== false;
    setInputIfUnfocused("#set-reconnect-command", state.settings.reconnect_command || "");
    renderProxyList();
    $("#set-default-quality").value = state.settings.default_quality || "best";
    $("#set-cookies-browser").value = state.settings.cookies_browser || "none";
    $("#set-cookies-file").value = state.settings.cookies_file || "";
    syncCookiesUi();
    $("#set-glow-intensity").value = state.settings.glow_intensity || "vivid";
    if ($("#set-card-density")) $("#set-card-density").value = state.settings.card_density || "comfortable";
    $("#set-notifications").checked = !!state.settings.notifications;
    $("#set-show-graph").checked = !!state.settings.show_speed_graph;
    if ($("#set-quota-auto-resume")) $("#set-quota-auto-resume").checked = state.settings.quota_auto_resume !== false;
    if ($("#quotas-tab-auto-resume")) $("#quotas-tab-auto-resume").checked = state.settings.quota_auto_resume !== false;
    setInputIfUnfocused("#set-torrent-upload-limit", Number(state.settings.torrent_upload_limit_kbps || 0));
    if ($("#set-torrent-seed-ratio")) $("#set-torrent-seed-ratio").value = String(state.settings.torrent_seed_ratio ?? 0);
    setInputIfUnfocused("#set-torrent-seed-time", Number(state.settings.torrent_seed_time_mins || 0));
    setInputIfUnfocused("#set-torrent-max-peers", Number(state.settings.torrent_max_peers ?? 100));
    setInputIfUnfocused("#set-torrent-listen-port", Number(state.settings.torrent_listen_port ?? 6881));
    if ($("#set-torrent-enable-dht")) $("#set-torrent-enable-dht").checked = state.settings.torrent_enable_dht !== false;
    if ($("#set-torrent-require-encryption")) $("#set-torrent-require-encryption").checked = !!state.settings.torrent_require_encryption;
    if ($("#set-torrent-sequential")) $("#set-torrent-sequential").checked = !!state.settings.torrent_sequential;
    if ($("#set-debrid-provider")) $("#set-debrid-provider").value = state.settings.debrid_provider || "none";
    setInputIfUnfocused("#set-debrid-api-key", state.settings.debrid_api_key || "");
    if ($("#set-premium-multi-chunk")) {
      $("#set-premium-multi-chunk").checked = !!state.settings.premium_multi_chunk;
    }
    syncDebridUi();
    syncTorrentEngineUi();
    syncCaptureBrowserUi();
    syncCookiesBrowserLabels();

    const summaryEl = $("#settings-pkg-summary");
    if (summaryEl && state.installedPackages && Object.keys(state.installedPackages).length) {
      const ytdlpVer = state.installedPackages["yt-dlp"] || "missing";
      const cryptoVer = state.installedPackages["cryptography"] || "missing";
      const httpxVer = state.installedPackages["httpx"] || "missing";
      summaryEl.textContent = `yt-dlp ${ytdlpVer} • cryptography ${cryptoVer} • httpx ${httpxVer}`;
    }
    syncAllCustomSelects();
  }

  function updateSetting(patch) {
    Object.assign(state.settings, patch);
    applyVisualSettings();
    return callBackend("update_settings", patch)
      .then((res) => {
        if (res && res.engines) state.engines = res.engines;
        if (res && res.torrent_engines) {
          state.torrentEngines = res.torrent_engines;
          syncTorrentEngineUi();
        }
        if (res && res.capture_browsers) {
          state.captureBrowsers = res.capture_browsers;
          syncCaptureBrowserUi();
        }
        if (res && res.settings && typeof res.settings === "object") {
          Object.assign(state.settings, res.settings);
          applyVisualSettings();
        }
        if (res && (res.proxies || res.proxy_summary)) {
          applyProxyPayload(res);
        }
        return res;
      })
      .catch((e) => showToast("Settings Error", e.message, "error"));
  }

  // ---------------- Live Sparkline & Telemetry ----------------
  function renderThroughput() {
    const speedStr = formatSpeed(state.totalSpeedBps);
    $("#top-speed-text").textContent = speedStr;
    $("#widget-speed-val").textContent = speedStr;
    $("#top-active-dot").classList.toggle("active", state.activeCount > 0);
    document.documentElement.setAttribute("data-downloading", state.activeCount > 0 ? "true" : "false");

    $("#top-active-text").textContent =
      state.activeCount > 0
        ? t("top.active_count", "{count} active", { count: state.activeCount })
        : state.queuedCount > 0
          ? t("top.queued_count", "{count} queued", { count: state.queuedCount })
          : t("top.idle", "Idle");
    $("#widget-active-meta").textContent = t("widget.active_queued", "{active} active • {queued} queued", {
      active: state.activeCount,
      queued: state.queuedCount,
    });
    $("#widget-peak-meta").textContent = t("widget.peak", "Peak: {speed}", { speed: formatSpeed(state.peakSpeedBps) });

    const rawHist = Array.isArray(state.speedHistory) && state.speedHistory.length ? state.speedHistory : [0, 0];
    const cleanHist = rawHist.map((v) => {
      const n = Number(v);
      return Number.isFinite(n) && n > 0 ? n : 0;
    });
    const hist = cleanHist.length === 1 ? [cleanHist[0], cleanHist[0]] : cleanHist;
    const peakHist = Math.max(0, ...hist);
    const idleLine = $("#spark-idle-line");
    const sparkLine = $("#spark-line");
    const sparkArea = $("#spark-area");
    const sparkDot = $("#spark-dot");
    if (!(peakHist > 0)) {
      if (idleLine) idleLine.classList.remove("hidden");
      if (sparkLine) sparkLine.classList.add("hidden");
      if (sparkArea) sparkArea.classList.add("hidden");
      if (sparkDot) sparkDot.classList.add("hidden");
    } else {
      if (idleLine) idleLine.classList.add("hidden");
      if (sparkLine) sparkLine.classList.remove("hidden");
      if (sparkArea) sparkArea.classList.remove("hidden");
      const maxVal = Math.max(1024, peakHist);
      const w = 216;
      const h = 56;
      const pts = hist.map((val, i) => {
        const x = (i / Math.max(1, hist.length - 1)) * w;
        const y = h - Math.min(1, val / maxVal) * (h - 6) - 2;
        return [x, y];
      });
      let lineD = `M${pts[0][0].toFixed(1)} ${pts[0][1].toFixed(1)}`;
      for (let i = 1; i < pts.length; i++) {
        const p0 = pts[i - 1];
        const p1 = pts[i];
        const midX = ((p0[0] + p1[0]) / 2).toFixed(1);
        lineD += ` C${midX} ${p0[1].toFixed(1)} ${midX} ${p1[1].toFixed(1)} ${p1[0].toFixed(1)} ${p1[1].toFixed(1)}`;
      }
      const areaD = `${lineD} L${w} 62 L0 62 Z`;
      if (sparkLine) sparkLine.setAttribute("d", lineD);
      if (sparkArea) sparkArea.setAttribute("d", areaD);
      const last = pts[pts.length - 1];
      if (sparkDot && last) {
        sparkDot.setAttribute("cx", last[0].toFixed(1));
        sparkDot.setAttribute("cy", last[1].toFixed(1));
        sparkDot.classList.toggle("hidden", state.totalSpeedBps <= 0);
      }
    }
    renderTelemetry();
  }

  const DEBRID_LABELS = {
    alldebrid: "AllDebrid",
    realdebrid: "Real-Debrid",
    debridlink: "Debrid-Link",
    premiumize: "Premiumize",
    torbox: "TorBox",
  };

  // strict=true: state.proxies is authoritative (just replaced/cleared) — never fall back to a stale summary.
  function getProxySummary(strict = false) {
    const mode = state.settings.proxy_mode || "off";
    const list = Array.isArray(state.proxies) ? state.proxies : [];
    const total = list.length || (strict ? 0 : Number((state.proxySummary && state.proxySummary.total_proxies) || 0));
    let enabled = 0;
    let healthy = 0;
    if (list.length > 0) {
      list.forEach((p) => {
        const isEn = p.enabled !== false && p.enabled !== 0;
        if (isEn) {
          enabled++;
          const isQuarantined = !!p.quarantined || Number(p.quarantine_remaining || 0) > 0;
          const ok = p.healthy !== undefined ? (!!p.healthy && !isQuarantined) : (!p.last_error && !isQuarantined);
          if (ok) healthy++;
        }
      });
    } else if (state.proxySummary && !strict) {
      enabled = Number(state.proxySummary.enabled_proxies || 0);
      healthy = Number(state.proxySummary.healthy_proxies || 0);
    }
    return { mode, total_proxies: total, enabled_proxies: enabled, healthy_proxies: healthy };
  }

  function renderTelemetry() {
    const diskEl = $("#telemetry-disk");
    diskEl.textContent = state.diskFreeBytes > 0
      ? t("telemetry.disk_free", "Free: {size}", { size: formatBytes(state.diskFreeBytes) })
      : t("telemetry.disk_unknown", "Disk: --");
    diskEl.classList.toggle("disk-critical", state.diskFreeBytes > 0 && state.diskFreeBytes < 1024 ** 3);
    diskEl.classList.toggle("disk-warn", state.diskFreeBytes >= 1024 ** 3 && state.diskFreeBytes < 5 * (1024 ** 3));
    $("#telemetry-slots").textContent = t("telemetry.slots", "Slots: {active} / {max}", {
      active: state.activeCount,
      max: state.settings.max_concurrent,
    });
    const kbps = Number(state.settings.speed_limit_kbps || 0);
    $("#telemetry-speed-btn").textContent = kbps > 0
      ? t("telemetry.limit_val", "Limit: {speed}", { speed: formatSpeed(kbps * 1024) })
      : t("telemetry.limit_unlimited", "Limit: Unlimited");

    const proxySep = $("#telemetry-proxy-sep");
    const proxyBtn = $("#telemetry-proxy-btn");
    if (proxySep && proxyBtn) {
      const ps = getProxySummary();
      const showProxy = ps.mode !== "off" || ps.total_proxies > 0;
      proxySep.classList.toggle("hidden", !showProxy);
      proxyBtn.classList.toggle("hidden", !showProxy);
      if (showProxy) {
        if (ps.mode === "auto_rotate") {
          proxyBtn.textContent = t("telemetry.proxy_auto", "Proxy: Auto ({ready} ready)", { ready: ps.healthy_proxies });
        } else if (ps.mode === "always_proxy") {
          proxyBtn.textContent = t("telemetry.proxy_pool", "Proxy: Pool ({ready} ready)", { ready: ps.healthy_proxies });
        } else {
          proxyBtn.textContent = t("telemetry.proxy_off_saved", "Proxy: Off ({total} saved)", { total: ps.total_proxies });
        }
      }
    }

    const debSep = $("#telemetry-debrid-sep");
    const debBtn = $("#telemetry-debrid-btn");
    if (debSep && debBtn) {
      const prov = (state.settings.debrid_provider || "none").toLowerCase();
      const hasKey = !!(state.settings.debrid_api_key || "").trim();
      const active = prov !== "none" && hasKey;
      debSep.classList.toggle("hidden", !active);
      debBtn.classList.toggle("hidden", !active);
      if (active) {
        debBtn.textContent = `Debrid: ${DEBRID_LABELS[prov] || prov}`;
      }
    }

    const qBtn = $("#telemetry-quota-btn");
    if (qBtn) {
      const nowSec = Date.now() / 1000;
      const activeCooldowns = ((state.quotas && state.quotas.hosts) || []).filter((h) => hostCooldownResetAt(h, nowSec) > 0).length;
      qBtn.classList.toggle("hidden", activeCooldowns === 0);
      if (activeCooldowns > 0) {
        qBtn.textContent = window.AetherI18n
          ? t("telemetry.cooldowns", "{count} host cooldown(s)", { count: activeCooldowns })
          : `${activeCooldowns} host cooldown${activeCooldowns > 1 ? "s" : ""}`;
      }
    }
  }

  let settingsCardsOrder = null;
  let settingsCols = null;
  let settingsLastTwoCol = null;
  let settingsLastGroup = null;
  let settingsResizeObs = null;
  let settingsLayoutRaf = 0;
  let settingsLayoutLockUntil = 0;
  let settingsLastHeightsSig = "";
  const pendingGrabNamePromises = new Map();

  function _isMultipartPendingSibling(d) {
    if (!d || !d.filename) return false;
    const m = d.filename.match(/^(.+?)(?:\.part\d+\.rar|\.(?:7z|zip|rar)\.\d{3}|\.r\d{2})$/i);
    const base = m ? m[1].toLowerCase() : (d.filename.toLowerCase().endsWith(".rar") ? d.filename.slice(0, -4).toLowerCase() : "");
    if (!base) return false;
    return (state.downloads || []).some((other) => {
      if (!other || other.id === d.id || !sameSaveDir(other.save_dir, d.save_dir) || !other.filename) return false;
      if (other.status === "completed") return false;
      const low = other.filename.toLowerCase();
      return low.startsWith(base + ".part") || low.startsWith(base + ".r") || low.startsWith(base + ".");
    });
  }

  function needsArchivePassword(d) {
    if (!d || !d.password_protected) return false;
    if (d.status === "completed" && !d.error && d.auto_extract && !_isMultipartPendingSibling(d)) return false;
    return true;
  }

  function isTargetInsideSelection(e) {
    const sel = window.getSelection ? window.getSelection() : null;
    if (!sel || sel.isCollapsed || !String(sel || "").trim()) return false;
    const target = e && e.target;
    if (!target || !sel.containsNode || !sel.containsNode(target, true)) return false;
    try {
      if (sel.rangeCount > 0 && typeof sel.getRangeAt === "function") {
        const range = sel.getRangeAt(0);
        if (range && typeof range.getClientRects === "function") {
          const rects = range.getClientRects();
          if (rects && rects.length > 0 && typeof e.clientX === "number" && typeof e.clientY === "number") {
            for (let i = 0; i < rects.length; i++) {
              const r = rects[i];
              if (e.clientX >= r.left - 2 && e.clientX <= r.right + 2 && e.clientY >= r.top - 2 && e.clientY <= r.bottom + 2) {
                return true;
              }
            }
            return false;
          }
        }
      }
    } catch (_) {
      return true;
    }
    return true;
  }

  function normalizeSettingsCat(raw) {
    const val = String(raw || "all").trim().toLowerCase();
    if (!val || val === "all") return "all";
    if (val === "appearance" || val === "interface") return "interface";
    if (val === "general" || val === "downloads") return "downloads";
    if (val === "browser" || val === "network" || val === "proxies") return "network";
    if (val === "torrent" || val === "media") return "media";
    if (val === "debrid" || val === "integrations") return "integrations";
    return val;
  }

  function ensureSettingsMasonryCols() {
    const grid = $("#view-settings .settings-grid");
    if (!grid) return null;
    if (!settingsCardsOrder) {
      settingsCardsOrder = Array.from(grid.querySelectorAll(".settings-card[data-settings-cat], .settings-card[data-settings-group]"));
    }
    if (!settingsCols) {
      const c0 = document.createElement("div");
      c0.className = "settings-col";
      c0.dataset.col = "0";
      const c1 = document.createElement("div");
      c1.className = "settings-col";
      c1.dataset.col = "1";
      grid.innerHTML = "";
      grid.appendChild(c0);
      grid.appendChild(c1);
      settingsCols = [c0, c1];
      if (typeof ResizeObserver !== "undefined" && !settingsResizeObs) {
        settingsResizeObs = new ResizeObserver(() => {
          if (state.activeView !== "settings") return;
          if (Date.now() < settingsLayoutLockUntil) return;
          const activeEl = document.activeElement;
          if (activeEl && activeEl.closest && activeEl.closest("#view-settings .settings-card")) return;
          if (settingsLayoutRaf) return;
          settingsLayoutRaf = window.requestAnimationFrame(() => {
            settingsLayoutRaf = 0;
            const curActive = document.activeElement;
            if (curActive && curActive.closest && curActive.closest("#view-settings .settings-card")) return;
            const sig = (settingsCardsOrder || [])
              .filter((c) => !c.classList.contains("hidden-group"))
              .map((c) => Math.round((c.offsetHeight || 0) / 12))
              .join(",");
            if (sig === settingsLastHeightsSig) return;
            layoutSettingsMasonry(true);
          });
        });
        settingsCardsOrder.forEach((c) => settingsResizeObs.observe(c));
      }
    }
    return { grid, cols: settingsCols, cards: settingsCardsOrder };
  }

  function _placeColumnCardsPreservingFocus(col, desiredCards) {
    let same = col.children.length === desiredCards.length;
    if (same) {
      for (let i = 0; i < desiredCards.length; i++) {
        if (col.children[i] !== desiredCards[i]) {
          same = false;
          break;
        }
      }
    }
    if (same) return;
    const prevActive = document.activeElement;
    const activeMoved = !!(prevActive && desiredCards.some((c) => c === prevActive || (c.contains && c.contains(prevActive))));
    let selStart = null;
    let selEnd = null;
    if (activeMoved && (prevActive.tagName === "INPUT" || prevActive.tagName === "TEXTAREA")) {
      try {
        selStart = prevActive.selectionStart;
        selEnd = prevActive.selectionEnd;
      } catch (_) {}
    }
    desiredCards.forEach((card, idx) => {
      const curAt = col.children[idx];
      if (curAt !== card) {
        col.insertBefore(card, curAt || null);
      }
    });
    if (activeMoved && prevActive && document.activeElement !== prevActive && typeof prevActive.focus === "function") {
      try {
        prevActive.focus({ preventScroll: true });
      } catch (_) {
        prevActive.focus();
      }
      if (selStart !== null && selEnd !== null && typeof prevActive.setSelectionRange === "function") {
        try {
          prevActive.setSelectionRange(selStart, selEnd);
        } catch (_) {}
      }
    }
  }

  function layoutSettingsMasonry(force = false) {
    const ctx = ensureSettingsMasonryCols();
    if (!ctx) return;
    const { grid, cols, cards } = ctx;
    const group = normalizeSettingsCat(state.settingsGroup || "all");
    const visibleCards = [];
    const hiddenCards = [];
    cards.forEach((card) => {
      const cardCat = normalizeSettingsCat(card.dataset.settingsCat || card.dataset.settingsGroup || "downloads");
      const match = group === "all" || cardCat === group;
      card.classList.toggle("hidden-group", !match);
      if (match) visibleCards.push(card);
      else hiddenCards.push(card);
    });

    const gridW = grid.clientWidth || Math.max(0, window.innerWidth - 280);
    const useTwoCols = visibleCards.length > 1 && gridW >= 740;
    if (!force && settingsLastTwoCol === useTwoCols && settingsLastGroup === group) {
      return;
    }
    settingsLastTwoCol = useTwoCols;
    settingsLastGroup = group;
    settingsLayoutLockUntil = Date.now() + 140;
    settingsLastHeightsSig = visibleCards.map((c) => Math.round((c.offsetHeight || 0) / 12)).join(",");

    grid.classList.toggle("single-group", !useTwoCols);
    if (!useTwoCols) {
      cols[1].classList.add("hidden");
      _placeColumnCardsPreservingFocus(cols[0], [...visibleCards, ...hiddenCards]);
      return;
    }

    cols[1].classList.remove("hidden");
    const heights = [0, 0];
    const col0Cards = [];
    const col1Cards = [];
    visibleCards.forEach((card) => {
      const h = card.offsetHeight || (card.querySelectorAll(".setting-row, .switch-row, .theme-picker-row").length * 56 + 76);
      if (heights[0] <= heights[1]) {
        col0Cards.push(card);
        heights[0] += h + 14;
      } else {
        col1Cards.push(card);
        heights[1] += h + 14;
      }
    });
    hiddenCards.forEach((card) => col1Cards.push(card));
    _placeColumnCardsPreservingFocus(cols[0], col0Cards);
    _placeColumnCardsPreservingFocus(cols[1], col1Cards);
  }

  function rebalanceSettingsMasonry() {
    layoutSettingsMasonry(true);
  }

  function setSettingsGroup(group) {
    state.settingsGroup = normalizeSettingsCat(group || "all");
    $$("#view-settings .settings-filter-pill").forEach((p) => {
      const pillCat = normalizeSettingsCat(p.dataset.settingsCat || p.dataset.sgroup || "all");
      p.classList.toggle("active", pillCat === state.settingsGroup);
    });
    const scrollEl = $("#view-settings .settings-scroll");
    if (scrollEl) scrollEl.scrollTop = 0;
    rebalanceSettingsMasonry();
  }

  const setSettingsCategory = setSettingsGroup;

  // ---------------- Navigation & Badges ----------------
  const CATEGORY_LABELS = {
    all: "All Types",
    video: "Video",
    audio: "Audio",
    archive: "Archives",
    software: "Software",
    document: "Docs",
    image: "Images",
    other: "Other",
  };

  function categoryDisplayLabel(cat) {
    const key = CATEGORY_LABELS[cat] ? `cat.${cat}` : "";
    return key ? t(key, CATEGORY_LABELS[cat]) : (CATEGORY_LABELS[cat] || cat);
  }

  function syncActiveCategoryChips() {
    const cat = state.filterCategory || "all";
    const show = cat !== "all";
    const label = `${categoryDisplayLabel(cat)} ×`;
    ["#dl-active-cat-chip", "#hist-active-cat-chip"].forEach((sel) => {
      const chip = $(sel);
      if (chip) {
        chip.classList.toggle("hidden", !show);
        if (show) chip.textContent = label;
      }
    });
  }

  function clearCategoryFilter() {
    state.filterCategory = "all";
    $$(".cat-filter-btn").forEach((b) => b.classList.toggle("active", b.dataset.catFilter === "all"));
    syncActiveCategoryChips();
    renderQueueSummary();
    state.renderedDownloadIds = [];
    state.renderedHistorySig = "";
    renderDownloads();
    renderHistory();
  }

  function resetRemoveConfirm(reRender = false) {
    if (state.removeConfirmTimer) {
      clearTimeout(state.removeConfirmTimer);
      state.removeConfirmTimer = null;
    }
    const hadConfirm = !!state.removeConfirmId;
    state.removeConfirmId = null;
    if (reRender && hadConfirm) renderDownloads();
  }

  function switchView(viewName) {
    closeSelectPortal();
    closeContextMenu();
    closeTelemetryPopover();
    resetClearDoneConfirm();
    resetClearArchivePwConfirm();
    resetClearProxiesConfirm();
    resetGrabberClearConfirm();
    resetRemoveConfirm(true);
    if (viewName !== "settings" && state.showArchivePasswords) {
      state.showArchivePasswords = false;
      renderArchivePasswordsList();
    }
    state.activeView = viewName;
    $$(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.view === viewName));
    $$(".view-pane").forEach((v) => v.classList.toggle("active", v.id === `view-${viewName}`));
    const omnibarShell = $("#omnibar-shell");
    if (omnibarShell) {
      const hideOmnibar = viewName === "settings" || viewName === "quotas" || viewName === "history";
      omnibarShell.classList.toggle("omnibar-collapsed", hideOmnibar);
    }
    if (state.inspectedId && viewName !== "downloads" && viewName !== "history") {
      state.inspectedId = null;
      renderInspector(false);
    }
    updateBadges();
    if (viewName === "settings") {
      window.requestAnimationFrame(() => layoutSettingsMasonry(true));
    }
    if (viewName === "quotas") {
      renderQuotasView();
      callBackend("quotas_get")
        .then((snap) => {
          if (snap) state.quotas = snap;
          renderTelemetry();
          updateBadges();
          renderQuotasView();
        })
        .catch(() => {});
    }
  }

  function resetClearDoneConfirm() {
    state.clearDoneConfirmUntil = 0;
    state.clearDoneConfirmBtnId = null;
    state.clearDoneConfirmCount = 0;
    const dlBtn = $("#btn-clear-completed");
    if (dlBtn) {
      dlBtn.textContent = t("dl.clear_done", "Clear Done");
      dlBtn.classList.remove("btn-danger-outline");
    }
    const histBtn = $("#btn-history-clear");
    if (histBtn) {
      histBtn.textContent = t("history.clear", "Clear History");
      histBtn.classList.remove("btn-danger-outline");
    }
  }

  // Disarm every 2-click destructive confirmation (Escape, language switch). Returns true if any was armed.
  function resetAllArmedConfirms() {
    const hadDeleteConfirm = !!state.deleteConfirmId;
    const armed =
      !!state.clearDoneConfirmUntil ||
      !!state.grabberClearConfirmUntil ||
      !!state.clearArchivePwConfirmUntil ||
      !!state.clearProxiesConfirmUntil ||
      !!state.removeConfirmId ||
      hadDeleteConfirm;
    resetClearDoneConfirm();
    resetGrabberClearConfirm();
    resetClearArchivePwConfirm();
    resetClearProxiesConfirm();
    resetRemoveConfirm(true);
    if (hadDeleteConfirm) {
      clearDeleteConfirmTimer();
      state.deleteConfirmId = null;
      if (state.inspectedId) renderInspector(true);
    }
    return armed;
  }

  function handleClearCompletedClick(btnEl) {
    const completedCount = state.downloads.filter((d) => d.status === "completed").length;
    if (completedCount === 0) return;
    const now = Date.now();
    const btnId = btnEl ? btnEl.id : null;
    if (state.clearDoneConfirmUntil > now && state.clearDoneConfirmBtnId === btnId) {
      resetClearDoneConfirm();
      runCommand("clear-completed");
      return;
    }
    resetClearDoneConfirm();
    state.clearDoneConfirmUntil = now + 4000;
    state.clearDoneConfirmBtnId = btnId;
    state.clearDoneConfirmCount = completedCount;
    if (btnEl) {
      btnEl.textContent = t("dl.confirm_remove_done", "Remove {count} from list?", { count: completedCount });
      btnEl.classList.add("btn-danger-outline");
    }
    setTimeout(() => {
      if (state.clearDoneConfirmUntil && Date.now() >= state.clearDoneConfirmUntil) {
        resetClearDoneConfirm();
      }
    }, 4100);
  }

  function resetGrabberClearConfirm() {
    state.grabberClearConfirmUntil = 0;
    state.grabberClearConfirmCount = 0;
    const btn = $("#btn-grabber-clear");
    if (btn) {
      btn.textContent = t("grabber.clear", "Clear");
      btn.classList.remove("btn-danger-outline");
    }
  }

  function handleGrabberClearClick() {
    const count = state.grabbed.length;
    if (count === 0) return;
    if (count === 1) {
      resetGrabberClearConfirm();
      runCommand("grabber-clear");
      return;
    }
    const now = Date.now();
    if (state.grabberClearConfirmUntil > now) {
      resetGrabberClearConfirm();
      runCommand("grabber-clear");
      return;
    }
    state.grabberClearConfirmUntil = now + 4000;
    state.grabberClearConfirmCount = count;
    const btn = $("#btn-grabber-clear");
    if (btn) {
      btn.textContent = t("grabber.confirm_clear", "Confirm Clear ({count})?", { count });
      btn.classList.add("btn-danger-outline");
    }
    setTimeout(() => {
      if (state.grabberClearConfirmUntil && Date.now() >= state.grabberClearConfirmUntil) {
        resetGrabberClearConfirm();
      }
    }, 4100);
  }

  function getVisibleGrabbedItems() {
    const gq = state.searchGrabber.trim().toLowerCase();
    if (!gq) return state.grabbed;
    return state.grabbed.filter((g) =>
      String(g.filename || "").toLowerCase().includes(gq) ||
      String(g.package_name || "").toLowerCase().includes(gq) ||
      String(g.url || "").toLowerCase().includes(gq)
    );
  }

  function renderQueueSummary() {
    const pill = $("#dl-queue-summary");
    if (!pill) return;
    let hasExcludedActiveDownloading = false;
    const activeWithKnownBytes = [];
    state.downloads.forEach((d) => {
      if (!d || d.status !== "downloading") return;
      const tot = finiteNonNeg(d.total_bytes);
      const cur = finiteNonNeg(d.downloaded_bytes);
      if (!d.is_live && tot > 0 && tot > cur) {
        activeWithKnownBytes.push(d);
      } else {
        hasExcludedActiveDownloading = true;
      }
    });
    if (!activeWithKnownBytes.length) {
      pill.classList.add("hidden");
      pill.textContent = "";
      return;
    }
    let remainingBytes = 0;
    state.downloads.forEach((d) => {
      if (!d || d.is_live) return;
      if (d.status === "downloading" || d.status === "queued") {
        const tot = finiteNonNeg(d.total_bytes);
        const cur = finiteNonNeg(d.downloaded_bytes);
        if (tot > 0) {
          remainingBytes += Math.max(0, tot - cur);
        }
      }
    });
    if (!Number.isFinite(remainingBytes) || !(remainingBytes > 0)) {
      pill.classList.add("hidden");
      pill.textContent = "";
      return;
    }
    const sumActiveSpeed = activeWithKnownBytes.reduce(
      (acc, d) => acc + finiteNonNeg(d.speed_bps),
      0
    );
    const effSpeed = hasExcludedActiveDownloading
      ? sumActiveSpeed
      : Math.max(finiteNonNeg(state.totalSpeedBps), sumActiveSpeed);
    let etaSecs = 0;
    if (effSpeed > 0) {
      const rawEta = remainingBytes / effSpeed;
      if (Number.isFinite(rawEta) && rawEta > 0) {
        etaSecs = Math.max(1, Math.ceil(rawEta));
      }
    } else {
      const maxItemEta = activeWithKnownBytes.reduce(
        (mx, d) => Math.max(mx, Math.floor(finiteNonNeg(d.eta_seconds))),
        0
      );
      if (maxItemEta > 0) etaSecs = maxItemEta;
    }
    const sizeStr = formatBytes(remainingBytes);
    const etaStr = etaSecs > 0 ? formatEta(etaSecs) : "--";
    const text = etaSecs > 0 && etaStr !== "--"
      ? t("dl.queue_summary", "Remaining: {size} • ~{eta}", { size: sizeStr, eta: etaStr })
      : t("dl.queue_summary_no_eta", "Remaining: {size}", { size: sizeStr });
    if (pill.textContent !== text) pill.textContent = text;
    pill.classList.remove("hidden");
  }

  function updateBadges() {
    let activeN = 0;
    let queuedN = 0;
    let pausedN = 0;
    let pausedStartableN = 0;
    let completed = 0;
    let failedN = 0;
    let retryableFailedN = 0;
    state.downloads.forEach((d) => {
      if (["downloading", "extracting", "seeding"].includes(d.status)) activeN++;
      else if (d.status === "queued") queuedN++;
      else if (d.status === "paused") {
        pausedN++;
        if (d.engine !== "webkit") pausedStartableN++;
      }
      else if (d.status === "completed") completed++;
      else if (d.status === "failed") {
        failedN++;
        if (d.engine !== "webkit") retryableFailedN++;
      }
    });

    const unfinishedN = activeN + queuedN + pausedN + failedN;
    $("#badge-downloads").textContent = unfinishedN;
    $("#badge-grabber").textContent = state.grabbed.length;
    $("#badge-history").textContent = completed;

    if (!state.grabbed.length && state.searchGrabber) {
      state.searchGrabber = "";
      if ($("#search-grabber")) $("#search-grabber").value = "";
    }

    const isGrabFiltered = !!state.searchGrabber.trim();
    const scopedGrabbed = getVisibleGrabbedItems();
    const readyGrabbed = scopedGrabbed.filter((g) => g.status !== "error");
    const errorGrabbedCount = state.grabbed.filter((g) => g.status === "error").length;
    const selectedReadyItems = readyGrabbed.filter((g) => g.selected);
    const selectedReadyCount = selectedReadyItems.length;
    const selectedBytes = selectedReadyItems.reduce((acc, g) => acc + Number(g.size_bytes || 0), 0);
    const anyEst = selectedReadyItems.some((g) => g.size_estimated);
    $("#grabber-selected-count").textContent = selectedReadyCount;
    const grabSizeEl = $("#grabber-selected-size");
    if (grabSizeEl) {
      grabSizeEl.textContent = selectedBytes > 0 ? ` • ${anyEst ? "~" : ""}${formatBytes(selectedBytes)}` : "";
    }
    const hasGrabbed = state.grabbed.length > 0;
    const grabStartBtn = $("#btn-grabber-start");
    if (grabStartBtn) {
      grabStartBtn.classList.toggle("hidden", !hasGrabbed);
      grabStartBtn.disabled = selectedReadyCount === 0;
      const exceedsDisk = state.diskFreeBytes > 0 && selectedBytes > state.diskFreeBytes;
      grabStartBtn.classList.toggle("disk-warn-cta", exceedsDisk);
      const prefixSpan = $("#grabber-start-prefix");
      if (prefixSpan) {
        prefixSpan.textContent = isGrabFiltered
          ? t("grabber.start_visible_prefix", "Start Visible (")
          : t("grabber.start_selected_prefix", "Start Selected (");
      } else {
        const labelSpan = grabStartBtn.querySelector("span");
        if (labelSpan && labelSpan.firstChild && labelSpan.firstChild.nodeType === 3) {
          labelSpan.firstChild.nodeValue = isGrabFiltered
            ? t("grabber.start_visible_prefix", "Start Visible (")
            : t("grabber.start_selected_prefix", "Start Selected (");
        }
      }
      grabStartBtn.title = exceedsDisk
        ? `Selected ${formatBytes(selectedBytes)} exceeds ${formatBytes(state.diskFreeBytes)} free disk space`
        : "Send selected items to Downloads (Ctrl+Enter)";
    }

    const grabSearch = $("#search-grabber");
    if (grabSearch) {
      const showGrabSearch = state.grabbed.length > 3 || !!state.searchGrabber.trim() || document.activeElement === grabSearch;
      grabSearch.classList.toggle("hidden", !showGrabSearch);
    }
    const retryErrBtn = $("#btn-grabber-retry-failed");
    if (retryErrBtn) {
      retryErrBtn.classList.toggle("hidden", errorGrabbedCount === 0);
      retryErrBtn.textContent = errorGrabbedCount > 1
        ? t("dl.retry_failed_count", "Retry Failed ({count})", { count: errorGrabbedCount })
        : t("dl.retry_failed", "Retry Failed");
    }
    const clearErrBtn = $("#btn-grabber-clear-errors");
    if (clearErrBtn) {
      clearErrBtn.classList.toggle("hidden", errorGrabbedCount === 0);
      clearErrBtn.textContent = errorGrabbedCount > 1
        ? t("grabber.clear_errors_count", "Clear Errors ({count})", { count: errorGrabbedCount })
        : (window.AetherI18n ? t("grabber.clear_errors", "Clear Error") : "Clear Error");
    }
    const batchDirBtn = $("#btn-grabber-batch-dir");
    if (batchDirBtn) batchDirBtn.classList.toggle("hidden", !hasGrabbed);
    const toggleSelBtn = $("#btn-grabber-toggle-sel");
    if (toggleSelBtn) {
      toggleSelBtn.classList.toggle("hidden", readyGrabbed.length === 0);
      const allReadySelected = readyGrabbed.length > 0 && selectedReadyCount === readyGrabbed.length;
      toggleSelBtn.textContent = allReadySelected
        ? (isGrabFiltered ? t("grabber.deselect_visible", "Deselect Visible") : t("grabber.deselect_all", "Deselect All"))
        : (isGrabFiltered ? t("grabber.select_visible", "Select Visible") : t("grabber.select_all", "Select All"));
      toggleSelBtn.dataset.mode = allReadySelected ? "deselect" : "select";
    }
    const grabClearBtn = $("#btn-grabber-clear");
    if (grabClearBtn) grabClearBtn.classList.toggle("hidden", !hasGrabbed);
    if (state.grabberClearConfirmUntil && state.grabbed.length !== state.grabberClearConfirmCount) resetGrabberClearConfirm();

    const startAllBtn = $("#btn-start-all");
    if (startAllBtn) startAllBtn.classList.toggle("hidden", pausedStartableN === 0);
    const pauseAllBtn = $("#btn-pause-all");
    if (pauseAllBtn) pauseAllBtn.classList.toggle("hidden", activeN + queuedN === 0);
    const clearDoneBtn = $("#btn-clear-completed");
    if (clearDoneBtn) clearDoneBtn.classList.toggle("hidden", completed === 0);
    const histClearBtn = $("#btn-history-clear");
    if (histClearBtn) histClearBtn.classList.toggle("hidden", completed === 0);
    if (state.clearDoneConfirmUntil && completed !== state.clearDoneConfirmCount) resetClearDoneConfirm();

    const pillCounts = {
      active: activeN,
      queued: queuedN,
      paused: pausedN,
      completed,
      failed: failedN,
    };
    Object.entries(pillCounts).forEach(([k, val]) => {
      const el = $(`#dl-count-${k}`);
      if (el) {
        el.textContent = val;
        el.classList.toggle("hidden", val === 0);
      }
    });

    const retryFailedBtn = $("#btn-retry-failed");
    if (retryFailedBtn) {
      retryFailedBtn.classList.toggle("hidden", retryableFailedN === 0);
      retryFailedBtn.textContent = retryableFailedN > 1
        ? t("dl.retry_failed_count", "Retry Failed ({count})", { count: retryableFailedN })
        : t("dl.retry_failed", "Retry Failed");
    }

    const nowSec = Date.now() / 1000;
    const quotaHosts = (state.quotas && state.quotas.hosts) || [];
    const activeCooldowns = quotaHosts.filter((h) => hostCooldownResetAt(h, nowSec) > 0).length;
    const usedHostsCount = quotaHosts.filter((h) => Number(h.used_bytes || 0) > 0 || hostCooldownResetAt(h, nowSec) > 0).length;
    const qBadge = $("#badge-quotas");
    if (qBadge) {
      qBadge.textContent = activeCooldowns;
      qBadge.classList.toggle("hidden", activeCooldowns === 0);
    }
    const qCoolCount = $("#quota-count-cooldown");
    if (qCoolCount) {
      qCoolCount.textContent = activeCooldowns;
      qCoolCount.classList.toggle("hidden", activeCooldowns === 0);
    }
    const qUsedCount = $("#quota-count-used");
    if (qUsedCount) {
      qUsedCount.textContent = usedHostsCount;
      qUsedCount.classList.toggle("hidden", usedHostsCount === 0);
    }

    // Update sidebar category counts (scoped to Completed when viewing History, Downloads otherwise)
    const catSource = state.activeView === "history"
      ? state.downloads.filter((d) => d.status === "completed")
      : state.downloads;
    const counts = { all: catSource.length, video: 0, audio: 0, archive: 0, software: 0, document: 0, image: 0, other: 0 };
    catSource.forEach((d) => {
      if (counts[d.category] !== undefined) counts[d.category]++;
      else counts.other++;
    });
    Object.entries(counts).forEach(([k, val]) => {
      const el = $(`#cat-count-${k}`);
      if (el) el.textContent = val;
      const catBtn = document.querySelector(`.cat-filter-btn[data-cat-filter="${k}"]`);
      if (catBtn) catBtn.classList.toggle("is-zero", val === 0 && k !== "all");
    });
    syncActiveCategoryChips();
    renderQueueSummary();

    const hasMedia = state.grabbed.some((g) => g.engine === "ytdlp");
    const batchSel = $("#grabber-batch-format");
    batchSel.classList.toggle("hidden", !hasMedia);
    if (batchSel._syncCustomLabel) batchSel._syncCustomLabel();

    const sortFastBtn = $("#btn-grabber-sort-fastest");
    if (sortFastBtn) sortFastBtn.classList.toggle("hidden", state.grabbed.length < 2);

    const pill = $("#analyzing-pill");
    const omniPill = $("#omnibar-analyzing-pill");
    const beam = $("#omnibar-shell");
    if (state.analyzingCount > 0) {
      pill.classList.remove("hidden");
      beam.classList.add("scanning");
      const label = window.AetherI18n
        ? t("grabber.analyzing_count", "Analyzing {count} link(s)…", { count: state.analyzingCount })
        : `Analyzing ${state.analyzingCount} link${state.analyzingCount > 1 ? "s" : ""}…`;
      $("#analyzing-text").textContent = label;
      if (omniPill) {
        omniPill.classList.remove("hidden");
        const ot = $("#omnibar-analyzing-text");
        if (ot) ot.textContent = t("omnibar.probing_count", "Probing {count}…", { count: state.analyzingCount });
      }
    } else {
      pill.classList.add("hidden");
      beam.classList.remove("scanning");
      if (omniPill) omniPill.classList.add("hidden");
    }
  }

  // ---------------- Render Downloads (Flicker-Free In-Place Patching) ----------------
  function progressVisualState(d) {
    const tot = finiteNonNeg(d.total_bytes);
    const cur = finiteNonNeg(d.downloaded_bytes);
    const pct = tot > 0
      ? Math.max(0, Math.min(100, (cur / tot) * 100))
      : (d.status === "completed" || d.status === "seeding") ? 100 : 0;
    const isConnecting = d.status === "downloading" && cur === 0 && tot > 0;
    const isExtract = d.status === "extracting";
    const isIndet = (d.status === "downloading" && tot <= 0) || isExtract;
    const isEmpty = !isIndet && !isConnecting && pct <= 0.1;
    const pctText = isExtract
      ? t("dl.status.extracting_ellipsis", "Extracting…")
      : d.status === "seeding"
        ? t("dl.status.seeding", "Seeding")
        : isIndet
          ? (d.status === "downloading" && cur > 0 ? formatBytes(cur) : "…")
          : `${pct.toFixed(0)}%`;
    return { pct, isConnecting, isExtract, isIndet, isEmpty, pctText };
  }

  function getQueuedRankMap() {
    const ranks = new Map();
    let idx = 1;
    state.downloads.forEach((d) => {
      if (d.status === "queued") ranks.set(d.id, idx++);
    });
    return ranks;
  }

  function downloadStatusLabel(d, queueRanks) {
    if (d.status === "extracting") return t("dl.status.extracting", "Extracting");
    if (d.status === "seeding") return t("dl.status.seeding", "Seeding");
    if (d.status === "queued" && queueRanks && queueRanks.has(d.id)) {
      return t("dl.status.queued_rank", "Queued #{rank}", { rank: queueRanks.get(d.id) });
    }
    const statusMap = {
      downloading: ["dl.status.downloading", "Downloading"],
      queued: ["dl.status.queued", "Queued"],
      paused: ["dl.status.paused", "Paused"],
      completed: ["dl.status.completed", "Completed"],
      failed: ["dl.status.failed", "Failed"],
    };
    if (statusMap[d.status]) return t(statusMap[d.status][0], statusMap[d.status][1]);
    return d.status.charAt(0).toUpperCase() + d.status.slice(1);
  }

  function buildChunkStripHtml(d) {
    if (!d.chunks || d.chunks.length <= 1 || d.status === "completed" || d.status === "extracting") {
      return "";
    }
    const spans = d.chunks.map((c) => Math.max(1, Number(c.end || 0) - Number(c.start || 0) + 1));
    const cols = spans.map((s) => `${s}fr`).join(" ");
    return `<div class="chunk-strip" style="grid-template-columns: ${cols}">
      ${d.chunks.map((c, idx) => {
        const span = spans[idx];
        const done = Math.max(0, Math.min(span, Number(c.current || 0) - Number(c.start || 0)));
        const cpct = Math.max(0, Math.min(100, (done / span) * 100));
        const tip = `Chunk ${idx + 1}: ${cpct.toFixed(0)}% (${formatBytes(done)} / ${formatBytes(span)})`;
        return `<div class="chunk-seg" title="${esc(tip)}"><div class="chunk-seg-fill" style="width:${cpct.toFixed(1)}%"></div></div>`;
      }).join("")}
     </div>`;
  }

  function buildDownloadCardHtml(d, queueRanks) {
    const { pct, isConnecting, isIndet, isEmpty, pctText } = progressVisualState(d);
    const statusLabel = downloadStatusLabel(d, queueRanks);
    const sizeStr = d.total_bytes > 0
      ? `${formatBytes(d.downloaded_bytes)} / ${formatBytes(d.total_bytes)}`
      : formatBytes(d.downloaded_bytes);
    const thumbHtml = renderThumb(d);
    const nowSec = Date.now() / 1000;
    const quotaRem = d.status === "paused" && d.quota_reset_at > nowSec ? Math.ceil(d.quota_reset_at - nowSec) : 0;
    const quotaChipHtml = quotaRem > 0
      ? `<button type="button" class="chip status-quota-wait clickable" data-dl-act="open-quotas" data-id="${esc(d.id)}" data-quota-reset="${esc(d.quota_reset_at)}" title="Click to view Host Quotas">${esc(t("dl.card.resets_in", "Resets in {time}", { time: formatCountdown(quotaRem) }))}</button>`
      : "";
    const torrentMetaHtml = d.engine === "torrent" && (d.status === "downloading" || d.status === "seeding")
      ? `${d.status === "downloading" && !d.total_bytes ? `<span>•</span><span>${esc(t("dl.card.fetching_meta", "Fetching metadata…"))}</span>` : ""}<span>•</span><span>S: ${d.seeders || 0} P: ${d.peers || 0}</span>${d.upload_bps > 0 || d.status === "seeding" ? `<span>•</span><span class="dl-meta-mono">↑ ${esc(formatSpeed(d.upload_bps || 0))}</span>` : ""}${d.share_ratio > 0 ? `<span>•</span><span>Ratio ${Number(d.share_ratio).toFixed(2)}</span>` : ""}`
      : "";
    const chunkCountBadge = d.status === "downloading" && d.chunks && d.chunks.length > 1
      ? `<span>•</span><span class="chip chip-chunks" title="${d.chunks.length} parallel connections">${d.chunks.length}×</span>`
      : "";

    const chunkStrip = buildChunkStripHtml(d);
    const routeChip = routeChipHtml(d);

    const inspectedCls = state.inspectedId === d.id ? " inspected" : "";
    const isConfirmingRm = state.removeConfirmId === d.id && (d.status === "downloading" || d.status === "extracting");
    const qualityMeta = d.quality_label && d.quality_label !== "Direct" ? `<span>•</span><span>${esc(d.quality_label)}</span>` : "";
    const bitrateMeta = d.bitrate_kbps > 0 ? `<span>•</span><span class="dl-meta-mono">${esc(formatBitrate(d.bitrate_kbps))}</span>` : "";
    return `
      <article class="dl-card glass-card status-${esc(d.status)}${inspectedCls}" data-id="${esc(d.id)}" data-status="${esc(d.status)}" data-category="${esc(d.status === "failed" ? "failed" : d.category)}" data-thumb="${esc(d.thumbnail || "")}" data-live="${d.is_live ? "1" : "0"}">
        <div class="dl-top">
          <div class="cat-thumb">${thumbHtml}</div>
          <div class="dl-info">
            <div class="dl-title-row">
              <span class="dl-filename" title="${esc(d.filename)}">${esc(d.filename)}</span>
              <span data-role="live-chip-wrap">${d.is_live ? `<span class="chip status-live">● LIVE</span>` : ""}</span>
              <span data-role="lock-chip-wrap">${needsArchivePassword(d) ? `<button type="button" class="chip status-locked clickable" data-dl-act="archive-password" data-id="${esc(d.id)}" title="Password-protected archive — click to enter password">${esc(t("dl.card.password_chip", "🔒 Password"))}</button>` : ""}</span>
              <span data-role="route-chip-wrap">${routeChip}</span>
              <span class="chip status-${esc(d.status)}" data-role="status-chip">${esc(statusLabel)}</span>
              <span data-role="quota-chip-wrap">${quotaChipHtml}</span>
            </div>
            <div class="dl-meta-row" data-role="meta-row">
              <span>${esc(d.package_name)}</span>
              <span>•</span>
              <span class="dl-meta-mono">${esc(sizeStr)}</span>
              ${d.status === "downloading" ? `<span>•</span><span class="dl-meta-mono dl-speed-active">${esc(formatSpeed(d.speed_bps))}</span><span>•</span><span>ETA ${esc(formatEta(d.eta_seconds))}</span>` : ""}
              ${chunkCountBadge}
              ${qualityMeta}
              ${bitrateMeta}
              ${torrentMetaHtml}
            </div>
            <div class="dl-error-line" data-role="error-line" title="${esc(redactProxyDisplay(d.error || ""))}">${d.error ? esc(redactProxyDisplay(d.error)) : ""}</div>
          </div>
          <div class="dl-actions">
            <span class="dl-meta-mono" data-role="pct">${esc(pctText)}</span>
            <span data-role="primary-btn">${primaryActionButtonHtml(d)}</span>
            <button class="icon-btn" data-dl-act="open-folder" data-id="${esc(d.id)}" title="${esc(d.status === "completed" ? t("inspector.show_folder", "Show in Folder") : t("history.open_folder", "Open Folder"))}">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z"/></svg>
            </button>
            <button class="icon-btn danger${isConfirmingRm ? " confirming" : ""}" data-dl-act="remove" data-id="${esc(d.id)}" title="${isConfirmingRm ? "Click again to cancel & remove transfer" : "Remove (Shift+Click skips confirm)"}">
              ${isConfirmingRm ? esc(t("dl.card.cancel_confirm", "Cancel?")) : `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 6 6 18M6 6l12 12"/></svg>`}
            </button>
          </div>
        </div>
        <div class="progress-track ${isIndet ? "indeterminate" : ""} ${isConnecting ? "connecting" : ""} ${isEmpty ? "is-empty" : ""}" data-role="track">
          <div class="progress-fill" data-role="fill" style="width:${pct.toFixed(1)}%"></div>
        </div>
        <div data-role="chunks-wrap">${chunkStrip}</div>
      </article>`;
  }

  function patchDownloadCard(card, d, queueRanks) {
    const { pct, isConnecting, isIndet, isEmpty, pctText } = progressVisualState(d);
    const prevStatus = card.dataset.status;
    const nextCatAttr = d.status === "failed" ? "failed" : (d.category || "other");
    const nextThumb = d.thumbnail || "";
    const nextLive = d.is_live ? "1" : "0";

    if (card.dataset.category !== nextCatAttr || card.dataset.thumb !== nextThumb) {
      card.dataset.category = nextCatAttr;
      card.dataset.thumb = nextThumb;
      const thumbEl = card.querySelector(".cat-thumb");
      if (thumbEl) thumbEl.innerHTML = renderThumb(d);
    }

    if (card.dataset.live !== nextLive) {
      card.dataset.live = nextLive;
      const liveWrap = card.querySelector('[data-role="live-chip-wrap"]');
      if (liveWrap) liveWrap.innerHTML = d.is_live ? `<span class="chip status-live">● LIVE</span>` : "";
    }

    const lockWrap = card.querySelector('[data-role="lock-chip-wrap"]');
    if (lockWrap) {
      const showLock = needsArchivePassword(d);
      const nextLock = showLock ? "1" : "0";
      if (lockWrap.dataset.prevLock !== nextLock) {
        lockWrap.dataset.prevLock = nextLock;
        lockWrap.innerHTML = showLock
          ? `<button type="button" class="chip status-locked clickable" data-dl-act="archive-password" data-id="${esc(d.id)}" title="Password-protected archive — click to enter password">${esc(t("dl.card.password_chip", "🔒 Password"))}</button>`
          : "";
      }
    }

    const routeWrap = card.querySelector('[data-role="route-chip-wrap"]');
    if (routeWrap) {
      const nextRouteHtml = routeChipHtml(d);
      if (routeWrap.dataset.prevRoute !== nextRouteHtml) {
        routeWrap.dataset.prevRoute = nextRouteHtml;
        routeWrap.innerHTML = nextRouteHtml;
      }
    }

    const statusLabel = downloadStatusLabel(d, queueRanks);
    const chip = card.querySelector('[data-role="status-chip"]');
    if (prevStatus !== d.status) {
      card.className = `dl-card glass-card status-${d.status}${state.inspectedId === d.id ? " inspected" : ""}`;
      card.dataset.status = d.status;
      if (chip) {
        chip.className = `chip status-${d.status}`;
        chip.textContent = statusLabel;
      }
      const pWrap = card.querySelector('[data-role="primary-btn"]');
      if (pWrap) pWrap.innerHTML = primaryActionButtonHtml(d);
    } else if (chip && chip.textContent !== statusLabel) {
      chip.textContent = statusLabel;
    }

    const qWrap = card.querySelector('[data-role="quota-chip-wrap"]');
    if (qWrap) {
      const nowSec = Date.now() / 1000;
      const quotaRem = d.status === "paused" && d.quota_reset_at > nowSec ? Math.ceil(d.quota_reset_at - nowSec) : 0;
      const qHtml = quotaRem > 0
        ? `<button type="button" class="chip status-quota-wait clickable" data-dl-act="open-quotas" data-id="${esc(d.id)}" data-quota-reset="${esc(d.quota_reset_at)}" title="Click to view Host Quotas">${esc(t("dl.card.resets_in", "Resets in {time}", { time: formatCountdown(quotaRem) }))}</button>`
        : "";
      if (qWrap.dataset.prevQ !== qHtml) {
        qWrap.dataset.prevQ = qHtml;
        qWrap.innerHTML = qHtml;
      }
    }

    const nameEl = card.querySelector(".dl-filename");
    if (nameEl && nameEl.textContent !== d.filename) {
      nameEl.textContent = d.filename;
      nameEl.title = d.filename;
    }

    const sizeStr = d.total_bytes > 0
      ? `${formatBytes(d.downloaded_bytes)} / ${formatBytes(d.total_bytes)}`
      : formatBytes(d.downloaded_bytes);
    const qualityMeta = d.quality_label && d.quality_label !== "Direct" ? `<span>•</span><span>${esc(d.quality_label)}</span>` : "";
    const bitrateMeta = d.bitrate_kbps > 0 ? `<span>•</span><span class="dl-meta-mono">${esc(formatBitrate(d.bitrate_kbps))}</span>` : "";
    const torrentMetaHtml = d.engine === "torrent" && (d.status === "downloading" || d.status === "seeding")
      ? `${d.status === "downloading" && !d.total_bytes ? `<span>•</span><span>${esc(t("dl.card.fetching_meta", "Fetching metadata…"))}</span>` : ""}<span>•</span><span>S: ${d.seeders || 0} P: ${d.peers || 0}</span>${d.upload_bps > 0 || d.status === "seeding" ? `<span>•</span><span class="dl-meta-mono">↑ ${esc(formatSpeed(d.upload_bps || 0))}</span>` : ""}${d.share_ratio > 0 ? `<span>•</span><span>Ratio ${Number(d.share_ratio).toFixed(2)}</span>` : ""}`
      : "";
    const chunkCountBadge = d.status === "downloading" && d.chunks && d.chunks.length > 1
      ? `<span>•</span><span class="chip chip-chunks" title="${d.chunks.length} parallel connections">${d.chunks.length}×</span>`
      : "";
    const metaEl = card.querySelector('[data-role="meta-row"]');
    if (metaEl) {
      const nextMeta = `
        <span>${esc(d.package_name)}</span>
        <span>•</span>
        <span class="dl-meta-mono">${esc(sizeStr)}</span>
        ${d.status === "downloading" ? `<span>•</span><span class="dl-meta-mono dl-speed-active">${esc(formatSpeed(d.speed_bps))}</span><span>•</span><span>ETA ${esc(formatEta(d.eta_seconds))}</span>` : ""}
        ${chunkCountBadge}
        ${qualityMeta}
        ${bitrateMeta}
        ${torrentMetaHtml}`;
      if (metaEl.dataset.prevMeta !== nextMeta) {
        metaEl.dataset.prevMeta = nextMeta;
        metaEl.innerHTML = nextMeta;
      }
    }

    const rmBtn = card.querySelector('[data-dl-act="remove"]');
    if (rmBtn) {
      const wantConfirm = state.removeConfirmId === d.id && (d.status === "downloading" || d.status === "extracting");
      if (rmBtn.classList.contains("confirming") !== wantConfirm) {
        rmBtn.classList.toggle("confirming", wantConfirm);
        rmBtn.title = wantConfirm ? "Click again to cancel & remove transfer" : "Remove (Shift+Click skips confirm)";
        rmBtn.innerHTML = wantConfirm
          ? esc(t("dl.card.cancel_confirm", "Cancel?"))
          : `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 6 6 18M6 6l12 12"/></svg>`;
      }
    }

    const errLine = card.querySelector('[data-role="error-line"]');
    if (errLine) {
      const nextErr = redactProxyDisplay(d.error || "");
      if (errLine.textContent !== nextErr) {
        errLine.textContent = nextErr;
        errLine.title = nextErr;
      }
    }

    const pctEl = card.querySelector('[data-role="pct"]');
    if (pctEl && pctEl.textContent !== pctText) pctEl.textContent = pctText;

    const trackEl = card.querySelector('[data-role="track"]');
    if (trackEl) {
      trackEl.classList.toggle("indeterminate", isIndet);
      trackEl.classList.toggle("connecting", isConnecting);
      trackEl.classList.toggle("is-empty", isEmpty);
    }

    const fillEl = card.querySelector('[data-role="fill"]');
    if (fillEl) fillEl.style.width = `${pct.toFixed(1)}%`;

    const chunksWrap = card.querySelector('[data-role="chunks-wrap"]');
    if (chunksWrap) {
      if (d.chunks && d.chunks.length > 1 && d.status !== "completed" && d.status !== "extracting") {
        const spans = d.chunks.map((c) => Math.max(1, Number(c.end || 0) - Number(c.start || 0) + 1));
        const cols = spans.map((s) => `${s}fr`).join(" ");
        const stripEl = chunksWrap.querySelector(".chunk-strip");
        const existingSegs = chunksWrap.querySelectorAll(".chunk-seg-fill");
        const existingParents = chunksWrap.querySelectorAll(".chunk-seg");
        if (stripEl && existingSegs.length === d.chunks.length) {
          if (stripEl.style.gridTemplateColumns !== cols) {
            stripEl.style.gridTemplateColumns = cols;
          }
          d.chunks.forEach((c, idx) => {
            const span = spans[idx];
            const done = Math.max(0, Math.min(span, Number(c.current || 0) - Number(c.start || 0)));
            const cpct = Math.max(0, Math.min(100, (done / span) * 100));
            existingSegs[idx].style.width = `${cpct.toFixed(1)}%`;
            if (existingParents[idx]) {
              existingParents[idx].title = `Chunk ${idx + 1}: ${cpct.toFixed(0)}% (${formatBytes(done)} / ${formatBytes(span)})`;
            }
          });
        } else {
          chunksWrap.innerHTML = buildChunkStripHtml(d);
        }
      } else if (chunksWrap.innerHTML) {
        chunksWrap.innerHTML = "";
      }
    }
  }

  function renderDownloads() {
    renderQueueSummary();
    const container = $("#downloads-list");
    const q = state.searchDownloads.trim().toLowerCase();
    const queueRanks = getQueuedRankMap();
    const list = state.downloads.filter((d) => {
      if (state.filterCategory !== "all" && d.category !== state.filterCategory) return false;
      if (state.filterStatus === "active" && !["downloading", "extracting", "seeding"].includes(d.status)) return false;
      if (state.filterStatus === "queued" && d.status !== "queued") return false;
      if (state.filterStatus === "paused" && d.status !== "paused") return false;
      if (state.filterStatus === "completed" && d.status !== "completed") return false;
      if (state.filterStatus === "failed" && d.status !== "failed") return false;
      if (q && !String(d.filename || "").toLowerCase().includes(q) && !String(d.package_name || "").toLowerCase().includes(q)) return false;
      return true;
    });

    const sortMode = state.sortDownloads || "queue";
    if (sortMode !== "queue") {
      const statusWeight = { downloading: 0, extracting: 1, seeding: 2, queued: 3, paused: 4, failed: 5, completed: 6 };
      list.sort((a, b) => {
        if (sortMode === "active") {
          const wa = statusWeight[a.status] ?? 9;
          const wb = statusWeight[b.status] ?? 9;
          if (wa !== wb) return wa - wb;
          return Number(b.created_at || 0) - Number(a.created_at || 0);
        }
        if (sortMode === "newest") return Number(b.created_at || 0) - Number(a.created_at || 0);
        if (sortMode === "name") return String(a.filename || "").localeCompare(String(b.filename || ""), undefined, { sensitivity: "base" });
        if (sortMode === "size") return Number(b.total_bytes || b.downloaded_bytes || 0) - Number(a.total_bytes || a.downloaded_bytes || 0);
        return 0;
      });
    }

    if (!list.length) {
      state.renderedDownloadIds = [];
      const hasFilteredItems = state.downloads.length > 0;
      container.innerHTML = `
        <div class="empty-state glass-surface">
          <div class="empty-orb">${categoryIcon(state.filterCategory === "all" ? "other" : state.filterCategory)}</div>
          <h3>${esc(hasFilteredItems ? t("dl.empty.filtered_title", "No Matching Transfers") : t("dl.empty.ready_title", "Ready for Any Download Link"))}</h3>
          <p>${esc(hasFilteredItems
            ? t("dl.empty.filtered_desc", "No transfers match the active status, category, or search filter.")
            : t("dl.empty.ready_desc", "Paste direct HTTP/FTP links, YouTube/streaming playlists, MEGA, BitTorrent magnets, or [01-10] sequences above—or copy any URL and Clipboard Watch will catch it."))}</p>
          <div class="empty-actions">
            ${hasFilteredItems
              ? `<button class="glass-btn subtle" data-empty-act="clear-filters" type="button">${esc(t("dl.empty.show_all", "Show All Transfers"))}</button>`
              : `<button class="glass-btn primary glow-cta" data-empty-act="paste-grab" type="button">${esc(t("common.paste_clipboard", "Paste from Clipboard"))}</button>
                 <button class="glass-btn subtle" data-empty-act="import-file" type="button">${esc(t("common.import_links_torrent", "Import Links / .torrent…"))}</button>`}
          </div>
        </div>`;
      return;
    }

    const nextIds = list.map((d) => d.id);
    const sameOrder =
      nextIds.length === state.renderedDownloadIds.length &&
      nextIds.every((id, idx) => id === state.renderedDownloadIds[idx]);

    if (sameOrder) {
      list.forEach((d) => {
        const card = container.querySelector(`.dl-card[data-id="${cssEsc(d.id)}"]`);
        if (card) patchDownloadCard(card, d, queueRanks);
      });
      return;
    }

    state.renderedDownloadIds = nextIds;
    container.innerHTML = list.map((d) => buildDownloadCardHtml(d, queueRanks)).join("");
  }

  // ---------------- Render LinkGrabber (With Collapsible Packages) ----------------
  function buildGrabberRowHtml(g) {
    if (g.status === "error") {
      return `
        <div class="grab-card glass-card status-failed" data-grab-id="${esc(g.id)}" data-category="failed">
          <div class="cat-thumb">${categoryIcon(g.category)}</div>
          <div class="grab-fields">
            <div class="dl-title-row">
              <span class="dl-filename" title="${esc(g.url)}">${esc(g.url)}</span>
              <span class="chip status-failed">${esc(t("grabber.card.extraction_error", "Extraction Error"))}</span>
            </div>
            <div class="dl-meta-row">
              <span>${esc(g.package_name)}</span>
              <span>•</span>
              <span style="color:var(--accent-rose)">${esc(redactProxyDisplay(g.error || t("grabber.card.could_not_analyze", "Could not analyze link")))}</span>
            </div>
          </div>
          <div class="grab-controls">
            ${g.can_open_browser ? `<button class="glass-btn primary glow-cta compact-btn" data-grab-verify-app="${esc(g.id)}" data-url="${esc(g.url)}" type="button" title="Complete human verification inside AetherDL with ad/popup blocking; solved cookies are reused automatically">${esc(t("dl.card.verify_in_app", "Verify in App"))}</button><button class="glass-btn subtle open-browser-btn" data-grab-open-browser="${esc(g.url)}" type="button" title="Open link in external system browser">${esc(t("grabber.card.browser_btn", "Browser"))}</button>` : ""}
            <button class="glass-btn subtle compact-btn" data-grab-retry="${esc(g.id)}" type="button" title="${esc(t("inspector.retry", "Re-analyze this link"))}">${esc(t("inspector.retry", "Retry"))}</button>
            <button class="icon-btn danger" data-grab-rm="${esc(g.id)}" title="${esc(t("ctx.remove_grabber", "Remove"))}">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 6 6 18M6 6l12 12"/></svg>
            </button>
          </div>
        </div>`;
    }

    const thumbHtml = renderThumb(g);
    const isAudioMode = g.selected_format && g.selected_format.startsWith("audio_");

    const containerSelect = (!isAudioMode && g.available_containers && g.available_containers.length > 0)
      ? `<select class="glass-select" data-custom-select="true" data-compact="true" data-grab-container="${esc(g.id)}" title="Container Format">
          ${g.available_containers.map((c) => `<option value="${esc(c.id)}" ${c.id === g.selected_container ? "selected" : ""}>${esc(c.id === "auto" ? t("grabber.card.container_auto", "Container: Auto") : c.label)}</option>`).join("")}
         </select>`
      : "";

    const formatSelect = g.formats && g.formats.length > 1
      ? `<select class="glass-select" data-custom-select="true" data-grab-fmt="${esc(g.id)}" title="Resolution / Quality">
          ${g.formats.map((f) => `<option value="${esc(f.id)}" ${f.id === g.selected_format ? "selected" : ""} ${f.available === false ? "disabled" : ""}>${esc(f.label)}</option>`).join("")}
         </select>`
      : `<span class="chip">${esc(g.engine === "ytdlp" ? "Media" : g.engine.toUpperCase())}</span>`;

    const codecSelect = (!isAudioMode && g.available_codecs && g.available_codecs.length > 0)
      ? `<select class="glass-select" data-custom-select="true" data-compact="true" data-grab-codec="${esc(g.id)}" title="Video Codec">
          ${g.available_codecs.map((c) => `<option value="${esc(c.id)}" ${c.id === g.selected_codec ? "selected" : ""}>${esc(c.id === "auto" ? t("grabber.card.codec_auto", "Codec: Auto") : c.label)}</option>`).join("")}
         </select>`
      : "";

    const liveStartToggle = g.is_live
      ? `<button type="button" class="glass-btn subtle live-toggle-btn ${g.live_from_start ? "active" : ""}" data-grab-live-start="${esc(g.id)}" data-val="${g.live_from_start ? "1" : "0"}" title="Record livestream from beginning of DVR buffer (if supported)">${esc(t("grabber.card.from_start", "From Start"))}</button>`
      : "";

    const sizeBadge = g.is_live
      ? `<span class="chip status-live">● LIVE</span>`
      : g.was_live
        ? `<span class="chip">${esc(t("grabber.card.vod_stream", "VOD Stream"))}</span>`
        : "";

    const sizeText = g.is_live
      ? t("grabber.card.live_stream", "Live Stream")
      : (g.size_bytes > 0 ? `${g.size_estimated ? "~" : ""}${formatBytes(g.size_bytes)}` : t("grabber.card.size_auto", "Size auto"));
    const bitrateText = formatBitrate(g.bitrate_kbps);

    const speedBadge = g.speed_tier === "debrid"
      ? `<span class="chip status-debrid" title="Unlocked via Debrid multi-chunk CDN">${esc(t("grabber.card.debrid", "⚡ Debrid"))}</span>`
      : g.speed_tier === "throttled"
        ? `<span class="chip status-throttled" title="Free host limits speed/connections — pick another mirror or connect Debrid if available">${esc(t("grabber.card.slow_tier", "Slow Free Tier"))}</span>`
        : g.speed_tier === "fast" && state.grabbed.length > 1
          ? `<span class="chip status-fast" title="Fast uncapped mirror">${esc(t("grabber.card.fast_mirror", "Fast Mirror"))}</span>`
          : "";

    const customDirChip = g.save_dir && state.settings.download_dir && !sameSaveDir(g.save_dir, state.settings.download_dir)
      ? `<span>•</span><span class="chip" title="Custom folder: ${esc(g.save_dir)}">📁 ${esc(g.save_dir.split(/[\\/]/).filter(Boolean).pop() || g.save_dir)}</span>`
      : "";

    return `
      <div class="grab-card glass-card" data-grab-id="${esc(g.id)}" data-category="${esc(g.category)}">
        <input type="checkbox" class="grab-checkbox" data-grab-sel="${esc(g.id)}" ${g.selected ? "checked" : ""} />
        <div class="cat-thumb">${thumbHtml}</div>
        <div class="grab-fields">
          <div class="grab-title-wrap">
            <input type="text" class="grab-name-input" data-grab-name="${esc(g.id)}" value="${esc(g.filename)}" />
            ${routeChipHtml(g)}
            ${speedBadge}
            ${sizeBadge}
          </div>
          <div class="dl-meta-row">
            <span>${esc(g.package_name)}</span>
            <span>•</span>
            <span class="dl-meta-mono">${esc(sizeText)}</span>
            ${bitrateText ? `<span>•</span><span class="dl-meta-mono">${esc(bitrateText)}</span>` : ""}
            ${g.fps > 30 ? `<span>•</span><span class="dl-meta-mono">${g.fps}fps</span>` : ""}
            ${g.duration > 0 ? `<span>•</span><span>${esc(formatEta(g.duration))}</span>` : ""}
            ${customDirChip}
          </div>
          <div class="grab-url-sub" title="${esc(g.url)}">${esc(g.url)}</div>
        </div>
        <div class="grab-controls">
          ${containerSelect}
          ${formatSelect}
          ${codecSelect}
          ${liveStartToggle}
          <button class="icon-btn" data-grab-start-one="${esc(g.id)}" title="Download this item immediately">
            <svg viewBox="0 0 24 24" fill="currentColor"><path d="M8 5v14l11-7z"/></svg>
          </button>
          <button class="icon-btn" data-grab-dir="${esc(g.id)}" title="Save folder: ${esc(g.save_dir || state.settings.download_dir)}">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z"/></svg>
          </button>
          <button class="icon-btn danger" data-grab-rm="${esc(g.id)}" title="Remove">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 6 6 18M6 6l12 12"/></svg>
          </button>
        </div>
      </div>`;
  }

  function renderGrabber(force = false) {
    const container = $("#grabber-list");
    const activeEl = document.activeElement;
    if (!force && activeEl && activeEl.hasAttribute("data-grab-name") && container.contains(activeEl)) {
      state.grabberRenderDeferred = true;
      return;
    }
    state.grabberRenderDeferred = false;
    if (activeSelectTrigger && container.contains(activeSelectTrigger)) {
      closeSelectPortal();
    }

    const setEmptyGrabberHtml = (emptyHtml) => {
      const emptySig = `empty@@${emptyHtml}`;
      if (state.renderedGrabberDomSig === emptySig && container.children && container.children.length > 0) {
        return;
      }
      state.renderedGrabberDomSig = emptySig;
      container.innerHTML = emptyHtml;
    };

    if (!state.grabbed.length) {
      if (state.analyzingCount > 0) {
        const anTitle = window.AetherI18n
          ? t("grabber.analyzing_empty_title", "Analyzing {count} Link(s)…", { count: state.analyzingCount })
          : `Analyzing ${state.analyzingCount} Link${state.analyzingCount > 1 ? "s" : ""}…`;
        setEmptyGrabberHtml(`
          <div class="empty-state glass-surface">
            <div class="empty-orb">${categoryIcon("software")}</div>
            <h3>${esc(anTitle)}</h3>
            <p>${esc(t("grabber.analyzing_empty_desc", "Inspecting file metadata, available formats, mirrors, and Debrid eligibility. Results will appear here as soon as probing finishes."))}</p>
            <div class="progress-track indeterminate analyzing-empty-track">
              <div class="progress-fill"></div>
            </div>
          </div>`);
        return;
      }
      setEmptyGrabberHtml(`
        <div class="empty-state glass-surface">
          <div class="empty-orb">${categoryIcon("software")}</div>
          <h3>${esc(t("grabber.empty_title", "LinkGrabber is Clear"))}</h3>
          <p>${esc(t("grabber.empty_desc", "Paste URLs in the Omnibar, drop a .txt or .torrent file, or copy any link to stage packages and pick formats before downloading."))}</p>
          <div class="empty-actions">
            <button class="glass-btn primary glow-cta" data-grab-empty-act="paste-grab" type="button">${esc(t("common.paste_clipboard", "Paste from Clipboard"))}</button>
            <button class="glass-btn subtle" data-grab-empty-act="import-file" type="button">${esc(t("common.import_links_torrent", "Import Links / .torrent…"))}</button>
            <button class="glass-btn subtle" data-grab-empty-act="batch-gen" type="button">${esc(t("grabber.batch_gen_btn", "Batch Generator…"))}</button>
          </div>
        </div>`);
      return;
    }

    // Filter staged items when user types in #search-grabber
    const gq = state.searchGrabber.trim().toLowerCase();
    const visibleGrabbed = gq
      ? state.grabbed.filter((g) =>
          String(g.filename || "").toLowerCase().includes(gq) ||
          String(g.package_name || "").toLowerCase().includes(gq) ||
          String(g.url || "").toLowerCase().includes(gq)
        )
      : state.grabbed;

    if (!visibleGrabbed.length) {
      const noMatchDesc = t("grabber.no_match_desc", "No staged links match {query}.", { query: "__Q__" })
        .split("__Q__")
        .map(esc)
        .join(`<strong>${esc(state.searchGrabber)}</strong>`);
      setEmptyGrabberHtml(`
        <div class="empty-state glass-surface">
          <div class="empty-orb">${categoryIcon("software")}</div>
          <h3>${esc(t("grabber.no_match_title", "No Matching Staged Links"))}</h3>
          <p>${noMatchDesc}</p>
          <div class="empty-actions">
            <button class="glass-btn subtle" data-grab-empty-act="clear-search" type="button">${esc(t("grabber.clear_search", "Clear Search"))}</button>
          </div>
        </div>`);
      return;
    }

    // Group items by package_name while preserving discovery order
    const groups = new Map();
    visibleGrabbed.forEach((g) => {
      const key = g.package_name || "Grabbed Links";
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(g);
    });

    const partialPackages = new Set();
    const htmlParts = [];
    for (const [pkgName, items] of groups.entries()) {
      if (items.length === 1) {
        htmlParts.push(buildGrabberRowHtml(items[0]));
      } else {
        const readyItems = items.filter((i) => i.status !== "error");
        const selectedInPkg = readyItems.filter((i) => i.selected).length;
        const allChecked = readyItems.length > 0 && selectedInPkg === readyItems.length;
        if (selectedInPkg > 0 && selectedInPkg < readyItems.length) {
          partialPackages.add(pkgName);
        }
        const totalBytes = items.reduce((acc, i) => acc + (i.size_bytes || 0), 0);
        const collapsed = state.collapsedPackages.has(pkgName);
        const isGrabFiltered = !!gq;
        const pkgStartTip = isGrabFiltered ? "Download visible files in package now" : "Download entire package now";
        const pkgDirTip = isGrabFiltered ? "Set folder for visible files in package" : "Set folder for entire package";
        const pkgRmTip = isGrabFiltered ? "Remove visible files in package" : "Remove entire package";
        htmlParts.push(`
          <section class="pkg-group grabber-pkg glass-surface ${collapsed ? "collapsed" : ""}" data-pkg="${esc(pkgName)}">
            <div class="pkg-header" data-pkg-toggle="${esc(pkgName)}">
              <svg class="pkg-chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="m6 9 6 6 6-6" stroke-linecap="round"/></svg>
              <input type="checkbox" class="grab-checkbox" data-pkg-check="${esc(pkgName)}" ${allChecked ? "checked" : ""} ${readyItems.length === 0 ? "disabled" : ""} />
              <span class="pkg-title" title="${esc(pkgName)}">${esc(pkgName)}</span>
              <span class="chip">${esc(t("grabber.pkg_files", "{count} files", { count: items.length }))}${totalBytes > 0 ? ` • ${items.some((i) => i.size_estimated) ? "~" : ""}${esc(formatBytes(totalBytes))}` : ""}</span>
              ${readyItems.length > 0 ? `<button class="icon-btn" data-pkg-start="${esc(pkgName)}" title="${pkgStartTip}" type="button"><svg viewBox="0 0 24 24" fill="currentColor"><path d="M8 5v14l11-7z"/></svg></button>` : ""}
              <button class="icon-btn" data-pkg-dir="${esc(pkgName)}" title="${pkgDirTip}" type="button">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z"/></svg>
              </button>
              <button class="icon-btn danger" data-pkg-rm="${esc(pkgName)}" title="${pkgRmTip}" type="button">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 6 6 18M6 6l12 12"/></svg>
              </button>
            </div>
            <div class="pkg-items">
              ${items.map(buildGrabberRowHtml).join("")}
            </div>
          </section>`);
      }
    }

    const nextHtml = htmlParts.join("");
    const nextDomSig = `${nextHtml}@@${Array.from(partialPackages).join("|")}`;
    if (state.renderedGrabberDomSig === nextDomSig && container.children && container.children.length > 0) {
      return;
    }
    state.renderedGrabberDomSig = nextDomSig;
    const isGrabberVisible = state.activeView === "grabber";
    const prevScroll = isGrabberVisible ? (container.scrollTop || 0) : 0;
    container.innerHTML = nextHtml;
    if (partialPackages.size) {
      container.querySelectorAll("[data-pkg-check]").forEach((chk) => {
        if (partialPackages.has(chk.dataset.pkgCheck)) chk.indeterminate = true;
      });
    }
    container.querySelectorAll("select[data-custom-select='true']").forEach((sel) => enhanceSelect(sel));
    if (isGrabberVisible && prevScroll > 0) {
      container.scrollTop = prevScroll;
    }
  }

  // ---------------- Render History (Diff-Guarded to Prevent Active-Tick DOM Churn) ----------------
  function renderHistory() {
    const container = $("#history-list");
    const q = state.searchHistory.trim().toLowerCase();
    const allCompleted = state.downloads.filter((d) => d.status === "completed");
    const completed = allCompleted.filter((d) => {
      if (state.filterCategory !== "all" && d.category !== state.filterCategory) return false;
      if (q && !String(d.filename || "").toLowerCase().includes(q) && !String(d.package_name || "").toLowerCase().includes(q)) return false;
      return true;
    });
    const histSort = state.sortHistory || "newest";
    completed.sort((a, b) => {
      if (histSort === "name") return String(a.filename || "").localeCompare(String(b.filename || ""), undefined, { sensitivity: "base" });
      if (histSort === "size") return Number(b.total_bytes || 0) - Number(a.total_bytes || 0);
      return Number(b.completed_at || b.created_at || 0) - Number(a.completed_at || a.created_at || 0);
    });

    const sig = `${allCompleted.length}|${state.filterCategory}|${q}|${histSort}|${state.lastAppliedEffLang}|` +
      completed.map((d) => `${d.id}:${d.filename}:${d.total_bytes}:${d.completed_at}:${d.save_dir}:${needsArchivePassword(d) ? 1 : 0}:${d.route_id || ""}:${d.route_label || ""}:${d.error || ""}`).join(",");
    if (sig === state.renderedHistorySig) return;
    state.renderedHistorySig = sig;
    const prevScroll = state.activeView === "history" ? (container.scrollTop || 0) : 0;

    if (!completed.length) {
      const hasFiltered = allCompleted.length > 0;
      container.innerHTML = `
        <div class="empty-state glass-surface">
          <div class="empty-orb">${categoryIcon("archive")}</div>
          <h3>${esc(hasFiltered ? t("dl.empty.filtered_title", "No Matching Completed Downloads") : t("history.empty_title", "No Completed Downloads Yet"))}</h3>
          <p>${esc(hasFiltered
            ? t("dl.empty.filtered_desc", "No finished transfers match the active category or search query.")
            : t("history.empty_desc", "Finished transfers will appear here with quick open, SHA-256 checksum verification, folder reveal, and re-download controls."))}</p>
          ${hasFiltered ? `<div class="empty-actions"><button class="glass-btn subtle" data-hist-empty-act="clear-search" type="button">${esc(t("dl.empty.show_all", "Clear Filter"))}</button></div>` : ""}
        </div>`;
      return;
    }

    container.innerHTML = completed.map((d) => `
      <div class="grab-card glass-card${state.inspectedId === d.id ? " inspected" : ""}" data-id="${esc(d.id)}" data-history-card="1" data-category="${esc(d.category)}">
        <div class="cat-thumb">${renderThumb(d)}</div>
        <div class="grab-fields">
          <div class="dl-title-row">
            <span class="dl-filename" title="${esc(d.filename)}">${esc(d.filename)}</span>
            ${routeChipHtml(d)}
            ${needsArchivePassword(d) ? `<button type="button" class="chip status-locked clickable" data-dl-act="archive-password" data-id="${esc(d.id)}" title="Password-protected archive — click to enter password and extract">${esc(t("dl.card.password_chip", "🔒 Password"))}</button>` : ""}
          </div>
          <div class="dl-meta-row">
            <span class="dl-meta-mono">${esc(formatBytes(d.total_bytes))}</span>
            <span>•</span>
            <span>${esc(formatDate(d.completed_at))}</span>
            <span>•</span>
            <span class="history-save-dir" title="${esc(d.save_dir)}">${esc(d.save_dir)}</span>
          </div>
          ${d.error ? `<div class="history-warn-line" title="${esc(redactProxyDisplay(d.error))}">${esc(redactProxyDisplay(d.error))}</div>` : ""}
        </div>
        <div class="grab-controls">
          <button class="glass-btn subtle" data-dl-act="open-file" data-id="${esc(d.id)}">${esc(t("history.open_btn", "Open"))}</button>
          <button class="icon-btn" data-dl-act="inspect" data-id="${esc(d.id)}" title="${esc(t("ctx.inspect_sha", "Inspect & Verify SHA-256"))}">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
          </button>
          <button class="icon-btn" data-dl-act="redownload" data-id="${esc(d.id)}" title="${esc(t("inspector.redownload", "Re-download"))}">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/></svg>
          </button>
          <button class="icon-btn" data-dl-act="open-folder" data-id="${esc(d.id)}" title="${esc(t("history.open_folder", "Open Folder"))}">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z"/></svg>
          </button>
          <button class="icon-btn" data-dl-act="copy-url" data-id="${esc(d.id)}" title="${esc(t("ctx.copy_url", "Copy URL"))}">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
          </button>
          <button class="icon-btn danger" data-dl-act="remove" data-id="${esc(d.id)}" title="${esc(t("ctx.remove_history", "Remove from History"))}">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 6 6 18M6 6l12 12"/></svg>
          </button>
        </div>
      </div>`).join("");
    if (prevScroll > 0) container.scrollTop = prevScroll;
  }

  // ---------------- Inspector Drawer (With SHA-256 Verifier) ----------------
  function inspectDownload(id, toggleIfSame = false) {
    if (toggleIfSame && state.inspectedId === id) {
      clearDeleteConfirmTimer();
      state.inspectedId = null;
      state.deleteConfirmId = null;
      state.shaExpected = "";
      renderInspector(false);
      return;
    }
    if (state.inspectedId !== id) {
      clearDeleteConfirmTimer();
      state.deleteConfirmId = null;
      state.shaExpected = "";
    }
    state.inspectedId = id;
    renderInspector(true);
  }

  function syncInspectedCardHighlight() {
    $$("#downloads-list .dl-card[data-id], #history-list [data-history-card][data-id]").forEach((el) => {
      el.classList.toggle("inspected", el.dataset.id === state.inspectedId);
    });
  }

  function shaBadgeHtml(sha256, expected) {
    const clean = String(expected || "").trim().toLowerCase();
    if (!sha256 || !clean) return "";
    return sha256.toLowerCase() === clean
      ? `<span class="chip status-completed">${esc(t("inspector.sha_match", "✓ SHA-256 Match Verified"))}</span>`
      : `<span class="chip status-failed">${esc(t("inspector.sha_mismatch", "✕ Checksum Mismatch"))}</span>`;
  }

  function formatSwarmStats(item) {
    return t(
      "inspector.swarm_stats",
      "Seeders: {seeders} • Peers: {peers} • ↑ {upload} • Ratio {ratio}",
      {
        seeders: item.seeders || 0,
        peers: item.peers || 0,
        upload: formatSpeed(item.upload_bps || 0),
        ratio: Number(item.share_ratio || 0).toFixed(2),
      }
    );
  }

  function buildInspectorChunksBlockHtml(item) {
    if (!item.chunks || item.chunks.length <= 1 || item.status === "completed" || item.status === "extracting") {
      return "";
    }
    return `<div class="insp-block" id="insp-chunks-block">
      <div class="insp-label">${esc(t("inspector.parallel_chunks", "Parallel Chunk Connections ({count})", { count: item.chunks.length }))}</div>
      <div class="chunk-bars-list" id="insp-chunks">
        ${item.chunks.map((c, idx) => {
          const start = Number(c.start || 0);
          const end = Number(c.end || 0);
          const cur = Number(c.current || 0);
          const span = Math.max(1, end - start + 1);
          const cpct = Math.max(0, Math.min(100, ((cur - start) / span) * 100));
          const num = (c.id !== undefined ? c.id : idx) + 1;
          return `<div class="chunk-bar-row">
            <span class="chunk-label">${esc(t("inspector.chunk_num", "Chunk {num}", { num }))}</span>
            <div class="progress-track"><div class="progress-fill" style="width:${cpct.toFixed(1)}%"></div></div>
            <span class="chunk-pct">${cpct.toFixed(0)}%</span>
          </div>`;
        }).join("")}
      </div>
    </div>`;
  }

  function clearDeleteConfirmTimer() {
    if (state.deleteConfirmTimer) {
      clearTimeout(state.deleteConfirmTimer);
      state.deleteConfirmTimer = null;
    }
  }

  function renderInspector(forceRebuild = false) {
    syncInspectedCardHighlight();
    const drawer = $("#inspector-drawer");
    const backdrop = $("#inspector-backdrop");
    const footerEl = $("#inspector-footer");
    if (!state.inspectedId) {
      clearDeleteConfirmTimer();
      state.renderedInspectorId = null;
      state.renderedInspectorStatus = null;
      state.deleteConfirmId = null;
      drawer.classList.add("hidden");
      if (backdrop) backdrop.classList.add("hidden");
      if (footerEl) {
        footerEl.classList.add("hidden");
        footerEl.innerHTML = "";
      }
      document.documentElement.classList.remove("inspector-docked");
      return;
    }
    const item = state.downloads.find((d) => d.id === state.inspectedId);
    if (!item) {
      clearDeleteConfirmTimer();
      state.inspectedId = null;
      state.deleteConfirmId = null;
      state.renderedInspectorId = null;
      state.renderedInspectorStatus = null;
      state.renderedInspectorCanVerify = false;
      state.renderedInspectorHasSha = false;
      drawer.classList.add("hidden");
      if (backdrop) backdrop.classList.add("hidden");
      if (footerEl) {
        footerEl.classList.add("hidden");
        footerEl.innerHTML = "";
      }
      document.documentElement.classList.remove("inspector-docked");
      return;
    }
    drawer.classList.remove("hidden");
    if (backdrop) backdrop.classList.remove("hidden");
    document.documentElement.classList.add("inspector-docked");
    const fnEl = $("#insp-filename");
    fnEl.textContent = item.filename;
    fnEl.title = item.filename;

    const { pct, isConnecting, isIndet, isEmpty, pctText } = progressVisualState(item);
    const mediaProfileStr = [
      item.container && item.container !== "auto" ? item.container.toUpperCase() : "",
      item.codec && item.codec !== "auto" ? item.codec.toUpperCase() : "",
      formatBitrate(item.bitrate_kbps),
    ].filter(Boolean).join(" • ");
    const showChunks = !!(item.chunks && item.chunks.length > 1 && item.status !== "completed" && item.status !== "extracting");
    const showVerifyInsp = (item.engine === "webkit" && ["paused", "failed"].includes(item.status))
      || (item.status === "failed" && canVerifyInApp(item));
    const hasShaInsp = !!(item.status === "completed" && item.sha256);

    if (
      !forceRebuild &&
      state.renderedInspectorId === item.id &&
      state.renderedInspectorStatus === item.status &&
      state.renderedInspectorCanVerify === showVerifyInsp &&
      state.renderedInspectorHasSha === hasShaInsp
    ) {
      const statusEl = $("#insp-status-val");
      const bytesEl = $("#insp-bytes-val");
      const inspPctEl = $("#insp-progress-pct");
      const inspTrackEl = $("#insp-progress-track");
      const inspFillEl = $("#insp-progress-fill");
      const speedEtaEl = $("#insp-speed-eta");
      const swarmEl = $("#insp-swarm-val");
      const destEl = $("#insp-dest-val");
      const errBlock = $("#insp-error-block");
      const errVal = $("#insp-error-val");
      const routeBlock = $("#insp-route-block");
      const routeVal = $("#insp-route-val");
      const mediaBlock = $("#insp-media-block");
      const mediaVal = $("#insp-media-val");
      if (statusEl) {
        statusEl.textContent = `${downloadStatusLabel(item).toUpperCase()} • ${engineLabel(item)} (${item.quality_label})`;
      }
      if (routeBlock && routeVal) {
        const hasProxyRoute = !!(item.route_label && String(item.route_label).trim() && (item.route_id || "direct") !== "direct");
        routeBlock.classList.toggle("hidden", !hasProxyRoute);
        const nextRouteHtml = hasProxyRoute ? routeChipHtml(item) : "";
        if (routeVal.dataset.prevRoute !== nextRouteHtml) {
          routeVal.dataset.prevRoute = nextRouteHtml;
          routeVal.innerHTML = nextRouteHtml;
        }
      }
      if (bytesEl) {
        bytesEl.textContent = `${formatBytes(item.downloaded_bytes)} / ${item.total_bytes > 0 ? formatBytes(item.total_bytes) : t("common.unknown", "Unknown")}`;
      }
      if (destEl) {
        destEl.textContent = joinSavePath(item.save_dir, item.filename);
      }
      if (errBlock && errVal) {
        errBlock.classList.toggle("hidden", !item.error);
        errVal.textContent = redactProxyDisplay(item.error || "");
      }
      const lockBlockEl = $("#insp-lock-block");
      if (lockBlockEl) {
        lockBlockEl.classList.toggle("hidden", !needsArchivePassword(item));
      }
      if (mediaBlock && mediaVal) {
        mediaBlock.classList.toggle("hidden", !mediaProfileStr);
        mediaVal.textContent = mediaProfileStr;
      }
      if (speedEtaEl) {
        speedEtaEl.textContent = item.status === "downloading"
          ? `${formatSpeed(item.speed_bps)} • ETA ${formatEta(item.eta_seconds)}`
          : "";
      }
      if (swarmEl && item.engine === "torrent") {
        swarmEl.textContent = formatSwarmStats(item);
      }
      if (inspPctEl) inspPctEl.textContent = pctText;
      if (inspTrackEl) {
        inspTrackEl.className = `progress-track insp-progress-track status-${item.status}${isIndet ? " indeterminate" : ""}${isConnecting ? " connecting" : ""}${isEmpty ? " is-empty" : ""}`;
      }
      if (inspFillEl) inspFillEl.style.width = `${pct.toFixed(1)}%`;

      // Patch chunk bars in place (even when Stream-First scales chunk count!) without disturbing scroll or inputs
      const chunksSlot = $("#insp-chunks-slot");
      if (showChunks) {
        const labels = $$("#insp-chunks .chunk-label");
        const fills = $$("#insp-chunks .progress-fill");
        const pcts = $$("#insp-chunks .chunk-pct");
        if (fills.length === item.chunks.length) {
          item.chunks.forEach((c, idx) => {
            const start = Number(c.start || 0);
            const end = Number(c.end || 0);
            const cur = Number(c.current || 0);
            const span = Math.max(1, end - start + 1);
            const cpct = Math.max(0, Math.min(100, ((cur - start) / span) * 100));
            const num = (c.id !== undefined ? c.id : idx) + 1;
            const nextLbl = t("inspector.chunk_num", "Chunk {num}", { num });
            if (labels[idx] && labels[idx].textContent !== nextLbl) labels[idx].textContent = nextLbl;
            fills[idx].style.width = `${cpct.toFixed(1)}%`;
            if (pcts[idx]) pcts[idx].textContent = `${cpct.toFixed(0)}%`;
          });
        } else if (chunksSlot) {
          chunksSlot.innerHTML = buildInspectorChunksBlockHtml(item);
        }
      } else if (chunksSlot && chunksSlot.innerHTML) {
        chunksSlot.innerHTML = "";
      }
      return;
    }

    const bodyEl = $("#inspector-body");
    const rawCurScroll = state.renderedInspectorId && bodyEl ? (bodyEl.scrollTop || 0) : 0;
    const prevScroll = state.renderedInspectorId === item.id ? rawCurScroll : 0;
    state.renderedInspectorId = item.id;
    state.renderedInspectorStatus = item.status;
    state.renderedInspectorCanVerify = showVerifyInsp;
    state.renderedInspectorHasSha = hasShaInsp;
    const chunksHtml = buildInspectorChunksBlockHtml(item);

    const shaVerifyBadge = shaBadgeHtml(item.sha256, state.shaExpected);
    const shaBlock = item.status === "completed"
      ? `<div class="insp-block">
           <div class="insp-label">${esc(t("inspector.sha_title", "SHA-256 Integrity Checksum"))}</div>
           ${item.sha256
             ? `<div class="sha-hash-box">${esc(item.sha256)}</div>
                <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
                  <button class="glass-btn subtle" id="btn-insp-copy-sha">${esc(t("inspector.sha_copy", "Copy Hash"))}</button>
                  <span id="insp-sha-badge">${shaVerifyBadge}</span>
                </div>
                <input type="text" class="glass-input" id="insp-sha-expected" placeholder="${esc(t("inspector.sha_placeholder", "Paste expected SHA-256 to compare…"))}" value="${esc(state.shaExpected)}" style="margin-top:4px;font-size:12px" />`
             : `<button class="glass-btn subtle" id="btn-insp-calc-sha" ${state.shaComputingId === item.id ? "disabled" : ""}>
                  ${esc(state.shaComputingId === item.id ? t("inspector.sha_computing", "Computing SHA-256…") : t("inspector.sha_compute", "Compute SHA-256 Checksum"))}
                </button>`}
         </div>`
      : "";

    const errorBlock = `<div class="insp-block${item.error ? "" : " hidden"}" id="insp-error-block">
           <div class="insp-label">${esc(t("inspector.error_details", "Error Details"))}</div>
           <div class="insp-value" id="insp-error-val" style="color:var(--accent-rose)">${esc(redactProxyDisplay(item.error || ""))}</div>
         </div>`;

    const hasProxyRoute = !!(item.route_label && String(item.route_label).trim() && (item.route_id || "direct") !== "direct");
    const initRouteHtml = hasProxyRoute ? routeChipHtml(item) : "";
    const routeBlock = `<div class="insp-block${hasProxyRoute ? "" : " hidden"}" id="insp-route-block">
           <div class="insp-label">${esc(t("inspector.route_label", "Assigned Route"))}</div>
           <div class="insp-value" id="insp-route-val" data-prev-route="${esc(initRouteHtml)}">${initRouteHtml}</div>
         </div>`;

    const lockBlock = `<div class="insp-block${needsArchivePassword(item) ? "" : " hidden"}" id="insp-lock-block">
           <div class="insp-label">${esc(t("inspector.enc_title", "Archive Encryption"))}</div>
           <div class="insp-value" style="color:var(--accent-amber)">${esc(t("inspector.enc_protected", "🔒 Password-protected archive"))}</div>
           <div style="margin-top:6px">
             <button class="glass-btn subtle" id="btn-insp-archive-pw" type="button">${esc(item.status === "completed" ? t("inspector.enc_extract", "Extract with Password…") : t("inspector.enc_set", "Set Archive Password…"))}</button>
           </div>
         </div>`;

    const torrentBlock = item.engine === "torrent"
      ? `<div class="insp-block">
           <div class="insp-label">${esc(t("inspector.swarm_title", "BitTorrent Swarm"))}</div>
           <div class="insp-value" id="insp-swarm-val">${esc(formatSwarmStats(item))}</div>
         </div>`
      : "";

    const confirmDelete = state.deleteConfirmId === item.id;
    bodyEl.innerHTML = `
      <div class="insp-block">
        <div class="insp-label">${esc(t("inspector.status_engine", "Status & Engine"))}</div>
        <div class="insp-value" id="insp-status-val">${esc(downloadStatusLabel(item).toUpperCase())} • ${esc(engineLabel(item))} (${esc(item.quality_label)})</div>
      </div>
      ${routeBlock}
      ${errorBlock}
      ${lockBlock}
      <div class="insp-block">
        <div class="insp-progress-head">
          <div class="insp-label">${esc(t("inspector.transferred", "Transferred"))}</div>
          <span class="dl-meta-mono" id="insp-progress-pct">${esc(pctText)}</span>
        </div>
        <div class="insp-value" id="insp-bytes-val">${esc(formatBytes(item.downloaded_bytes))} / ${item.total_bytes > 0 ? esc(formatBytes(item.total_bytes)) : esc(t("common.unknown", "Unknown"))}</div>
        <div class="dl-meta-mono" id="insp-speed-eta" style="font-size:11.5px;color:var(--accent-cyan)">${item.status === "downloading" ? `${esc(formatSpeed(item.speed_bps))} • ETA ${esc(formatEta(item.eta_seconds))}` : ""}</div>
        <div class="progress-track insp-progress-track status-${esc(item.status)} ${isIndet ? "indeterminate" : ""} ${isConnecting ? "connecting" : ""} ${isEmpty ? "is-empty" : ""}" id="insp-progress-track">
          <div class="progress-fill" id="insp-progress-fill" style="width:${pct.toFixed(1)}%"></div>
        </div>
      </div>
      ${torrentBlock}
      <div class="insp-block${mediaProfileStr ? "" : " hidden"}" id="insp-media-block">
        <div class="insp-label">${esc(t("inspector.media_profile", "Media Stream Profile"))}</div>
        <div class="insp-value" id="insp-media-val">${esc(mediaProfileStr)}</div>
      </div>
      <div class="insp-block">
        <div class="insp-label">${esc(t("inspector.source_url", "Source URL"))}</div>
        <div class="insp-value">${esc(item.url)}</div>
        <button class="glass-btn subtle" style="margin-top:6px" id="btn-insp-copy">${esc(t("inspector.copy_url", "Copy URL"))}</button>
      </div>
      <div class="insp-block">
        <div class="insp-label">${esc(t("inspector.destination", "Destination"))}</div>
        <div class="insp-value" id="insp-dest-val">${esc(joinSavePath(item.save_dir, item.filename))}</div>
      </div>
      ${shaBlock}
      <div id="insp-chunks-slot">${chunksHtml}</div>
    `;
    if (prevScroll > 0 || rawCurScroll > 0) {
      bodyEl.scrollTop = prevScroll;
    }
    const initRouteValEl = $("#insp-route-val");
    if (initRouteValEl) initRouteValEl.dataset.prevRoute = initRouteHtml;

    const controlsHtml = `
      <div class="insp-label">${esc(t("inspector.controls", "Transfer Controls"))}</div>
      <div class="inspector-footer-actions">
        ${item.status === "completed" ? `<button class="glass-btn primary compact-btn" id="btn-insp-open-file" type="button">${esc(t("inspector.open_file", "Open File"))}</button>` : ""}
        ${["downloading", "queued"].includes(item.status) ? `<button class="glass-btn subtle compact-btn" id="btn-insp-pause" type="button">${esc(t("inspector.pause", "Pause"))}</button>` : ""}
        ${item.status === "seeding" ? `<button class="glass-btn subtle compact-btn" id="btn-insp-stop-seeding" type="button">${esc(t("dl.card.stop_seeding", "Stop Seeding"))}</button>` : ""}
        ${item.status === "paused" && item.engine !== "webkit" ? `<button class="glass-btn primary compact-btn" id="btn-insp-resume" type="button">${esc(t("inspector.resume", "Resume"))}</button>` : ""}
        ${item.status === "failed" && item.engine !== "webkit" ? `<button class="glass-btn primary compact-btn" id="btn-insp-retry" type="button">${esc(t("inspector.retry", "Retry"))}</button>` : ""}
        <button class="glass-btn subtle compact-btn" id="btn-insp-open-folder" type="button">${esc(t("inspector.show_folder", "Show in Folder"))}</button>
        ${["queued", "paused"].includes(item.status) && item.engine !== "webkit" ? `<button class="glass-btn subtle compact-btn" id="btn-insp-force" type="button">${esc(t("inspector.force_start", "Force Start"))}</button>` : ""}
        ${showVerifyInsp ? `<button class="glass-btn primary compact-btn" id="btn-insp-verify-app" type="button">${esc(t("dl.card.verify_in_app", "Verify in App"))}</button>` : ""}
        <button class="glass-btn subtle compact-btn" id="btn-insp-redownload" type="button">${esc(t("inspector.redownload", "Re-download"))}</button>
        <button class="glass-btn btn-danger-outline compact-btn" id="btn-insp-delete-disk" type="button">${esc(confirmDelete ? t("inspector.confirm_delete", "Confirm Delete File?") : t("inspector.delete_file", "Delete File"))}</button>
      </div>`;
    if (footerEl) {
      footerEl.innerHTML = controlsHtml;
      footerEl.classList.remove("hidden");
    } else {
      bodyEl.insertAdjacentHTML("beforeend", `<div class="insp-block">${controlsHtml}</div>`);
    }

    const copyBtn = $("#btn-insp-copy");
    if (copyBtn) {
      copyBtn.onclick = () => {
        callBackend("copy_text", { text: item.url }).catch(() => {});
        showToast("Copied", "Download URL copied to clipboard", "success");
      };
    }
    const pauseInspBtn = $("#btn-insp-pause");
    if (pauseInspBtn) {
      pauseInspBtn.onclick = () => {
        callBackend("download_pause", { id: item.id }).catch((err) => showToast("Pause Failed", err.message, "error"));
      };
    }
    const stopSeedInspBtn = $("#btn-insp-stop-seeding");
    if (stopSeedInspBtn) {
      stopSeedInspBtn.onclick = () => {
        callBackend("torrent_stop_seeding", { id: item.id }).catch((err) => showToast("Stop Seeding Failed", err.message, "error"));
      };
    }
    const resumeInspBtn = $("#btn-insp-resume");
    if (resumeInspBtn) {
      resumeInspBtn.onclick = () => {
        callBackend("download_resume", { id: item.id }).catch((err) => showToast("Resume Failed", err.message, "error"));
      };
    }
    const retryInspBtn = $("#btn-insp-retry");
    if (retryInspBtn) {
      retryInspBtn.onclick = () => {
        callBackend("download_retry", { id: item.id }).catch((err) => showToast("Retry Failed", err.message, "error"));
      };
    }
    const openFileBtn = $("#btn-insp-open-file");
    if (openFileBtn) {
      openFileBtn.onclick = () => {
        callBackend("open_file", { path: joinSavePath(item.save_dir, item.filename), id: item.id }).catch((err) =>
          showToast("Open Failed", err.message, "error")
        );
      };
    }
    const openDirBtn = $("#btn-insp-open-folder");
    if (openDirBtn) {
      openDirBtn.onclick = () => {
        callBackend("open_folder", { path: downloadFolderTarget(item), id: item.id }).catch((err) =>
          showToast("Open Folder Failed", err.message, "error")
        );
      };
    }
    const calcShaBtn = $("#btn-insp-calc-sha");
    if (calcShaBtn) {
      calcShaBtn.onclick = () => {
        state.shaComputingId = item.id;
        renderInspector(true);
        callBackend("download_compute_sha256", { id: item.id })
          .then((res) => {
            state.shaComputingId = null;
            const target = state.downloads.find((d) => d.id === item.id);
            if (target && res.sha256) target.sha256 = res.sha256;
            renderInspector(true);
          })
          .catch((err) => {
            state.shaComputingId = null;
            renderInspector(true);
            showToast("Checksum Error", err.message, "error");
          });
      };
    }
    const copyShaBtn = $("#btn-insp-copy-sha");
    if (copyShaBtn) {
      copyShaBtn.onclick = () => {
        callBackend("copy_text", { text: item.sha256 }).catch(() => {});
        showToast("Copied", "SHA-256 digest copied to clipboard", "success");
      };
    }
    const shaExpIn = $("#insp-sha-expected");
    if (shaExpIn) {
      shaExpIn.oninput = (ev) => {
        state.shaExpected = ev.target.value;
        const badgeEl = $("#insp-sha-badge");
        if (badgeEl) badgeEl.innerHTML = shaBadgeHtml(item.sha256, state.shaExpected);
      };
    }
    const forceBtn = $("#btn-insp-force");
    if (forceBtn) {
      forceBtn.onclick = () => {
        callBackend("download_force_start", { id: item.id })
          .then(() => showToast("Force Started", `Starting ${item.filename} immediately`, "info"))
          .catch((err) => showToast("Force Start Failed", err.message, "error"));
      };
    }
    const verifyInspBtn = $("#btn-insp-verify-app");
    if (verifyInspBtn) {
      verifyInspBtn.onclick = () => {
        callBackend("capture_open_url", {
          url: item.url,
          download_id: item.id,
          save_dir: item.save_dir,
          error: item.error || "",
          hidden_first: true,
        }).catch((err) => showToast("Capture Failed", err.message, "error"));
      };
    }
    const redlBtn = $("#btn-insp-redownload");
    if (redlBtn) {
      redlBtn.onclick = () => {
        callBackend("download_redownload", { id: item.id })
          .then(() => showToast("Queued", `Re-downloading ${item.filename}`, "info", { onClick: () => switchView("downloads"), hint: "View in Downloads →" }))
          .catch((err) => showToast("Re-download Failed", err.message, "error"));
      };
    }
    const inspLockBtn = $("#btn-insp-archive-pw");
    if (inspLockBtn) {
      inspLockBtn.onclick = () => openArchivePasswordModal(item.id);
    }
    const delBtn = $("#btn-insp-delete-disk");
    if (delBtn) {
      delBtn.onclick = () => {
        if (state.deleteConfirmId !== item.id) {
          clearDeleteConfirmTimer();
          state.deleteConfirmId = item.id;
          renderInspector(true);
          state.deleteConfirmTimer = setTimeout(() => {
            state.deleteConfirmTimer = null;
            if (state.deleteConfirmId === item.id) {
              state.deleteConfirmId = null;
              if (state.inspectedId === item.id) renderInspector(true);
            }
          }, 4000);
          return;
        }
        clearDeleteConfirmTimer();
        state.deleteConfirmId = null;
        state.inspectedId = null;
        renderInspector(false);
        callBackend("download_remove", { id: item.id, delete_file: true })
          .then(() => showToast("Deleted", `${item.filename} removed from disk`, "warning"))
          .catch((err) => showToast("Delete Failed", err.message, "error"));
      };
    }
  }

  // ---------------- Modals ----------------
  function openModal(title, html, openerOverride = null) {
    const modalCard = $("#modal-card");
    const modalContent = $("#modal-content");
    const wasHidden = $("#modal-backdrop").classList.contains("hidden");
    const ae = document.activeElement;
    const openerCand = openerOverride || ae;
    if (wasHidden && openerCand && openerCand !== document.body) {
      const inMenu = openerCand.closest ? openerCand.closest(".menu-root") : null;
      state.modalOpenerEl = inMenu ? (inMenu.querySelector(".menu-trigger") || openerCand) : openerCand;
    }
    let prevFocusId = "";
    let prevUpdPkg = "";
    const hadFocusInContent = !wasHidden && ae && modalContent && typeof modalContent.contains === "function" && modalContent.contains(ae);
    if (hadFocusInContent) {
      prevFocusId = ae.id || "";
      prevUpdPkg = (ae.dataset && ae.dataset.updPkg) || "";
    }
    state.updaterModalOpen = false;
    if (state.cmdPaletteOpen) closeCommandPalette(false);
    closeAllMenus();
    closeSelectPortal();
    closeContextMenu();
    closeTelemetryPopover();
    $("#modal-title").textContent = title;
    const prevModalScroll = !wasHidden ? (modalContent.scrollTop || 0) : 0;
    modalContent.innerHTML = html;
    if (prevModalScroll > 0) modalContent.scrollTop = 0;
    $("#modal-backdrop").classList.remove("hidden");
    const focusInModal = modalCard && typeof modalCard.contains === "function" && document.activeElement && modalCard.contains(document.activeElement);
    if (wasHidden || hadFocusInContent || !focusInModal) {
      let targetFocus = null;
      if (hadFocusInContent && prevFocusId) {
        const byId = $("#" + cssEsc(prevFocusId));
        if (byId && !byId.disabled) targetFocus = byId;
      }
      if (!targetFocus && hadFocusInContent && prevUpdPkg) {
        const byPkg = modalContent.querySelector(`[data-upd-pkg="${cssEsc(prevUpdPkg)}"]:not(:disabled)`);
        if (byPkg) targetFocus = byPkg;
      }
      if (!targetFocus) {
        targetFocus = modalContent.querySelector('input:not(:disabled), textarea:not(:disabled), button:not(:disabled)') || $("#btn-close-modal");
      }
      if (targetFocus && typeof targetFocus.focus === "function") {
        try {
          targetFocus.focus({ preventScroll: true });
        } catch (_) {}
      }
    }
  }

  function closeModal() {
    state.updaterModalOpen = false;
    $("#modal-backdrop").classList.add("hidden");
    const opener = state.modalOpenerEl;
    state.modalOpenerEl = null;
    if (opener && opener.isConnected !== false && opener.offsetParent !== null && typeof opener.focus === "function") {
      try {
        opener.focus({ preventScroll: true });
      } catch (_) {}
    }
  }

  function archivePasswordDismissKey(downloadId, filename) {
    const clean = String(filename || "")
      .toLowerCase()
      .replace(/\.part\d+\.rar$/i, "")
      .replace(/\.(?:7z|zip|rar)\.\d{3}$/i, "")
      .replace(/\.r\d{2}$/i, "")
      .replace(/\.(?:zip|rar|7z|tar\.(?:gz|xz|bz2)|tgz|txz|tbz2)$/i, "")
      .trim();
    return clean || String(downloadId || "").toLowerCase();
  }

  function openArchivePasswordModal(downloadId, fallbackMeta = null) {
    dismissToastByKey(`pw:${downloadId}`);
    const item = state.downloads.find((d) => d.id === downloadId);
    const filename = (item && item.filename) || (fallbackMeta && fallbackMeta.filename) || "Archive";
    const status = (item && item.status) || "downloading";
    const isCompleted = status === "completed";
    const isExtracting = status === "extracting";
    const canPause = status === "downloading" || status === "queued";
    const descKey = isCompleted
      ? ["modal.pw.desc_completed", "{file} is password-protected. Enter the password to extract it now."]
      : isExtracting
        ? ["modal.pw.desc_extracting", "{file} is currently extracting. Enter its password to save and retry extraction if needed."]
        : ["modal.pw.desc_downloading", "{file} is password-protected. It is downloading in the background — enter its password now so AetherDL auto-extracts it when done."];
    const desc = t(descKey[0], descKey[1], { file: "__FILE__" })
      .split("__FILE__")
      .map(esc)
      .join(`<strong>${esc(filename)}</strong>`);

    openModal(
      t("modal.pw.title", "Password-Protected Archive"),
      `<div style="display:flex;flex-direction:column;gap:12px">
         <div style="font-size:13px;color:var(--text-secondary);line-height:1.45">${desc}</div>
         <div class="input-with-btn">
           <input type="password" id="modal-archive-pw" class="glass-input" placeholder="${esc(t("modal.pw.placeholder", "Enter archive password…"))}" autocomplete="off" />
           <button class="glass-btn subtle" id="btn-modal-pw-toggle" type="button">${esc(t("common.show", "Show"))}</button>
         </div>
         <label class="switch-row" style="padding:8px 10px">
           <div>
             <div class="switch-title" style="font-size:12.5px">${esc(t("modal.pw.save_title", "Save to Archive Passwords list"))}</div>
             <div class="switch-sub">${esc(t("modal.pw.save_sub", "Reuse automatically for future encrypted archives in Settings"))}</div>
           </div>
           <input type="checkbox" id="modal-archive-pw-save" class="glass-switch" checked />
         </label>
         <div style="display:flex;gap:8px;justify-content:flex-end;flex-wrap:wrap;margin-top:4px">
           <button class="glass-btn subtle" id="btn-modal-pw-skip" type="button">${esc(t("modal.pw.skip", "Skip"))}</button>
           ${canPause ? `<button class="glass-btn btn-danger-outline" id="btn-modal-pw-pause" type="button">${esc(t("modal.pw.pause_dl", "Pause Download"))}</button>` : ""}
           <button class="glass-btn primary glow-cta" id="btn-modal-pw-submit" type="button">${esc(isCompleted ? t("modal.pw.extract_now", "Extract Now") : t("modal.pw.save_auto", "Save & Auto-Extract"))}</button>
         </div>
       </div>`
    );

    const pwInput = $("#modal-archive-pw");
    const toggleBtn = $("#btn-modal-pw-toggle");
    const saveChk = $("#modal-archive-pw-save");
    const submitBtn = $("#btn-modal-pw-submit");
    const skipBtn = $("#btn-modal-pw-skip");
    const pauseBtn = $("#btn-modal-pw-pause");

    if (pwInput) setTimeout(() => pwInput.focus(), 30);
    if (toggleBtn && pwInput) {
      toggleBtn.addEventListener("click", () => {
        const hidden = pwInput.type === "password";
        pwInput.type = hidden ? "text" : "password";
        toggleBtn.textContent = hidden ? t("common.hide", "Hide") : t("common.show", "Show");
      });
    }

    const markDismissed = () => {
      const key = archivePasswordDismissKey(downloadId, filename);
      if (key) state.dismissedPasswordPackages.add(key);
    };

    const doSubmit = () => {
      const pw = (pwInput && pwInput.value ? pwInput.value : "").replace(/[\r\n]+/g, "");
      if (!pw.trim()) {
        showToast("Password Required", "Enter a password or click Skip.", "warning");
        if (pwInput) pwInput.focus();
        return;
      }
      const saveToList = !!(saveChk && saveChk.checked);
      const latestItem = state.downloads.find((d) => d.id === downloadId);
      const latestCompleted = latestItem ? latestItem.status === "completed" : isCompleted;
      dismissToastByKey(`pw:${downloadId}`);
      closeModal();
      callBackend("download_set_archive_password", {
        id: downloadId,
        password: pw,
        save_to_list: saveToList,
        extract_now: latestCompleted,
      })
        .then((res) => {
          if (res && res.settings) {
            Object.assign(state.settings, res.settings);
            applyVisualSettings();
          }
          const extractingNow = !!(res && res.extracting);
          showToast(
            extractingNow ? "Extracting Archive" : "Archive Password Saved",
            extractingNow
              ? `Unpacking ${filename}…`
              : `${filename} will auto-extract using this password once finished.`,
            "success"
          );
        })
        .catch((err) => showToast("Password Error", err.message, "error"));
    };

    if (submitBtn) submitBtn.addEventListener("click", doSubmit);
    if (pwInput) {
      pwInput.addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
          e.preventDefault();
          doSubmit();
        }
      });
    }
    if (skipBtn) {
      skipBtn.addEventListener("click", () => {
        markDismissed();
        closeModal();
      });
    }
    if (pauseBtn) {
      pauseBtn.addEventListener("click", () => {
        markDismissed();
        closeModal();
        callBackend("download_pause", { id: downloadId })
          .then(() => showToast("Download Paused", `${filename} paused.`, "info"))
          .catch((err) => showToast("Pause Failed", err.message, "error"));
      });
    }
  }

  function isDirectRouteId(rid) {
    return !rid || rid === "direct" || rid === "direct_ipv4" || rid === "direct_ipv6";
  }

  // Proxy (non-direct) route cooldowns still ticking for a host.
  function activeProxyRouteCooldowns(h, nowSec) {
    const rcs = h && Array.isArray(h.route_cooldowns) ? h.route_cooldowns : [];
    const rawLive = rcs.filter((rc) => rc && rc.route_id && !isDirectRouteId(rc.route_id) && Number(rc.reset_at || 0) > nowSec);
    if (rawLive.length > 0 || (h && Array.isArray(h.route_cooldowns))) {
      const circuitBases = new Set();
      rawLive.forEach((rc) => {
        const rid = String(rc.route_id);
        const hashIdx = rid.indexOf("#");
        if (hashIdx > 0) circuitBases.add(rid.slice(0, hashIdx));
      });
      return circuitBases.size > 0
        ? rawLive.filter((rc) => {
            const rid = String(rc.route_id);
            return rid.includes("#") || !circuitBases.has(rid);
          })
        : rawLive;
    }
    const fallbackCnt = Number((h && h.proxy_cooling_count) || 0);
    const earliest = Number((h && (h.earliest_reset_at || h.reset_at)) || 0);
    if (fallbackCnt > 0 && earliest > nowSec) {
      return Array.from({ length: fallbackCnt }, (_, i) => ({ route_id: `proxy_${i}`, reset_at: earliest }));
    }
    return [];
  }

  // Effective host cooldown deadline: host-level reset_at, else the earliest live per-route cooldown
  // (Direct idle while proxy routes are cooling must still count as "Cooling Down" + allow Clear Cooldown).
  function hostCooldownResetAt(h, nowSec) {
    if (!h) return 0;
    const own = Number(h.reset_at || 0);
    if (own > nowSec) return own;
    let best = 0;
    (Array.isArray(h.route_cooldowns) ? h.route_cooldowns : []).forEach((rc) => {
      const ra = Number((rc && rc.reset_at) || 0);
      if (ra > nowSec && (best === 0 || ra < best)) best = ra;
    });
    if (best > 0) return best;
    const earliest = Number(h.earliest_reset_at || 0);
    return earliest > nowSec ? earliest : 0;
  }

  function hostCooldownRemaining(h, nowSec) {
    const ra = hostCooldownResetAt(h, nowSec);
    return ra > nowSec ? Math.ceil(ra - nowSec) : 0;
  }

  function buildQuotaRoutesHtml(h, nowSec) {
    if (!h || h.quota_scope === "global") return "";
    const routeCds = Array.isArray(h.route_cooldowns) ? h.route_cooldowns : [];
    const ps = getProxySummary();
    const coolingProxyRoutes = activeProxyRouteCooldowns(h, nowSec);
    if (!coolingProxyRoutes.length && (!routeCds.length || ps.total_proxies <= 0)) return "";

    const directEntry = routeCds.find((rc) => rc && (rc.route_id === "direct" || !rc.route_id));
    const directResetAt = directEntry && Number(directEntry.reset_at || 0) > nowSec
      ? Number(directEntry.reset_at)
      : (Number(h.direct_reset_at || 0) > nowSec ? Number(h.direct_reset_at) : 0);
    const directRem = directResetAt > nowSec ? Math.ceil(directResetAt - nowSec) : 0;
    const cooledStaticIds = new Set();
    routeCds.forEach((rc) => {
      if (rc && rc.route_id && !isDirectRouteId(rc.route_id) && Number(rc.reset_at || 0) > nowSec) {
        const rawRid = String(rc.route_id);
        if (!rawRid.includes("#")) {
          cooledStaticIds.add(rawRid);
        } else {
          const baseId = rawRid.split("#")[0];
          const pObj = Array.isArray(state.proxies) ? state.proxies.find((x) => x.id === baseId) : null;
          if (!pObj || (!pObj.rotating && !pObj.tor_isolate)) {
            cooledStaticIds.add(baseId);
          }
        }
      }
    });
    let readyProxies = 0;
    if (Array.isArray(state.proxies) && state.proxies.length > 0) {
      state.proxies.forEach((p) => {
        const isEn = p.enabled !== false && p.enabled !== 0;
        if (!isEn) return;
        const isQuarantined = !!p.quarantined || Number(p.quarantine_remaining || 0) > 0;
        const isHealthy = p.healthy !== undefined ? (!!p.healthy && !isQuarantined) : (!p.last_error && !isQuarantined);
        if (!isHealthy) return;
        if (!cooledStaticIds.has(p.id)) {
          readyProxies++;
        }
      });
    } else {
      readyProxies = Math.max(0, ps.healthy_proxies - cooledStaticIds.size);
    }
    const directPill = directRem > 0
      ? `<span class="chip status-quota-wait" data-route-direct-reset="${esc(directResetAt)}">${esc(t("quotas.direct_cooling", "Direct: {time}", { time: formatEta(directRem) }))}</span>`
      : `<span class="chip status-completed">${esc(t("quotas.direct_ready", "Direct: Ready"))}</span>`;
    const proxyPill = ps.total_proxies > 0
      ? `<span class="chip chip-route">${esc(t("quotas.proxies_ready", "{count} proxies ready", { count: readyProxies }))}</span>`
      : "";
    const coolingPill = coolingProxyRoutes.length
      ? `<span class="chip status-quota-wait" data-route-proxy-cooling="${coolingProxyRoutes.length}">${esc(t("quotas.proxies_cooling", "{count} proxy route(s) cooling", { count: coolingProxyRoutes.length }))}</span>`
      : "";
    return `${directPill}${proxyPill}${coolingPill}`;
  }

  function renderQuotasView() {
    const container = $("#quotas-list");
    if (!container) return;
    const nowSec = Date.now() / 1000;
    const q = state.searchQuotas.trim().toLowerCase();
    const hosts = ((state.quotas && state.quotas.hosts) || []).filter((h) => {
      const isCooling = hostCooldownResetAt(h, nowSec) > 0;
      if ((state.quotaFilter === "cooldown" || state.quotaFilter === "cooling") && !isCooling) return false;
      if (state.quotaFilter === "used" && Number(h.used_bytes || 0) <= 0 && !isCooling) return false;
      if (q && !String(h.label || "").toLowerCase().includes(q) && !String(h.host || "").toLowerCase().includes(q) && !String(h.note || "").toLowerCase().includes(q)) return false;
      return true;
    });

    if (!hosts.length) {
      state.renderedQuotaKeys = [];
      const hasQuotaFilter = state.quotaFilter !== "all" || !!q;
      container.innerHTML = `
        <div class="empty-state glass-surface" style="grid-column:1 / -1">
          <h3>${esc(t("quotas.empty_title", "No Matching File Hosts"))}</h3>
          <p>${esc(t("quotas.empty_desc", "Adjust your Host Quotas filter or search query to inspect rolling device usage and cooldown timers."))}</p>
          ${hasQuotaFilter ? `<div class="empty-actions"><button class="glass-btn subtle" data-quota-reset-filter="1" type="button">${esc(t("quotas.reset_filter", "Reset Filter"))}</button></div>` : ""}
        </div>`;
      return;
    }

    const nextKeys = hosts.map((h) => h.host);
    const sameOrder =
      nextKeys.length === state.renderedQuotaKeys.length &&
      nextKeys.every((k, idx) => k === state.renderedQuotaKeys[idx]);

    const estScopeLabel = (h) =>
      (!h.usage_scope || h.usage_scope === "Est. this device")
        ? t("quotas.est_device", "Est. this device")
        : h.usage_scope;

    if (sameOrder) {
      hosts.forEach((h) => {
        const card = container.querySelector(`.quota-tab-card[data-quota-host="${cssEsc(h.host)}"]`);
        if (!card) return;
        const rem = hostCooldownRemaining(h, nowSec);
        const limitBytes = Number(h.soft_limit_bytes || 0);
        const winHours = Math.max(1, Math.round(Number(h.window_seconds || 3600) / 3600));
        const pct = limitBytes > 0 ? Math.min(100, (h.used_bytes / limitBytes) * 100) : (rem > 0 ? 100 : (h.used_bytes > 0 ? 18 : 0));
        const usedLabel = limitBytes > 0
          ? `${formatBytes(h.used_bytes)} / ~${formatBytes(limitBytes)} (${winHours}h)`
          : t("quotas.transferred_win", "{size} transferred ({hours}h window)", { size: formatBytes(h.used_bytes), hours: winHours });
        const subEl = card.querySelector('[data-qrole="sub"]');
        const nextSub = `${esc(usedLabel)} • <em>${esc(estScopeLabel(h))}</em>`;
        if (subEl && subEl.dataset.prev !== nextSub) {
          subEl.dataset.prev = nextSub;
          subEl.innerHTML = nextSub;
        }
        const badgeSlot = card.querySelector('[data-qrole="badge"]');
        const nextBadge = rem > 0
          ? `<span class="chip status-quota-wait" data-quota-reset="${esc(hostCooldownResetAt(h, nowSec))}">${esc(t("dl.card.resets_in", "Resets in {time}", { time: formatCountdown(rem) }))}</span>`
          : `<span class="chip status-completed">${esc(t("quotas.ready", "Ready"))}</span>`;
        if (badgeSlot && badgeSlot.dataset.prev !== nextBadge) {
          badgeSlot.dataset.prev = nextBadge;
          badgeSlot.innerHTML = nextBadge;
        }
        const routesSlot = card.querySelector('[data-qrole="routes"]');
        if (routesSlot) {
          const nextRoutes = buildQuotaRoutesHtml(h, nowSec);
          if (routesSlot.dataset.prev !== nextRoutes) {
            routesSlot.dataset.prev = nextRoutes;
            routesSlot.innerHTML = nextRoutes;
          }
        }
        const barEl = card.querySelector('[data-qrole="bar"]');
        if (barEl) {
          barEl.classList.toggle("cooldown", rem > 0);
          barEl.style.width = `${pct.toFixed(1)}%`;
        }
        const noteEl = card.querySelector('[data-qrole="note"]');
        const nextNote = redactProxyDisplay(h.reason || h.note || "");
        if (noteEl && noteEl.textContent !== nextNote) noteEl.textContent = nextNote;
        const trackedEl = card.querySelector('[data-qrole="tracked"]');
        const nextTracked = h.used_bytes > 0
          ? t("quotas.tracked", "Tracked: {size}", { size: formatBytes(h.used_bytes) })
          : t("quotas.no_local", "No local transfers recorded");
        if (trackedEl && trackedEl.textContent !== nextTracked) trackedEl.textContent = nextTracked;
        const btnsSlot = card.querySelector('[data-qrole="btns"]');
        const nextBtns = `${h.used_bytes > 0 ? `<button class="glass-btn subtle compact-btn" type="button" data-reset-quota-usage="${esc(h.host)}">${esc(t("quotas.reset_counter", "Reset Counter"))}</button>` : ""}${rem > 0 ? `<button class="glass-btn subtle compact-btn" type="button" data-clear-quota="${esc(h.host)}">${esc(t("quotas.clear_cooldown", "Clear Cooldown"))}</button>` : ""}`;
        if (btnsSlot && btnsSlot.dataset.prev !== nextBtns) {
          btnsSlot.dataset.prev = nextBtns;
          btnsSlot.innerHTML = nextBtns;
        }
      });
      return;
    }

    state.renderedQuotaKeys = nextKeys;
    container.innerHTML = hosts.map((h) => {
      const rem = hostCooldownRemaining(h, nowSec);
      const limitBytes = Number(h.soft_limit_bytes || 0);
      const winHours = Math.max(1, Math.round(Number(h.window_seconds || 3600) / 3600));
      const pct = limitBytes > 0 ? Math.min(100, (h.used_bytes / limitBytes) * 100) : (rem > 0 ? 100 : (h.used_bytes > 0 ? 18 : 0));
      const usedLabel = limitBytes > 0
        ? `${formatBytes(h.used_bytes)} / ~${formatBytes(limitBytes)} (${winHours}h)`
        : t("quotas.transferred_win", "{size} transferred ({hours}h window)", { size: formatBytes(h.used_bytes), hours: winHours });
      const statusBadge = rem > 0
        ? `<span class="chip status-quota-wait" data-quota-reset="${esc(hostCooldownResetAt(h, nowSec))}">${esc(t("dl.card.resets_in", "Resets in {time}", { time: formatCountdown(rem) }))}</span>`
        : `<span class="chip status-completed">${esc(t("quotas.ready", "Ready"))}</span>`;
      const scopeBadge = h.quota_scope === "global"
        ? `<span class="chip chip-global-cap" title="${esc(t("quotas.global_cap_tip", "Account or link-wide quota enforced by host — IP rotation cannot reset this cap"))}">${esc(t("quotas.global_cap", "Global Cap"))}</span>`
        : "";
      const routesHtml = buildQuotaRoutesHtml(h, nowSec);
      const trackedStr = h.used_bytes > 0
        ? t("quotas.tracked", "Tracked: {size}", { size: formatBytes(h.used_bytes) })
        : t("quotas.no_local", "No local transfers recorded");
      return `
        <div class="quota-tab-card quota-card glass-card" data-quota-host="${esc(h.host)}">
          <div class="quota-host-head">
            <div>
              <div class="quota-host-title" style="display:flex;align-items:center;gap:7px;flex-wrap:wrap"><span>${esc(h.label)}</span>${scopeBadge}</div>
              <div class="quota-host-sub" data-qrole="sub">${esc(usedLabel)} • <em>${esc(estScopeLabel(h))}</em></div>
            </div>
            <span data-qrole="badge">${statusBadge}</span>
          </div>
          <div class="quota-bar-track">
            <div class="quota-bar-fill ${rem > 0 ? "cooldown" : ""}" data-qrole="bar" style="width:${pct.toFixed(1)}%"></div>
          </div>
          <div class="quota-routes-row" data-qrole="routes">${routesHtml}</div>
          <div class="quota-host-note" data-qrole="note">${esc(redactProxyDisplay(h.reason || h.note || ""))}</div>
          <div class="quota-tab-actions">
            <span data-qrole="tracked" style="font-size:11px;color:var(--text-muted)">${esc(trackedStr)}</span>
            <div data-qrole="btns" style="display:flex;gap:6px">
              ${h.used_bytes > 0 ? `<button class="glass-btn subtle compact-btn" type="button" data-reset-quota-usage="${esc(h.host)}">${esc(t("quotas.reset_counter", "Reset Counter"))}</button>` : ""}
              ${rem > 0 ? `<button class="glass-btn subtle compact-btn" type="button" data-clear-quota="${esc(h.host)}">${esc(t("quotas.clear_cooldown", "Clear Cooldown"))}</button>` : ""}
            </div>
          </div>
        </div>`;
    }).join("");
  }

  // ---------------- Proxies & IP Rotation Controller ----------------
  function resetClearProxiesConfirm() {
    state.clearProxiesConfirmUntil = 0;
    state.clearProxiesConfirmCount = 0;
    const btn = $("#btn-proxy-clear");
    if (btn) {
      btn.textContent = t("proxy.btn_clear", "Clear All");
      btn.classList.remove("btn-danger-outline");
    }
  }

  function _normalizeProxyResultPatch(r) {
    if (!r || typeof r !== "object") return null;
    const base = r.proxy && typeof r.proxy === "object" ? { ...r.proxy } : { ...r };
    if (r.ip !== undefined && base.last_ip === undefined) base.last_ip = r.ip;
    if (r.latency_ms !== undefined && base.last_latency_ms === undefined) base.last_latency_ms = r.latency_ms;
    if (r.error !== undefined && base.last_error === undefined) base.last_error = r.error;
    return base;
  }

  function _upsertProxyInState(proxyObj) {
    if (!proxyObj || !proxyObj.id) return;
    const idx = state.proxies.findIndex((x) => x.id === proxyObj.id);
    if (idx >= 0) state.proxies[idx] = { ...state.proxies[idx], ...proxyObj };
    else state.proxies.push(proxyObj);
  }

  function applyProxyPayload(payload, opts = null) {
    if (!payload) return;
    const mode = (opts && opts.mode) || "replace";
    if (Array.isArray(payload)) {
      if (mode === "test" || (payload.length > 0 && payload[0] && payload[0].proxy && payload[0].id)) {
        if (payload.length > 0) {
          const byId = new Map(
            payload.filter((r) => r && r.id).map((r) => [r.id, _normalizeProxyResultPatch(r)])
          );
          state.proxies = state.proxies.map((p) => (byId.has(p.id) ? { ...p, ...byId.get(p.id) } : p));
        }
      } else if (mode === "upsert") {
        payload.forEach((item) => _upsertProxyInState(_normalizeProxyResultPatch(item)));
      } else {
        state.proxies = payload;
      }
    } else if (Array.isArray(payload.proxies)) {
      state.proxies = payload.proxies;
    } else if (Array.isArray(payload.added)) {
      payload.added.forEach((item) => _upsertProxyInState(_normalizeProxyResultPatch(item)));
    } else if (payload.proxy && payload.proxy.id) {
      _upsertProxyInState(_normalizeProxyResultPatch(payload));
    } else if (Array.isArray(payload.results)) {
      const byId = new Map(
        payload.results.filter((r) => r && r.id).map((r) => [r.id, _normalizeProxyResultPatch(r)])
      );
      state.proxies = state.proxies.map((p) => (byId.has(p.id) ? { ...p, ...byId.get(p.id) } : p));
    } else if (payload.id && (payload.host || payload.redacted_url || payload.ok !== undefined)) {
      _upsertProxyInState(_normalizeProxyResultPatch(payload));
    }
    if (payload.proxy_summary && typeof payload.proxy_summary === "object") {
      state.proxySummary = payload.proxy_summary;
    } else if (payload.summary && typeof payload.summary === "object") {
      state.proxySummary = payload.summary;
    } else {
      state.proxySummary = getProxySummary(true);
    }
    renderProxyList();
    renderTelemetry();
    if (state.activeView === "quotas") {
      state.renderedQuotaKeys = [];
      renderQuotasView();
    }
    if (state.activeView === "settings") {
      window.requestAnimationFrame(() => rebalanceSettingsMasonry());
    }
  }

  function renderProxyList() {
    const listEl = $("#proxy-list");
    const badgeEl = $("#proxy-pool-badge");
    const clearBtn = $("#btn-proxy-clear");
    const testAllBtn = $("#btn-proxy-test-all");
    const scanLocalBtn = $("#btn-proxy-discover-local");
    const proxies = Array.isArray(state.proxies) ? state.proxies : [];
    const ps = getProxySummary();

    if (badgeEl) {
      if (ps.mode === "off" && ps.total_proxies === 0) {
        badgeEl.textContent = t("proxy.badge.direct_only", "Direct Only");
        badgeEl.className = "engine-mini-pill";
      } else {
        badgeEl.textContent = t("proxy.badge.healthy_count", "{healthy}/{total} ready", {
          healthy: ps.healthy_proxies,
          total: ps.total_proxies,
        });
        badgeEl.className = `engine-mini-pill ${ps.healthy_proxies > 0 ? "ready" : (ps.total_proxies > 0 ? "missing" : "")}`;
      }
    }

    // Pool size changed while armed (add/preset/remove/backend event) → stale "Clear All (N)?" count; disarm.
    if (state.clearProxiesConfirmUntil && proxies.length !== state.clearProxiesConfirmCount) {
      resetClearProxiesConfirm();
    }
    if (clearBtn) {
      clearBtn.classList.toggle("hidden", proxies.length === 0);
      clearBtn.textContent = state.clearProxiesConfirmUntil
        ? t("proxy.btn_clear_confirm", "Clear All ({count})?", { count: state.clearProxiesConfirmCount })
        : t("proxy.btn_clear", "Clear All");
    }
    if (testAllBtn) {
      testAllBtn.disabled = proxies.length === 0 || state.testingAllProxies;
      testAllBtn.textContent = state.testingAllProxies
        ? t("proxy.btn_testing", "Testing…")
        : t("proxy.btn_test_all", "Test All");
    }
    if (scanLocalBtn) {
      scanLocalBtn.disabled = !!state.scanningLocalProxies;
      scanLocalBtn.textContent = state.scanningLocalProxies
        ? t("proxy.btn_scanning", "Scanning…")
        : t("proxy.btn_scan_local", "Scan Local");
    }

    if (!listEl) return;
    if (!proxies.length) {
      listEl.innerHTML = `<div class="proxy-empty">${esc(t("proxy.empty", "No proxies configured yet — paste endpoints above or click a 1-click preset."))}</div>`;
      return;
    }

    listEl.innerHTML = proxies
      .map((p) => {
        const enabled = p.enabled !== false && p.enabled !== 0;
        const isTesting = state.testingAllProxies || state.testingProxyIds.has(p.id);
        const scheme = String(p.scheme || "socks5h").toLowerCase();
        const hostPort = p.host && p.port ? `${p.host}:${p.port}` : (p.redacted_url || "");
        const endpointClean = redactProxyDisplay(p.redacted_url || `${scheme}://${hostPort}`);
        const displayLabel = redactProxyDisplay(p.label || hostPort || endpointClean);
        const lastErr = redactProxyDisplay(p.last_error || "");
        const lastIp = redactProxyDisplay(p.last_ip || "");
        const latMs = Number(p.last_latency_ms || 0);
        const isQuarantined = !!p.quarantined || Number(p.quarantine_remaining || 0) > 0;
        const hasOk = !lastErr && !isQuarantined && (Boolean(lastIp) || latMs > 0 || Number(p.last_ok_at || 0) > 0);

        let dotCls = "untested";
        let statusCls = "";
        let statusText = t("proxy.row.untested", "Untested");
        let statusTip = "";
        if (isTesting) {
          dotCls = "testing";
          statusText = t("proxy.btn_testing", "Testing…");
        } else if (!enabled) {
          dotCls = "disabled";
          statusText = t("proxy.row.disabled", "Disabled");
        } else if (lastErr || isQuarantined) {
          dotCls = "error";
          statusCls = "bad";
          statusText = t("proxy.row.error", "Unreachable");
          statusTip = lastErr || (p.quarantine_remaining ? `Cooldown (${formatEta(p.quarantine_remaining)})` : "");
        } else if (hasOk) {
          dotCls = "healthy";
          statusCls = "ok";
          statusText = lastIp && latMs > 0
            ? `${lastIp} • ${Math.round(latMs)} ms`
            : lastIp
              ? lastIp
              : latMs > 0
                ? `${Math.round(latMs)} ms`
                : t("quotas.ready", "Ready");
        }

        const torBadge = p.tor_isolate
          ? `<span class="chip chip-route">${esc(t("proxy.row.tor_isolate", "Tor Stream Isolation"))}</span>`
          : "";
        const autoBadge = p.auto_discovered
          ? `<span class="chip chip-route">${esc(t("proxy.row.auto_badge", "Auto-Detected"))}</span>`
          : "";

        return `
          <div class="proxy-row${enabled ? "" : " is-disabled"}" data-proxy-id="${esc(p.id)}">
            <input type="checkbox" class="grab-checkbox" data-proxy-toggle="${esc(p.id)}" ${enabled ? "checked" : ""} />
            <span class="proxy-health-dot ${dotCls}" ${statusTip ? `title="${esc(statusTip)}"` : ""}></span>
            <div class="proxy-info">
              <div class="proxy-label-line">
                <span class="proxy-label" title="${esc(displayLabel)}">${esc(displayLabel)}</span>
              </div>
              <div class="proxy-meta-line">
                <span class="proxy-endpoint-sub" title="${esc(endpointClean)}">${esc(endpointClean)}</span>
                ${autoBadge}
                ${torBadge}
              </div>
            </div>
            <span class="proxy-status-badge ${statusCls}" ${statusTip ? `title="${esc(statusTip)}"` : ""}>${esc(statusText)}</span>
            <div class="proxy-row-actions">
              <button type="button" class="icon-btn" data-proxy-test="${esc(p.id)}" title="Test Proxy" ${isTesting ? "disabled" : ""}>
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 12h-4l-3 9L9 3l-3 9H2" stroke-linecap="round" stroke-linejoin="round"/></svg>
              </button>
              <button type="button" class="icon-btn danger" data-proxy-rm="${esc(p.id)}" title="Remove Proxy">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 6 6 18M6 6l12 12"/></svg>
              </button>
            </div>
          </div>`;
      })
      .join("");
  }

  function addProxiesFromBulkInput() {
    const inp = $("#proxy-bulk-input");
    if (!inp) return;
    const text = inp.value.trim();
    if (!text) {
      inp.focus();
      return;
    }
    callBackend("proxy_add", { text })
      .then((res) => {
        inp.value = "";
        applyProxyPayload(res, { mode: "upsert" });
      })
      .catch((err) => showToast("Proxy Import Error", redactProxyDisplay(err.message), "error"));
  }

  function discoverLocalProxies() {
    if (state.scanningLocalProxies) return;
    state.scanningLocalProxies = true;
    renderProxyList();
    callBackend("proxies_discover_local", { notify: true })
      .then((res) => {
        state.scanningLocalProxies = false;
        if (res && res.proxy_mode && state.settings.proxy_mode !== res.proxy_mode) {
          state.settings.proxy_mode = res.proxy_mode;
          applyVisualSettings();
        }
        applyProxyPayload(res || {});
      })
      .catch((err) => {
        state.scanningLocalProxies = false;
        renderProxyList();
        showToast("Local Proxy Scan Failed", redactProxyDisplay(err.message), "error");
      });
  }

  function testAllProxies() {
    if (state.testingAllProxies) return;
    if (!state.proxies.length) {
      switchView("settings");
      setSettingsGroup("network");
      if ($("#proxy-bulk-input")) $("#proxy-bulk-input").focus();
      return;
    }
    state.testingAllProxies = true;
    renderProxyList();
    callBackend("proxy_test", {})
      .then((res) => {
        state.testingAllProxies = false;
        applyProxyPayload(res, { mode: "test" });
      })
      .catch((err) => {
        state.testingAllProxies = false;
        renderProxyList();
        showToast("Proxy Test Failed", redactProxyDisplay(err.message), "error");
      });
  }

  function testSingleProxy(proxyId) {
    if (!proxyId || state.testingProxyIds.has(proxyId)) return;
    state.testingProxyIds.add(proxyId);
    renderProxyList();
    callBackend("proxy_test", { id: proxyId })
      .then((res) => {
        state.testingProxyIds.delete(proxyId);
        applyProxyPayload(res, { mode: "test" });
      })
      .catch((err) => {
        state.testingProxyIds.delete(proxyId);
        renderProxyList();
        showToast("Proxy Test Failed", redactProxyDisplay(err.message), "error");
      });
  }

  // ---------------- Command Palette (Ctrl+K) ----------------
  function fuzzyMatchScore(query, primaryText, secondaryText = "") {
    const q = String(query || "").trim().toLowerCase();
    if (!q) return 1;
    const p = String(primaryText || "").toLowerCase();
    const s = String(secondaryText || "").toLowerCase();
    if (!p && !s) return 0;
    const tokens = q.split(/\s+/).filter(Boolean);
    let totalScore = 0;
    for (const tok of tokens) {
      const pIdx = p.indexOf(tok);
      if (pIdx >= 0) {
        totalScore += pIdx === 0
          ? 600
          : /[\s:()/-]/.test(p[pIdx - 1])
            ? 540 - Math.min(40, pIdx)
            : 460 - Math.min(40, pIdx);
        continue;
      }
      const sIdx = s.indexOf(tok);
      if (sIdx >= 0) {
        totalScore += sIdx === 0 || /[\s:()/-]/.test(s[sIdx - 1])
          ? 360 - Math.min(35, sIdx)
          : 280 - Math.min(35, sIdx);
        continue;
      }
      if (tok.length >= 2 && p) {
        let qi = 0;
        let streak = 0;
        let firstHit = -1;
        let lastHit = -1;
        let subseqScore = 0;
        for (let hi = 0; hi < p.length && qi < tok.length; hi++) {
          if (p[hi] === tok[qi]) {
            if (firstHit < 0) firstHit = hi;
            lastHit = hi;
            qi++;
            streak++;
            subseqScore += 6 + streak * 3;
          } else {
            streak = 0;
          }
        }
        if (qi === tok.length && lastHit - firstHit <= tok.length * 3) {
          totalScore += Math.min(90, subseqScore);
          continue;
        }
      }
      return 0;
    }
    return totalScore;
  }

  function getCommandPaletteItems() {
    const gNav = t("cmd.group.nav", "Navigation");
    const gTransfers = t("cmd.group.transfers", "Transfers");
    const gProxies = t("cmd.group.proxies", "Proxies & Capture");
    const gApp = t("cmd.group.appearance", "Interface & Tools");
    const gLang = t("cmd.group.languages", "Language");

    const items = [
      { id: "view-downloads", group: gNav, label: t("nav.downloads", "Downloads"), keywords: "downloads queue transfers active", current: state.activeView === "downloads", run: () => switchView("downloads") },
      { id: "view-grabber", group: gNav, label: t("nav.grabber", "LinkGrabber"), keywords: "linkgrabber staging analyze formats", current: state.activeView === "grabber", run: () => switchView("grabber") },
      { id: "view-history", group: gNav, label: t("nav.history", "Completed"), keywords: "completed history finished sha256", current: state.activeView === "history", run: () => switchView("history") },
      { id: "view-quotas", group: gNav, label: t("nav.quotas", "Host Quotas"), keywords: "host quotas limits cooldown mega 1fichier", current: state.activeView === "quotas", run: () => switchView("quotas") },
      { id: "view-settings", group: gNav, label: t("nav.settings", "Settings"), kbd: "Ctrl+,", keywords: "settings preferences configuration options", current: state.activeView === "settings", run: () => switchView("settings") },
      { id: "view-proxies", group: gNav, label: t("cmd.item.open_proxies", "Configure Proxies & IP Rotation"), keywords: "proxy proxies socks5 tor wireguard mullvad ip rotation capture network", run: () => { switchView("settings"); setSettingsGroup("network"); } },

      { id: "cmd-add-links", group: gTransfers, label: t("menu.file.add_links", "Add Links"), kbd: "Ctrl+N", keywords: "add links omnibar url paste new", run: () => runCommand("focus-omnibar") },
      { id: "cmd-paste-grab", group: gTransfers, label: t("menu.file.paste_grab", "Paste & Analyze Clipboard"), kbd: "Ctrl+Shift+V", keywords: "paste grab clipboard analyze", run: () => runCommand("paste-grab") },
      { id: "cmd-start-all", group: gTransfers, label: t("menu.downloads.start_all", "Start / Resume All"), kbd: "F5", keywords: "start resume all downloads", run: () => runCommand("start-all") },
      { id: "cmd-pause-all", group: gTransfers, label: t("menu.downloads.pause_all", "Pause All"), kbd: "F6", keywords: "pause stop all downloads", run: () => runCommand("pause-all") },
      { id: "cmd-batch-gen", group: gTransfers, label: t("menu.tools.batch_gen", "Batch Link Pattern Generator…"), kbd: "Ctrl+B", keywords: "batch sequence pattern generator range", run: () => openBatchGeneratorModal() },
      { id: "cmd-open-dir", group: gTransfers, label: t("menu.file.open_dir", "Open Downloads Folder"), kbd: "Ctrl+O", keywords: "open downloads folder directory", run: () => runCommand("open-downloads-dir") },
      { id: "cmd-import-file", group: gTransfers, label: t("menu.file.import", "Import Links or .torrent…"), kbd: "Ctrl+I", keywords: "import torrent txt file links", run: () => runCommand("import-file") },

      { id: "cmd-scan-local-proxies", group: gProxies, label: t("cmd.item.scan_local_proxies", "Scan Local VPN & System Proxies"), keywords: "scan discover local vpn proxy socks5 mullvad clash v2ray warp tor system", run: () => { switchView("settings"); setSettingsGroup("network"); discoverLocalProxies(); } },
      { id: "cmd-test-proxies", group: gProxies, label: t("cmd.item.test_proxies", "Test All Configured Proxies"), keywords: "test all proxy proxies health latency ip check", run: () => { switchView("settings"); setSettingsGroup("network"); testAllProxies(); } },
      { id: "cmd-proxy-auto", group: gProxies, label: t("proxy.mode.auto_rotate", "Auto-Rotate on Quota / Cooldown (Recommended)"), keywords: "proxy proxies auto rotate quota cooldown", current: state.settings.proxy_mode === "auto_rotate", run: () => updateSetting({ proxy_mode: "auto_rotate" }) },
      { id: "cmd-proxy-always", group: gProxies, label: t("proxy.mode.always_proxy", "Always Use Proxy Pool"), keywords: "proxy proxies always pool", current: state.settings.proxy_mode === "always_proxy", run: () => updateSetting({ proxy_mode: "always_proxy" }) },
      { id: "cmd-proxy-off", group: gProxies, label: t("proxy.mode.off", "Off (Direct Only)"), keywords: "proxy proxies off direct disable", current: (state.settings.proxy_mode || "off") === "off", run: () => updateSetting({ proxy_mode: "off" }) },
      { id: "cmd-capture-win", group: gProxies, label: t("menu.tools.capture", "Built-in Browser Capture…"), keywords: "browser capture cloudflare verify turnstile", run: () => openCapturePromptModal() },

      { id: "cmd-toggle-theme", group: gApp, label: t("menu.view.toggle_theme", "Switch Dark / Light Theme"), kbd: "Ctrl+T", keywords: "switch dark light theme obsidian pearl mode", run: () => runCommand("toggle-theme") },
      { id: "cmd-updater", group: gApp, label: t("menu.tools.updater", "Package & Engine Updater…"), keywords: "package updater yt-dlp packages engines update", run: () => openUpdaterModal() },
      { id: "cmd-engines", group: gApp, label: t("menu.tools.engines", "Inspect Active Engines…"), keywords: "engines inspect bittorrent ffmpeg status", run: () => openEnginesModal() },
      { id: "cmd-shortcuts", group: gApp, label: t("menu.help.shortcuts", "Keyboard Shortcuts"), kbd: "?", keywords: "keyboard shortcuts hotkeys help keys", run: () => openShortcutsModal() },
    ];

    const curLang = state.settings.language || "auto";
    items.push({
      id: "lang-auto",
      group: gLang,
      label: t("cmd.item.switch_lang", "Language: {label}", { label: t("settings.language.auto", "Auto (System Language)") }),
      keywords: "language sprache idioma langue lingua auto system locale",
      current: curLang === "auto",
      run: () => updateSetting({ language: "auto" }),
    });
    const supportedLangs = (window.AetherI18n && Array.isArray(window.AetherI18n.SUPPORTED_LANGUAGES))
      ? window.AetherI18n.SUPPORTED_LANGUAGES
      : [
          { code: "en", name: "English", nativeName: "English" },
          { code: "de", name: "German", nativeName: "Deutsch" },
          { code: "es", name: "Spanish", nativeName: "Español" },
          { code: "fr", name: "French", nativeName: "Français" },
          { code: "pt", name: "Portuguese", nativeName: "Português" },
          { code: "it", name: "Italian", nativeName: "Italiano" },
          { code: "ru", name: "Russian", nativeName: "Русский" },
          { code: "pl", name: "Polish", nativeName: "Polski" },
          { code: "tr", name: "Turkish", nativeName: "Türkçe" },
          { code: "ja", name: "Japanese", nativeName: "日本語" },
          { code: "zh", name: "Chinese (Simplified)", nativeName: "简体中文" },
          { code: "ko", name: "Korean", nativeName: "한국어" },
        ];
    supportedLangs.forEach((l) => {
      const disp = l.nativeName === l.name ? l.nativeName : `${l.nativeName} (${l.name})`;
      items.push({
        id: `lang-${l.code}`,
        group: gLang,
        label: t("cmd.item.switch_lang", "Language: {label}", { label: disp }),
        kbd: l.code.toUpperCase(),
        keywords: `language sprache idioma langue lingua ${l.code} ${l.name} ${l.nativeName}`,
        current: curLang === l.code,
        run: () => updateSetting({ language: l.code }),
      });
    });

    return items;
  }

  function renderCommandPalette() {
    const listEl = $("#cmd-palette-list");
    if (!listEl) return;
    const q = state.cmdPaletteQuery.trim();
    const all = getCommandPaletteItems();
    let filtered = all;
    if (q) {
      filtered = all
        .map((it) => ({ it, score: fuzzyMatchScore(q, it.label, `${it.group} ${it.keywords || ""} ${it.kbd || ""}`) }))
        .filter((x) => x.score > 0)
        .sort((a, b) => b.score - a.score)
        .map((x) => x.it);
    }
    state.cmdPaletteFiltered = filtered;
    if (state.cmdPaletteIndex >= filtered.length) {
      state.cmdPaletteIndex = Math.max(0, filtered.length - 1);
    }

    if (!filtered.length) {
      listEl.innerHTML = `<div class="cmd-empty">${esc(t("cmd.empty", "No matching commands found."))}</div>`;
      return;
    }

    let html = "";
    let lastGroup = "";
    filtered.forEach((it, idx) => {
      if (!q && it.group !== lastGroup) {
        lastGroup = it.group;
        html += `<div class="cmd-group-label">${esc(it.group)}</div>`;
      }
      const isAct = idx === state.cmdPaletteIndex;
      html += `
        <button type="button" class="cmd-item${isAct ? " active" : ""}${it.current ? " is-current" : ""}" data-cmd-idx="${idx}" data-cmd-id="${esc(it.id)}" role="option" aria-selected="${isAct ? "true" : "false"}">
          <span class="cmd-item-left">
            <span class="cmd-item-dot"></span>
            <span class="cmd-item-label">${esc(it.label)}</span>
          </span>
          <span class="cmd-item-right">
            ${it.current ? `<span class="chip status-completed">✓</span>` : ""}
            ${it.kbd ? `<kbd class="cmd-item-kbd">${esc(it.kbd)}</kbd>` : ""}
          </span>
        </button>`;
    });
    listEl.innerHTML = html;
    const activeBtn = listEl.querySelector(".cmd-item.active");
    if (activeBtn && typeof activeBtn.scrollIntoView === "function") {
      try {
        activeBtn.scrollIntoView({ block: "nearest" });
      } catch (_) {}
    }
  }

  function openCommandPalette() {
    const backdrop = $("#cmd-palette-backdrop");
    const inp = $("#cmd-palette-input");
    if (!backdrop || !inp) return;
    const modalBackdrop = $("#modal-backdrop");
    const modalWasOpen = modalBackdrop && !modalBackdrop.classList.contains("hidden");
    if (!state.cmdPaletteOpen) {
      let resolvedOpener = null;
      if (modalWasOpen && state.modalOpenerEl) {
        resolvedOpener = state.modalOpenerEl;
      } else if (state.telemetryPopAnchor) {
        resolvedOpener = state.telemetryPopAnchor;
      } else if (activeSelectTrigger) {
        resolvedOpener = activeSelectTrigger;
      } else {
        const openMenuRoot = document.querySelector(".menu-root.open");
        if (openMenuRoot) {
          resolvedOpener = openMenuRoot.querySelector(".menu-trigger");
        }
      }
      if (!resolvedOpener) {
        const ae = document.activeElement;
        if (ae && ae !== document.body && !backdrop.contains(ae) && (!modalBackdrop || !modalBackdrop.contains(ae))) {
          const inMenu = ae.closest ? ae.closest(".menu-root") : null;
          resolvedOpener = inMenu ? (inMenu.querySelector(".menu-trigger") || ae) : ae;
        }
      }
      state.cmdPaletteOpenerEl = resolvedOpener;
    }
    if (modalWasOpen) {
      state.updaterModalOpen = false;
      modalBackdrop.classList.add("hidden");
      state.modalOpenerEl = null;
    }
    closeAllMenus();
    closeSelectPortal();
    closeContextMenu();
    closeTelemetryPopover();
    state.cmdPaletteOpen = true;
    state.cmdPaletteQuery = "";
    state.cmdPaletteIndex = 0;
    inp.value = "";
    backdrop.classList.remove("hidden");
    renderCommandPalette();
    if (typeof inp.focus === "function") {
      try {
        inp.focus({ preventScroll: true });
      } catch (_) {
        inp.focus();
      }
    }
  }

  function closeCommandPalette(restoreFocus = false) {
    const backdrop = $("#cmd-palette-backdrop");
    const inp = $("#cmd-palette-input");
    state.cmdPaletteOpen = false;
    state.cmdPaletteQuery = "";
    if (inp && document.activeElement === inp && typeof inp.blur === "function") {
      try {
        inp.blur();
      } catch (_) {}
    }
    if (backdrop) backdrop.classList.add("hidden");
    const opener = state.cmdPaletteOpenerEl;
    state.cmdPaletteOpenerEl = null;
    if (restoreFocus) {
      const fallbackEl = ($("#omnibar-input") && $("#omnibar-input").offsetParent !== null)
        ? $("#omnibar-input")
        : $("#btn-sidebar-cmd-palette");
      const target = (opener && opener.isConnected !== false && opener.offsetParent !== null && typeof opener.focus === "function")
        ? opener
        : fallbackEl;
      if (target && typeof target.focus === "function") {
        try {
          target.focus({ preventScroll: true });
        } catch (_) {}
      }
    }
  }

  function executeCommandPaletteSelection(idx) {
    const item = state.cmdPaletteFiltered[idx];
    if (!item) return;
    closeCommandPalette(true);
    if (typeof item.run === "function") item.run();
  }

  function openQuotasModal() {
    switchView("quotas");
  }

  function openCapturePromptModal() {
    const capInfo = state.captureBrowsers;
    const activeBr = capInfo && Array.isArray(capInfo.browsers)
      ? capInfo.browsers.find((b) => b.id === capInfo.active_browser)
      : null;
    const activeLabel = activeBr ? activeBr.name : t("modal.capture.default_browser", "Verification Browser");
    const capDesc = t(
      "modal.capture.desc",
      "Open any filehost, Cloudflare Turnstile page, or member download link using {browser}. Complete any human check and click Download — AetherDL intercepts the transfer automatically:",
      { browser: "__BR__" }
    )
      .split("__BR__")
      .map(esc)
      .join(`<strong>${esc(activeLabel)}</strong>`);
    openModal(
      t("modal.capture.title", "Browser Verification & Capture"),
      `<p>${capDesc}</p>
       <input type="text" id="capture-url-input" class="glass-input" placeholder="https://rapidgator.net/file/..." style="width:100%" />
       <div style="display:flex;justify-content:flex-end;gap:8px">
         <button class="glass-btn subtle" id="btn-cap-cancel" type="button">${esc(t("common.cancel", "Cancel"))}</button>
         <button class="glass-btn primary glow-cta" id="btn-cap-open" type="button">${esc(t("modal.capture.open_btn", "Open Capture Window"))}</button>
       </div>`
    );
    const inp = $("#capture-url-input");
    const openBtn = $("#btn-cap-open");
    const submit = () => {
      const url = inp.value.trim();
      if (!url) return;
      if (openBtn) openBtn.disabled = true;
      callBackend("capture_open_url", { url })
        .then(() => {
          closeModal();
        })
        .catch((e) => {
          if (openBtn) openBtn.disabled = false;
          showToast("Capture Error", redactProxyDisplay(e.message), "error");
        });
    };
    $("#btn-cap-cancel").onclick = closeModal;
    openBtn.onclick = submit;
    inp.addEventListener("keydown", (e) => { if (e.key === "Enter") submit(); });
    setTimeout(() => inp.focus(), 40);
  }

  function openBatchGeneratorModal() {
    const batchDesc = esc(
      t("modal.batch.desc", "Generate numbered sequences using [start-end] syntax (leading zeros are preserved automatically):")
    ).replace(/\[[^\]]+\]/, (m) => `<code>${m}</code>`);
    openModal(
      t("modal.batch.title", "Batch Link Pattern Generator"),
      `<p>${batchDesc}</p>
       <input type="text" id="batch-pattern-input" class="glass-input" placeholder="https://example.com/archive.part[01-05].rar" value="" style="width:100%" />
       <div id="batch-preview" class="insp-block" style="max-height:140px;overflow-y:auto;font-family:var(--font-mono);font-size:11.5px"></div>
       <div style="display:flex;justify-content:flex-end;gap:8px">
         <button class="glass-btn subtle" id="btn-batch-grab" type="button" disabled>${esc(t("modal.batch.send_grabber", "Send to LinkGrabber"))}</button>
         <button class="glass-btn primary glow-cta" id="btn-batch-dl-now" type="button" disabled>${esc(t("modal.batch.dl_all_now", "Download All Now"))}</button>
       </div>`
    );
    const patIn = $("#batch-pattern-input");
    const preview = $("#batch-preview");
    const grabBtn = $("#btn-batch-grab");
    const dlBtn = $("#btn-batch-dl-now");
    let validPattern = false;
    const updatePreview = () => {
      const val = patIn.value.trim();
      const hasValidScheme = /^(?:https?|ftps?|hxxps?):\/\/\S+/i.test(val);
      const m = val.match(/\[(\d{1,5})-(\d{1,5})\]/);
      if (!m || !hasValidScheme) {
        validPattern = false;
        grabBtn.disabled = true;
        dlBtn.disabled = true;
        preview.textContent = !val
          ? t("modal.batch.hint_empty", "Enter a URL containing [01-10], e.g. https://example.com/archive.part[01-05].rar")
          : !hasValidScheme
            ? t("modal.batch.hint_scheme", "URL must start with http://, https://, ftp://, or ftps://.")
            : t("modal.batch.hint_token", "Add a range token like [01-10] inside the URL.");
        return;
      }
      const s = Number(m[1]);
      const e = Number(m[2]);
      const w = m[1].startsWith("0") ? m[1].length : 0;
      if (e < s || e - s + 1 > 200) {
        validPattern = false;
        grabBtn.disabled = true;
        dlBtn.disabled = true;
        preview.textContent = t("modal.batch.hint_range", "Range must be between 1 and 200 items.");
        return;
      }
      validPattern = true;
      grabBtn.disabled = false;
      dlBtn.disabled = false;
      const sample = [];
      for (let i = s; i <= Math.min(e, s + 4); i++) {
        const tok = w ? String(i).padStart(w, "0") : String(i);
        sample.push(val.replace(m[0], tok));
      }
      if (e - s + 1 > 5) {
        sample.push(t("modal.batch.total_urls", "… ({count} total URLs)", { count: e - s + 1 }));
      }
      preview.innerHTML = sample.map((l) => `<div>${esc(l)}</div>`).join("");
    };
    const submitBatch = (instant) => {
      if (!validPattern) return;
      const text = patIn.value.trim();
      closeModal();
      if (!text) return;
      if (instant) {
        switchView("downloads");
        callBackend("instant_download", { text }).catch((err) => showToast("Download Failed", err.message, "error"));
      } else {
        switchView("grabber");
        callBackend("grab_links", { text, source: "manual" }).catch((err) => showToast("Analyze Failed", err.message, "error"));
      }
    };
    updatePreview();
    patIn.addEventListener("input", updatePreview);
    patIn.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && validPattern) {
        e.preventDefault();
        submitBatch(e.ctrlKey && e.shiftKey);
      }
    });
    grabBtn.onclick = () => submitBatch(false);
    dlBtn.onclick = () => submitBatch(true);
    setTimeout(() => patIn.focus(), 40);
  }

  function openLegalDocModal(docName) {
    const clean = String(docName || "").toUpperCase() === "NOTICE" ? "NOTICE" : "LICENSE";
    const title = clean === "NOTICE"
      ? t("legal.notice_title", "Legal Notice & Additional Terms (GPL-3.0 §7)")
      : t("legal.gpl_title", "GNU General Public License v3.0");
    openModal(
      title,
      `<div class="about-legal-actions" style="margin-top:0">
         <button type="button" class="glass-btn sm" id="btn-legal-back">${esc(t("legal.back_about", "← Back to About"))}</button>
       </div>
       <pre class="legal-doc-pre" id="legal-doc-pre">${esc(t("legal.loading", "Loading {doc}…", { doc: clean }))}</pre>`
    );
    const backBtn = $("#btn-legal-back");
    if (backBtn) backBtn.addEventListener("click", () => openAboutModal());
    callBackend("get_legal_doc", { name: clean })
      .then((res) => {
        const pre = $("#legal-doc-pre");
        if (pre) pre.textContent = (res && res.content) || `Unable to load ${clean}.`;
      })
      .catch((err) => {
        const pre = $("#legal-doc-pre");
        if (pre) pre.textContent = `Could not load ${clean}: ${err.message || err}`;
      });
  }

  function openAboutModal() {
    const dev = state.app.developer || "N3K0CH1";
    const copy = state.app.copyright || "Copyright (C) 2026 N3K0CH1";
    const lic = state.app.license || "GPL-3.0-or-later";
    // Legal action fallbacks: View License (GPL-3.0) | View Notice &amp; Terms
    openModal(
      t("about.title", "About AetherDL"),
      `<div class="about-hero">
         <img src="../../assets/icons/128.png" alt="AetherDL" class="about-logo-img" />
         <div>
           <h2 style="font-size:20px;color:var(--text-primary)">${esc(state.app.name)} <span class="version-badge">${esc(t("menu.help.version_label", "Version"))} ${esc(state.app.version)}</span></h2>
           <p style="margin-top:4px">${esc(state.app.tagline || "Universal Download Manager")}</p>
         </div>
       </div>
       <div class="dev-showcase">
         <span style="font-weight:600;color:var(--text-primary)">${esc(t("about.original_author", "Original Author"))}</span>
         <span class="dev-badge">${esc(dev)}</span>
       </div>
       <p>Powered by a multi-chunk HTTP/HTTPS &amp; FTP engine, native <strong>MEGA AES-CTR</strong> decryption, transparent host quota timers, <strong>BitTorrent (libtorrent-rasterbar / qBittorrent / Transmission / rTorrent / aria2c)</strong> magnet/.torrent transfers, 30+ file host resolvers with <strong>AllDebrid, Real-Debrid, Debrid-Link, Premiumize &amp; TorBox</strong> acceleration, Chromium/WebKit in-app verification capture, <strong>yt-dlp</strong> (1,000+ streaming platforms &amp; playlists), <strong>FFmpeg</strong> muxing, SHA-256 verification, and automatic archive extraction inside a native GTK4 + WebKitGTK 6.0 shell.</p>
       <div class="about-legal-box">
         <div class="about-legal-head">
           <strong>${esc(copy)}</strong>
           <span class="chip">${esc(lic)}</span>
         </div>
         <p class="about-legal-copy">AetherDL is free software licensed under the <strong>GNU General Public License v3.0 or later</strong>, with Additional Terms under <strong>Section 5(d) &amp; Section 7(b)/(c)</strong> requiring preservation of attribution to <strong>${esc(dev)}</strong> and clear marking of modified versions (see <code>NOTICE</code>). This program comes with <strong>ABSOLUTELY NO WARRANTY</strong>; you may redistribute it under the terms of GNU GPL v3.0 or later.</p>
         <div class="about-legal-actions">
           <button type="button" class="glass-btn sm" id="btn-about-license">${esc(t("about.view_license", "View License (GPL-3.0)"))}</button>
           <button type="button" class="glass-btn sm" id="btn-about-notice">${esc(t("about.view_notice", "View Notice & Terms"))}</button>
         </div>
       </div>`
    );
    const licBtn = $("#btn-about-license");
    const notBtn = $("#btn-about-notice");
    if (licBtn) licBtn.addEventListener("click", () => openLegalDocModal("LICENSE"));
    if (notBtn) notBtn.addEventListener("click", () => openLegalDocModal("NOTICE"));
  }

  function openShortcutsModal() {
    const rows = [
      [t("cmd.trigger_label", "Command Palette"), "Ctrl + K"],
      [t("shortcuts.row.search", "Focus Search in Active View"), "/ or Ctrl + F"],
      [t("shortcuts.row.omnibar", "Focus Omnibar"), "Ctrl + N"],
      [t("shortcuts.row.instant_dl", "Instant Download Now"), "Ctrl + Shift + Enter"],
      [t("shortcuts.row.paste_grab", "Paste & Grab Clipboard"), "Ctrl + Shift + V"],
      [t("shortcuts.row.batch_gen", "Batch Pattern Generator"), "Ctrl + B"],
      [t("shortcuts.row.import_links", "Import Link List or .torrent"), "Ctrl + I"],
      [t("shortcuts.row.toggle_clip", "Toggle Clipboard Monitor"), "Ctrl + M"],
      [t("shortcuts.row.open_dir", "Open Downloads Folder"), "Ctrl + O"],
      [t("shortcuts.row.open_settings", "Open Settings"), "Ctrl + ,"],
      [t("shortcuts.row.toggle_theme", "Switch Dark / Light Theme"), "Ctrl + T"],
      [t("shortcuts.row.start_all", "Start / Resume All"), "F5"],
      [t("shortcuts.row.pause_all", "Pause All Downloads"), "F6"],
      [t("shortcuts.row.grabber_send", "Send Selected in LinkGrabber"), "Ctrl + Enter"],
      [t("shortcuts.row.skip_confirm", "Skip Active Remove Confirmation"), "Shift + Click ×"],
      [t("shortcuts.row.dismiss", "Dismiss Modal / Popover / Inspector"), "Esc"],
      [t("shortcuts.row.quit", "Quit AetherDL"), "Ctrl + Q"],
    ];
    openModal(
      t("shortcuts.title", "Keyboard Shortcuts"),
      rows.map(([label, key]) => `<div class="shortcut-row"><span>${esc(label)}</span><kbd class="chip">${esc(key)}</kbd></div>`).join("")
    );
  }

  function engineInstallHintForPlatform(eng, plat) {
    if (!eng || eng.available) return "";
    const lowName = String(eng.name || "").toLowerCase();
    if (plat === "windows") {
      if (lowName.includes("ffmpeg")) return "winget install Gyan.FFmpeg";
      if (lowName.includes("bittorrent") || lowName.includes("aria2") || lowName.includes("torrent")) return "winget install Aria2.Aria2";
      if (lowName.includes("7-zip") || lowName.includes("7z") || lowName.includes("unzip") || lowName.includes("info-zip")) return "winget install 7zip.7zip";
      if (lowName.includes("unrar")) return "winget install RARLab.WinRAR";
      if (lowName.includes("javascript") || lowName.includes("deno")) return "winget install DenoLand.Deno";
      return "";
    }
    if (lowName.includes("ffmpeg")) return "apt / dnf / pacman: ffmpeg";
    if (lowName.includes("bittorrent") || lowName.includes("aria2") || lowName.includes("torrent")) return "apt / dnf / pacman: python3-libtorrent aria2";
    if (lowName.includes("7-zip") || lowName.includes("7z")) return "apt / dnf / pacman: 7zip / p7zip-full";
    return "";
  }

  function formatEngineVersionForPlatform(eng, plat) {
    const ver = String((eng && eng.version) || "");
    if (plat === "windows" && !eng.available && /qbittorrent-nox|rtorrent/i.test(ver)) {
      return "Missing (winget install Aria2.Aria2 or qBittorrent)";
    }
    return ver;
  }

  function openEnginesModal(openerOverride = null) {
    const curAe = openerOverride || (document.activeElement && document.activeElement !== document.body ? document.activeElement : null);
    const inMenu = curAe && curAe.closest ? curAe.closest(".menu-root") : null;
    const opener = inMenu ? (inMenu.querySelector(".menu-trigger") || curAe) : curAe;
    callBackend("get_engines").then((res) => {
      state.engines = res.engines || [];
      if (res.torrent_engines) {
        state.torrentEngines = res.torrent_engines;
        syncTorrentEngineUi();
      }
      const plat = syncPlatformDataset();
      const platformHintHtml = plat === "windows"
        ? `<div class="engines-platform-hint" data-platform-hint="windows" title="${esc(t("modal.engines.win_cli_hint", "Install optional muxing, torrent & archive tools via PowerShell: winget install Gyan.FFmpeg • winget install Aria2.Aria2 • winget install 7zip.7zip"))}">
             <div class="engines-platform-title">${esc(t("modal.engines.win_cli_title", "Optional CLI Tools on Windows (WinGet)"))}</div>
             <div class="engines-cli-pills">
               <code class="engines-cli-code">winget install Gyan.FFmpeg</code>
               <code class="engines-cli-code">winget install Aria2.Aria2</code>
               <code class="engines-cli-code">winget install 7zip.7zip</code>
             </div>
           </div>`
        : `<div class="engines-platform-hint" data-platform-hint="linux">
             <div class="engines-platform-title">${esc(t("modal.engines.linux_cli_title", "Optional System CLI Tools (Linux)"))}</div>
             <div>${esc(t("modal.engines.linux_cli_hint", "Install optional muxing, torrent & archive packages via your distro manager (apt / dnf / pacman): ffmpeg • aria2 • p7zip-full / 7zip"))}</div>
           </div>`;
      openModal(
        t("modal.engines.title", "Supported Sites & Engines"),
        `${state.engines.map((e) => {
          const hintCmd = engineInstallHintForPlatform(e, plat);
          const verText = formatEngineVersionForPlatform(e, plat);
          return `
          <div class="engine-row">
            <div>
              <div style="font-weight:650;color:var(--text-primary)">${esc(e.name)}</div>
              <div style="font-size:12px;color:var(--text-muted)">${esc(e.role)}</div>
              ${hintCmd ? `<div class="engine-install-hint">${esc(hintCmd)}</div>` : ""}
            </div>
            <span class="chip ${e.available ? "status-completed" : "status-failed"}">${esc(verText)}</span>
          </div>`;
        }).join("")}
        ${platformHintHtml}
        <div style="display:flex;justify-content:flex-end;margin-top:4px">
          <button class="glass-btn primary glow-cta" id="btn-engines-check-updates" type="button">${esc(t("modal.engines.check_updates", "Check for Package Updates"))}</button>
        </div>`,
        opener
      );
      const updBtn = $("#btn-engines-check-updates");
      if (updBtn) updBtn.onclick = () => openUpdaterModal();
    }).catch((err) => showToast("Engine Inspection Failed", err.message, "error"));
  }

  function renderUpdaterModal() {
    const data = state.updaterData;
    const envInfo = (data && data.environment && typeof data.environment === "object") ? data.environment : {};
    const isFrozen = Boolean(envInfo.frozen || (data && data.frozen));
    const releasesUrl = String(
      envInfo.releases_url ||
      (data && data.releases_url) ||
      (state.app && state.app.releases_url) ||
      "https://github.com/N3K0CH1/AetherDL/releases/latest"
    ).trim();
    const pkgs = (data && data.packages) || [];
    const availNames = pkgs.filter((p) => p.update_available).map((p) => p.name);
    const isBusy = state.updaterChecking || state.updatingNames.size > 0;
    const toolbarStatusText = state.updaterChecking
      ? t("updater.checking_pypi", "Checking PyPI for latest releases…")
      : isFrozen
        ? t("updater.frozen_status", "Standalone executable — engines bundled")
        : data
          ? (availNames.length
              ? (window.AetherI18n
                  ? t("updater.updates_avail", "{count} package update(s) available", { count: availNames.length })
                  : `${availNames.length} package update${availNames.length > 1 ? "s" : ""} available`)
              : t("updater.all_up_to_date", "All managed packages are up to date"))
          : t("updater.ready", "Ready to check");

    const toolbarHtml = `
      <div class="updater-toolbar">
        <span style="font-size:12.5px;color:var(--text-secondary)">${esc(toolbarStatusText)}</span>
        <div style="display:flex;gap:8px">
          <button class="glass-btn subtle" id="btn-upd-recheck" type="button" ${isBusy ? "disabled" : ""}>${esc(state.updaterChecking ? t("updater.checking_btn", "Checking…") : t("updater.check_again", "Check Again"))}</button>
          ${!isFrozen && availNames.length ? `<button class="glass-btn primary glow-cta" id="btn-upd-all" type="button" ${isBusy ? "disabled" : ""}>${esc(t("updater.update_all", "Update All ({count})", { count: availNames.length }))}</button>` : ""}
        </div>
      </div>`;

    const frozenMsg =
      state.lastAppliedEffLang && state.lastAppliedEffLang !== "en" && window.AetherI18n
        ? t("updater.frozen_banner", "This standalone build bundles Python and core engines inside the executable. Download the latest release from GitHub Releases to update AetherDL and its bundled packages.")
        : (envInfo.hint || t("updater.frozen_banner", "This standalone build bundles Python and core engines inside the executable. Download the latest release from GitHub Releases to update AetherDL and its bundled packages."));
    const frozenBannerHtml = isFrozen
      ? `<div class="updater-banner frozen-banner" id="updater-frozen-banner">
           <span>${esc(frozenMsg)}</span>
           <button class="glass-btn primary glow-cta compact-btn" id="btn-upd-open-releases" type="button">${esc(t("updater.open_releases", "Open GitHub Releases"))}</button>
         </div>`
      : "";

    const bannerHtml = !isFrozen && state.updaterRestartBanner
      ? `<div class="updater-banner">
           <span>${esc(t("updater.restart_banner", "Packages updated cleanly. Restart AetherDL to load the new versions into memory."))}</span>
           <button class="glass-btn primary compact-btn" id="btn-upd-restart-now" type="button">${esc(t("updater.restart_now", "Restart AetherDL Now"))}</button>
         </div>`
      : "";
    const pepText = esc(
      t("updater.pep668_warn", "Running outside an isolated virtual environment (PEP 668 system Python). Updates will use your user site-packages directory (--user).")
    ).replace("--user", "<code>--user</code>");
    const envWarnHtml = !isFrozen && envInfo.externally_managed && !envInfo.in_venv
      ? `<div class="updater-banner warn">${pepText}</div>`
      : "";

    const rowsHtml = pkgs.length
      ? pkgs.map((p) => {
          const isUpdating = state.updatingNames.has(p.name);
          const curLabel = p.current_version
            ? t("updater.current_ver", "Current: {ver}", { ver: p.current_version })
            : t("updater.not_installed", "Not installed");
          let statusRight = "";
          if (isFrozen) {
            statusRight = `<span class="chip ${p.current_version ? (p.update_available ? "status-downloading" : "status-completed") : "status-failed"}">${esc(p.current_version ? t("updater.bundled_chip", "Bundled") : t("updater.not_installed", "Not installed"))}</span>`;
          } else if (p.status === "update_available" || p.status === "not_installed") {
            statusRight = `
              <button class="glass-btn primary glow-cta" type="button" data-upd-pkg="${esc(p.name)}" ${isBusy ? "disabled" : ""}>
                ${esc(isUpdating ? t("updater.updating", "Updating…") : p.current_version ? t("updater.update_btn", "Update") : t("updater.install_btn", "Install"))}
              </button>`;
          } else if (p.status === "error") {
            statusRight = `<span class="chip status-failed" title="${esc(redactProxyDisplay(p.error))}">${esc(t("updater.check_failed", "Check failed"))}</span>`;
          } else {
            statusRight = `<span class="chip status-completed">${esc(t("updater.up_to_date", "Up to date"))}</span>`;
          }

          return `
            <div class="updater-row">
              <div class="updater-pkg-info">
                <div class="updater-pkg-name">${esc(p.name)}</div>
                <div class="updater-pkg-role">${esc(p.role)}</div>
                <div class="updater-ver-row">
                  <span class="chip">${esc(curLabel)}</span>
                  ${p.update_available && p.latest_version ? `<span class="ver-pill-new">${esc(t("updater.new_ver", "→ New: {ver}", { ver: p.latest_version }))}</span>` : ""}
                  ${!p.update_available && p.latest_version ? `<span class="chip">${esc(t("updater.latest_ver", "Latest: {ver}", { ver: p.latest_version }))}</span>` : ""}
                </div>
              </div>
              <div class="updater-actions">${statusRight}</div>
            </div>`;
        }).join("")
      : `<div class="updater-row"><span style="color:var(--text-muted)">${esc(state.updaterChecking ? t("updater.fetching", "Fetching installed & latest PyPI versions…") : t("updater.empty", "No package status loaded yet. Click Check Again to retry."))}</span></div>`;

    const prevModalScroll = state.updaterModalOpen ? ($("#modal-content").scrollTop || 0) : 0;
    openModal(t("updater.title", "Package & Engine Updater"), `${toolbarHtml}${frozenBannerHtml}${envWarnHtml}${bannerHtml}${rowsHtml}`);
    state.updaterModalOpen = true;
    if (prevModalScroll > 0) $("#modal-content").scrollTop = prevModalScroll;

    const recheckBtn = $("#btn-upd-recheck");
    if (recheckBtn) recheckBtn.onclick = () => runCheckUpdates();
    const updAllBtn = $("#btn-upd-all");
    if (updAllBtn) updAllBtn.onclick = () => runUpdatePackages(availNames);
    const openRelBtn = $("#btn-upd-open-releases");
    if (openRelBtn) {
      openRelBtn.onclick = () => {
        callBackend("open_external_url", { url: releasesUrl }).catch((err) =>
          showToast("Browser Error", err.message, "error")
        );
      };
    }
    const restartBtn = $("#btn-upd-restart-now");
    if (restartBtn) {
      restartBtn.onclick = () => {
        restartBtn.disabled = true;
        restartBtn.textContent = t("updater.restarting", "Restarting…");
        callBackend("restart_app").catch((err) => {
          restartBtn.disabled = false;
          restartBtn.textContent = t("updater.restart_now", "Restart AetherDL Now");
          showToast("Restart Failed", err.message, "error");
        });
      };
    }
    $$("[data-upd-pkg]").forEach((btn) => {
      btn.onclick = () => runUpdatePackages([btn.dataset.updPkg]);
    });
  }

  function runCheckUpdates() {
    state.updaterChecking = true;
    if (state.updaterModalOpen) renderUpdaterModal();
    callBackend("check_updates")
      .then((res) => {
        state.updaterChecking = false;
        if (res && Array.isArray(res.packages)) {
          state.updaterData = res;
          res.packages.forEach((p) => {
            if (p.current_version) state.installedPackages[p.name] = p.current_version;
          });
        }
        syncSettingsForm();
        if (state.updaterModalOpen) renderUpdaterModal();
      })
      .catch((err) => {
        state.updaterChecking = false;
        if (state.updaterModalOpen) renderUpdaterModal();
        showToast("Update Check Failed", err.message, "error");
      });
  }

  function runUpdatePackages(names) {
    if (!names || !names.length) return;
    names.forEach((n) => state.updatingNames.add(n));
    state.updaterRestartBanner = false;
    if (state.updaterModalOpen) renderUpdaterModal();
    callBackend("update_packages", { names })
      .then((res) => {
        names.forEach((n) => state.updatingNames.delete(n));
        if (res && Array.isArray(res.packages)) {
          state.updaterData = res;
          res.packages.forEach((p) => {
            if (p.current_version) state.installedPackages[p.name] = p.current_version;
          });
        }
        if (res && res.ok && res.restart_recommended) {
          state.updaterRestartBanner = true;
        }
        syncSettingsForm();
        if (state.updaterModalOpen) renderUpdaterModal();
      })
      .catch((err) => {
        names.forEach((n) => state.updatingNames.delete(n));
        if (state.updaterModalOpen) renderUpdaterModal();
        showToast("Update Failed", err.message, "error");
      });
  }

  function openUpdaterModal() {
    state.updaterModalOpen = false;
    renderUpdaterModal();
    runCheckUpdates();
  }

  // ---------------- Backend Event Handler ----------------
  function handleBackendEvent(name, payload) {
    if (name === "downloads_updated") {
      state.downloads = payload.downloads || [];
      state.totalSpeedBps = payload.total_speed_bps || 0;
      state.peakSpeedBps = Math.max(state.peakSpeedBps, payload.peak_speed_bps || 0);
      state.activeCount = payload.active_count || 0;
      state.queuedCount = payload.queued_count || 0;
      if (typeof payload.disk_free_bytes === "number") state.diskFreeBytes = payload.disk_free_bytes;
      if (typeof payload.disk_total_bytes === "number") state.diskTotalBytes = payload.disk_total_bytes;
      state.speedHistory = payload.speed_history || state.speedHistory;
      if (payload.quotas) state.quotas = payload.quotas;
      renderThroughput();
      updateBadges();
      renderDownloads();
      renderHistory();
      renderInspector(false);
      if (state.activeView === "quotas") renderQuotasView();
    } else if (name === "grabber_updated") {
      state.grabbed = payload.grabbed || [];
      state.analyzingCount = payload.analyzing_count || 0;
      updateBadges();
      renderGrabber(false);
    } else if (name === "settings_updated") {
      const cleanPayload = { ...(payload || {}) };
      if (typeof cleanPayload.disk_free_bytes === "number") state.diskFreeBytes = cleanPayload.disk_free_bytes;
      if (typeof cleanPayload.disk_total_bytes === "number") state.diskTotalBytes = cleanPayload.disk_total_bytes;
      delete cleanPayload.disk_free_bytes;
      delete cleanPayload.disk_total_bytes;
      Object.assign(state.settings, cleanPayload);
      applyVisualSettings();
    } else if (name === "proxies_updated") {
      applyProxyPayload(payload || {});
    } else if (name === "updates_checked") {
      if (payload && Array.isArray(payload.packages)) {
        state.updaterData = payload;
      }
    } else if (name === "window_state_changed") {
      applyWindowState(payload || {});
    } else if (name === "navigate_view" && payload && payload.view) {
      switchView(payload.view);
    } else if (name === "archive_password_detected" && payload) {
      const did = payload.id || "";
      const fname = payload.filename || "Archive";
      const pkgKey = archivePasswordDismissKey(did, fname);
      const hasPwds = !!payload.has_passwords;
      const isCont = !!payload.is_continuation;
      if (!isCont) {
        const modalHidden = $("#modal-backdrop") && $("#modal-backdrop").classList.contains("hidden") && !state.cmdPaletteOpen;
        const shouldAutoOpen = !hasPwds && modalHidden && !state.dismissedPasswordPackages.has(pkgKey);
        if (shouldAutoOpen) {
          state.dismissedPasswordPackages.add(pkgKey);
          openArchivePasswordModal(did, payload);
        } else {
          const msg = hasPwds
            ? `${fname} is encrypted — will try your saved Archive Passwords on extract.`
            : `${fname} is encrypted and no Archive Passwords are saved yet.`;
          showToast("Password-Protected Archive", msg, "warning", {
            key: `pw:${did}`,
            persistent: true,
            dismissOnClick: true,
            onClick: () => openArchivePasswordModal(did, payload),
            hint: "Click to enter password →",
          });
        }
      }
    } else if (name === "toast") {
      const title = payload.title || "Notice";
      const msg = payload.message || "";
      const lowTitle = title.toLowerCase();
      let opts = payload.persistent ? { persistent: true } : null;
      if (
        lowTitle.includes("clipboard") ||
        lowTitle.includes("linkgrabber") ||
        lowTitle.includes("staged") ||
        (lowTitle.includes("torrent") && !lowTitle.includes("engine"))
      ) {
        if (state.activeView !== "grabber") {
          opts = { ...(opts || {}), onClick: () => switchView("grabber"), hint: "Click to open LinkGrabber →" };
        }
      } else if (lowTitle.includes("download") || lowTitle.includes("capture")) {
        if (state.activeView !== "downloads") {
          opts = { ...(opts || {}), onClick: () => switchView("downloads"), hint: "Click to view Downloads →" };
        }
      } else if (lowTitle.includes("quota")) {
        if (state.activeView !== "quotas") {
          opts = { ...(opts || {}), onClick: () => switchView("quotas"), hint: "Click to inspect Host Quotas →" };
        }
      }
      showToast(title, msg, payload.type || "info", opts);
    }
  }

  // ---------------- Commands & Event Listeners ----------------
  function syncOmnibarEmptyState() {
    const shell = $("#omnibar-shell");
    const input = $("#omnibar-input");
    if (!shell || !input) return;
    const raw = input.value;
    const isEmpty = !raw.trim();
    shell.classList.toggle("is-empty", isEmpty);
    const pasteBtn = $("#btn-paste-grab");
    if (pasteBtn) pasteBtn.classList.toggle("hidden", !isEmpty);
    const clearBtn = $("#btn-omnibar-clear");
    if (clearBtn) clearBtn.classList.toggle("hidden", isEmpty);
    const lineBadge = $("#omnibar-line-count");
    if (lineBadge) {
      const nonEmptyLines = isEmpty ? 0 : raw.split(/\r?\n/).filter((l) => l.trim()).length;
      lineBadge.classList.toggle("hidden", nonEmptyLines <= 1);
      if (nonEmptyLines > 1) lineBadge.textContent = t("omnibar.lines_count", "{count} lines", { count: nonEmptyLines });
    }
  }

  function submitOmnibar(instant = false) {
    const input = $("#omnibar-input");
    const text = input.value.trim();
    if (!text) {
      input.focus();
      return;
    }
    input.value = "";
    input.style.height = "auto";
    syncOmnibarEmptyState();
    if (instant) {
      switchView("downloads");
      callBackend("instant_download", { text }).catch((e) =>
        showToast("Download Failed", e.message, "error")
      );
    } else {
      switchView("grabber");
      callBackend("grab_links", { text, source: "manual" }).catch((e) =>
        showToast("Analyze Failed", e.message, "error")
      );
    }
  }

  const INLINE_MENU_TOGGLES = new Set([
    "toggle-auto-extract",
    "toggle-clipboard",
    "toggle-deep-scan",
    "toggle-auto-direct",
    "toggle-theme",
    "toggle-speed-graph",
  ]);

  function runCommand(cmd, fromMenu = false) {
    const rawAe = document.activeElement && document.activeElement !== document.body ? document.activeElement : null;
    const rawInMenu = rawAe && rawAe.closest ? rawAe.closest(".menu-root") : null;
    const cmdOpener = rawInMenu ? (rawInMenu.querySelector(".menu-trigger") || rawAe) : rawAe;
    if (!fromMenu || !INLINE_MENU_TOGGLES.has(cmd)) {
      closeAllMenus();
    }
    switch (cmd) {
      case "focus-omnibar":
        if (state.activeView === "settings" || state.activeView === "quotas" || state.activeView === "history") {
          switchView("downloads");
        }
        $("#omnibar-input").focus();
        break;
      case "open-settings":
        switchView("settings");
        break;
      case "paste-grab":
        callBackend("paste_and_grab")
          .then((r) => {
            if (r && r.count > 0) switchView("grabber");
            else if (!r || r.empty_clipboard) showToast("Clipboard Empty", "No URLs found in your clipboard.", "warning");
          })
          .catch((err) => showToast("Paste Failed", err.message, "error"));
        break;
      case "import-file":
        callBackend("import_link_file")
          .then((r) => {
            if (r && !r.cancelled && r.count > 0) switchView("grabber");
          })
          .catch((err) => showToast("Import Failed", err.message, "error"));
        break;
      case "open-downloads-dir":
        callBackend("open_folder", { path: state.settings.download_dir }).catch((err) =>
          showToast("Open Folder Failed", err.message, "error")
        );
        break;
      case "quit":
        callBackend("quit_app").catch(() => {});
        break;
      case "start-all":
        callBackend("download_start_all").catch((err) => showToast("Start All Failed", err.message, "error"));
        break;
      case "pause-all":
        callBackend("download_pause_all").catch((err) => showToast("Pause All Failed", err.message, "error"));
        break;
      case "clear-completed":
        callBackend("download_clear_completed").catch((err) => showToast("Clear Completed Failed", err.message, "error"));
        break;
      case "toggle-auto-extract":
        updateSetting({ auto_extract: !state.settings.auto_extract });
        break;
      case "toggle-clipboard":
        updateSetting({ clipboard_monitor: !state.settings.clipboard_monitor });
        break;
      case "toggle-deep-scan":
        updateSetting({ deep_page_scan: !state.settings.deep_page_scan });
        break;
      case "toggle-auto-direct":
        updateSetting({ auto_start_direct: !state.settings.auto_start_direct });
        break;
      case "grabber-start-selected": {
        const focusedName = document.activeElement && document.activeElement.hasAttribute("data-grab-name")
          ? document.activeElement
          : null;
        const flushJobs = Array.from(pendingGrabNamePromises.values());
        if (focusedName) {
          flushJobs.push(
            callBackend("grabber_update_item", { id: focusedName.dataset.grabName, filename: focusedName.value }).catch(() => {})
          );
        }
        const isFiltered = !!state.searchGrabber.trim();
        const startPayload = isFiltered
          ? { ids: getVisibleGrabbedItems().filter((g) => g.status !== "error" && g.selected).map((g) => g.id) }
          : {};
        Promise.all(flushJobs).then(() =>
          callBackend("grabber_start_selected", startPayload)
            .then((r) => {
              if (r && r.started > 0) switchView("downloads");
            })
            .catch((err) => showToast("Start Failed", err.message, "error"))
        );
        break;
      }
      case "grabber-clear":
        callBackend("grabber_clear").catch((err) => showToast("Clear Failed", err.message, "error"));
        break;
      case "toggle-theme":
        updateSetting({ theme: state.settings.theme === "dark" ? "light" : "dark" });
        break;
      case "toggle-speed-graph":
        updateSetting({ show_speed_graph: !state.settings.show_speed_graph });
        break;
      case "open-batch-gen":
        openBatchGeneratorModal();
        break;
      case "open-quotas":
        openQuotasModal();
        break;
      case "open-capture-prompt":
        openCapturePromptModal();
        break;
      case "open-shortcuts":
        openShortcutsModal();
        break;
      case "open-engines":
        openEnginesModal(cmdOpener);
        break;
      case "open-updater":
        openUpdaterModal();
        break;
      case "open-about":
        openAboutModal();
        break;
      case "open-cmd-palette":
        openCommandPalette();
        break;
      case "proxy-test-all":
        testAllProxies();
        break;
    }
  }

  function applyWindowState(ws) {
    const isMax = typeof ws === "boolean" ? ws : !!(ws && ws.maximized);
    const isFs = typeof ws === "object" && !!(ws && ws.fullscreen);
    const isTiled = typeof ws === "object" && !!(ws && ws.tiled);
    const root = document.documentElement;
    root.classList.toggle("is-maximized", isMax);
    root.classList.toggle("is-fullscreen", isFs);
    root.classList.toggle("is-tiled", isTiled);
    if (root.dataset) {
      root.dataset.maximized = isMax ? "true" : "false";
    }
    if ((isMax || isFs || isTiled) && root.style && /-resize$/i.test(root.style.cursor || "")) {
      root.style.cursor = "";
    }
    const maxBtn = $("#btn-win-max");
    if (maxBtn) {
      const label = isMax ? t("win.restore", "Restore") : t("win.maximize", "Maximize");
      maxBtn.title = label;
      maxBtn.setAttribute("aria-label", label);
      maxBtn.innerHTML = isMax
        ? `<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><rect x="3" y="5" width="7.5" height="7.5" rx="1.6"/><path d="M5.5 5V3.8A1.3 1.3 0 0 1 6.8 2.5h5.4a1.3 1.3 0 0 1 1.3 1.3v5.4a1.3 1.3 0 0 1-1.3 1.3H11"/></svg>`
        : `<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5"><rect x="3.5" y="3.5" width="9" height="9" rx="2"/></svg>`;
    }
  }

  function closeAllMenus() {
    $$(".menu-root.open").forEach((m) => m.classList.remove("open"));
  }

  function wireUI() {
    // Menu bar triggers & dropdowns (including hover-switch & arrow-key navigation)
    $$(".menu-root").forEach((root) => {
      const btn = root.querySelector(".menu-trigger");
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        closeSelectPortal();
        closeContextMenu();
        closeTelemetryPopover();
        const wasOpen = root.classList.contains("open");
        closeAllMenus();
        if (!wasOpen) root.classList.add("open");
      });
      btn.addEventListener("mouseenter", () => {
        if ($$(".menu-root.open").length > 0 && !root.classList.contains("open")) {
          closeAllMenus();
          root.classList.add("open");
          try {
            btn.focus({ preventScroll: true });
          } catch (_) {}
        }
      });
      root.addEventListener("keydown", (e) => {
        if (!root.classList.contains("open")) return;
        const dd = root.querySelector(".menu-dropdown");
        if (!dd) return;
        const items = Array.from(dd.querySelectorAll(".menu-action:not(:disabled), .menu-pill:not(:disabled)"));
        if (!items.length) return;
        const idx = items.indexOf(document.activeElement);
        if (e.key === "ArrowDown") {
          e.preventDefault();
          const nextIdx = idx < 0 ? 0 : (idx + 1) % items.length;
          items[nextIdx].focus();
        } else if (e.key === "ArrowUp") {
          e.preventDefault();
          const prevIdx = idx <= 0 ? items.length - 1 : idx - 1;
          items[prevIdx].focus();
        }
      });
    });
    $$(".menu-dropdown").forEach((dd) => {
      dd.addEventListener("click", (e) => e.stopPropagation());
    });
    const telePop = $("#telemetry-popover");
    if (telePop) {
      telePop.addEventListener("click", (e) => e.stopPropagation());
    }
    const ctxMenuEl = $("#context-menu");
    if (ctxMenuEl) {
      ctxMenuEl.addEventListener("keydown", (e) => {
        if (ctxMenuEl.classList.contains("hidden")) return;
        const items = Array.from(ctxMenuEl.querySelectorAll(".ctx-item:not(:disabled)"));
        if (!items.length) return;
        const idx = items.indexOf(document.activeElement);
        if (e.key === "ArrowDown") {
          e.preventDefault();
          const nextIdx = idx < 0 ? 0 : (idx + 1) % items.length;
          items[nextIdx].focus();
        } else if (e.key === "ArrowUp") {
          e.preventDefault();
          const prevIdx = idx <= 0 ? items.length - 1 : idx - 1;
          items[prevIdx].focus();
        } else if (e.key === "Enter" || e.key === " ") {
          if (idx >= 0) {
            e.preventDefault();
            items[idx].click();
          }
        }
      });
    }
    document.addEventListener("click", () => {
      closeAllMenus();
      closeSelectPortal();
      closeContextMenu();
      closeTelemetryPopover();
    });
    window.addEventListener("resize", () => {
      closeSelectPortal();
      closeContextMenu();
      closeTelemetryPopover();
      if (state.activeView === "settings") layoutSettingsMasonry(false);
    });
    document.addEventListener(
      "scroll",
      (e) => {
        const portal = $("#glass-select-portal");
        if (portal && !portal.classList.contains("hidden") && (!e.target || !portal.contains(e.target))) {
          closeSelectPortal();
        }
        const cm = $("#context-menu");
        if (cm && !cm.classList.contains("hidden") && (!e.target || !cm.contains(e.target))) {
          closeContextMenu();
        }
        const tp = $("#telemetry-popover");
        if (tp && !tp.classList.contains("hidden") && (!e.target || !tp.contains(e.target))) {
          closeTelemetryPopover();
        }
      },
      true
    );

    $$(".menu-action[data-cmd]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        runCommand(btn.dataset.cmd, true);
      });
    });

    $$("[data-speed]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        updateSetting({ speed_limit_kbps: Number(btn.dataset.speed) });
      });
    });
    $$("[data-glow-opt]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        updateSetting({ glow_intensity: btn.dataset.glowOpt });
      });
    });
    $$("[data-density-opt]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        updateSetting({ card_density: btn.dataset.densityOpt });
      });
    });

    // Frameless Window Drag & Controls (never steals clicks from modals/buttons)
    const menubar = $(".menubar");
    menubar.addEventListener("mousedown", (e) => {
      if (e.button !== 0) return;
      if (e.target.closest("button, a, input, select, textarea, .menu-dropdown, .status-pill")) return;
      if (!$("#modal-backdrop").classList.contains("hidden")) return;
      closeAllMenus();
      closeSelectPortal();
      closeContextMenu();
      closeTelemetryPopover();
      callBackend("window_begin_drag").catch(() => {});
    });
    menubar.addEventListener("dblclick", (e) => {
      if (e.target.closest("button, a, input, select, textarea, .menu-dropdown, .status-pill")) return;
      callBackend("window_toggle_maximize").catch(() => {});
    });

    $("#btn-win-min").addEventListener("click", () => callBackend("window_minimize").catch(() => {}));
    $("#btn-win-max").addEventListener("click", () => callBackend("window_toggle_maximize").catch(() => {}));
    $("#btn-win-close").addEventListener("click", () => callBackend("window_close").catch(() => {}));

    // Sidebar navigation & Category quick filters
    $$(".nav-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });
    $$(".cat-filter-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        $$(".cat-filter-btn").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        state.filterCategory = btn.dataset.catFilter;
        syncActiveCategoryChips();
    renderQueueSummary();
        state.renderedDownloadIds = [];
        state.renderedHistorySig = "";
        if (state.activeView === "history") {
          renderHistory();
        } else {
          if (state.filterCategory !== "all" && state.filterStatus !== "all") {
            const catItems = state.downloads.filter((d) => d.category === state.filterCategory);
            const matchesCurrentStatus = catItems.some((d) => {
              if (state.filterStatus === "active") return ["downloading", "extracting", "seeding"].includes(d.status);
              return d.status === state.filterStatus;
            });
            if (catItems.length > 0 && !matchesCurrentStatus) {
              state.filterStatus = "all";
              $$("#view-downloads .filter-pill").forEach((p) => p.classList.toggle("active", p.dataset.filter === "all"));
            }
          }
          switchView("downloads");
          renderDownloads();
        }
      });
    });
    ["#dl-active-cat-chip", "#hist-active-cat-chip"].forEach((sel) => {
      const chip = $(sel);
      if (chip) chip.addEventListener("click", clearCategoryFilter);
    });

    const topSpeedPill = $("#top-speed-pill");
    if (topSpeedPill) {
      topSpeedPill.style.cursor = "pointer";
      topSpeedPill.addEventListener("click", () => {
        switchView("downloads");
        if (state.activeCount > 0) {
          state.filterStatus = "active";
          $$("#view-downloads .filter-pill").forEach((p) => p.classList.toggle("active", p.dataset.filter === "active"));
          state.renderedDownloadIds = [];
          renderDownloads();
        }
      });
    }

    $("#btn-top-theme").addEventListener("click", () => runCommand("toggle-theme"));
    $("#btn-quick-clipboard").addEventListener("click", () => runCommand("toggle-clipboard"));
    if ($("#btn-sidebar-cmd-palette")) {
      $("#btn-sidebar-cmd-palette").addEventListener("click", () => openCommandPalette());
    }
    if ($("#cmd-palette-backdrop")) {
      $("#cmd-palette-backdrop").addEventListener("click", (e) => {
        if (e.target.id === "cmd-palette-backdrop") closeCommandPalette(true);
      });
    }
    if ($("#btn-cmd-palette-close")) {
      $("#btn-cmd-palette-close").addEventListener("click", () => closeCommandPalette(true));
    }
    if ($("#cmd-palette-input")) {
      $("#cmd-palette-input").addEventListener("input", (e) => {
        state.cmdPaletteQuery = e.target.value;
        state.cmdPaletteIndex = 0;
        renderCommandPalette();
      });
      $("#cmd-palette-input").addEventListener("keydown", (e) => {
        const len = state.cmdPaletteFiltered.length;
        if (e.key === "ArrowDown" && len > 0) {
          e.preventDefault();
          state.cmdPaletteIndex = (state.cmdPaletteIndex + 1) % len;
          renderCommandPalette();
        } else if (e.key === "ArrowUp" && len > 0) {
          e.preventDefault();
          state.cmdPaletteIndex = (state.cmdPaletteIndex - 1 + len) % len;
          renderCommandPalette();
        } else if (e.key === "Home" && len > 0) {
          e.preventDefault();
          state.cmdPaletteIndex = 0;
          renderCommandPalette();
        } else if (e.key === "End" && len > 0) {
          e.preventDefault();
          state.cmdPaletteIndex = len - 1;
          renderCommandPalette();
        } else if (e.key === "Enter" && len > 0) {
          e.preventDefault();
          e.stopPropagation();
          executeCommandPaletteSelection(state.cmdPaletteIndex);
        }
      });
    }
    if ($("#cmd-palette-list")) {
      $("#cmd-palette-list").addEventListener("click", (e) => {
        const btn = e.target.closest("[data-cmd-idx]");
        if (btn) {
          e.stopPropagation();
          executeCommandPaletteSelection(Number(btn.dataset.cmdIdx));
        }
      });
    }
    if ($("#telemetry-slots")) {
      $("#telemetry-slots").addEventListener("click", (e) => {
        e.stopPropagation();
        openTelemetryPopover("slots", e.currentTarget);
      });
    }
    $("#telemetry-speed-btn").addEventListener("click", (e) => {
      e.stopPropagation();
      openTelemetryPopover("speed", e.currentTarget);
    });
    if ($("#telemetry-proxy-btn")) {
      $("#telemetry-proxy-btn").addEventListener("click", () => {
        switchView("settings");
        setSettingsGroup("network");
        const rawModeEl = $("#set-proxy-mode");
        const modeEl = (rawModeEl && rawModeEl._customTrigger) || $("#set-proxy-mode + .custom-select-trigger") || rawModeEl;
        if (modeEl && typeof modeEl.focus === "function") modeEl.focus();
      });
    }
    if ($("#telemetry-debrid-btn")) {
      $("#telemetry-debrid-btn").addEventListener("click", () => {
        switchView("settings");
        setSettingsGroup("debrid");
        const keyRow = $("#debrid-key-row");
        const keyEl = keyRow && !keyRow.classList.contains("hidden") ? $("#set-debrid-api-key") : null;
        const rawProvEl = $("#set-debrid-provider");
        const provEl = keyEl || (rawProvEl && rawProvEl._customTrigger) || $("#set-debrid-provider + .custom-select-trigger") || rawProvEl;
        if (provEl && typeof provEl.focus === "function") provEl.focus();
      });
    }
    if ($("#telemetry-quota-btn")) {
      $("#telemetry-quota-btn").addEventListener("click", () => switchView("quotas"));
    }
    $$("#view-settings .settings-filter-pill").forEach((btn) => {
      btn.addEventListener("click", () => setSettingsGroup(btn.dataset.settingsCat || btn.dataset.sgroup || "all"));
    });
    setSettingsGroup(state.settingsGroup);

    // Omnibar
    const omnibar = $("#omnibar-input");
    omnibar.addEventListener("input", () => {
      omnibar.style.height = "auto";
      omnibar.style.height = `${Math.min(92, omnibar.scrollHeight)}px`;
      syncOmnibarEmptyState();
    });
    omnibar.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && e.ctrlKey && e.shiftKey) {
        e.preventDefault();
        e.stopPropagation();
        submitOmnibar(true);
      } else if (e.key === "Enter" && !e.shiftKey) {
        e.preventDefault();
        e.stopPropagation();
        submitOmnibar(false);
      }
    });
    $("#btn-grab-links").addEventListener("click", () => submitOmnibar(false));
    $("#btn-download-now").addEventListener("click", () => submitOmnibar(true));
    $("#btn-paste-grab").addEventListener("click", () => runCommand("paste-grab"));
    if ($("#btn-omnibar-import")) {
      $("#btn-omnibar-import").addEventListener("click", () => runCommand("import-file"));
    }
    if ($("#btn-omnibar-batch")) {
      $("#btn-omnibar-batch").addEventListener("click", () => openBatchGeneratorModal());
    }
    if ($("#btn-omnibar-clear")) {
      $("#btn-omnibar-clear").addEventListener("click", () => {
        omnibar.value = "";
        omnibar.style.height = "auto";
        syncOmnibarEmptyState();
        omnibar.focus();
      });
    }
    syncOmnibarEmptyState();

    // Downloads toolbar (strictly scoped so Quotas & Settings pills never collide)
    $$("#view-downloads .filter-pill").forEach((btn) => {
      btn.addEventListener("click", () => {
        $$("#view-downloads .filter-pill").forEach((p) => p.classList.remove("active"));
        btn.classList.add("active");
        state.filterStatus = btn.dataset.filter || "all";
        state.renderedDownloadIds = [];
        renderDownloads();
      });
    });
    $("#search-downloads").addEventListener("input", (e) => {
      state.searchDownloads = e.target.value;
      state.renderedDownloadIds = [];
      renderDownloads();
    });
    if ($("#dl-sort")) {
      $("#dl-sort").addEventListener("change", (e) => {
        state.sortDownloads = e.target.value || "queue";
        state.renderedDownloadIds = [];
        renderDownloads();
      });
    }
    if ($("#btn-retry-failed")) {
      $("#btn-retry-failed").addEventListener("click", () => {
        callBackend("download_retry_failed")
          .then((res) => {
            if (res && res.count > 0) {
              showToast("Retrying Failed", `Re-queued ${res.count} failed transfer${res.count > 1 ? "s" : ""}.`, "info");
            }
          })
          .catch((err) => showToast("Retry Failed", err.message, "error"));
      });
    }
    $("#btn-start-all").addEventListener("click", () => runCommand("start-all"));
    $("#btn-pause-all").addEventListener("click", () => runCommand("pause-all"));
    $("#btn-clear-completed").addEventListener("click", (e) => handleClearCompletedClick(e.currentTarget));

    // Keyboard navigation inside custom glass select popover
    const selectPortal = $("#glass-select-portal");
    if (selectPortal) {
      selectPortal.addEventListener("keydown", (e) => {
        if (selectPortal.classList.contains("hidden")) return;
        const opts = Array.from(selectPortal.querySelectorAll(".portal-opt:not(:disabled)"));
        if (!opts.length) return;
        const curIdx = Math.max(0, opts.indexOf(document.activeElement));
        if (e.key === "ArrowDown" || e.key === "ArrowUp") {
          e.preventDefault();
          opts.forEach((b) => b.classList.remove("kb-active"));
          const nextIdx = e.key === "ArrowDown"
            ? (curIdx + 1) % opts.length
            : (curIdx - 1 + opts.length) % opts.length;
          opts[nextIdx].classList.add("kb-active");
          opts[nextIdx].focus();
        } else if (e.key === "Home" || e.key === "End") {
          e.preventDefault();
          opts.forEach((b) => b.classList.remove("kb-active"));
          const targetIdx = e.key === "Home" ? 0 : opts.length - 1;
          opts[targetIdx].classList.add("kb-active");
          opts[targetIdx].focus();
        } else if (e.key === "Enter" || e.key === " ") {
          if (document.activeElement && selectPortal.contains(document.activeElement)) {
            e.preventDefault();
            document.activeElement.click();
          }
        } else if (e.key === "Escape") {
          e.preventDefault();
          e.stopPropagation();
          const prevTrig = activeSelectTrigger;
          closeSelectPortal();
          if (prevTrig) prevTrig.focus();
        }
      });
    }

    // LinkGrabber toolbar & batch controls
    if ($("#search-grabber")) {
      $("#search-grabber").addEventListener("input", (e) => {
        state.searchGrabber = e.target.value;
        updateBadges();
        renderGrabber(true);
      });
      $("#search-grabber").addEventListener("blur", () => {
        updateBadges();
      });
    }
    $("#grabber-batch-format").addEventListener("change", (e) => {
      const fmt = e.target.value;
      if (!fmt) return;
      e.target.value = "";
      if (e.target._syncCustomLabel) e.target._syncCustomLabel();
      callBackend("grabber_set_all_format", { selected_format: fmt }).catch((err) =>
        showToast("Format Update Failed", err.message, "error")
      );
    });
    if ($("#btn-grabber-sort-fastest")) {
      $("#btn-grabber-sort-fastest").addEventListener("click", () => {
        callBackend("grabber_sort_fastest")
          .then(() => showToast("Sorted by Speed", "Fastest mirrors and Debrid links moved to the top.", "info"))
          .catch((err) => showToast("Sort Failed", err.message, "error"));
      });
    }
    $("#btn-grabber-batch-dir").addEventListener("click", () => {
      callBackend("pick_folder", { initial: state.settings.download_dir })
        .then((res) => {
          if (res && res.path) {
            callBackend("grabber_set_all_dir", { save_dir: res.path }).catch((err) =>
              showToast("Folder Error", err.message, "error")
            );
            showToast("Folder Updated", `All staged links set to ${res.path}`, "info");
          }
        })
        .catch(() => {});
    });
    if ($("#btn-grabber-toggle-sel")) {
      $("#btn-grabber-toggle-sel").addEventListener("click", (e) => {
        const shouldSelect = e.currentTarget.dataset.mode !== "deselect";
        if (state.searchGrabber.trim()) {
          const visIds = getVisibleGrabbedItems().filter((g) => g.status !== "error").map((g) => g.id);
          if (visIds.length) {
            callBackend("grabber_set_selected_batch", { ids: visIds, selected: shouldSelect }).catch(() => {});
          }
        } else {
          callBackend("grabber_toggle_all", { selected: shouldSelect }).catch(() => {});
        }
      });
    }
    if ($("#btn-grabber-retry-failed")) {
      $("#btn-grabber-retry-failed").addEventListener("click", () => {
        callBackend("grabber_retry_failed")
          .then((res) => {
            if (res && res.count > 0) {
              showToast("Retrying Failed Links", `Re-analyzing ${res.count} link${res.count > 1 ? "s" : ""}…`, "info");
            }
          })
          .catch((err) => showToast("Retry Failed", err.message, "error"));
      });
    }
    if ($("#btn-grabber-clear-errors")) {
      $("#btn-grabber-clear-errors").addEventListener("click", () => {
        callBackend("grabber_clear_errors")
          .then((res) => {
            if (res && res.removed > 0) {
              showToast("Errors Cleared", `Removed ${res.removed} failed extraction card${res.removed > 1 ? "s" : ""}.`, "info");
            }
          })
          .catch((err) => showToast("Clear Errors Failed", err.message, "error"));
      });
    }
    $("#btn-grabber-clear").addEventListener("click", () => handleGrabberClearClick());
    $("#btn-grabber-start").addEventListener("click", () => runCommand("grabber-start-selected"));

    // History toolbar
    $("#search-history").addEventListener("input", (e) => {
      state.searchHistory = e.target.value;
      renderHistory();
    });
    if ($("#hist-sort")) {
      $("#hist-sort").addEventListener("change", (e) => {
        state.sortHistory = e.target.value || "newest";
        renderHistory();
      });
    }
    $("#btn-history-open-folder").addEventListener("click", () => runCommand("open-downloads-dir"));
    $("#btn-history-clear").addEventListener("click", (e) => handleClearCompletedClick(e.currentTarget));

    // Delegated Download card events
    const dlList = $("#downloads-list");
    dlList.addEventListener("click", (e) => {
      const emptyBtn = e.target.closest("[data-empty-act]");
      if (emptyBtn) {
        const eAct = emptyBtn.dataset.emptyAct;
        if (eAct === "paste-grab") runCommand("paste-grab");
        else if (eAct === "import-file") runCommand("import-file");
        else if (eAct === "clear-filters") {
          state.filterStatus = "all";
          state.filterCategory = "all";
          state.searchDownloads = "";
          $("#search-downloads").value = "";
          $$("#view-downloads .filter-pill").forEach((p) => p.classList.toggle("active", p.dataset.filter === "all"));
          $$(".cat-filter-btn").forEach((b) => b.classList.toggle("active", b.dataset.catFilter === "all"));
          syncActiveCategoryChips();
    renderQueueSummary();
          state.renderedDownloadIds = [];
          state.renderedHistorySig = "";
          renderDownloads();
          renderHistory();
        }
        return;
      }
      const actBtn = e.target.closest("[data-dl-act]");
      if (actBtn) {
        e.stopPropagation();
        const id = actBtn.dataset.id;
        const act = actBtn.dataset.dlAct;
        const item = state.downloads.find((d) => d.id === id);
        const onErr = (err) => showToast("Action Failed", err.message, "error");
        if (act === "pause") callBackend("download_pause", { id }).catch(onErr);
        else if (act === "move-top") {
          callBackend("download_move_top", { id })
            .then(() => showToast("Prioritized", item ? `${item.filename} moved to top of queue` : "Moved to top of queue", "info"))
            .catch(onErr);
        }
        else if (act === "stop-seeding") callBackend("torrent_stop_seeding", { id }).catch(onErr);
        else if (act === "resume") callBackend("download_resume", { id }).catch(onErr);
        else if (act === "retry") callBackend("download_retry", { id }).catch(onErr);
        else if (act === "verify-app" && item) {
          callBackend("capture_open_url", { url: item.url, download_id: item.id, save_dir: item.save_dir, error: item.error || "", hidden_first: true }).catch(onErr);
        }
        else if (act === "archive-password" && item) {
          openArchivePasswordModal(item.id);
        }
        else if (act === "open-quotas") {
          switchView("quotas");
        }
        else if (act === "remove") {
          const isActiveTransfer = item && (item.status === "downloading" || item.status === "extracting");
          if (isActiveTransfer && !e.shiftKey && state.removeConfirmId !== id) {
            if (state.removeConfirmTimer) clearTimeout(state.removeConfirmTimer);
            state.removeConfirmId = id;
            renderDownloads();
            state.removeConfirmTimer = setTimeout(() => {
              state.removeConfirmTimer = null;
              if (state.removeConfirmId === id) {
                state.removeConfirmId = null;
                renderDownloads();
              }
            }, 4000);
            return;
          }
          if (state.removeConfirmId === id) {
            state.removeConfirmId = null;
            if (state.removeConfirmTimer) {
              clearTimeout(state.removeConfirmTimer);
              state.removeConfirmTimer = null;
            }
          }
          if (state.inspectedId === id) {
            state.inspectedId = null;
            renderInspector(false);
          }
          callBackend("download_remove", { id }).catch(onErr);
        } else if (act === "open-file" && item) {
          callBackend("open_file", { path: joinSavePath(item.save_dir, item.filename), id: item.id }).catch(onErr);
        } else if (act === "open-folder" && item) {
          callBackend("open_folder", { path: downloadFolderTarget(item), id: item.id }).catch(onErr);
        }
        return;
      }
      const card = e.target.closest(".dl-card[data-id]");
      if (card) {
        inspectDownload(card.dataset.id, true);
      }
    });
    dlList.addEventListener("dblclick", (e) => {
      if (e.target.closest("[data-dl-act], button, input, select, a")) return;
      const card = e.target.closest(".dl-card[data-id]");
      if (!card) return;
      const item = state.downloads.find((d) => d.id === card.dataset.id);
      if (item && item.status === "completed") {
        callBackend("open_file", { path: joinSavePath(item.save_dir, item.filename), id: item.id }).catch((err) =>
          showToast("Open Failed", err.message, "error")
        );
      }
    });

    // Custom Right-Click Context Menu across the app
    document.addEventListener("contextmenu", (e) => {
      const targetEl = e.target;
      const isTextInput =
        targetEl &&
        ((targetEl.tagName === "TEXTAREA") ||
          (targetEl.tagName === "INPUT" && !["checkbox", "radio", "range", "button", "submit", "color"].includes((targetEl.type || "").toLowerCase())));
      if (isTextInput || isTargetInsideSelection(e)) {
        closeContextMenu();
        return;
      }
      e.preventDefault();
      const card = e.target.closest(".dl-card[data-id]");
      if (card) {
        const item = state.downloads.find((d) => d.id === card.dataset.id);
        if (!item) return;
        const menuItems = [];
        let idx = 1;
        const onErr = (err) => showToast("Action Failed", err.message, "error");
        if (item.status === "completed") {
          menuItems.push({ idx: idx++, label: t("inspector.open_file", "Open File"), run: () => callBackend("open_file", { path: joinSavePath(item.save_dir, item.filename), id: item.id }).catch(onErr) });
        }
        menuItems.push({ idx: idx++, label: t("inspector.show_folder", "Show in Folder"), run: () => callBackend("open_folder", { path: downloadFolderTarget(item), id: item.id }).catch(onErr) });
        if (item.status === "seeding") {
          menuItems.push({ idx: idx++, label: t("dl.card.stop_seeding", "Stop Seeding & Finish"), run: () => callBackend("torrent_stop_seeding", { id: item.id }).catch(onErr) });
        }
        if (["downloading", "queued"].includes(item.status)) {
          menuItems.push({ idx: idx++, label: t("ctx.pause_transfer", "Pause Transfer"), run: () => callBackend("download_pause", { id: item.id }).catch(onErr) });
        } else if (item.status === "paused") {
          if (item.engine === "webkit") {
            menuItems.push({ idx: idx++, label: t("dl.card.verify_in_app", "Verify & Re-capture in App"), run: () => callBackend("capture_open_url", { url: item.url, download_id: item.id, save_dir: item.save_dir, error: item.error || "", hidden_first: true }).catch(onErr) });
          } else {
            menuItems.push({ idx: idx++, label: t("ctx.resume_transfer", "Resume Transfer"), run: () => callBackend("download_resume", { id: item.id }).catch(onErr) });
          }
        } else if (item.status === "failed") {
          if (item.engine !== "webkit") {
            menuItems.push({ idx: idx++, label: t("ctx.retry_transfer", "Retry Transfer"), run: () => callBackend("download_retry", { id: item.id }).catch(onErr) });
          }
          if (canVerifyInApp(item)) {
            menuItems.push({ idx: idx++, label: t("dl.card.verify_in_app", "Verify & Capture in App"), run: () => callBackend("capture_open_url", { url: item.url, download_id: item.id, save_dir: item.save_dir, error: item.error || "", hidden_first: true }).catch(onErr) });
          }
        }
        if (["queued", "paused"].includes(item.status) && item.engine !== "webkit") {
          menuItems.push({ idx: idx++, label: t("ctx.force_start", "Force Start Immediately"), run: () => callBackend("download_force_start", { id: item.id }).catch(onErr) });
          menuItems.push({ idx: idx++, label: t("ctx.move_top", "Move to Top of Queue"), run: () => callBackend("download_move_top", { id: item.id }).catch(onErr) });
        }
        menuItems.push({ sep: true });
        menuItems.push({
          idx: idx++,
          label: item.status === "completed" ? t("ctx.inspect_sha", "Inspect & Verify SHA-256") : t("ctx.inspect_chunks", "Inspect Chunks & Details"),
          run: () => inspectDownload(item.id, false),
        });
        menuItems.push({
          idx: idx++,
          label: t("ctx.copy_source_url", "Copy Source URL"),
          run: () => {
            callBackend("copy_text", { text: item.url }).catch(() => {});
            showToast("Copied", "Source URL copied to clipboard", "success");
          },
        });
        menuItems.push({
          idx: idx++,
          label: t("ctx.redownload_copy", "Re-download Copy"),
          run: () => callBackend("download_redownload", { id: item.id }).catch(onErr),
        });
        menuItems.push({ sep: true });
        menuItems.push({
          idx: idx++,
          label: t("ctx.remove_list", "Remove from List"),
          danger: true,
          run: () => {
            if (state.removeConfirmId === item.id) resetRemoveConfirm(false);
            if (state.inspectedId === item.id) {
              state.inspectedId = null;
              renderInspector(false);
            }
            callBackend("download_remove", { id: item.id, delete_file: false }).catch(onErr);
          },
        });
        showContextMenu(e.clientX, e.clientY, menuItems);
        return;
      }

      const histCard = e.target.closest("[data-history-card][data-id]");
      if (histCard) {
        const item = state.downloads.find((d) => d.id === histCard.dataset.id);
        if (!item) return;
        const onErr = (err) => showToast("Action Failed", err.message, "error");
        showContextMenu(e.clientX, e.clientY, [
          { idx: 1, label: t("inspector.open_file", "Open File"), run: () => callBackend("open_file", { path: joinSavePath(item.save_dir, item.filename), id: item.id }).catch(onErr) },
          { idx: 2, label: t("inspector.show_folder", "Show in Folder"), run: () => callBackend("open_folder", { path: downloadFolderTarget(item), id: item.id }).catch(onErr) },
          { idx: 3, label: t("ctx.inspect_sha", "Inspect & Verify SHA-256"), run: () => inspectDownload(item.id, false) },
          { sep: true },
          {
            idx: 4,
            label: t("ctx.copy_source_url", "Copy Source URL"),
            run: () => {
              callBackend("copy_text", { text: item.url }).catch(() => {});
              showToast("Copied", "Source URL copied to clipboard", "success");
            },
          },
          { idx: 5, label: t("ctx.redownload_copy", "Re-download Copy"), run: () => callBackend("download_redownload", { id: item.id }).catch(onErr) },
          { sep: true },
          {
            idx: 6,
            label: t("ctx.remove_history", "Remove from History"),
            danger: true,
            run: () => {
              if (state.inspectedId === item.id) {
                state.inspectedId = null;
                renderInspector(false);
              }
              callBackend("download_remove", { id: item.id, delete_file: false }).catch(onErr);
            },
          },
        ]);
        return;
      }

      const grabCard = e.target.closest(".grab-card[data-grab-id]");
      if (grabCard) {
        const gItem = state.grabbed.find((x) => x.id === grabCard.dataset.grabId);
        if (!gItem) return;
        const onGrabErr = (err) => showToast("Action Failed", err.message, "error");
        const menuItems = [];
        let idx = 1;
        if (gItem.status !== "error") {
          menuItems.push({
            idx: idx++,
            label: gItem.selected ? t("ctx.deselect_item", "Deselect Item") : t("ctx.select_item", "Select Item"),
            run: () => callBackend("grabber_update_item", { id: gItem.id, selected: !gItem.selected }).catch(onGrabErr),
          });
          menuItems.push({
            idx: idx++,
            label: t("ctx.set_save_folder", "Set Save Folder…"),
            run: () => {
              callBackend("pick_folder", { initial: gItem.save_dir || state.settings.download_dir })
                .then((res) => {
                  if (res && res.path) {
                    callBackend("grabber_update_item", { id: gItem.id, save_dir: res.path }).catch(onGrabErr);
                  }
                })
                .catch(() => {});
            },
          });
        }
        menuItems.push({
          idx: idx++,
          label: t("ctx.copy_url", "Copy URL"),
          run: () => {
            callBackend("copy_text", { text: gItem.url }).catch(() => {});
            showToast("Copied", "URL copied to clipboard", "success");
          },
        });
        menuItems.push({ sep: true });
        menuItems.push({
          idx: idx++,
          label: t("ctx.remove_grabber", "Remove from LinkGrabber"),
          danger: true,
          run: () => callBackend("grabber_remove", { id: gItem.id }).catch(onGrabErr),
        });
        showContextMenu(e.clientX, e.clientY, menuItems);
        return;
      }

      if (e.target.closest("#omnibar-shell, #downloads-list, #grabber-list")) {
        showContextMenu(e.clientX, e.clientY, [
          { idx: 1, label: t("menu.file.paste_grab", "Paste & Analyze in LinkGrabber"), hint: "Ctrl+Shift+V", run: () => runCommand("paste-grab") },
          {
            idx: 2,
            label: t("ctx.paste_instant", "Paste & Download Immediately"),
            run: () => {
              callBackend("paste_and_grab", { instant: true })
                .then((r) => {
                  if (r && r.count > 0) switchView("downloads");
                  else if (!r || r.empty_clipboard) showToast("Clipboard Empty", "No URLs found in your clipboard.", "warning");
                })
                .catch((err) => showToast("Paste Failed", err.message, "error"));
            },
          },
          { sep: true },
          { idx: 3, label: t("menu.tools.batch_gen", "Batch Pattern Generator…"), hint: "Ctrl+B", run: () => openBatchGeneratorModal() },
          { idx: 4, label: t("menu.file.import", "Import Link List (.txt)…"), hint: "Ctrl+I", run: () => runCommand("import-file") },
        ]);
      }
    });

    // Delegated History actions
    $("#history-list").addEventListener("dblclick", (e) => {
      if (e.target.closest("[data-dl-act], button, input, select, a")) return;
      const card = e.target.closest("[data-history-card][data-id]");
      if (!card) return;
      const item = state.downloads.find((d) => d.id === card.dataset.id);
      if (item) {
        callBackend("open_file", { path: joinSavePath(item.save_dir, item.filename), id: item.id }).catch((err) =>
          showToast("Open Failed", err.message, "error")
        );
      }
    });
    $("#history-list").addEventListener("click", (e) => {
      const emptyBtn = e.target.closest("[data-hist-empty-act]");
      if (emptyBtn && emptyBtn.dataset.histEmptyAct === "clear-search") {
        state.searchHistory = "";
        state.filterCategory = "all";
        $("#search-history").value = "";
        $$(".cat-filter-btn").forEach((b) => b.classList.toggle("active", b.dataset.catFilter === "all"));
        syncActiveCategoryChips();
        renderQueueSummary();
        state.renderedDownloadIds = [];
        state.renderedHistorySig = "";
        renderDownloads();
        renderHistory();
        return;
      }
      const actBtn = e.target.closest("[data-dl-act]");
      if (actBtn) {
        e.stopPropagation();
        const id = actBtn.dataset.id;
        const act = actBtn.dataset.dlAct;
        const item = state.downloads.find((d) => d.id === id);
        if (!item) return;
        const onErr = (err) => showToast("Action Failed", err.message, "error");
        if (act === "open-file") callBackend("open_file", { path: joinSavePath(item.save_dir, item.filename), id: item.id }).catch(onErr);
        else if (act === "open-folder") callBackend("open_folder", { path: downloadFolderTarget(item), id: item.id }).catch(onErr);
        else if (act === "inspect") inspectDownload(id, false);
        else if (act === "archive-password") openArchivePasswordModal(id);
        else if (act === "redownload") {
          callBackend("download_redownload", { id })
            .then(() => showToast("Queued", `Re-downloading ${item.filename}`, "info", { onClick: () => switchView("downloads"), hint: "View in Downloads →" }))
            .catch(onErr);
        } else if (act === "copy-url") {
          callBackend("copy_text", { text: item.url }).catch(() => {});
          showToast("Copied", "URL copied to clipboard", "success");
        } else if (act === "remove") {
          if (state.removeConfirmId === id) resetRemoveConfirm(false);
          if (state.inspectedId === id) {
            state.inspectedId = null;
            renderInspector(false);
          }
          callBackend("download_remove", { id, delete_file: false }).catch(onErr);
        }
        return;
      }
      const card = e.target.closest("[data-history-card][data-id]");
      if (card) {
        inspectDownload(card.dataset.id, true);
      }
    });

    // Delegated LinkGrabber events (including Collapsible Packages)
    const grabList = $("#grabber-list");
    grabList.addEventListener("keydown", (e) => {
      const nameIn = e.target.closest("[data-grab-name]");
      if (nameIn && e.key === "Enter") {
        e.preventDefault();
        if (e.ctrlKey && !e.shiftKey && !e.altKey) {
          e.stopPropagation();
          runCommand("grabber-start-selected");
          return;
        }
        nameIn.blur();
      } else if (nameIn && e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        const gItem = state.grabbed.find((x) => x.id === nameIn.dataset.grabName);
        if (gItem) nameIn.value = gItem.filename;
        nameIn.blur();
      }
    });
    grabList.addEventListener("focusout", (e) => {
      if (e.target && e.target.hasAttribute && e.target.hasAttribute("data-grab-name") && state.grabberRenderDeferred) {
        state.grabberRenderDeferred = false;
        setTimeout(() => renderGrabber(false), 30);
      }
    });
    grabList.addEventListener("change", (e) => {
      const pkgChk = e.target.closest("[data-pkg-check]");
      if (pkgChk) {
        const pkgName = pkgChk.dataset.pkgCheck;
        if (state.searchGrabber.trim()) {
          const visIds = getVisibleGrabbedItems()
            .filter((x) => (x.package_name || "Grabbed Links") === pkgName && x.status !== "error")
            .map((x) => x.id);
          if (visIds.length) {
            callBackend("grabber_set_selected_batch", { ids: visIds, selected: pkgChk.checked }).catch(() => {});
          }
        } else {
          callBackend("grabber_toggle_package", {
            package_name: pkgName,
            selected: pkgChk.checked,
          }).catch(() => {});
        }
        return;
      }
      const sel = e.target.closest("[data-grab-sel]");
      if (sel) {
        callBackend("grabber_update_item", { id: sel.dataset.grabSel, selected: sel.checked }).catch(() => {});
        return;
      }
      const cont = e.target.closest("[data-grab-container]");
      if (cont) {
        callBackend("grabber_update_item", { id: cont.dataset.grabContainer, selected_container: cont.value }).catch(() => {});
        return;
      }
      const fmt = e.target.closest("[data-grab-fmt]");
      if (fmt) {
        callBackend("grabber_update_item", { id: fmt.dataset.grabFmt, selected_format: fmt.value }).catch(() => {});
        return;
      }
      const codecSel = e.target.closest("[data-grab-codec]");
      if (codecSel) {
        callBackend("grabber_update_item", { id: codecSel.dataset.grabCodec, selected_codec: codecSel.value }).catch(() => {});
        return;
      }
      const nameIn = e.target.closest("[data-grab-name]");
      if (nameIn) {
        const gid = nameIn.dataset.grabName;
        const gItem = state.grabbed.find((x) => x.id === gid);
        if (gItem) gItem.filename = nameIn.value;
        const p = callBackend("grabber_update_item", { id: gid, filename: nameIn.value })
          .catch(() => {})
          .finally(() => {
            if (pendingGrabNamePromises.get(gid) === p) pendingGrabNamePromises.delete(gid);
          });
        pendingGrabNamePromises.set(gid, p);
      }
    });
    grabList.addEventListener("click", (e) => {
      const emptyAct = e.target.closest("[data-grab-empty-act]");
      if (emptyAct) {
        const act = emptyAct.dataset.grabEmptyAct;
        if (act === "paste-grab") runCommand("paste-grab");
        else if (act === "import-file") runCommand("import-file");
        else if (act === "batch-gen") openBatchGeneratorModal();
        else if (act === "clear-search") {
          state.searchGrabber = "";
          if ($("#search-grabber")) $("#search-grabber").value = "";
          updateBadges();
          renderGrabber(true);
        }
        return;
      }
      const pkgStart = e.target.closest("[data-pkg-start]");
      if (pkgStart) {
        e.stopPropagation();
        const pkgName = pkgStart.dataset.pkgStart;
        const pkgIds = getVisibleGrabbedItems()
          .filter((x) => (x.package_name || "Grabbed Links") === pkgName && x.status !== "error")
          .map((x) => x.id);
        if (pkgIds.length) {
          const pkgIdSet = new Set(pkgIds);
          const flushJobs = [];
          pendingGrabNamePromises.forEach((p, gid) => {
            if (pkgIdSet.has(gid)) flushJobs.push(p);
          });
          const focusedName = document.activeElement && document.activeElement.hasAttribute("data-grab-name")
            ? document.activeElement
            : null;
          if (focusedName && pkgIdSet.has(focusedName.dataset.grabName)) {
            flushJobs.push(callBackend("grabber_update_item", { id: focusedName.dataset.grabName, filename: focusedName.value }).catch(() => {}));
          }
          Promise.all(flushJobs).then(() =>
            callBackend("grabber_start_selected", { ids: pkgIds })
              .then((r) => {
                if (r && r.started > 0) switchView("downloads");
              })
              .catch((err) => showToast("Start Package Failed", err.message, "error"))
          );
        }
        return;
      }
      const pkgRm = e.target.closest("[data-pkg-rm]");
      if (pkgRm) {
        e.stopPropagation();
        const pkgName = pkgRm.dataset.pkgRm;
        const rmPayload = state.searchGrabber.trim()
          ? {
              package_name: pkgName,
              ids: getVisibleGrabbedItems()
                .filter((x) => (x.package_name || "Grabbed Links") === pkgName)
                .map((x) => x.id),
            }
          : { package_name: pkgName };
        callBackend("grabber_remove_package", rmPayload).catch((err) =>
          showToast("Remove Package Failed", err.message, "error")
        );
        return;
      }
      const pkgDir = e.target.closest("[data-pkg-dir]");
      if (pkgDir) {
        e.stopPropagation();
        const pkgName = pkgDir.dataset.pkgDir;
        const visPkgItemsInit = getVisibleGrabbedItems().filter((x) => (x.package_name || "Grabbed Links") === pkgName);
        const firstInPkg = visPkgItemsInit[0] || state.grabbed.find((x) => (x.package_name || "Grabbed Links") === pkgName);
        const initDir = (firstInPkg && firstInPkg.save_dir) || state.settings.download_dir;
        callBackend("pick_folder", { initial: initDir }).then((res) => {
          if (res && res.path) {
            const isFilteredNow = !!state.searchGrabber.trim();
            const freshVisItems = getVisibleGrabbedItems().filter((x) => (x.package_name || "Grabbed Links") === pkgName);
            if (isFilteredNow && !freshVisItems.length) return;
            const dirPayload = isFilteredNow
              ? { package_name: pkgName, save_dir: res.path, ids: freshVisItems.map((x) => x.id) }
              : { package_name: pkgName, save_dir: res.path };
            callBackend("grabber_set_package_dir", dirPayload)
              .then(() => {
                const label = isFilteredNow ? `${pkgName} (${freshVisItems.length} visible)` : pkgName;
                showToast("Package Folder Set", `${label} → ${res.path}`, "info");
              })
              .catch((err) => showToast("Folder Error", err.message, "error"));
          }
        }).catch(() => {});
        return;
      }
      if (e.target.closest("[data-pkg-check]")) {
        e.stopPropagation();
        return;
      }
      const pkgToggle = e.target.closest("[data-pkg-toggle]");
      if (pkgToggle) {
        const pkgName = pkgToggle.dataset.pkgToggle;
        if (state.collapsedPackages.has(pkgName)) state.collapsedPackages.delete(pkgName);
        else state.collapsedPackages.add(pkgName);
        const grp = pkgToggle.closest(".pkg-group");
        if (grp) grp.classList.toggle("collapsed");
        return;
      }
      const liveBtn = e.target.closest("[data-grab-live-start]");
      if (liveBtn) {
        const nextVal = liveBtn.dataset.val !== "1";
        callBackend("grabber_update_item", { id: liveBtn.dataset.grabLiveStart, live_from_start: nextVal }).catch(() => {});
        return;
      }
      const verifyAppBtn = e.target.closest("[data-grab-verify-app]");
      if (verifyAppBtn) {
        const gid = verifyAppBtn.dataset.grabVerifyApp;
        const gItem = state.grabbed.find((x) => x.id === gid);
        callBackend("capture_open_url", {
          url: verifyAppBtn.dataset.url || (gItem && gItem.url) || "",
          grabbed_id: gid,
          save_dir: (gItem && gItem.save_dir) || state.settings.download_dir,
          error: (gItem && gItem.error) || "",
          hidden_first: true,
        }).catch((err) => showToast("Capture Error", err.message, "error"));
        return;
      }
      const openBrBtn = e.target.closest("[data-grab-open-browser]");
      if (openBrBtn) {
        callBackend("open_external_url", { url: openBrBtn.dataset.grabOpenBrowser }).catch((err) =>
          showToast("Browser Error", err.message, "error")
        );
        return;
      }
      const retryGrabBtn = e.target.closest("[data-grab-retry]");
      if (retryGrabBtn) {
        callBackend("grabber_retry_item", { id: retryGrabBtn.dataset.grabRetry })
          .catch((err) => showToast("Retry Failed", err.message, "error"));
        return;
      }
      const startOne = e.target.closest("[data-grab-start-one]");
      if (startOne) {
        const gid = startOne.dataset.grabStartOne;
        const gItem = state.grabbed.find((x) => x.id === gid);
        const otherReadyCount = state.grabbed.filter((x) => x.id !== gid && x.status !== "error").length;
        const flushJobs = [];
        if (pendingGrabNamePromises.has(gid)) {
          flushJobs.push(pendingGrabNamePromises.get(gid));
        }
        const focusedName = document.activeElement && document.activeElement.hasAttribute("data-grab-name")
          ? document.activeElement
          : null;
        if (focusedName && focusedName.dataset.grabName === gid) {
          flushJobs.push(callBackend("grabber_update_item", { id: gid, filename: focusedName.value }).catch(() => {}));
        }
        Promise.all(flushJobs).then(() =>
          callBackend("grabber_start_selected", { ids: [gid] })
            .then((r) => {
              if (r && r.started > 0) {
                if (otherReadyCount === 0) {
                  switchView("downloads");
                } else {
                  showToast(
                    "Download Queued",
                    `${(gItem && gItem.filename) || "Item"} sent to Downloads.`,
                    "info",
                    { onClick: () => switchView("downloads"), hint: "Click to view Downloads →" }
                  );
                }
              }
            })
            .catch((err) => showToast("Start Failed", err.message, "error"))
        );
        return;
      }
      const rm = e.target.closest("[data-grab-rm]");
      if (rm) {
        callBackend("grabber_remove", { id: rm.dataset.grabRm }).catch(() => {});
        return;
      }
      const dirBtn = e.target.closest("[data-grab-dir]");
      if (dirBtn) {
        const id = dirBtn.dataset.grabDir;
        const gItem = state.grabbed.find((x) => x.id === id);
        callBackend("pick_folder", { initial: (gItem && gItem.save_dir) || state.settings.download_dir })
          .then((res) => {
            if (res && res.path) {
              callBackend("grabber_update_item", { id, save_dir: res.path }).catch(() => {});
            }
          })
          .catch(() => {});
      }
    });

    // Settings controls
    if ($("#set-language")) {
      $("#set-language").addEventListener("change", (e) => updateSetting({ language: e.target.value }));
    }
    if ($("#set-proxy-mode")) {
      $("#set-proxy-mode").addEventListener("change", (e) => updateSetting({ proxy_mode: e.target.value }));
    }
    $$("[data-proxy-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        callBackend("proxy_add_preset", { preset: btn.dataset.proxyPreset })
          .then((res) => applyProxyPayload(res, { mode: "upsert" }))
          .catch((err) => showToast("Preset Error", redactProxyDisplay(err.message), "error"));
      });
    });
    if ($("#btn-proxy-add")) {
      $("#btn-proxy-add").addEventListener("click", addProxiesFromBulkInput);
    }
    if ($("#proxy-bulk-input")) {
      $("#proxy-bulk-input").addEventListener("keydown", (e) => {
        if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
          e.preventDefault();
          addProxiesFromBulkInput();
        }
      });
    }
    if ($("#btn-proxy-discover-local")) {
      $("#btn-proxy-discover-local").addEventListener("click", discoverLocalProxies);
    }
    if ($("#btn-proxy-test-all")) {
      $("#btn-proxy-test-all").addEventListener("click", testAllProxies);
    }
    if ($("#btn-proxy-clear")) {
      const clearProxyBtn = $("#btn-proxy-clear");
      clearProxyBtn.addEventListener("click", () => {
        const count = state.proxies.length;
        if (count === 0) return;
        const now = Date.now();
        if (state.clearProxiesConfirmUntil > now) {
          resetClearProxiesConfirm();
          callBackend("proxy_clear", {})
            .then((res) => {
              state.proxies = [];
              state.proxySummary = getProxySummary(true);
              applyProxyPayload(res || { proxies: [] });
            })
            .catch((err) => showToast("Clear Proxies Failed", redactProxyDisplay(err.message), "error"));
          return;
        }
        state.clearProxiesConfirmUntil = now + 4000;
        state.clearProxiesConfirmCount = count;
        clearProxyBtn.textContent = t("proxy.btn_clear_confirm", "Clear All ({count})?", { count });
        clearProxyBtn.classList.add("btn-danger-outline");
        setTimeout(() => {
          if (state.clearProxiesConfirmUntil && Date.now() >= state.clearProxiesConfirmUntil) {
            resetClearProxiesConfirm();
          }
        }, 4100);
      });
    }
    if ($("#proxy-list")) {
      $("#proxy-list").addEventListener("change", (e) => {
        const chk = e.target.closest("[data-proxy-toggle]");
        if (chk) {
          const pid = chk.dataset.proxyToggle;
          const target = state.proxies.find((x) => x.id === pid);
          if (target) target.enabled = chk.checked;
          renderProxyList();
          renderTelemetry();
          callBackend("proxy_update", { id: pid, patch: { enabled: chk.checked } })
            .then((res) => applyProxyPayload(res, { mode: "upsert" }))
            .catch((err) => showToast("Proxy Update Failed", redactProxyDisplay(err.message), "error"));
        }
      });
      $("#proxy-list").addEventListener("click", (e) => {
        const testBtn = e.target.closest("[data-proxy-test]");
        if (testBtn) {
          testSingleProxy(testBtn.dataset.proxyTest);
          return;
        }
        const rmBtn = e.target.closest("[data-proxy-rm]");
        if (rmBtn) {
          const pid = rmBtn.dataset.proxyRm;
          state.proxies = state.proxies.filter((x) => x.id !== pid);
          state.proxySummary = getProxySummary(true);
          renderProxyList();
          renderTelemetry();
          callBackend("proxy_remove", { id: pid })
            .then((res) => applyProxyPayload(res))
            .catch((err) => showToast("Proxy Remove Failed", redactProxyDisplay(err.message), "error"));
        }
      });
    }
    if ($("#set-dual-stack-failover")) {
      $("#set-dual-stack-failover").addEventListener("change", (e) =>
        updateSetting({ dual_stack_failover: e.target.checked })
      );
    }
    if ($("#set-auto-discover-proxies")) {
      $("#set-auto-discover-proxies").addEventListener("change", (e) =>
        updateSetting({ auto_discover_local_proxies: e.target.checked })
      );
    }
    if ($("#set-proxy-bypass-debrid")) {
      $("#set-proxy-bypass-debrid").addEventListener("change", (e) =>
        updateSetting({ proxy_bypass_debrid: e.target.checked })
      );
    }
    if ($("#set-proxy-capture-affinity")) {
      $("#set-proxy-capture-affinity").addEventListener("change", (e) =>
        updateSetting({ proxy_capture_affinity: e.target.checked })
      );
    }
    if ($("#set-capture-auto-advance")) {
      $("#set-capture-auto-advance").addEventListener("change", (e) =>
        updateSetting({ capture_auto_advance: e.target.checked })
      );
    }
    if ($("#set-proxy-hosts-filter")) {
      $("#set-proxy-hosts-filter").addEventListener("change", (e) =>
        updateSetting({ proxy_hosts_filter: e.target.value.trim() })
      );
    }
    if ($("#set-reconnect-enabled")) {
      $("#set-reconnect-enabled").addEventListener("change", (e) =>
        updateSetting({ reconnect_enabled: e.target.checked })
      );
    }
    if ($("#set-reconnect-wait-active")) {
      $("#set-reconnect-wait-active").addEventListener("change", (e) =>
        updateSetting({ reconnect_wait_for_active: e.target.checked })
      );
    }
    if ($("#set-reconnect-command")) {
      $("#set-reconnect-command").addEventListener("change", (e) =>
        updateSetting({ reconnect_command: e.target.value.trim() })
      );
    }
    if ($("#btn-reconnect-test")) {
      $("#btn-reconnect-test").addEventListener("click", () => {
        if (state.reconnectingTest) return;
        const cmdEl = $("#set-reconnect-command");
        const cmdVal = cmdEl ? cmdEl.value.trim() : (state.settings.reconnect_command || "");
        const btn = $("#btn-reconnect-test");
        state.reconnectingTest = true;
        if (btn) btn.disabled = true;
        const saveFirst = cmdVal !== (state.settings.reconnect_command || "")
          ? updateSetting({ reconnect_command: cmdVal })
          : Promise.resolve();
        saveFirst
          .then(() => callBackend("reconnect_test", {}))
          .then((res) => {
            showToast(
              res && res.ok === false ? "Reconnect Failed" : "Reconnect Command Executed",
              (res && res.message) || "Reconnect test finished.",
              res && res.ok === false ? "error" : "success"
            );
          })
          .catch((err) => showToast("Reconnect Failed", redactProxyDisplay(err.message), "error"))
          .finally(() => {
            state.reconnectingTest = false;
            if (btn) btn.disabled = false;
          });
      });
    }
    if ($("#proxy-advanced-details")) {
      $("#proxy-advanced-details").addEventListener("toggle", () => {
        if (state.activeView === "settings") {
          window.requestAnimationFrame(() => rebalanceSettingsMasonry());
        }
      });
    }
    $("#btn-browse-dir").addEventListener("click", () => {
      callBackend("pick_folder", { initial: state.settings.download_dir })
        .then((res) => {
          if (res && res.path) updateSetting({ download_dir: res.path });
        })
        .catch(() => {});
    });
    $("#set-auto-extract").addEventListener("change", (e) => updateSetting({ auto_extract: e.target.checked }));
    if ($("#btn-add-archive-pw")) {
      $("#btn-add-archive-pw").addEventListener("click", addArchivePasswordsFromInput);
    }
    if ($("#set-archive-pw-input")) {
      const pwArea = $("#set-archive-pw-input");
      pwArea.addEventListener("input", () => {
        pwArea.style.height = "auto";
        pwArea.style.height = `${Math.min(96, Math.max(36, pwArea.scrollHeight))}px`;
      });
      pwArea.addEventListener("keydown", (e) => {
        if (e.key === "Enter" && !e.shiftKey) {
          e.preventDefault();
          addArchivePasswordsFromInput();
        }
      });
    }
    if ($("#btn-toggle-archive-pw-mask")) {
      $("#btn-toggle-archive-pw-mask").addEventListener("click", () => {
        state.showArchivePasswords = !state.showArchivePasswords;
        renderArchivePasswordsList();
      });
    }
    if ($("#btn-clear-archive-pw")) {
      const clearPwBtn = $("#btn-clear-archive-pw");
      clearPwBtn.addEventListener("click", () => {
        const now = Date.now();
        if (state.clearArchivePwConfirmUntil > now) {
          resetClearArchivePwConfirm();
          updateSetting({ archive_passwords: [] });
          return;
        }
        state.clearArchivePwConfirmUntil = now + 4000;
        clearPwBtn.textContent = t("settings.pw.clear_confirm", "Clear All?");
        clearPwBtn.classList.add("btn-danger-outline");
        setTimeout(() => {
          if (state.clearArchivePwConfirmUntil && Date.now() >= state.clearArchivePwConfirmUntil) {
            resetClearArchivePwConfirm();
          }
        }, 4100);
      });
    }
    $("#set-max-concurrent").addEventListener("input", (e) => {
      if ($("#val-max-concurrent")) $("#val-max-concurrent").textContent = e.target.value;
      if ($("#pill-max-concurrent")) $("#pill-max-concurrent").textContent = e.target.value;
    });
    $("#set-max-concurrent").addEventListener("change", (e) => updateSetting({ max_concurrent: Number(e.target.value) }));
    $("#set-chunks").addEventListener("input", (e) => {
      const v = safeNumInput(e.target, 1, 32, 3);
      if ($("#val-chunks")) $("#val-chunks").textContent = v;
      if ($("#pill-chunks")) $("#pill-chunks").textContent = v;
    });
    $("#set-chunks").addEventListener("change", (e) =>
      updateSetting({ chunks_per_download: safeNumInput(e.target, 1, 32, 3) })
    );
    $("#set-speed-limit").addEventListener("change", (e) =>
      updateSetting({ speed_limit_kbps: safeNumInput(e.target, 0, null, 0) })
    );
    $("#set-clipboard-monitor").addEventListener("change", (e) => updateSetting({ clipboard_monitor: e.target.checked }));
    $("#set-deep-scan").addEventListener("change", (e) => updateSetting({ deep_page_scan: e.target.checked }));
    $("#set-auto-start-direct").addEventListener("change", (e) => updateSetting({ auto_start_direct: e.target.checked }));
    if ($("#set-auto-open-capture")) {
      $("#set-auto-open-capture").addEventListener("change", (e) => updateSetting({ auto_open_capture: e.target.checked }));
    }
    if ($("#set-capture-browser")) {
      $("#set-capture-browser").addEventListener("change", (e) => updateSetting({ capture_browser: e.target.value }));
    }
    if ($("#btn-clear-capture-session")) {
      $("#btn-clear-capture-session").addEventListener("click", () => {
        callBackend("capture_clear_session")
          .then(() => showToast("Capture Session Cleared", "In-app browser verification cookies and cache cleared.", "success"))
          .catch((err) => showToast("Clear Failed", err.message, "error"));
      });
    }
    $("#set-default-quality").addEventListener("change", (e) => updateSetting({ default_quality: e.target.value }));
    $("#set-cookies-browser").addEventListener("change", (e) => {
      setCookiesStatus(t("settings.browser.not_tested", "Not tested yet"), "");
      Promise.resolve(updateSetting({ cookies_browser: e.target.value })).then(() => {
        syncCookiesUi();
        const v = e.target.value;
        if (v !== "none" && (v !== "file" || state.settings.cookies_file)) testCookies();
      });
    });
    $("#btn-browse-cookies").addEventListener("click", () => {
      callBackend("pick_cookies_file", {})
        .then((res) => {
          if (res && res.path) {
            $("#set-cookies-file").value = res.path;
            Promise.resolve(updateSetting({ cookies_file: res.path })).then(testCookies);
          }
        })
        .catch(() => {});
    });
    $("#btn-test-cookies").addEventListener("click", testCookies);
    $("#set-glow-intensity").addEventListener("change", (e) => updateSetting({ glow_intensity: e.target.value }));
    if ($("#set-card-density")) {
      $("#set-card-density").addEventListener("change", (e) => updateSetting({ card_density: e.target.value }));
    }
    $("#set-notifications").addEventListener("change", (e) => updateSetting({ notifications: e.target.checked }));
    $("#set-show-graph").addEventListener("change", (e) => updateSetting({ show_speed_graph: e.target.checked }));
    if ($("#set-quota-auto-resume")) {
      $("#set-quota-auto-resume").addEventListener("change", (e) => updateSetting({ quota_auto_resume: e.target.checked }));
    }
    if ($("#quotas-tab-auto-resume")) {
      $("#quotas-tab-auto-resume").addEventListener("change", (e) => updateSetting({ quota_auto_resume: e.target.checked }));
    }
    $$("#view-quotas .quota-filter-pill").forEach((btn) => {
      btn.addEventListener("click", () => {
        $$("#view-quotas .quota-filter-pill").forEach((p) => p.classList.remove("active"));
        btn.classList.add("active");
        state.quotaFilter = btn.dataset.qfilter || "all";
        renderQuotasView();
      });
    });
    if ($("#search-quotas")) {
      $("#search-quotas").addEventListener("input", (e) => {
        state.searchQuotas = e.target.value;
        renderQuotasView();
      });
    }
    if ($("#btn-quotas-refresh")) {
      $("#btn-quotas-refresh").addEventListener("click", () => {
        callBackend("quotas_get")
          .then((snap) => {
            if (snap) state.quotas = snap;
            renderTelemetry();
            updateBadges();
            renderQuotasView();
          })
          .catch((err) => showToast("Quota Refresh Failed", err.message, "error"));
      });
    }
    if ($("#quotas-list")) {
      $("#quotas-list").addEventListener("click", (e) => {
        if (e.target.closest("[data-quota-reset-filter]")) {
          state.quotaFilter = "all";
          state.searchQuotas = "";
          if ($("#search-quotas")) $("#search-quotas").value = "";
          $$("#view-quotas .quota-filter-pill").forEach((p) => p.classList.toggle("active", p.dataset.qfilter === "all"));
          renderQuotasView();
          return;
        }
        const clr = e.target.closest("[data-clear-quota]");
        if (clr) {
          callBackend("quotas_clear_cooldown", { host_key: clr.dataset.clearQuota })
            .then((snap) => {
              if (snap) state.quotas = snap;
              renderTelemetry();
              updateBadges();
              renderQuotasView();
            })
            .catch((err) => showToast("Clear Cooldown Failed", err.message, "error"));
          return;
        }
        const rst = e.target.closest("[data-reset-quota-usage]");
        if (rst) {
          callBackend("quotas_reset_usage", { host_key: rst.dataset.resetQuotaUsage })
            .then((snap) => {
              if (snap) state.quotas = snap;
              renderTelemetry();
              updateBadges();
              renderQuotasView();
            })
            .catch((err) => showToast("Reset Usage Failed", err.message, "error"));
        }
      });
    }
    if ($("#set-torrent-engine")) {
      $("#set-torrent-engine").addEventListener("change", (e) => updateSetting({ torrent_engine: e.target.value }));
    }
    if ($("#set-torrent-upload-limit")) {
      $("#set-torrent-upload-limit").addEventListener("change", (e) =>
        updateSetting({ torrent_upload_limit_kbps: safeNumInput(e.target, 0, null, 0) })
      );
    }
    if ($("#set-torrent-seed-ratio")) {
      $("#set-torrent-seed-ratio").addEventListener("change", (e) =>
        updateSetting({ torrent_seed_ratio: safeNumInput(e.target, 0, null, 0) })
      );
    }
    if ($("#set-torrent-seed-time")) {
      $("#set-torrent-seed-time").addEventListener("change", (e) =>
        updateSetting({ torrent_seed_time_mins: safeNumInput(e.target, 0, null, 0) })
      );
    }
    if ($("#set-torrent-max-peers")) {
      $("#set-torrent-max-peers").addEventListener("change", (e) =>
        updateSetting({ torrent_max_peers: safeNumInput(e.target, 10, 500, 100) })
      );
    }
    if ($("#set-torrent-listen-port")) {
      $("#set-torrent-listen-port").addEventListener("change", (e) =>
        updateSetting({ torrent_listen_port: safeNumInput(e.target, 1024, 65535, 6881) })
      );
    }
    if ($("#set-torrent-enable-dht")) {
      $("#set-torrent-enable-dht").addEventListener("change", (e) => updateSetting({ torrent_enable_dht: e.target.checked }));
    }
    if ($("#set-torrent-require-encryption")) {
      $("#set-torrent-require-encryption").addEventListener("change", (e) => updateSetting({ torrent_require_encryption: e.target.checked }));
    }
    if ($("#set-torrent-sequential")) {
      $("#set-torrent-sequential").addEventListener("change", (e) => updateSetting({ torrent_sequential: e.target.checked }));
    }
    if ($("#set-debrid-provider")) {
      $("#set-debrid-provider").addEventListener("change", (e) => {
        updateSetting({ debrid_provider: e.target.value });
        syncDebridUi();
        const stEl = $("#debrid-test-status");
        if (stEl) {
          stEl.textContent = t("settings.debrid.enter_key_hint", "Enter key and click Test Key to verify account");
          stEl.style.color = "";
        }
      });
    }
    let debridKeySaveTimer = null;
    if ($("#set-debrid-api-key")) {
      $("#set-debrid-api-key").addEventListener("input", (e) => {
        if (debridKeySaveTimer) clearTimeout(debridKeySaveTimer);
        const val = e.target.value.trim();
        debridKeySaveTimer = setTimeout(() => {
          debridKeySaveTimer = null;
          if (val !== (state.settings.debrid_api_key || "")) {
            updateSetting({ debrid_api_key: val });
          }
        }, 600);
      });
      $("#set-debrid-api-key").addEventListener("change", (e) => {
        if (debridKeySaveTimer) {
          clearTimeout(debridKeySaveTimer);
          debridKeySaveTimer = null;
        }
        updateSetting({ debrid_api_key: e.target.value.trim() });
      });
    }
    if ($("#btn-toggle-debrid-key")) {
      $("#btn-toggle-debrid-key").addEventListener("click", () => {
        const keyInput = $("#set-debrid-api-key");
        const btn = $("#btn-toggle-debrid-key");
        if (!keyInput || !btn) return;
        const hidden = keyInput.type === "password";
        keyInput.type = hidden ? "text" : "password";
        btn.textContent = hidden ? t("common.hide", "Hide") : t("common.show", "Show");
      });
    }
    if ($("#set-premium-multi-chunk")) {
      $("#set-premium-multi-chunk").addEventListener("change", (e) =>
        updateSetting({ premium_multi_chunk: e.target.checked })
      );
    }
    if ($("#btn-test-debrid")) {
      $("#btn-test-debrid").addEventListener("click", () => {
        const prov = ($("#set-debrid-provider") && $("#set-debrid-provider").value) || state.settings.debrid_provider;
        const key = ($("#set-debrid-api-key") && $("#set-debrid-api-key").value.trim()) || state.settings.debrid_api_key || "";
        const btn = $("#btn-test-debrid");
        const stEl = $("#debrid-test-status");
        if (btn) btn.disabled = true;
        if (stEl) {
          stEl.textContent = t("settings.debrid.verifying", "Verifying key…");
          stEl.style.color = "";
        }
        const needsSave =
          prov !== (state.settings.debrid_provider || "none") ||
          key !== (state.settings.debrid_api_key || "");
        (needsSave ? updateSetting({ debrid_provider: prov, debrid_api_key: key }) : Promise.resolve()).then(() =>
          callBackend("debrid_test", { provider: prov, api_key: key })
        ).then((res) => {
          if (stEl) {
            stEl.textContent = res.message || (res.ok ? t("settings.debrid.connected", "Connected") : t("dl.status.failed", "Failed"));
            stEl.style.color = res.ok ? "var(--accent-emerald)" : "var(--accent-rose)";
          }
        }).catch((err) => {
          if (stEl) {
            stEl.textContent = redactProxyDisplay(err.message);
            stEl.style.color = "var(--accent-rose)";
          }
        }).finally(() => {
          if (btn) btn.disabled = false;
        });
      });
    }
    $("#btn-open-updater").addEventListener("click", () => openUpdaterModal());
    $$("[data-theme-pick]").forEach((btn) => {
      btn.addEventListener("click", () => updateSetting({ theme: btn.dataset.themePick }));
    });

    // Inspector & Modal close
    const closeInspector = () => {
      state.inspectedId = null;
      renderInspector(false);
    };
    $("#btn-close-inspector").addEventListener("click", closeInspector);
    if ($("#inspector-backdrop")) {
      $("#inspector-backdrop").addEventListener("click", closeInspector);
    }
    $("#btn-close-modal").addEventListener("click", closeModal);
    $("#modal-backdrop").addEventListener("click", (e) => {
      if (e.target.id === "modal-backdrop") closeModal();
    });

    // Interactive Liquid Glass Specular Sheen tracking (rAF-throttled; disabled on None glow or Light theme)
    let sheenRaf = 0;
    let sheenEvent = null;
    document.addEventListener("pointermove", (e) => {
      if (state.settings.glow_intensity === "none" || state.settings.theme === "light") return;
      sheenEvent = e;
      if (sheenRaf) return;
      sheenRaf = window.requestAnimationFrame(() => {
        sheenRaf = 0;
        const ev = sheenEvent;
        sheenEvent = null;
        if (!ev || !ev.target || typeof ev.target.closest !== "function") return;
        const target = ev.target.closest(".glass-card, .omnibar-shell, .settings-card");
        if (!target) return;
        const rect = target.getBoundingClientRect();
        target.style.setProperty("--mx", `${ev.clientX - rect.left}px`);
        target.style.setProperty("--my", `${ev.clientY - rect.top}px`);
      });
    });

    // Full-window Drag & Drop URLs or .txt/.torrent files
    const dropZoneOverlay = $("#drop-zone-overlay") || $("#drop-overlay");
    const setDropOverlayVisible = (visible) => {
      if (!dropZoneOverlay) return;
      dropZoneOverlay.classList.toggle("hidden", !visible);
      dropZoneOverlay.setAttribute("aria-hidden", visible ? "false" : "true");
    };
    const resetDropOverlay = () => {
      state.dragEnterDepth = 0;
      state.internalDragging = false;
      setDropOverlayVisible(false);
    };
    const hasExternalDropItems = (e) => {
      if (state.internalDragging) return false;
      const dt = e && e.dataTransfer;
      if (!dt) return false;
      if (dt.types && typeof dt.types.length === "number" && dt.types.length > 0) {
        const types = Array.from(dt.types).map((tName) => String(tName).toLowerCase());
        return (
          types.includes("files") ||
          types.includes("application/x-moz-file") ||
          types.includes("text/uri-list") ||
          types.includes("text/plain") ||
          types.includes("url")
        );
      }
      if (dt.files && dt.files.length > 0) return true;
      if (dt.items && dt.items.length > 0) {
        return Array.from(dt.items).some(
          (it) => it && (it.kind === "file" || (it.kind === "string" && /^(text\/(plain|uri-list)|url)$/i.test(it.type || "")))
        );
      }
      if (typeof dt.getData === "function") {
        try {
          const probe = dt.getData("text/uri-list") || dt.getData("text/plain") || "";
          if (String(probe).trim()) return true;
        } catch (_) {}
      }
      return false;
    };

    document.addEventListener("dragstart", () => {
      state.internalDragging = true;
      state.dragEnterDepth = 0;
      setDropOverlayVisible(false);
    });
    document.addEventListener("dragend", resetDropOverlay);
    window.addEventListener("dragend", resetDropOverlay);
    if (dropZoneOverlay) {
      dropZoneOverlay.addEventListener("click", resetDropOverlay);
    }
    window.addEventListener("dragenter", (e) => {
      if (!hasExternalDropItems(e)) return;
      e.preventDefault();
      closeAllMenus();
      closeSelectPortal();
      closeContextMenu();
      closeTelemetryPopover();
      state.dragEnterDepth++;
      setDropOverlayVisible(true);
    });
    window.addEventListener("dragover", (e) => {
      if (!hasExternalDropItems(e)) return;
      e.preventDefault();
      if (e.dataTransfer) {
        try {
          e.dataTransfer.dropEffect = "copy";
        } catch (_) {}
      }
    });
    window.addEventListener("dragleave", (e) => {
      if (state.internalDragging) return;
      if (e && e.relatedTarget === null) {
        resetDropOverlay();
        return;
      }
      if (state.dragEnterDepth > 0) {
        state.dragEnterDepth = Math.max(0, state.dragEnterDepth - 1);
        if (state.dragEnterDepth === 0) setDropOverlayVisible(false);
      }
    });
    window.addEventListener("blur", resetDropOverlay);
    document.addEventListener("visibilitychange", () => {
      if (document.hidden) resetDropOverlay();
    });
    const dismissOverlaysForStagedDrop = () => {
      const cmdBackdrop = $("#cmd-palette-backdrop");
      if (cmdBackdrop && !cmdBackdrop.classList.contains("hidden")) {
        closeCommandPalette(false);
      }
      const modalBackdrop = $("#modal-backdrop");
      if (modalBackdrop && !modalBackdrop.classList.contains("hidden")) {
        closeModal(false);
      }
    };

    window.addEventListener("drop", async (e) => {
      if (state.internalDragging) {
        resetDropOverlay();
        return;
      }
      if (!hasExternalDropItems(e)) {
        resetDropOverlay();
        return;
      }
      e.preventDefault();
      resetDropOverlay();
      const dt = e.dataTransfer;
      const uriListRaw = (dt && typeof dt.getData === "function" ? dt.getData("text/uri-list") : "") || "";
      const uriListClean = uriListRaw
        .split(/\r?\n/)
        .filter((ln) => ln.trim() && !ln.trim().startsWith("#"))
        .join("\n");
      const plainRaw = (dt && typeof dt.getData === "function" ? dt.getData("text/plain") : "") || "";
      let text = uriListClean || plainRaw || "";
      let handledTorrent = false;
      let droppedFilesCount = 0;
      let handledTextFiles = 0;
      const tooLargeRejected = [];
      const unsupportedRejected = [];
      if (dt && dt.files && dt.files.length) {
        droppedFilesCount = dt.files.length;
        const chunks = [];
        for (const f of dt.files) {
          const verdict = classifyDroppedFile(f);
          if (verdict.kind === "too_large") {
            tooLargeRejected.push(verdict);
            continue;
          }
          if (verdict.kind === "unsupported_binary") {
            unsupportedRejected.push(verdict);
            continue;
          }
          if (verdict.kind === "torrent") {
            handledTorrent = true;
            const b64Data = await new Promise((res) => {
              const r = new FileReader();
              r.onload = () => res(r.result || "");
              r.onerror = () => res("");
              r.readAsDataURL(f);
            });
            if (b64Data) {
              dismissOverlaysForStagedDrop();
              switchView("grabber");
              callBackend("grab_torrent_b64", { data: b64Data, filename: verdict.filename }).catch((err) =>
                showToast(t("drop.torrent_failed_title", "Torrent Load Failed"), err.message, "error")
              );
            }
            continue;
          }
          if (verdict.kind === "text") {
            try {
              const body = await readDroppedTextFile(f);
              if (body && body.indexOf("\u0000") !== -1) {
                unsupportedRejected.push(verdict);
                continue;
              }
              if (body) {
                handledTextFiles++;
                chunks.push(body);
              }
            } catch (_readErr) {
              // Ignore unreadable dropped files
            }
          }
        }
        if (chunks.length) {
          text = chunks.join("\n");
        } else {
          // Strip OS file-manager local paths / file:// URIs so rejected file drops never leak into grab_links
          const nonLocalLines = text
            .split(/\r?\n/)
            .map((ln) => ln.trim())
            .filter((ln) => ln && !/^(?:file:\/\/|[a-zA-Z]:[\\/]|\/|\\\\)/i.test(ln));
          text = nonLocalLines.join("\n");
        }
      }
      if (tooLargeRejected.length > 0) {
        const firstBig = tooLargeRejected[0];
        showToast(
          t("drop.file_too_large_title", "File Too Large to Import"),
          t("drop.file_too_large_msg", "{name} ({size}) exceeds the {limit} import limit.", {
            name: firstBig.filename || "File",
            size: formatBytes(firstBig.sizeBytes),
            limit: formatBytes(firstBig.limitBytes),
          }),
          "warning"
        );
      }
      if (
        unsupportedRejected.length > 0 &&
        (tooLargeRejected.length === 0 || (!handledTorrent && handledTextFiles === 0 && !text.trim()))
      ) {
        if (tooLargeRejected.length === 0) {
          showToast(
            t("drop.unsupported_title", "Unsupported File Drop"),
            t("drop.unsupported_msg", "Drop URLs, magnets, .torrent files (up to 32 MB), or plain-text link lists (up to 16 MB)."),
            "warning"
          );
        }
      } else if (
        droppedFilesCount > 0 &&
        !handledTorrent &&
        handledTextFiles === 0 &&
        !text.trim() &&
        tooLargeRejected.length === 0
      ) {
        showToast(
          t("drop.unsupported_title", "Unsupported File Drop"),
          t("drop.unsupported_msg", "Drop URLs, magnets, .torrent files (up to 32 MB), or plain-text link lists (up to 16 MB)."),
          "warning"
        );
      }
      if (droppedFilesCount > 0 && !handledTorrent && handledTextFiles === 0 && !text.trim()) {
        return;
      }
      const trimmedText = text.trim();
      if (trimmedText && !(handledTorrent && /^file:\/\//i.test(trimmedText))) {
        const hasScheme = /(?:https?|ftps?|hxxps?):\/\/|magnet:|mega:|data:/i.test(trimmedText);
        dismissOverlaysForStagedDrop();
        if (!hasScheme && $("#omnibar-input")) {
          $("#omnibar-input").value = trimmedText;
          syncOmnibarEmptyState();
          $("#omnibar-input").focus();
        } else {
          switchView("grabber");
        }
        callBackend("grab_links", { text: trimmedText, source: "drop" }).catch((err) =>
          showToast(t("drop.analyze_failed_title", "Drop Analyze Failed"), err.message, "error")
        );
      }
    });

    // Live 1s countdown ticker for host quota reset pills (idle-safe: no DOM churn when no cooldowns exist)
    let prevActiveQuotaCount = 0;
    let prevActiveRouteCdCount = 0;
    setInterval(() => {
      const countdownEls = $$("[data-quota-reset]");
      const directRouteEls = $$("[data-route-direct-reset]");
      const nowSec = Date.now() / 1000;
      const quotaHosts = (state.quotas && state.quotas.hosts) || [];
      const liveCooldowns = quotaHosts.filter((h) => hostCooldownResetAt(h, nowSec) > 0).length;
      let liveRouteCds = 0;
      quotaHosts.forEach((h) => {
        if (Array.isArray(h.route_cooldowns)) {
          h.route_cooldowns.forEach((rc) => {
            if (rc && Number(rc.reset_at || 0) > nowSec) liveRouteCds++;
          });
        }
      });
      let anyFinished =
        (prevActiveQuotaCount > 0 && liveCooldowns < prevActiveQuotaCount) ||
        (prevActiveRouteCdCount > 0 && liveRouteCds < prevActiveRouteCdCount);
      prevActiveQuotaCount = liveCooldowns;
      prevActiveRouteCdCount = liveRouteCds;
      if (countdownEls.length) {
        countdownEls.forEach((el) => {
          const resetAt = Number(el.dataset.quotaReset || 0);
          const rem = Math.max(0, Math.ceil(resetAt - nowSec));
          const nextText = rem > 0
            ? t("dl.card.resets_in", "Resets in {time}", { time: formatCountdown(rem) })
            : t("quotas.ready", "Ready");
          if (el.textContent !== nextText) {
            el.textContent = nextText;
            if (rem === 0) anyFinished = true;
          }
        });
      }
      if (directRouteEls.length) {
        directRouteEls.forEach((el) => {
          const resetAt = Number(el.dataset.routeDirectReset || 0);
          const rem = Math.max(0, Math.ceil(resetAt - nowSec));
          const nextText = rem > 0
            ? t("quotas.direct_cooling", "Direct: {time}", { time: formatEta(rem) })
            : t("quotas.direct_ready", "Direct: Ready");
          if (el.textContent !== nextText) {
            el.textContent = nextText;
            if (rem === 0) {
              el.className = "chip status-completed";
              anyFinished = true;
            }
          }
        });
      }
      if (anyFinished) {
        updateBadges();
        renderTelemetry();
        state.renderedDownloadIds = [];
        renderDownloads();
        if (state.activeView === "quotas") renderQuotasView();
        callBackend("quotas_get")
          .then((snap) => {
            if (snap) state.quotas = snap;
            updateBadges();
            renderTelemetry();
            if (state.activeView === "quotas") renderQuotasView();
          })
          .catch(() => {});
      }
    }, 1000);

    // Global Keyboard Shortcuts (modal focus-trap, clean modifier gating, and / quick-search)
    document.addEventListener("keydown", (e) => {
      const activeEl = document.activeElement;
      const inEditable =
        activeEl?.tagName === "TEXTAREA" ||
        (activeEl?.tagName === "INPUT" &&
          !["checkbox", "radio", "range", "button", "submit", "color"].includes((activeEl.type || "").toLowerCase()));
      const modalOpen = !$("#modal-backdrop").classList.contains("hidden");
      const cmdOpen = state.cmdPaletteOpen && $("#cmd-palette-backdrop") && !$("#cmd-palette-backdrop").classList.contains("hidden");
      const pureCtrlOrMeta = (e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey;
      const kLowEarly = String(e.key || "").toLowerCase();

      if (pureCtrlOrMeta && kLowEarly === "k") {
        e.preventDefault();
        if (cmdOpen) closeCommandPalette(true);
        else openCommandPalette();
        return;
      }

      if (cmdOpen && e.key === "Tab") {
        const focusables = Array.from(
          $("#cmd-palette-card").querySelectorAll('input:not(:disabled), button:not(:disabled)')
        ).filter((el) => el.offsetParent !== null);
        if (focusables.length) {
          const first = focusables[0];
          const last = focusables[focusables.length - 1];
          if (e.shiftKey && (activeEl === first || !$("#cmd-palette-card").contains(activeEl))) {
            e.preventDefault();
            last.focus();
          } else if (!e.shiftKey && (activeEl === last || !$("#cmd-palette-card").contains(activeEl))) {
            e.preventDefault();
            first.focus();
          }
        }
        return;
      }

      if (modalOpen && e.key === "Tab") {
        const focusables = Array.from(
          $("#modal-card").querySelectorAll('button:not(:disabled), input:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])')
        ).filter((el) => el.offsetParent !== null);
        if (focusables.length) {
          const first = focusables[0];
          const last = focusables[focusables.length - 1];
          if (e.shiftKey && (activeEl === first || !$("#modal-card").contains(activeEl))) {
            e.preventDefault();
            last.focus();
          } else if (!e.shiftKey && (activeEl === last || !$("#modal-card").contains(activeEl))) {
            e.preventDefault();
            first.focus();
          }
        }
        return;
      }

      if (e.key === "Escape") {
        const activeDropOverlay = $("#drop-zone-overlay") || $("#drop-overlay");
        if (activeDropOverlay && !activeDropOverlay.classList.contains("hidden")) {
          e.preventDefault();
          state.dragEnterDepth = 0;
          state.internalDragging = false;
          activeDropOverlay.classList.add("hidden");
          activeDropOverlay.setAttribute("aria-hidden", "true");
          return;
        }
        const hadPopover =
          $$(".menu-root.open").length > 0 ||
          !$("#glass-select-portal").classList.contains("hidden") ||
          !$("#context-menu").classList.contains("hidden") ||
          ($("#telemetry-popover") && !$("#telemetry-popover").classList.contains("hidden"));
        if (hadPopover) {
          const hadTelePop = !!($("#telemetry-popover") && !$("#telemetry-popover").classList.contains("hidden"));
          const openMenuRoot = activeEl && activeEl.closest ? activeEl.closest(".menu-root.open") : null;
          const openMenuTrigger = openMenuRoot ? openMenuRoot.querySelector(".menu-trigger") : null;
          closeAllMenus();
          closeSelectPortal();
          closeContextMenu();
          closeTelemetryPopover(hadTelePop);
          if (openMenuTrigger && typeof openMenuTrigger.focus === "function") {
            try {
              openMenuTrigger.focus({ preventScroll: true });
            } catch (_) {}
          }
          return;
        }
        if (cmdOpen) {
          e.preventDefault();
          closeCommandPalette(true);
          return;
        }
        if (modalOpen) {
          closeModal();
          return;
        }
        if (activeEl && activeEl.type === "search") {
          if (activeEl.value) {
            activeEl.value = "";
            activeEl.dispatchEvent(new Event("input", { bubbles: true }));
          }
          activeEl.blur();
          return;
        }
        if (resetAllArmedConfirms()) return;
        if (state.inspectedId) {
          state.inspectedId = null;
          renderInspector(false);
        }
        return;
      }

      if (cmdOpen || modalOpen) return;

      const pureCtrl = e.ctrlKey && !e.altKey && !e.shiftKey && !e.metaKey;
      const kLow = e.key.toLowerCase();
      const focusActiveSearch = () => {
        const searchMap = {
          downloads: "#search-downloads",
          grabber: "#search-grabber",
          history: "#search-history",
          quotas: "#search-quotas",
        };
        const sel = searchMap[state.activeView];
        if (!sel) return false;
        const targetSearch = $(sel);
        if (targetSearch && state.activeView === "grabber" && state.grabbed.length > 0) {
          targetSearch.classList.remove("hidden");
        }
        if (targetSearch && !targetSearch.classList.contains("hidden")) {
          e.preventDefault();
          targetSearch.focus();
          if (typeof targetSearch.select === "function") targetSearch.select();
          return true;
        }
        return false;
      };
      if (e.ctrlKey && e.shiftKey && !e.altKey && !e.metaKey && kLow === "v" && !inEditable) {
        e.preventDefault();
        runCommand("paste-grab");
      } else if (pureCtrl && kLow === "f") {
        if (!focusActiveSearch()) e.preventDefault();
      } else if (pureCtrl && kLow === "n") {
        e.preventDefault();
        runCommand("focus-omnibar");
      } else if (pureCtrl && e.key === ",") {
        e.preventDefault();
        runCommand("open-settings");
      } else if (pureCtrl && kLow === "b") {
        e.preventDefault();
        openBatchGeneratorModal();
      } else if (pureCtrl && kLow === "i") {
        e.preventDefault();
        runCommand("import-file");
      } else if (pureCtrl && kLow === "m") {
        e.preventDefault();
        runCommand("toggle-clipboard");
      } else if (pureCtrl && kLow === "o") {
        e.preventDefault();
        runCommand("open-downloads-dir");
      } else if (pureCtrl && kLow === "t") {
        e.preventDefault();
        runCommand("toggle-theme");
      } else if (pureCtrl && kLow === "q") {
        e.preventDefault();
        runCommand("quit");
      } else if (pureCtrl && e.key === "Enter" && state.activeView === "grabber" && (!inEditable || activeEl?.hasAttribute("data-grab-name"))) {
        e.preventDefault();
        runCommand("grabber-start-selected");
      } else if (e.key === "F5" && !e.ctrlKey && !e.altKey && !e.shiftKey && !e.metaKey) {
        e.preventDefault();
        runCommand("start-all");
      } else if (e.key === "F6" && !e.ctrlKey && !e.altKey && !e.shiftKey && !e.metaKey) {
        e.preventDefault();
        runCommand("pause-all");
      } else if (e.key === "/" && !e.ctrlKey && !e.altKey && !e.metaKey && !inEditable) {
        focusActiveSearch();
      } else if (e.key === "?" && !e.ctrlKey && !e.altKey && !e.metaKey && !inEditable) {
        openShortcutsModal();
      }
    });
  }

  // ---------------- Boot ----------------
  document.addEventListener("DOMContentLoaded", () => {
    wireUI();
    syncAllCustomSelects();
    callBackend("init")
      .then((data) => {
        if (data.app) state.app = { ...state.app, ...data.app };
        syncPlatformDataset();
        if (state.app && state.app.version) {
          const mv = $("#menu-version-badge");
          if (mv) mv.textContent = `Version ${state.app.version}`;
          const tv = $("#telemetry-ver-label");
          if (tv) tv.textContent = `${state.app.name || "AetherDL"} v${state.app.version}`;
        }
        if (data.settings) Object.assign(state.settings, data.settings);
        state.downloads = data.downloads || [];
        state.grabbed = data.grabbed || [];
        state.analyzingCount = data.analyzing_count || 0;
        state.totalSpeedBps = data.total_speed_bps || 0;
        state.peakSpeedBps = data.peak_speed_bps || 0;
        state.activeCount = data.active_count || 0;
        state.queuedCount = data.queued_count || 0;
        state.diskFreeBytes = data.disk_free_bytes || 0;
        state.diskTotalBytes = data.disk_total_bytes || 0;
        state.speedHistory = data.speed_history || state.speedHistory;
        state.engines = data.engines || [];
        state.torrentEngines = data.torrent_engines || null;
        state.captureBrowsers = data.capture_browsers || null;
        state.installedPackages = data.installed_packages || {};
        if (data.quotas) state.quotas = data.quotas;
        state.proxies = Array.isArray(data.proxies) ? data.proxies : [];
        state.proxySummary = (data.proxy_summary && typeof data.proxy_summary === "object")
          ? data.proxy_summary
          : getProxySummary();
        state.booted = true;

        applyLanguageIfChanged(true);
        applyWindowState({
          maximized: !!data.maximized,
          fullscreen: !!data.fullscreen,
          tiled: !!data.tiled,
        });
        applyVisualSettings();
        renderThroughput();
        updateBadges();
        renderDownloads();
        renderGrabber(true);
        renderHistory();
        renderQuotasView();
        renderProxyList();
        if (data.initial_view) {
          switchView(data.initial_view);
        }
        if (Array.isArray(data.initial_toasts)) {
          data.initial_toasts.forEach((t) => {
            if (t && typeof t === "object") handleBackendEvent("toast", t);
          });
        }

        callBackend("cookies_browsers")
          .then((res) => {
            if (res && Array.isArray(res.browsers)) {
              state.cookiesBrowsers = res.browsers;
              syncCookiesBrowserLabels();
            }
          })
          .catch(() => {});
      })
      .catch((err) => {
        showToast("Initialization Error", err.message, "error");
      });
  });

  if (typeof window !== "undefined" && typeof window.__AETHER_TEST_HOOK__ === "function") {
    window.__AETHER_TEST_HOOK__({
      state,
      t,
      needsArchivePassword,
      canVerifyInApp,
      isTargetInsideSelection,
      handleBackendEvent,
      renderUpdaterModal,
      runUpdatePackages,
      layoutSettingsMasonry,
      rebalanceSettingsMasonry,
      setSettingsGroup,
      setSettingsCategory,
      _placeColumnCardsPreservingFocus,
      renderHistory,
      renderInspector,
      renderGrabber,
      renderThroughput,
      renderQuotasView,
      renderProxyList,
      applyProxyPayload,
      redactProxyDisplay,
      routeChipHtml,
      openCommandPalette,
      closeCommandPalette,
      renderCommandPalette,
      openModal,
      closeModal,
      switchView,
      updateSetting,
      addArchivePasswordsFromInput,
      openTelemetryPopover,
      closeTelemetryPopover,
      buildDownloadCardHtml,
      patchDownloadCard,
      updateBadges,
      renderQueueSummary,
      openEnginesModal,
      syncPlatformDataset,
      joinSavePath,
      sameSaveDir,
      closeSelectPortal,
      finiteNonNeg,
      formatBytes,
      formatBitrate,
      formatEta,
      formatCountdown,
      MAX_TORRENT_DROP_BYTES,
      MAX_TEXT_DROP_BYTES,
      classifyDroppedFile,
      applyWindowState,
      downloadFolderTarget,
      progressVisualState,
    });
  }
})();
