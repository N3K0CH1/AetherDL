/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 N3K0CH1
 * Portions contributed by flychscake under the MIT License — see LICENSE and NOTICE.
 * Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply to N3K0CH1's work — see NOTICE.
 */

(() => {
  "use strict";
  const UI = (window.AetherUI = window.AetherUI || {});
  const handleBackendEvent = (...args) => UI.handleBackendEvent(...args);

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
      version: "1.8.14",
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
      chunks_per_download: 8,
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
      torrent_max_peers: 200,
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
    searchSettings: "",
    ctxMenuOpenerEl: null,
    inspectedId: null,
    deleteConfirmId: null,
    shaExpected: "",
    shaComputingIds: new Set(),
    renderedDownloadIds: [],
    renderedGrabberDomSig: "",
    renderedHistorySig: "",
    renderedQuotaKeys: [],
    renderedInspectorId: null,
    renderedInspectorStatus: null,
    renderedInspectorCanVerify: false,
    renderedInspectorHasSha: false,
    renderedInspectorHasExt: false,
    renderedInspectorHasQuota: false,
    hasRenderedQuotaTimer: false,
    captureAssistant: { active: false, hidden: false, phase: "idle", host: "", step: "", seconds: 0, initial_seconds: 0, continue_at_ms: 0, step_count: 0, browser: "" },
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

  const VALID_CATEGORIES = new Set(["video", "audio", "archive", "software", "document", "image", "other"]);

  function normalizeCategory(cat) {
    const c = typeof cat === "string" ? cat.trim().toLowerCase() : "";
    return VALID_CATEGORIES.has(c) ? c : "other";
  }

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
    // Only remote http(s) thumbnails: file://, data:, javascript: etc. would let analyzed
    // metadata load local resources from the file:// WebKitGTK origin.
    const thumb = item && typeof item.thumbnail === "string" ? item.thumbnail.trim() : "";
    if (thumb && /^https?:\/\//i.test(thumb)) {
      return `<img src="${esc(thumb)}" referrerpolicy="no-referrer" alt="" onerror="this.style.display='none';if(this.nextElementSibling)this.nextElementSibling.style.display='grid'" /><span class="thumb-fallback" style="display:none">${categoryIcon(item.category)}</span>`;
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
      return `<button type="button" class="glass-btn subtle compact-btn" data-dl-act="stop-seeding" data-id="${esc(d.id)}" title="Finish torrent and stop seeding">${esc(t("dl.card.stop_seeding", "Stop Seeding"))}</button>`;
    }
    if (d.status === "downloading" || d.status === "queued") {
      const moveTopLbl = t("ctx.move_top", "Move to Top of Queue");
      const pauseLbl = t("inspector.pause", "Pause");
      const moveTopBtn = d.status === "queued"
        ? `<button type="button" class="icon-btn dl-move-top-btn" data-dl-act="move-top" data-id="${esc(d.id)}" title="${esc(moveTopLbl)}" aria-label="${esc(moveTopLbl)}">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M12 19V5m0 0-5 5m5-5 5 5" stroke-linecap="round" stroke-linejoin="round"/></svg>
          </button>`
        : "";
      return `${moveTopBtn}<button type="button" class="icon-btn" data-dl-act="pause" data-id="${esc(d.id)}" title="${esc(pauseLbl)}" aria-label="${esc(pauseLbl)}">
        <svg viewBox="0 0 24 24" fill="currentColor"><rect x="6" y="5" width="4" height="14" rx="1"/><rect x="14" y="5" width="4" height="14" rx="1"/></svg>
      </button>`;
    }
    if (d.status === "paused") {
      if (d.engine === "webkit") {
        return `<button type="button" class="glass-btn subtle compact-btn" data-dl-act="verify-app" data-id="${esc(d.id)}" title="Re-verify &amp; capture inside AetherDL browser window">${esc(t("dl.card.verify_in_app", "Verify in App"))}</button>`;
      }
      const resumeLbl = t("inspector.resume", "Resume");
      return `<button type="button" class="icon-btn" data-dl-act="resume" data-id="${esc(d.id)}" title="${esc(resumeLbl)}" aria-label="${esc(resumeLbl)}">
        <svg viewBox="0 0 24 24" fill="currentColor"><path d="M8 5v14l11-7z"/></svg>
      </button>`;
    }
    if (d.status === "failed") {
      const capBtn = canVerifyInApp(d)
        ? `<button type="button" class="glass-btn subtle compact-btn" data-dl-act="verify-app" data-id="${esc(d.id)}" title="Verify / capture inside AetherDL browser window">${esc(t("dl.card.verify_in_app", "Verify in App"))}</button>`
        : "";
      const retryLbl = t("inspector.retry", "Retry");
      const retryBtn = d.engine !== "webkit"
        ? `<button type="button" class="icon-btn" data-dl-act="retry" data-id="${esc(d.id)}" title="${esc(retryLbl)}" aria-label="${esc(retryLbl)}">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/></svg>
          </button>`
        : "";
      return `${capBtn}${retryBtn}`;
    }
    const openFileLbl = t("inspector.open_file", "Open File");
    return `<button type="button" class="icon-btn" data-dl-act="open-file" data-id="${esc(d.id)}" title="${esc(openFileLbl)}" aria-label="${esc(openFileLbl)}">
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
    const dismissLabel = t("toast.dismiss", "Dismiss");
    let remainingMs = onClick ? 4800 : 3600;
    el.className = `toast ${type}${onClick ? " clickable" : ""}${persistent ? " persistent" : ""}`;
    el.setAttribute("role", (type === "error" || type === "warning") ? "alert" : "status");
    if (onClick) {
      el.setAttribute("tabindex", "0");
    }
    el.innerHTML = `
      <div class="toast-head">
        <div class="toast-title">${esc(redactProxyDisplay(title))}</div>
        <button type="button" class="toast-close" title="${esc(dismissLabel)}" aria-label="${esc(dismissLabel)}">×</button>
      </div>
      ${safeMsg ? `<div class="toast-msg">${esc(safeMsg)}</div>` : ""}
      ${hint ? `<div class="toast-hint">${esc(hint)}</div>` : ""}
      ${!persistent ? `<span class="toast-progress" aria-hidden="true"><span class="toast-progress-bar" style="animation-duration:${remainingMs}ms"></span></span>` : ""}`;
    let dismissed = false;
    let dismissTimer = null;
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
      const activateToast = () => {
        onClick();
        if (dismissOnClick) dismiss();
      };
      el.addEventListener("click", activateToast);
      el.addEventListener("keydown", (e) => {
        if (e.target === closeBtn) return;
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          activateToast();
        }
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
        el.classList.add("is-paused");
        if (dismissTimer) {
          clearTimeout(dismissTimer);
          dismissTimer = null;
          remainingMs = Math.max(800, remainingMs - (Date.now() - timerStartedAt));
        }
      });
      el.addEventListener("mouseleave", () => {
        epEntry.hovered = false;
        el.classList.remove("is-paused");
        if (!dismissed && !dismissTimer) startTimer();
      });
      startTimer();
    }
    stack.appendChild(el);
  }


  let _capCountdownTimer = null;

  function formatCaptureCountdown(secs) {
    const s = Math.max(0, Math.round(Number(secs) || 0));
    if (s < 60) return `${s}s`;
    const m = Math.floor(s / 60);
    const rem = s % 60;
    return rem > 0 ? `${m}m ${rem < 10 ? "0" : ""}${rem}s` : `${m}m`;
  }

  function _stopCaptureCountdownTimer() {
    if (_capCountdownTimer !== null) {
      clearInterval(_capCountdownTimer);
      _capCountdownTimer = null;
    }
  }

  // Phases that carry a live timer: host countdowns, and human gates whose payload
  // includes remaining seconds (e.g. a verification window that expires).
  function _isTimedCapturePhase(ca) {
    if (!ca) return false;
    if (ca.phase === "countdown") return true;
    return ca.phase === "human_gate" && (Number(ca.seconds) > 0 || Number(ca.continue_at_ms) > 0);
  }

  function _syncCaptureCountdownTimer() {
    const ca = state.captureAssistant || {};
    const needTick = !!(ca.active && _isTimedCapturePhase(ca) && Number(ca.continue_at_ms) > Date.now());
    if (!needTick) {
      _stopCaptureCountdownTimer();
      return;
    }
    if (_capCountdownTimer === null && typeof setInterval === "function") {
      _capCountdownTimer = setInterval(() => {
        const cur = state.captureAssistant || {};
        if (!cur.active || !_isTimedCapturePhase(cur)) {
          _stopCaptureCountdownTimer();
          return;
        }
        renderCaptureAssistantPill();
      }, 1000);
    }
  }

  function renderCaptureAssistantPill() {
    const pill = $("#capture-assistant-pill");
    const txt = $("#capture-assistant-text");
    const showBtn = $("#btn-cap-pill-show");
    const cdBadge = $("#capture-assistant-countdown");
    const progWrap = $("#capture-assistant-progress");
    const progBar = $("#capture-assistant-progress-bar");
    if (!pill || !txt) return;
    const ca = state.captureAssistant || {};
    if (!ca.active) {
      _stopCaptureCountdownTimer();
      pill.classList.add("hidden");
      pill.classList.remove("is-human-gate");
      pill.classList.remove("is-countdown");
      if (cdBadge) cdBadge.classList.add("hidden");
      if (progWrap) progWrap.classList.add("hidden");
      return;
    }
    pill.classList.remove("hidden");
    const phase = String(ca.phase || "loading");
    const host = String(ca.host || "").trim();
    const continueAtMs = Number(ca.continue_at_ms) || 0;
    let secs = Math.max(0, Number(ca.seconds) || 0);
    const isTimed = _isTimedCapturePhase(ca);
    if (isTimed && continueAtMs > 0) {
      secs = Math.max(0, Math.ceil((continueAtMs - Date.now()) / 1000));
    }
    const initSecs = Math.max(secs, Number(ca.initial_seconds) || 0);
    const isCountdown = phase === "countdown";

    pill.classList.toggle("is-human-gate", phase === "human_gate");
    pill.classList.toggle("is-countdown", isCountdown);
    if (showBtn) {
      showBtn.classList.toggle("hidden", !ca.hidden);
    }
    if (cdBadge) {
      if (isTimed && secs > 0) {
        cdBadge.textContent = formatCaptureCountdown(secs);
        cdBadge.classList.remove("hidden");
      } else {
        cdBadge.textContent = "";
        cdBadge.classList.add("hidden");
      }
    }
    if (progWrap && progBar) {
      if (isTimed && initSecs > 0 && (isCountdown || secs > 0)) {
        const pct = Math.max(4, Math.min(100, Math.round(((initSecs - secs) / initSecs) * 100)));
        progBar.style.width = `${pct}%`;
        progWrap.classList.remove("hidden");
      } else {
        progBar.style.width = "0%";
        progWrap.classList.add("hidden");
      }
    }

    let label = "";
    let tip = t("cap.pill.tooltip", "Capture Flow Assistant is working in the background");
    if (isCountdown) {
      if (secs > 0) {
        const timeStr = formatCaptureCountdown(secs);
        label = host
          ? t("cap.pill.countdown_continue", "Continuing in {time} • {host}", { time: timeStr, host })
          : t("cap.pill.countdown_continue_nohost", "Continuing in {time}…", { time: timeStr });
        tip = host
          ? t("cap.pill.countdown_tooltip", "Host timer active on {host} — Capture Assistant will automatically continue in {time}", { host, time: timeStr })
          : tip;
      } else {
        label = host
          ? t("cap.pill.countdown_now", "Continuing now • {host}", { host })
          : t("cap.pill.working", "Capture Assistant…");
      }
    } else if (phase === "advancing") {
      label = host
        ? t("cap.pill.advancing", "Capture Assistant • {host} • Advancing…", { host })
        : t("cap.pill.working", "Capture Assistant…");
    } else if (phase === "preparing") {
      label = host
        ? t("cap.pill.preparing", "Preparing link… • {host}", { host })
        : t("cap.pill.working", "Capture Assistant…");
    } else if (phase === "capturing") {
      label = host
        ? t("cap.pill.capturing", "Capture Assistant • {host} • Capturing…", { host })
        : t("cap.pill.working", "Capture Assistant…");
    } else if (phase === "human_gate") {
      label = host
        ? t("cap.pill.human_gate", "Verification Needed • {host}", { host })
        : t("cap.pill.working", "Capture Assistant…");
    } else if (phase === "cooldown") {
      label = host
        ? t("cap.pill.cooldown", "Host Cooldown • {host}", { host })
        : t("cap.pill.working", "Capture Assistant…");
    } else {
      label = host
        ? t("cap.pill.loading", "Capture Assistant • {host}", { host })
        : t("cap.pill.working", "Capture Assistant…");
    }
    txt.textContent = label;
    if (typeof pill.setAttribute === "function") {
      pill.setAttribute("title", tip);
    }
    _syncCaptureCountdownTimer();
  }

  Object.assign(UI, { callBackend, state, $, $$, cssEsc, esc, t, normalizeCategory, formatCaptureCountdown, renderCaptureAssistantPill, redactProxyDisplay, routeChipHtml, finiteNonNeg, formatBytes, formatSpeed, formatBitrate, formatEta, formatCountdown, MAX_TORRENT_DROP_BYTES, MAX_TEXT_DROP_BYTES, classifyDroppedFile, readDroppedTextFile, safeNumInput, setInputIfUnfocused, syncCookiesBrowserLabels, formatDate, renderThumb, categoryIcon, canVerifyInApp, joinSavePath, sameSaveDir, downloadFolderTarget, primaryActionButtonHtml, dismissToastByKey, showToast });
})();
