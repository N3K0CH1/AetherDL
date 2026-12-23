/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 N3K0CH1
 * Portions contributed by flychscake under the MIT License — see LICENSE and NOTICE.
 * Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply to N3K0CH1's work — see NOTICE.
 */

(() => {
  "use strict";
  const UI = (window.AetherUI = window.AetherUI || {});
  const {
    callBackend,
    state,
    $,
    $$,
    t,
    formatBytes,
    formatEta,
    formatCountdown,
    classifyDroppedFile,
    readDroppedTextFile,
    syncCookiesBrowserLabels,
    showToast,
    closeSelectPortal,
    syncAllCustomSelects,
    closeContextMenu,
    closeTelemetryPopover,
    applyLanguageIfChanged,
    applyVisualSettings,
    syncPlatformDataset,
    renderThroughput,
    getProxySummary,
    renderTelemetry,
    switchView,
    resetAllArmedConfirms,
    updateBadges,
    renderDownloads,
    renderGrabber,
    renderHistory,
    renderInspector,
    closeModal,
    hostCooldownResetAt,
    renderQuotasView,
    renderProxyList,
    openCommandPalette,
    closeCommandPalette,
    openBatchGeneratorModal,
    openShortcutsModal,
    handleBackendEvent,
    syncOmnibarEmptyState,
    submitOmnibar,
    runCommand,
    applyWindowState,
    closeAllMenus,
    wireNavigationAndLists,
    wireSettingsAndQuotas,
  } = UI;

  function wireShellOverlaysDropAndShortcuts() {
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
    const MAX_SCHEMELESS_DROP_CHARS = 8 * 1024;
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
    // The overlay is purely visual (pointer-events: none) so drag targets stay the real
    // elements underneath; a stale overlay is dismissed by the next pointer press.
    window.addEventListener(
      "pointerdown",
      () => {
        if (dropZoneOverlay && !dropZoneOverlay.classList.contains("hidden")) resetDropOverlay();
      },
      true
    );
    const TEXT_DROP_INPUT_TYPES = /^(?:text|search|url|email|password|tel|number)?$/i;
    const isTextOnlyDrag = (e) => {
      const dt = e && e.dataTransfer;
      if (!dt) return false;
      if (dt.files && dt.files.length > 0) return false;
      if (dt.types && typeof dt.types.length === "number" && dt.types.length > 0) {
        const types = Array.from(dt.types).map((tName) => String(tName).toLowerCase());
        if (types.includes("files") || types.includes("application/x-moz-file")) return false;
      }
      if (dt.items && dt.items.length > 0) {
        if (Array.from(dt.items).some((it) => it && it.kind === "file")) return false;
      }
      return true;
    };
    // Pure-text drags onto editable fields (other than the omnibar) or into an open modal /
    // Command Palette card keep the native text insertion instead of being hijacked into
    // LinkGrabber (which also dismissed the modal).
    const isNativeTextDropTarget = (target) => {
      if (!target || typeof target.closest !== "function") return false;
      const editable = target.closest("textarea, input, [contenteditable]");
      if (editable && editable.id !== "omnibar-input") {
        const ce = editable.getAttribute ? editable.getAttribute("contenteditable") : null;
        if (ce !== null && ce !== undefined && String(ce).toLowerCase() !== "false") return true;
        const tag = String(editable.tagName || "").toLowerCase();
        if (editable.disabled || editable.readOnly) return false;
        if (tag === "textarea") return true;
        if (tag === "input" && TEXT_DROP_INPUT_TYPES.test(String(editable.getAttribute("type") || ""))) return true;
      }
      const modalCard = target.closest("#modal-card");
      if (modalCard) {
        const mb = $("#modal-backdrop");
        if (mb && !mb.classList.contains("hidden")) return true;
      }
      const cmdCard = target.closest("#cmd-palette-card");
      if (cmdCard) {
        const cb = $("#cmd-palette-backdrop");
        if (cb && !cb.classList.contains("hidden")) return true;
      }
      return false;
    };
    const isNativeTextDrop = (e) => isTextOnlyDrag(e) && isNativeTextDropTarget(e && e.target);
    window.addEventListener("dragenter", (e) => {
      if (!hasExternalDropItems(e)) return;
      if (isNativeTextDrop(e)) {
        state.dragEnterDepth = 0;
        setDropOverlayVisible(false);
        return;
      }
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
      if (isNativeTextDrop(e)) {
        state.dragEnterDepth = 0;
        setDropOverlayVisible(false);
        return;
      }
      e.preventDefault();
      if (dropZoneOverlay && dropZoneOverlay.classList.contains("hidden")) setDropOverlayVisible(true);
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
      if (isNativeTextDrop(e)) {
        // Let the browser insert the dragged text into the field under the pointer.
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
        // Snapshot the live DataTransfer FileList synchronously before any `await`,
        // because the drag data store clears `dt.files` as soon as the drop handler suspends.
        const droppedFiles = Array.from(dt.files);
        droppedFilesCount = droppedFiles.length;
        const chunks = [];
        for (const f of droppedFiles) {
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
        if (!hasScheme && handledTextFiles > 0) {
          // A dropped .txt without any URL scheme is not a link list: never dump it into the omnibar.
          showToast(
            t("drop.no_links_title", "No Links Found"),
            t("drop.no_links_msg", "The dropped text file contains no http(s)://, ftp://, magnet: or mega: links."),
            "warning"
          );
          return;
        }
        dismissOverlaysForStagedDrop();
        let payloadText = trimmedText;
        if (!hasScheme && $("#omnibar-input")) {
          if (state.activeView === "settings" || state.activeView === "quotas" || state.activeView === "history") {
            switchView("downloads");
          }
          // Scheme-less dragged text (bare hosts/paths): cap the fallback insertion at ~8 KB.
          payloadText = trimmedText.slice(0, MAX_SCHEMELESS_DROP_CHARS).trim();
          const omni = $("#omnibar-input");
          omni.value = payloadText;
          omni.style.height = "auto";
          omni.style.height = Math.min(omni.scrollHeight || 0, 92) + "px";
          syncOmnibarEmptyState();
          omni.focus();
        } else {
          switchView("grabber");
        }
        callBackend("grab_links", { text: payloadText, source: "drop" }).catch((err) =>
          showToast(t("drop.analyze_failed_title", "Drop Analyze Failed"), err.message, "error")
        );
      }
    });

    // Live 1s countdown ticker for host quota reset pills (idle-safe: zero DOM queries when idle)
    let prevActiveQuotaCount = 0;
    let prevActiveRouteCdCount = 0;
    let prevActiveDlQuotaCount = 0;
    let hadActiveTimers = false;
    setInterval(() => {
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
      const liveDownloadQuotaCount = (state.downloads || []).filter(
        (d) => d && d.status === "paused" && Number(d.quota_reset_at || 0) > nowSec
      ).length;
      const hasActiveTimers = liveCooldowns > 0 || liveRouteCds > 0 || liveDownloadQuotaCount > 0;
      if (!hasActiveTimers && !hadActiveTimers && !state.hasRenderedQuotaTimer) {
        return;
      }
      hadActiveTimers = hasActiveTimers;
      const countdownEls = $$("[data-quota-reset]");
      const directRouteEls = $$("[data-route-direct-reset]");
      let hasDomRemaining = false;
      let anyFinished =
        (prevActiveQuotaCount > 0 && liveCooldowns < prevActiveQuotaCount) ||
        (prevActiveRouteCdCount > 0 && liveRouteCds < prevActiveRouteCdCount) ||
        (prevActiveDlQuotaCount > 0 && liveDownloadQuotaCount < prevActiveDlQuotaCount);
      prevActiveQuotaCount = liveCooldowns;
      prevActiveRouteCdCount = liveRouteCds;
      prevActiveDlQuotaCount = liveDownloadQuotaCount;
      if (countdownEls.length) {
        countdownEls.forEach((el) => {
          const resetAt = Number(el.dataset.quotaReset || 0);
          const rem = Math.max(0, Math.ceil(resetAt - nowSec));
          if (rem > 0) hasDomRemaining = true;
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
          const fam = String(el.dataset.routeDirectFam || "");
          const rem = Math.max(0, Math.ceil(resetAt - nowSec));
          if (rem > 0) hasDomRemaining = true;
          const nextText = rem > 0
            ? (fam
              ? t("quotas.direct_cooling", "Direct: {time}", { time: formatEta(rem) }).replace(/(\s*[:：])/, `${fam}$1`)
              : t("quotas.direct_cooling", "Direct: {time}", { time: formatEta(rem) }))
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
      if (!hasActiveTimers && !hasDomRemaining) {
        state.hasRenderedQuotaTimer = false;
      }
      if (anyFinished) {
        updateBadges();
        renderTelemetry();
        renderDownloads();
        if (state.inspectedId) renderInspector(false);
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
          $("#cmd-palette-card").querySelectorAll('input:not(:disabled), button:not(:disabled):not([tabindex="-1"])')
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
          $("#modal-card").querySelectorAll('button:not(:disabled), input:not(:disabled), textarea:not(:disabled), select:not(:disabled), a[href], summary, [tabindex]:not([tabindex="-1"])')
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

      if (e.key === "Tab") {
        const telePopEl = $("#telemetry-popover");
        if (telePopEl && !telePopEl.classList.contains("hidden")) {
          const focusables = Array.from(
            telePopEl.querySelectorAll('button:not(:disabled), input:not(:disabled), [tabindex]:not([tabindex="-1"])')
          ).filter((el) => el.offsetParent !== null);
          if (focusables.length) {
            const first = focusables[0];
            const last = focusables[focusables.length - 1];
            if (e.shiftKey && (activeEl === first || !telePopEl.contains(activeEl))) {
              e.preventDefault();
              last.focus();
            } else if (!e.shiftKey && (activeEl === last || !telePopEl.contains(activeEl))) {
              e.preventDefault();
              first.focus();
            }
          }
          return;
        }
        const openMenuRoot = $$(".menu-root.open")[0] || null;
        const hadPortal = !$("#glass-select-portal").classList.contains("hidden");
        const hadCtx = !$("#context-menu").classList.contains("hidden");
        if (openMenuRoot || hadPortal || hadCtx) {
          const menuTrig = openMenuRoot ? openMenuRoot.querySelector(".menu-trigger") : null;
          const portalTrig = hadPortal && typeof UI.getActiveSelectTrigger === "function" ? UI.getActiveSelectTrigger() : null;
          closeAllMenus();
          closeSelectPortal();
          closeContextMenu(hadCtx);
          const restoreEl = menuTrig || portalTrig;
          if (restoreEl && typeof restoreEl.focus === "function") {
            try { restoreEl.focus({ preventScroll: true }); } catch (_) {}
          }
          return;
        }
        const drawerEl = $("#inspector-drawer");
        if (
          drawerEl &&
          !drawerEl.classList.contains("hidden") &&
          typeof window.innerWidth === "number" &&
          window.innerWidth <= 1260
        ) {
          const focusables = Array.from(
            drawerEl.querySelectorAll('button:not(:disabled), input:not(:disabled), textarea:not(:disabled), select:not(:disabled), a[href], summary, [tabindex]:not([tabindex="-1"])')
          ).filter((el) => el.offsetParent !== null);
          if (focusables.length) {
            const first = focusables[0];
            const last = focusables[focusables.length - 1];
            if (e.shiftKey && (activeEl === first || !drawerEl.contains(activeEl))) {
              e.preventDefault();
              last.focus();
            } else if (!e.shiftKey && (activeEl === last || !drawerEl.contains(activeEl))) {
              e.preventDefault();
              first.focus();
            }
          }
          return;
        }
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
          const hadCtx = !!($("#context-menu") && !$("#context-menu").classList.contains("hidden"));
          const hadPortal = !$("#glass-select-portal").classList.contains("hidden");
          const portalTrig =
            hadPortal && typeof UI.getActiveSelectTrigger === "function" ? UI.getActiveSelectTrigger() : null;
          // Focus is on <body> after a click on dropdown padding/separators: still return it to
          // the open menu's or custom select's trigger instead of dropping keyboard users at document start.
          const anyOpenMenuRoot = $$(".menu-root.open")[0] || null;
          const focusLost = !activeEl || activeEl === document.body || activeEl === document.documentElement;
          const openMenuRoot =
            (activeEl && activeEl.closest ? activeEl.closest(".menu-root.open") : null) ||
            (focusLost ? anyOpenMenuRoot : null);
          const openMenuTrigger = openMenuRoot ? openMenuRoot.querySelector(".menu-trigger") : null;
          closeAllMenus();
          closeSelectPortal();
          closeContextMenu(hadCtx);
          closeTelemetryPopover(hadTelePop);
          const restoreTarget = openMenuTrigger || portalTrig;
          if (restoreTarget && typeof restoreTarget.focus === "function") {
            try {
              restoreTarget.focus({ preventScroll: true });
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

      // The floating (<= 1260px) Inspector behaves like a dialog: background shortcuts stay inert.
      const inspDrawerEl = $("#inspector-drawer");
      const floatingInspectorOpen = !!(
        inspDrawerEl &&
        !inspDrawerEl.classList.contains("hidden") &&
        typeof window.innerWidth === "number" &&
        window.innerWidth <= 1260
      );
      if (cmdOpen || modalOpen || floatingInspectorOpen) return;

      const pureCtrl = e.ctrlKey && !e.altKey && !e.shiftKey && !e.metaKey;
      const kLow = e.key.toLowerCase();
      const focusActiveSearch = () => {
        const searchMap = {
          downloads: "#search-downloads",
          grabber: "#search-grabber",
          history: "#search-history",
          quotas: "#search-quotas",
          settings: "#search-settings",
        };
        const sel = searchMap[state.activeView];
        if (!sel) return false;
        const targetSearch = $(sel);
        if (targetSearch && state.activeView === "grabber" && state.grabbed.length > 0) {
          targetSearch.classList.remove("hidden");
        }
        if (targetSearch && !targetSearch.classList.contains("hidden")) {
          e.preventDefault();
          closeAllMenus();
          closeSelectPortal();
          closeContextMenu();
          closeTelemetryPopover();
          targetSearch.focus();
          if (typeof targetSearch.select === "function") targetSearch.select();
          return true;
        }
        return false;
      };
      const VIEW_SHORTCUTS = { "1": "downloads", "2": "grabber", "3": "history", "4": "quotas", "5": "settings" };
      if (pureCtrlOrMeta && !inEditable && VIEW_SHORTCUTS[e.key]) {
        e.preventDefault();
        switchView(VIEW_SHORTCUTS[e.key]);
      } else if (e.ctrlKey && e.shiftKey && !e.altKey && !e.metaKey && kLow === "v" && !inEditable) {
        e.preventDefault();
        runCommand("paste-grab");
      } else if ((e.ctrlKey || e.metaKey) && e.shiftKey && !e.altKey && e.key === "Enter" && !inEditable) {
        const omni = $("#omnibar-input");
        if (omni && omni.value.trim()) {
          e.preventDefault();
          submitOmnibar(true);
        }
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

  function wireUI() {
    wireNavigationAndLists();
    wireSettingsAndQuotas();
    wireShellOverlaysDropAndShortcuts();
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
      state: UI.state,
      t: UI.t,
      needsArchivePassword: UI.needsArchivePassword,
      canVerifyInApp: UI.canVerifyInApp,
      isTargetInsideSelection: UI.isTargetInsideSelection,
      handleBackendEvent: UI.handleBackendEvent,
      renderUpdaterModal: UI.renderUpdaterModal,
      runUpdatePackages: UI.runUpdatePackages,
      layoutSettingsMasonry: UI.layoutSettingsMasonry,
      rebalanceSettingsMasonry: UI.rebalanceSettingsMasonry,
      setSettingsGroup: UI.setSettingsGroup,
      setSettingsCategory: UI.setSettingsCategory,
      _placeColumnCardsPreservingFocus: UI._placeColumnCardsPreservingFocus,
      renderHistory: UI.renderHistory,
      renderInspector: UI.renderInspector,
      renderGrabber: UI.renderGrabber,
      renderThroughput: UI.renderThroughput,
      renderQuotasView: UI.renderQuotasView,
      renderProxyList: UI.renderProxyList,
      applyProxyPayload: UI.applyProxyPayload,
      redactProxyDisplay: UI.redactProxyDisplay,
      routeChipHtml: UI.routeChipHtml,
      openCommandPalette: UI.openCommandPalette,
      closeCommandPalette: UI.closeCommandPalette,
      renderCommandPalette: UI.renderCommandPalette,
      openModal: UI.openModal,
      closeModal: UI.closeModal,
      switchView: UI.switchView,
      updateSetting: UI.updateSetting,
      addArchivePasswordsFromInput: UI.addArchivePasswordsFromInput,
      openTelemetryPopover: UI.openTelemetryPopover,
      closeTelemetryPopover: UI.closeTelemetryPopover,
      buildDownloadCardHtml: UI.buildDownloadCardHtml,
      patchDownloadCard: UI.patchDownloadCard,
      updateBadges: UI.updateBadges,
      renderQueueSummary: UI.renderQueueSummary,
      openEnginesModal: UI.openEnginesModal,
      syncPlatformDataset: UI.syncPlatformDataset,
      joinSavePath: UI.joinSavePath,
      sameSaveDir: UI.sameSaveDir,
      closeSelectPortal: UI.closeSelectPortal,
      finiteNonNeg: UI.finiteNonNeg,
      formatBytes: UI.formatBytes,
      formatBitrate: UI.formatBitrate,
      formatEta: UI.formatEta,
      formatCountdown: UI.formatCountdown,
      MAX_TORRENT_DROP_BYTES: UI.MAX_TORRENT_DROP_BYTES,
      MAX_TEXT_DROP_BYTES: UI.MAX_TEXT_DROP_BYTES,
      classifyDroppedFile: UI.classifyDroppedFile,
      applyWindowState: UI.applyWindowState,
      downloadFolderTarget: UI.downloadFolderTarget,
      progressVisualState: UI.progressVisualState,
    });
  }
})();
