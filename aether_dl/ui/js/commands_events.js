/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 N3K0CH1
 * Portions contributed by flychscake under the MIT License — see LICENSE and NOTICE.
 * Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply to N3K0CH1's work — see NOTICE.
 */

(() => {
  "use strict";
  const UI = (window.AetherUI = window.AetherUI || {});
  const { callBackend, state, $, $$, t, normalizeCategory, canVerifyInApp, joinSavePath, downloadFolderTarget, showToast, closeSelectPortal, closeContextMenu, showContextMenu, closeTelemetryPopover, openTelemetryPopover, updateSetting, pendingGrabNamePromises, isTargetInsideSelection, layoutSettingsMasonry, setSettingsGroup, syncActiveCategoryChips, clearCategoryFilter, resetRemoveConfirm, switchView, handleClearCompletedClick, handleGrabberClearClick, getVisibleGrabbedItems, renderQueueSummary, updateBadges, getActiveSelectTrigger, renderDownloads, renderGrabber, renderHistory, inspectDownload, renderInspector, openArchivePasswordModal, testAllProxies, renderCommandPalette, openCommandPalette, closeCommandPalette, executeCommandPaletteSelection, openQuotasModal, openCapturePromptModal, openBatchGeneratorModal, openAboutModal, openShortcutsModal, openEnginesModal, openUpdaterModal } = UI;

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
            else if (!r || r.empty_clipboard) {
              showToast(
                t("toast.clipboard_empty_title", "Clipboard Empty"),
                t("toast.clipboard_empty_msg", "No URLs found in your clipboard."),
                "warning"
              );
            } else {
              showToast(
                t("toast.no_valid_urls_title", "No Valid URLs Found"),
                t("toast.no_valid_urls_msg", "Clipboard did not contain any supported links."),
                "warning"
              );
            }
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
          const trimmedFocused = String(focusedName.value || "").trim();
          if (trimmedFocused) {
            flushJobs.push(
              callBackend("grabber_update_item", { id: focusedName.dataset.grabName, filename: trimmedFocused }).catch(() => {})
            );
          }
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
        openBatchGeneratorModal(cmdOpener);
        break;
      case "open-quotas":
        openQuotasModal();
        break;
      case "open-capture-prompt":
        openCapturePromptModal(cmdOpener);
        break;
      case "open-shortcuts":
        openShortcutsModal(cmdOpener);
        break;
      case "open-engines":
        openEnginesModal(cmdOpener);
        break;
      case "open-updater":
        openUpdaterModal(cmdOpener);
        break;
      case "open-about":
        openAboutModal(cmdOpener);
        break;
      case "open-cmd-palette":
        openCommandPalette(cmdOpener);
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
    $$(".menu-root.open").forEach((m) => {
      m.classList.remove("open");
      const trig = m.querySelector(".menu-trigger");
      if (trig) trig.setAttribute("aria-expanded", "false");
    });
  }

  let pendingCardInspectTimer = null;

  function cancelPendingCardInspect() {
    if (pendingCardInspectTimer) {
      clearTimeout(pendingCardInspectTimer);
      pendingCardInspectTimer = null;
    }
  }

  function alignMenuDropdown(menuRoot) {
    const dd = menuRoot ? menuRoot.querySelector(".menu-dropdown") : null;
    if (!dd || !dd.style) return dd;
    dd.style.left = "";
    dd.style.right = "";
    const shell = $("#window-shell");
    if (shell && typeof dd.getBoundingClientRect === "function" && typeof shell.getBoundingClientRect === "function") {
      const ddRect = dd.getBoundingClientRect();
      const shellRect = shell.getBoundingClientRect();
      const ddRight = Number.isFinite(ddRect.right) ? ddRect.right : (ddRect.left || 0) + (ddRect.width || 0);
      const shellRight = Number.isFinite(shellRect.right) ? shellRect.right : (shellRect.left || 0) + (shellRect.width || 0);
      if (shellRight > 0 && ddRight > shellRight - 12) {
        dd.style.left = "auto";
        dd.style.right = "0";
      }
    }
    return dd;
  }

  function wireNavigationAndLists() {
    // Menu bar triggers & dropdowns (including hover-switch & arrow-key navigation)
    const menuRoots = Array.from($$(".menu-root"));
    menuRoots.forEach((root, rootIdx) => {
      const btn = root.querySelector(".menu-trigger");
      const openThisMenu = (focusFirst = false) => {
        closeAllMenus();
        root.classList.add("open");
        if (btn) btn.setAttribute("aria-expanded", "true");
        const dd = alignMenuDropdown(root);
        if (focusFirst) {
          const firstItem = dd ? dd.querySelector(".menu-action:not(:disabled), .menu-pill:not(:disabled)") : null;
          if (firstItem && typeof firstItem.focus === "function") {
            try { firstItem.focus({ preventScroll: true }); } catch (_) {}
          }
        }
      };
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        closeSelectPortal();
        closeContextMenu();
        closeTelemetryPopover();
        const wasOpen = root.classList.contains("open");
        closeAllMenus();
        if (!wasOpen) openThisMenu(false);
      });
      btn.addEventListener("mouseenter", () => {
        if ($$(".menu-root.open").length > 0 && !root.classList.contains("open")) {
          openThisMenu(false);
          try {
            btn.focus({ preventScroll: true });
          } catch (_) {}
        }
      });
      root.addEventListener("keydown", (e) => {
        if (!root.classList.contains("open")) {
          // Closed trigger focused: ArrowDown/ArrowUp opens its menu, ArrowLeft/Right roves to
          // the neighbouring trigger (menubar pattern) without opening it.
          if (e.target !== btn) return;
          if (e.key === "ArrowDown" || e.key === "ArrowUp") {
            e.preventDefault();
            closeSelectPortal();
            closeContextMenu();
            closeTelemetryPopover();
            openThisMenu(true);
          } else if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
            e.preventDefault();
            const step = e.key === "ArrowRight" ? 1 : -1;
            const nextRoot = menuRoots[(rootIdx + step + menuRoots.length) % menuRoots.length];
            const nb = nextRoot ? nextRoot.querySelector(".menu-trigger") : null;
            if (nb) {
              try { nb.focus({ preventScroll: true }); } catch (_) {}
            }
          } else if (e.key === "Home" || e.key === "End") {
            e.preventDefault();
            const targetRoot = e.key === "Home" ? menuRoots[0] : menuRoots[menuRoots.length - 1];
            const nb = targetRoot ? targetRoot.querySelector(".menu-trigger") : null;
            if (nb) {
              try { nb.focus({ preventScroll: true }); } catch (_) {}
            }
          }
          return;
        }
        const inSpeedGrid = document.activeElement && document.activeElement.closest
          ? document.activeElement.closest(".menu-speed-grid")
          : null;
        if (inSpeedGrid && (e.key === "ArrowRight" || e.key === "ArrowLeft")) {
          const gridPills = Array.from(inSpeedGrid.querySelectorAll(".menu-pill:not(:disabled)"));
          const gIdx = gridPills.indexOf(document.activeElement);
          if (gIdx >= 0 && gridPills.length > 1) {
            e.preventDefault();
            const step = e.key === "ArrowRight" ? 1 : -1;
            const nextPill = gridPills[(gIdx + step + gridPills.length) % gridPills.length];
            if (nextPill) nextPill.focus();
            return;
          }
        }
        if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
          e.preventDefault();
          const step = e.key === "ArrowRight" ? 1 : -1;
          const nextRoot = menuRoots[(rootIdx + step + menuRoots.length) % menuRoots.length];
          if (nextRoot) {
            closeAllMenus();
            nextRoot.classList.add("open");
            alignMenuDropdown(nextRoot);
            const nb = nextRoot.querySelector(".menu-trigger");
            if (nb) {
              nb.setAttribute("aria-expanded", "true");
              try { nb.focus({ preventScroll: true }); } catch (_) {}
            }
          }
          return;
        }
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
        } else if (e.key === "Home") {
          e.preventDefault();
          items[0].focus();
        } else if (e.key === "End") {
          e.preventDefault();
          items[items.length - 1].focus();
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
      if (e.target.closest("button, a, input, select, textarea, .menu-dropdown, .menu-items, .window-controls, .status-pill, .capture-assistant-pill")) return;
      if (!$("#modal-backdrop").classList.contains("hidden") || state.cmdPaletteOpen) return;
      closeAllMenus();
      closeSelectPortal();
      closeContextMenu();
      closeTelemetryPopover();
      callBackend("window_begin_drag").catch(() => {});
    });
    menubar.addEventListener("dblclick", (e) => {
      if (e.target.closest("button, a, input, select, textarea, .menu-dropdown, .menu-items, .window-controls, .status-pill, .capture-assistant-pill")) return;
      if (!$("#modal-backdrop").classList.contains("hidden") || state.cmdPaletteOpen) return;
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
        $$(".cat-filter-btn").forEach((b) => {
          const isAct = b === btn;
          b.classList.toggle("active", isAct);
          b.setAttribute("aria-pressed", isAct ? "true" : "false");
        });
        state.filterCategory = btn.dataset.catFilter;
        syncActiveCategoryChips();
        renderQueueSummary();
        state.renderedDownloadIds = [];
        state.renderedHistorySig = "";
        if (state.activeView === "history") {
          renderHistory();
          renderDownloads();
        } else {
          if (state.filterCategory !== "all" && state.filterStatus !== "all") {
            const catItems = state.downloads.filter((d) => normalizeCategory(d.category) === state.filterCategory);
            const matchesCurrentStatus = catItems.some((d) => {
              if (state.filterStatus === "active") return ["downloading", "extracting", "seeding"].includes(d.status);
              return d.status === state.filterStatus;
            });
            if (catItems.length > 0 && !matchesCurrentStatus) {
              state.filterStatus = "all";
              $$("#view-downloads .filter-pill").forEach((p) => {
                const isAct = p.dataset.filter === "all";
                p.classList.toggle("active", isAct);
                p.setAttribute("aria-pressed", isAct ? "true" : "false");
              });
            }
          }
          switchView("downloads");
          renderDownloads();
          renderHistory();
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
          $$("#view-downloads .filter-pill").forEach((p) => {
            const isAct = p.dataset.filter === "active";
            p.classList.toggle("active", isAct);
            p.setAttribute("aria-pressed", isAct ? "true" : "false");
          });
          // Jumping to active transfers must actually show them: drop a conflicting search
          // query / category filter that would otherwise hide every active card.
          if (state.searchDownloads) {
            state.searchDownloads = "";
            const searchEl = $("#search-downloads");
            if (searchEl) searchEl.value = "";
          }
          if (state.filterCategory && state.filterCategory !== "all") {
            clearCategoryFilter();
          } else {
            state.renderedDownloadIds = [];
            renderDownloads();
          }
        }
      });
    }

    const capShowBtn = $("#btn-cap-pill-show");
    if (capShowBtn) {
      capShowBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        callBackend("capture_reveal_browser").catch(() => {});
      });
    }
    const capCancelBtn = $("#btn-cap-pill-cancel");
    if (capCancelBtn) {
      capCancelBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        callBackend("capture_cancel_session").catch(() => {});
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
      // Options are tabindex=-1 (listbox pattern): focus always stays on the search input so
      // Arrow/Home/End keep working and there is a single highlight. Pointer presses don't move
      // focus; if an option still gets focus, adopt it as the active row (in place, without a
      // re-render that would swallow the pending click) and hand focus back to the input.
      $("#cmd-palette-list").addEventListener("mousedown", (e) => {
        if (e.target && e.target.closest && e.target.closest("[data-cmd-idx]")) e.preventDefault();
      });
      $("#cmd-palette-list").addEventListener("focusin", (e) => {
        const btn = e.target && e.target.closest ? e.target.closest("[data-cmd-idx]") : null;
        const inp = $("#cmd-palette-input");
        if (!btn || !inp) return;
        const idx = Number(btn.dataset.cmdIdx);
        if (Number.isFinite(idx)) {
          state.cmdPaletteIndex = idx;
          $$("#cmd-palette-list [data-cmd-idx]").forEach((el) => {
            const on = el === btn;
            el.classList.toggle("active", on);
            el.setAttribute("aria-selected", on ? "true" : "false");
          });
        }
        try {
          inp.focus({ preventScroll: true });
        } catch (_) {}
      });
      $("#cmd-palette-list").addEventListener("mouseover", (e) => {
        const btn = e.target && e.target.closest ? e.target.closest("[data-cmd-idx]") : null;
        if (!btn) return;
        const idx = Number(btn.dataset.cmdIdx);
        if (!Number.isFinite(idx) || idx === state.cmdPaletteIndex) return;
        state.cmdPaletteIndex = idx;
        $$("#cmd-palette-list [data-cmd-idx]").forEach((el) => {
          const on = el === btn;
          el.classList.toggle("active", on);
          el.setAttribute("aria-selected", on ? "true" : "false");
        });
      });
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
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        if (omnibar.value) {
          omnibar.value = "";
          omnibar.style.height = "auto";
          syncOmnibarEmptyState();
        } else {
          omnibar.blur();
        }
        return;
      }
      if (e.key === "Enter" && !e.altKey && (e.ctrlKey || e.metaKey) && e.shiftKey) {
        e.preventDefault();
        e.stopPropagation();
        submitOmnibar(true);
      } else if (e.key === "Enter" && !e.shiftKey && !e.altKey) {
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
        $$("#view-downloads .filter-pill").forEach((p) => {
          const isAct = p === btn;
          p.classList.toggle("active", isAct);
          p.setAttribute("aria-pressed", isAct ? "true" : "false");
        });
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
          const prevTrig = getActiveSelectTrigger();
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
            callBackend("grabber_set_all_dir", { save_dir: res.path })
              .then(() => showToast("Folder Updated", `All staged links set to ${res.path}`, "info"))
              .catch((err) => showToast("Folder Error", err.message, "error"));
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
          $$("#view-downloads .filter-pill").forEach((p) => {
            const isAct = p.dataset.filter === "all";
            p.classList.toggle("active", isAct);
            p.setAttribute("aria-pressed", isAct ? "true" : "false");
          });
          $$(".cat-filter-btn").forEach((b) => {
            const isAct = b.dataset.catFilter === "all";
            b.classList.toggle("active", isAct);
            b.setAttribute("aria-pressed", isAct ? "true" : "false");
          });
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
        cancelPendingCardInspect();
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
        } else if (act === "open-extracted" && item) {
          callBackend("open_folder", { path: item.extracted_dir || downloadFolderTarget(item), id: item.id, extracted: true }).catch(onErr);
        } else if (act === "inspect" && item) {
          inspectDownload(item.id, true);
        } else if (act === "open-folder" && item) {
          callBackend("open_folder", { path: downloadFolderTarget(item), id: item.id }).catch(onErr);
        }
        return;
      }
      const card = e.target.closest(".dl-card[data-id]");
      if (card) {
        const sel = window.getSelection ? window.getSelection() : null;
        if (
          sel &&
          !sel.isCollapsed &&
          String(sel).trim() &&
          ((sel.anchorNode && card.contains(sel.anchorNode)) ||
            (sel.focusNode && card.contains(sel.focusNode)))
        ) {
          return;
        }
        const cardId = card.dataset.id;
        const item = state.downloads.find((d) => d.id === cardId);
        const isCompleted = !!(item && item.status === "completed");
        if (isCompleted) {
          if (e.detail > 1) {
            cancelPendingCardInspect();
            return;
          }
          if (e.detail === 1) {
            const originView = state.activeView;
            cancelPendingCardInspect();
            pendingCardInspectTimer = setTimeout(() => {
              pendingCardInspectTimer = null;
              if (state.activeView === originView && state.downloads.some((d) => d.id === cardId)) {
                inspectDownload(cardId, true);
              }
            }, 220);
            return;
          }
        }
        cancelPendingCardInspect();
        inspectDownload(cardId, true);
      }
    });
    dlList.addEventListener("keydown", (e) => {
      if (
        !e.ctrlKey &&
        !e.altKey &&
        !e.metaKey &&
        (e.key === "Enter" || e.key === " ") &&
        e.target &&
        e.target.classList &&
        e.target.classList.contains("dl-card")
      ) {
        e.preventDefault();
        cancelPendingCardInspect();
        inspectDownload(e.target.dataset.id, true);
      }
    });
    dlList.addEventListener("dblclick", (e) => {
      cancelPendingCardInspect();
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
        closeAllMenus();
        closeSelectPortal();
        closeContextMenu();
        closeTelemetryPopover();
        return;
      }
      e.preventDefault();
      closeAllMenus();
      closeSelectPortal();
      closeContextMenu();
      closeTelemetryPopover();
      const card = e.target.closest(".dl-card[data-id]");
      if (card) {
        const item = state.downloads.find((d) => d.id === card.dataset.id);
        if (!item) return;
        const menuItems = [];
        let idx = 1;
        const onErr = (err) => showToast("Action Failed", err.message, "error");
        if (item.status === "completed") {
          menuItems.push({ idx: idx++, label: t("inspector.open_file", "Open File"), run: () => callBackend("open_file", { path: joinSavePath(item.save_dir, item.filename), id: item.id }).catch(onErr) });
          if (item.extracted_dir) {
            menuItems.push({ idx: idx++, label: t("dl.card.open_extracted", "Open Extracted Folder"), run: () => callBackend("open_folder", { path: item.extracted_dir, id: item.id, extracted: true }).catch(onErr) });
          }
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
            callBackend("copy_text", { text: item.url })
              .then(() => showToast(t("toast.copied", "Copied"), t("toast.url_copied", "URL copied to clipboard"), "success"))
              .catch((err) => showToast("Copy Failed", err.message, "error"));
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
        const histItems = [
          { idx: 1, label: t("inspector.open_file", "Open File"), run: () => callBackend("open_file", { path: joinSavePath(item.save_dir, item.filename), id: item.id }).catch(onErr) },
        ];
        if (item.extracted_dir) {
          histItems.push({ idx: 2, label: t("dl.card.open_extracted", "Open Extracted Folder"), run: () => callBackend("open_folder", { path: item.extracted_dir, id: item.id, extracted: true }).catch(onErr) });
        }
        histItems.push(
          { idx: 3, label: t("inspector.show_folder", "Show in Folder"), run: () => callBackend("open_folder", { path: downloadFolderTarget(item), id: item.id }).catch(onErr) },
          { idx: 4, label: t("ctx.inspect_sha", "Inspect & Verify SHA-256"), run: () => inspectDownload(item.id, false) },
          { sep: true },
          {
            idx: 5,
            label: t("ctx.copy_source_url", "Copy Source URL"),
            run: () => {
              callBackend("copy_text", { text: item.url })
                .then(() => showToast(t("toast.copied", "Copied"), t("toast.url_copied", "URL copied to clipboard"), "success"))
                .catch((err) => showToast("Copy Failed", err.message, "error"));
            },
          },
          { idx: 6, label: t("ctx.redownload_copy", "Re-download Copy"), run: () => callBackend("download_redownload", { id: item.id }).catch(onErr) },
          { sep: true },
          {
            idx: 7,
            label: t("ctx.remove_history", "Remove from History"),
            danger: true,
            run: () => {
              if (state.inspectedId === item.id) {
                state.inspectedId = null;
                renderInspector(false);
              }
              callBackend("download_remove", { id: item.id, delete_file: false }).catch(onErr);
            },
          }
        );
        showContextMenu(e.clientX, e.clientY, histItems);
        return;
      }

      const pkgHeader = e.target.closest(".pkg-header[data-pkg-toggle]");
      if (pkgHeader) {
        const pkgName = pkgHeader.dataset.pkgToggle;
        const visPkgItems = getVisibleGrabbedItems().filter((x) => (x.package_name || "Grabbed Links") === pkgName);
        if (!visPkgItems.length) return;
        const readyPkgItems = visPkgItems.filter((x) => x.status !== "error");
        const allSelected = readyPkgItems.length > 0 && readyPkgItems.every((x) => x.selected);
        const onPkgErr = (err) => showToast("Action Failed", err.message, "error");
        const pkgMenu = [];
        let idx = 1;
        if (readyPkgItems.length > 0) {
          pkgMenu.push({
            idx: idx++,
            label: t("ctx.pkg_download_now", "Download Package Now"),
            run: () => {
              callBackend("grabber_start_selected", { ids: readyPkgItems.map((x) => x.id) })
                .then((r) => { if (r && r.started > 0) switchView("downloads"); })
                .catch(onPkgErr);
            },
          });
          pkgMenu.push({
            idx: idx++,
            label: allSelected
              ? t("ctx.pkg_deselect_all", "Deselect All in Package")
              : t("ctx.pkg_select_all", "Select All in Package"),
            run: () => {
              if (state.searchGrabber.trim()) {
                callBackend("grabber_set_selected_batch", { ids: readyPkgItems.map((x) => x.id), selected: !allSelected }).catch(onPkgErr);
              } else {
                callBackend("grabber_toggle_package", { package_name: pkgName, selected: !allSelected }).catch(onPkgErr);
              }
            },
          });
        }
        pkgMenu.push({
          idx: idx++,
          label: t("ctx.pkg_set_folder", "Set Package Folder…"),
          run: () => {
            const initDir = (visPkgItems[0] && visPkgItems[0].save_dir) || state.settings.download_dir;
            callBackend("pick_folder", { initial: initDir })
              .then((res) => {
                if (res && res.path) {
                  const currentPkgItems = getVisibleGrabbedItems().filter((x) => (x.package_name || "Grabbed Links") === pkgName);
                  if (!currentPkgItems.length) return;
                  const isFilteredNow = !!state.searchGrabber.trim();
                  const dirPayload = isFilteredNow
                    ? { package_name: pkgName, save_dir: res.path, ids: currentPkgItems.map((x) => x.id) }
                    : { package_name: pkgName, save_dir: res.path };
                  callBackend("grabber_set_package_dir", dirPayload).catch(onPkgErr);
                }
              })
              .catch(() => {});
          },
        });
        pkgMenu.push({ sep: true });
        pkgMenu.push({
          idx: idx++,
          label: t("ctx.pkg_remove", "Remove Package"),
          danger: true,
          run: () => {
            const rmPayload = state.searchGrabber.trim()
              ? { package_name: pkgName, ids: visPkgItems.map((x) => x.id) }
              : { package_name: pkgName };
            callBackend("grabber_remove_package", rmPayload).catch(onPkgErr);
          },
        });
        showContextMenu(e.clientX, e.clientY, pkgMenu);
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
            callBackend("copy_text", { text: gItem.url })
              .then(() => showToast(t("toast.copied", "Copied"), t("toast.url_copied", "URL copied to clipboard"), "success"))
              .catch((err) => showToast("Copy Failed", err.message, "error"));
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
                  else if (!r || r.empty_clipboard) {
                    showToast(
                      t("toast.clipboard_empty_title", "Clipboard Empty"),
                      t("toast.clipboard_empty_msg", "No URLs found in your clipboard."),
                      "warning"
                    );
                  } else {
                    showToast(
                      t("toast.no_valid_urls_title", "No Valid URLs Found"),
                      t("toast.no_valid_urls_msg", "Clipboard did not contain any supported links."),
                      "warning"
                    );
                  }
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
      cancelPendingCardInspect();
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
        $$(".cat-filter-btn").forEach((b) => {
          const isAct = b.dataset.catFilter === "all";
          b.classList.toggle("active", isAct);
          b.setAttribute("aria-pressed", isAct ? "true" : "false");
        });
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
        cancelPendingCardInspect();
        e.stopPropagation();
        const id = actBtn.dataset.id;
        const act = actBtn.dataset.dlAct;
        const item = state.downloads.find((d) => d.id === id);
        if (!item) return;
        const onErr = (err) => showToast("Action Failed", err.message, "error");
        if (act === "open-file") callBackend("open_file", { path: joinSavePath(item.save_dir, item.filename), id: item.id }).catch(onErr);
        else if (act === "open-extracted") callBackend("open_folder", { path: item.extracted_dir || downloadFolderTarget(item), id: item.id, extracted: true }).catch(onErr);
        else if (act === "open-folder") callBackend("open_folder", { path: downloadFolderTarget(item), id: item.id }).catch(onErr);
        else if (act === "inspect") inspectDownload(id, true);
        else if (act === "archive-password") openArchivePasswordModal(id);
        else if (act === "redownload") {
          callBackend("download_redownload", { id })
            .then(() => showToast("Queued", `Re-downloading ${item.filename}`, "info", { onClick: () => switchView("downloads"), hint: t("toast.hint_view_downloads", "Click to view Downloads →") }))
            .catch(onErr);
        } else if (act === "copy-url") {
          callBackend("copy_text", { text: item.url })
            .then(() => showToast(t("toast.copied", "Copied"), t("toast.url_copied", "URL copied to clipboard"), "success"))
            .catch((err) => showToast("Copy Failed", err.message, "error"));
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
        const sel = window.getSelection ? window.getSelection() : null;
        if (
          sel &&
          !sel.isCollapsed &&
          String(sel).trim() &&
          ((sel.anchorNode && card.contains(sel.anchorNode)) ||
            (sel.focusNode && card.contains(sel.focusNode)))
        ) {
          return;
        }
        if (e.detail > 1) {
          cancelPendingCardInspect();
          return;
        }
        const cardId = card.dataset.id;
        if (e.detail === 1) {
          const originView = state.activeView;
          cancelPendingCardInspect();
          pendingCardInspectTimer = setTimeout(() => {
            pendingCardInspectTimer = null;
            if (state.activeView === originView && state.downloads.some((d) => d.id === cardId)) {
              inspectDownload(cardId, true);
            }
          }, 220);
          return;
        }
        cancelPendingCardInspect();
        inspectDownload(cardId, true);
      }
    });

    // Delegated LinkGrabber events (including Collapsible Packages)
    $("#history-list").addEventListener("keydown", (e) => {
      if (
        !e.ctrlKey &&
        !e.altKey &&
        !e.metaKey &&
        (e.key === "Enter" || e.key === " ") &&
        e.target &&
        e.target.hasAttribute &&
        e.target.hasAttribute("data-history-card")
      ) {
        e.preventDefault();
        cancelPendingCardInspect();
        inspectDownload(e.target.dataset.id, true);
      }
    });
    const grabList = $("#grabber-list");
    grabList.addEventListener("keydown", (e) => {
      if (
        !e.ctrlKey &&
        !e.altKey &&
        !e.metaKey &&
        (e.key === "Enter" || e.key === " ") &&
        e.target &&
        e.target.classList &&
        e.target.classList.contains("pkg-header")
      ) {
        e.preventDefault();
        e.target.click();
      }
    });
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
        const gid = cont.dataset.grabContainer;
        const gItem = state.grabbed.find((x) => x.id === gid);
        const prevVal = gItem ? gItem.selected_container : undefined;
        callBackend("grabber_update_item", { id: gid, selected_container: cont.value }).catch((err) => {
          if (cont.isConnected !== false && prevVal !== undefined && prevVal !== null) {
            cont.value = prevVal;
            if (cont._syncCustomLabel) cont._syncCustomLabel();
          }
          showToast("Update Failed", err.message, "error");
        });
        return;
      }
      const fmt = e.target.closest("[data-grab-fmt]");
      if (fmt) {
        const gid = fmt.dataset.grabFmt;
        const gItem = state.grabbed.find((x) => x.id === gid);
        const prevVal = gItem ? gItem.selected_format : undefined;
        callBackend("grabber_update_item", { id: gid, selected_format: fmt.value }).catch((err) => {
          if (fmt.isConnected !== false && prevVal !== undefined && prevVal !== null) {
            fmt.value = prevVal;
            if (fmt._syncCustomLabel) fmt._syncCustomLabel();
          }
          showToast("Update Failed", err.message, "error");
        });
        return;
      }
      const codecSel = e.target.closest("[data-grab-codec]");
      if (codecSel) {
        const gid = codecSel.dataset.grabCodec;
        const gItem = state.grabbed.find((x) => x.id === gid);
        const prevVal = gItem ? gItem.selected_codec : undefined;
        callBackend("grabber_update_item", { id: gid, selected_codec: codecSel.value }).catch((err) => {
          if (codecSel.isConnected !== false && prevVal !== undefined && prevVal !== null) {
            codecSel.value = prevVal;
            if (codecSel._syncCustomLabel) codecSel._syncCustomLabel();
          }
          showToast("Update Failed", err.message, "error");
        });
        return;
      }
      const nameIn = e.target.closest("[data-grab-name]");
      if (nameIn) {
        const gid = nameIn.dataset.grabName;
        const gItem = state.grabbed.find((x) => x.id === gid);
        const trimmedName = String(nameIn.value || "").trim();
        if (!trimmedName) {
          if (gItem) nameIn.value = gItem.filename || "";
          return;
        }
        if (gItem) gItem.filename = trimmedName;
        const p = callBackend("grabber_update_item", { id: gid, filename: trimmedName })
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
            const trimmedFocused = String(focusedName.value || "").trim();
            if (trimmedFocused) {
              flushJobs.push(callBackend("grabber_update_item", { id: focusedName.dataset.grabName, filename: trimmedFocused }).catch(() => {}));
            }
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
        if (grp) {
          const isNowCollapsed = state.collapsedPackages.has(pkgName);
          grp.classList.toggle("collapsed", isNowCollapsed);
          pkgToggle.setAttribute("aria-expanded", isNowCollapsed ? "false" : "true");
        }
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
          const trimmedFocused = String(focusedName.value || "").trim();
          if (trimmedFocused) {
            flushJobs.push(callBackend("grabber_update_item", { id: gid, filename: trimmedFocused }).catch(() => {}));
          }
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
                    { onClick: () => switchView("downloads"), hint: t("toast.hint_view_downloads", "Click to view Downloads →") }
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
  }

  Object.assign(UI, { syncOmnibarEmptyState, submitOmnibar, runCommand, applyWindowState, closeAllMenus, wireNavigationAndLists });
})();
