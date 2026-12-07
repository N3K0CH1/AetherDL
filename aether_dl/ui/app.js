/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 N3K0CH1
 * Portions contributed by flychscake under the MIT License — see LICENSE and NOTICE.
 * Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply to N3K0CH1's work — see NOTICE.
 */

(() => {
  "use strict";
  const UI = (window.AetherUI = window.AetherUI || {});
  const { callBackend, state, $, $$, t, redactProxyDisplay, routeChipHtml, finiteNonNeg, formatBytes, formatBitrate, formatEta, formatCountdown, MAX_TORRENT_DROP_BYTES, MAX_TEXT_DROP_BYTES, classifyDroppedFile, readDroppedTextFile, safeNumInput, syncCookiesBrowserLabels, canVerifyInApp, joinSavePath, sameSaveDir, downloadFolderTarget, showToast, closeSelectPortal, syncCookiesUi, syncDebridUi, setCookiesStatus, testCookies, syncAllCustomSelects, closeContextMenu, closeTelemetryPopover, openTelemetryPopover, applyLanguageIfChanged, applyVisualSettings, syncPlatformDataset, renderArchivePasswordsList, addArchivePasswordsFromInput, resetClearArchivePwConfirm, updateSetting, renderThroughput, getProxySummary, renderTelemetry, needsArchivePassword, isTargetInsideSelection, _placeColumnCardsPreservingFocus, layoutSettingsMasonry, rebalanceSettingsMasonry, setSettingsGroup, setSettingsCategory, switchView, resetAllArmedConfirms, renderQueueSummary, updateBadges, progressVisualState, buildDownloadCardHtml, patchDownloadCard, renderDownloads, renderGrabber, renderHistory, renderInspector, openModal, closeModal, hostCooldownResetAt, renderQuotasView, resetClearProxiesConfirm, applyProxyPayload, renderProxyList, discoverLocalProxies, testAllProxies, testSingleProxy, renderCommandPalette, openCommandPalette, closeCommandPalette, openBatchGeneratorModal, openShortcutsModal, openEnginesModal, renderUpdaterModal, runUpdatePackages, openUpdaterModal, handleBackendEvent, syncOmnibarEmptyState, runCommand, applyWindowState, closeAllMenus, wireNavigationAndLists } = UI;

  function wireSettingsDropAndShortcuts() {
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

  function wireUI() {
    wireNavigationAndLists();
    wireSettingsDropAndShortcuts();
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

  Object.assign(UI, { wireSettingsDropAndShortcuts, wireUI });
})();
