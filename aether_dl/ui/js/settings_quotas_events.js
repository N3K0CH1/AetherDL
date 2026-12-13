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
    redactProxyDisplay,
    safeNumInput,
    showToast,
    syncCookiesUi,
    syncDebridUi,
    setCookiesStatus,
    testCookies,
    renderArchivePasswordsList,
    addArchivePasswordsFromInput,
    resetClearArchivePwConfirm,
    updateSetting,
    getProxySummary,
    renderTelemetry,
    rebalanceSettingsMasonry,
    updateBadges,
    renderQuotasView,
    resetClearProxiesConfirm,
    applyProxyPayload,
    renderProxyList,
    addProxiesFromBulkInput,
    discoverLocalProxies,
    testAllProxies,
    testSingleProxy,
    openUpdaterModal,
  } = UI;

  function wireSettingsAndQuotas() {
    // ---------------- Language & Proxy Pool Controls ----------------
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
          const wanted = chk.checked;
          const target = state.proxies.find((x) => x.id === pid);
          const prevEnabled = target ? target.enabled : !wanted;
          if (target) target.enabled = wanted;
          renderProxyList();
          renderTelemetry();
          callBackend("proxy_update", { id: pid, patch: { enabled: wanted } })
            .then((res) => applyProxyPayload(res, { mode: "upsert" }))
            .catch((err) => {
              // Roll back the optimistic toggle so the list never shows a state the backend rejected.
              const cur = state.proxies.find((x) => x.id === pid);
              if (cur && cur.enabled === wanted) {
                cur.enabled = prevEnabled;
                state.proxySummary = getProxySummary(true);
                renderProxyList();
                renderTelemetry();
              }
              showToast("Proxy Update Failed", redactProxyDisplay(err.message), "error");
            });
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
          const removedIdx = state.proxies.findIndex((x) => x.id === pid);
          const removed = removedIdx >= 0 ? state.proxies[removedIdx] : null;
          state.proxies = state.proxies.filter((x) => x.id !== pid);
          state.proxySummary = getProxySummary(true);
          renderProxyList();
          renderTelemetry();
          callBackend("proxy_remove", { id: pid })
            .then((res) => applyProxyPayload(res))
            .catch((err) => {
              // Restore the optimistically removed route (unless a backend refresh re-added it).
              if (removed && !state.proxies.some((x) => x.id === pid)) {
                const next = state.proxies.slice();
                next.splice(Math.min(removedIdx, next.length), 0, removed);
                state.proxies = next;
                state.proxySummary = getProxySummary(true);
                renderProxyList();
                renderTelemetry();
              }
              showToast("Proxy Remove Failed", redactProxyDisplay(err.message), "error");
            });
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
    ["#proxy-advanced-details", "#torrent-advanced-details"].forEach((detSel) => {
      const detEl = $(detSel);
      if (detEl) {
        detEl.addEventListener("toggle", () => {
          if (state.activeView === "settings") {
            window.requestAnimationFrame(() => rebalanceSettingsMasonry());
          }
        });
      }
    });
    if ($("#search-settings")) {
      $("#search-settings").addEventListener("input", (e) => {
        state.searchSettings = e.target.value;
        rebalanceSettingsMasonry();
      });
    }
    if ($("#btn-settings-clear-search")) {
      $("#btn-settings-clear-search").addEventListener("click", () => {
        state.searchSettings = "";
        const inp = $("#search-settings");
        if (inp) {
          inp.value = "";
          inp.focus();
        }
        rebalanceSettingsMasonry();
      });
    }

    // ---------------- Storage, Archive Passwords, Speed & Capture ----------------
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
      if ($("#pill-max-concurrent")) $("#pill-max-concurrent").textContent = e.target.value;
    });
    $("#set-max-concurrent").addEventListener("change", (e) => updateSetting({ max_concurrent: Number(e.target.value) }));
    $("#set-chunks").addEventListener("input", (e) => {
      const v = safeNumInput(e.target, 1, 32, 3);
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
      setCookiesStatus(t("settings.browser.not_tested", "Not tested yet"), "", "settings.browser.not_tested");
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

    // ---------------- Host Quotas Workspace Controls ----------------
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

    // ---------------- BitTorrent, Debrid, Updater & Theme Controls ----------------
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
    let debridTestSeq = 0;
    if ($("#set-debrid-provider")) {
      $("#set-debrid-provider").addEventListener("change", (e) => {
        debridTestSeq += 1;
        const testBtn = $("#btn-test-debrid");
        if (testBtn) testBtn.disabled = false;
        updateSetting({ debrid_provider: e.target.value });
        syncDebridUi();
        const stEl = $("#debrid-test-status");
        if (stEl) {
          if (typeof stEl.setAttribute === "function") stEl.setAttribute("data-i18n", "settings.debrid.enter_key_hint");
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
        // Keep data-i18n in sync so a language switch re-translates the *current* state.
        btn.setAttribute("data-i18n", hidden ? "common.hide" : "common.show");
        btn.textContent = hidden ? t("common.hide", "Hide") : t("common.show", "Show");
      });
    }
    if ($("#set-premium-multi-chunk")) {
      $("#set-premium-multi-chunk").addEventListener("change", (e) =>
        updateSetting({ premium_multi_chunk: e.target.checked })
      );
    }
    // #debrid-test-status keeps data-i18n only while it shows a translatable string, so a
    // language switch never resets a live test result back to the "Enter key…" hint.
    const setDebridStatusKey = (el, key) => {
      if (!el) return;
      if (key) {
        if (typeof el.setAttribute === "function") el.setAttribute("data-i18n", key);
      } else if (typeof el.removeAttribute === "function") {
        el.removeAttribute("data-i18n");
      }
    };
    if ($("#btn-test-debrid")) {
      $("#btn-test-debrid").addEventListener("click", () => {
        const seq = ++debridTestSeq;
        const prov = ($("#set-debrid-provider") && $("#set-debrid-provider").value) || state.settings.debrid_provider;
        // A visible-but-empty field means the user cleared the key: never fall back to the saved one.
        const keyEl = $("#set-debrid-api-key");
        const key = keyEl ? String(keyEl.value || "").trim() : String(state.settings.debrid_api_key || "");
        const btn = $("#btn-test-debrid");
        const stEl = $("#debrid-test-status");
        const needsSave =
          prov !== (state.settings.debrid_provider || "none") ||
          key !== (state.settings.debrid_api_key || "");
        if (!key) {
          if (needsSave) updateSetting({ debrid_provider: prov, debrid_api_key: "" });
          if (stEl) {
            setDebridStatusKey(stEl, "settings.debrid.enter_key_hint");
            stEl.textContent = t("settings.debrid.enter_key_hint", "Enter key and click Test Key to verify account");
            stEl.style.color = "var(--accent-rose)";
          }
          return;
        }
        if (btn) btn.disabled = true;
        if (stEl) {
          setDebridStatusKey(stEl, "settings.debrid.verifying");
          stEl.textContent = t("settings.debrid.verifying", "Verifying key…");
          stEl.style.color = "";
        }
        (needsSave ? updateSetting({ debrid_provider: prov, debrid_api_key: key }) : Promise.resolve()).then(() =>
          callBackend("debrid_test", { provider: prov, api_key: key })
        ).then((res) => {
          if (seq !== debridTestSeq) return;
          if (stEl) {
            setDebridStatusKey(stEl, res.message ? "" : res.ok ? "settings.debrid.connected" : "dl.status.failed");
            stEl.textContent = res.message || (res.ok ? t("settings.debrid.connected", "Connected") : t("dl.status.failed", "Failed"));
            stEl.style.color = res.ok ? "var(--accent-emerald)" : "var(--accent-rose)";
          }
        }).catch((err) => {
          if (seq !== debridTestSeq) return;
          if (stEl) {
            setDebridStatusKey(stEl, "");
            stEl.textContent = redactProxyDisplay(err.message);
            stEl.style.color = "var(--accent-rose)";
          }
        }).finally(() => {
          if (btn && seq === debridTestSeq) btn.disabled = false;
        });
      });
    }
    $("#btn-open-updater").addEventListener("click", () => openUpdaterModal());
    $$("[data-theme-pick]").forEach((btn) => {
      btn.addEventListener("click", () => updateSetting({ theme: btn.dataset.themePick }));
    });
  }

  Object.assign(UI, { wireSettingsAndQuotas });
})();
