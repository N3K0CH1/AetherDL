/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 N3K0CH1
 * Portions contributed by flychscake under the MIT License — see LICENSE and NOTICE.
 * Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply to N3K0CH1's work — see NOTICE.
 */

(() => {
  "use strict";
  const UI = (window.AetherUI = window.AetherUI || {});
  const { callBackend, state, $, $$, esc, t, normalizeCategory, redactProxyDisplay, finiteNonNeg, formatBytes, formatSpeed, formatEta, safeNumInput, setInputIfUnfocused, syncCookiesBrowserLabels, sameSaveDir, showToast } = UI;
  const renderDownloads = (...args) => UI.renderDownloads(...args);
  const renderGrabber = (...args) => UI.renderGrabber(...args);
  const renderHistory = (...args) => UI.renderHistory(...args);
  const clearDeleteConfirmTimer = (...args) => UI.clearDeleteConfirmTimer(...args);
  const renderInspector = (...args) => UI.renderInspector(...args);
  const hostCooldownResetAt = (...args) => UI.hostCooldownResetAt(...args);
  const renderQuotasView = (...args) => UI.renderQuotasView(...args);
  const resetClearProxiesConfirm = (...args) => UI.resetClearProxiesConfirm(...args);
  const applyProxyPayload = (...args) => UI.applyProxyPayload(...args);
  const renderProxyList = (...args) => UI.renderProxyList(...args);
  const renderCommandPalette = (...args) => UI.renderCommandPalette(...args);
  const syncOmnibarEmptyState = (...args) => UI.syncOmnibarEmptyState(...args);
  const runCommand = (...args) => UI.runCommand(...args);
  const closeAllMenus = (...args) => UI.closeAllMenus(...args);

  // ---------------- Custom Liquid Glass Popover Select System ----------------
  let activeSelectTrigger = null;

  function closeSelectPortal() {
    const portal = $("#glass-select-portal");
    if (portal) portal.classList.add("hidden");
    if (activeSelectTrigger) {
      activeSelectTrigger.classList.remove("open");
      activeSelectTrigger.setAttribute("aria-expanded", "false");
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
      // Localized: this runs after DOM re-translation, so it must not write English text.
      const providerHints = {
        alldebrid: { provider: "AllDebrid", url: "alldebrid.com/apikeys" },
        realdebrid: { provider: "Real-Debrid", url: "real-debrid.com/apitoken" },
        debridlink: { provider: "Debrid-Link", url: "debrid-link.com/webapp/apikey" },
        premiumize: { provider: "Premiumize", url: "premiumize.me/account" },
        torbox: { provider: "TorBox", url: "torbox.app/settings" },
      };
      const hint = providerHints[prov];
      keyInput.placeholder = hint
        ? t("settings.debrid.key_placeholder_provider", "Paste {provider} API key ({url})…", hint)
        : t("settings.debrid.key_placeholder", "Paste API key…");
    }
  }

  let cookiesTestSeq = 0;

  function _applyCookiesStatus(text, kind, i18nKey) {
    const el = $("#cookies-status");
    // Live results must survive a language switch: only keep data-i18n while the status is
    // itself a translatable string (otherwise re-translation resets it to "Not tested yet").
    if (i18nKey && typeof el.setAttribute === "function") el.setAttribute("data-i18n", i18nKey);
    else if (!i18nKey && typeof el.removeAttribute === "function") el.removeAttribute("data-i18n");
    el.textContent = text;
    el.style.color = kind === "ok" ? "var(--accent-emerald)" : kind === "bad" ? "var(--accent-rose)" : "";
  }

  function setCookiesStatus(text, kind, i18nKey) {
    cookiesTestSeq += 1;
    _applyCookiesStatus(text, kind, i18nKey);
  }

  function testCookies() {
    const seq = ++cookiesTestSeq;
    _applyCookiesStatus(t("settings.browser.reading_cookies", "Reading cookies…"), "", "settings.browser.reading_cookies");
    callBackend("cookies_test", { source: state.settings.cookies_browser, file: state.settings.cookies_file || "" })
      .then((res) => {
        if (seq !== cookiesTestSeq) return;
        _applyCookiesStatus(res.message, res.ok ? "ok" : "bad");
      })
      .catch((err) => {
        if (seq !== cookiesTestSeq) return;
        _applyCookiesStatus(redactProxyDisplay(err.message), "bad");
      });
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
    trigger.setAttribute("role", "combobox");
    trigger.setAttribute("aria-haspopup", "listbox");
    trigger.setAttribute("aria-expanded", "false");
    trigger.setAttribute("aria-controls", "glass-select-portal");
    if (selectEl.classList.contains("hidden")) trigger.classList.add("hidden");
    const baseTitle = selectEl.title || "";
    trigger.title = baseTitle;

    const resolveAccessibleName = () => {
      const explicit = (selectEl.getAttribute && selectEl.getAttribute("aria-label")) || selectEl.title || baseTitle;
      if (explicit && String(explicit).trim()) return String(explicit).trim();
      const row = selectEl.closest ? selectEl.closest(".setting-row, .switch-row") : null;
      if (row) {
        const lbl = row.querySelector(".switch-title, label");
        if (lbl && lbl.textContent && lbl.textContent.trim()) return lbl.textContent.trim();
      }
      return "";
    };

    const updateLabel = () => {
      const opt = selectEl.options[selectEl.selectedIndex] || selectEl.options[0];
      const optText = opt ? opt.textContent : "";
      trigger.textContent = optText;
      trigger.title = selectEl.title || baseTitle || optText;
      const a11yName = resolveAccessibleName();
      if (a11yName) {
        trigger.setAttribute("aria-label", `${a11yName}: ${optText}`);
      }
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
      trigger.setAttribute("aria-expanded", "true");

      portal.innerHTML = Array.from(selectEl.options)
        .filter((o) => o.value !== "")
        .map((o) => `
          <button type="button" role="option" aria-selected="${o.value === selectEl.value ? "true" : "false"}" class="portal-opt ${o.value === selectEl.value ? "selected" : ""} ${o.disabled ? "disabled" : ""}" data-val="${esc(o.value)}" ${o.disabled ? `disabled title="${esc(o.title || t("common.unavailable", "Not available"))}"` : ""}>
            <span>${esc(o.textContent)}</span>
            ${o.value === selectEl.value ? "<span>✓</span>" : o.disabled ? `<span class="opt-note">${esc((o.dataset && o.dataset.disabledLabel) || t("common.unavailable", "Unavailable"))}</span>` : ""}
          </button>`)
        .join("");

      portal.style.left = "0px";
      portal.style.top = "0px";
      portal.style.maxHeight = "";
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
      const spaceBelow = Math.max(0, shellRect.height - rect.bottom - 18);
      const spaceAbove = Math.max(0, rect.top - shellRect.top - 18);
      const pHeight = portal.offsetHeight || 220;
      let top = rect.bottom - shellRect.top + 6;
      if (pHeight > spaceBelow && spaceAbove > spaceBelow) {
        const maxH = Math.min(290, Math.max(80, spaceAbove));
        portal.style.maxHeight = `${maxH}px`;
        top = Math.max(12, rect.top - shellRect.top - Math.min(pHeight, maxH) - 6);
      } else {
        const maxH = Math.min(290, Math.max(80, spaceBelow));
        portal.style.maxHeight = `${maxH}px`;
      }
      portal.style.left = `${Math.max(12, left)}px`;
      portal.style.top = `${top}px`;

      portal.querySelectorAll(".portal-opt").forEach((btn) => {
        btn.addEventListener("mouseenter", () => {
          portal.querySelectorAll(".portal-opt.kb-active").forEach((el) => el.classList.remove("kb-active"));
        });
        btn.addEventListener("click", (ev) => {
          ev.stopPropagation();
          const changed = selectEl.value !== btn.dataset.val;
          selectEl.value = btn.dataset.val;
          updateLabel();
          closeSelectPortal();
          trigger.focus();
          if (changed) {
            selectEl.dispatchEvent(new Event("change", { bubbles: true }));
          }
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
  function closeContextMenu(restoreFocus = false) {
    const cm = $("#context-menu");
    const wasOpen = !!(cm && !cm.classList.contains("hidden"));
    if (cm) cm.classList.add("hidden");
    const opener = state.ctxMenuOpenerEl;
    state.ctxMenuOpenerEl = null;
    if (restoreFocus && wasOpen && opener && typeof opener.focus === "function" && document.contains(opener)) {
      try {
        opener.focus({ preventScroll: true });
      } catch (_) {}
    }
  }

  function showContextMenu(x, y, items) {
    const opener = document.activeElement && document.activeElement !== document.body ? document.activeElement : null;
    closeAllMenus();
    closeSelectPortal();
    closeTelemetryPopover();
    state.ctxMenuOpenerEl = opener;
    const cm = $("#context-menu");
    cm.innerHTML = items
      .map((it) =>
        it.sep
          ? `<div class="menu-sep"></div>`
          : `<button type="button" role="menuitem" class="ctx-item ${it.danger ? "danger" : ""}" data-ctx-idx="${it.idx}">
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
        [51200, "50 MB/s"],
        [20480, "20 MB/s"],
        [10240, "10 MB/s"],
        [5120, "5 MB/s"],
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
    const clipBtn = $("#btn-quick-clipboard");
    if (clipBtn) clipBtn.setAttribute("aria-checked", state.settings.clipboard_monitor ? "true" : "false");
    const clipPill = $("#clip-switch-pill");
    if (clipPill) clipPill.classList.toggle("on", !!state.settings.clipboard_monitor);
    $("#clip-status-label").textContent = state.settings.clipboard_monitor
      ? t("sidebar.clip_active", "Active")
      : t("sidebar.clip_paused", "Paused");
    $("#speed-widget").classList.toggle("hidden", !state.settings.show_speed_graph);
    const verBadgeEl = $("#menu-version-badge");
    if (verBadgeEl && state.app && state.app.version) {
      verBadgeEl.textContent = `${t("menu.help.version_label", "Version")} ${state.app.version}`;
    }

    syncSettingsForm();
    renderTelemetry();

    if (langChanged && state.booted) {
      // data-i18n DOM re-translation overwrites armed "Confirm…?" labels; disarm so state never desyncs from UI.
      resetAllArmedConfirms();
      state.renderedDownloadIds = [];
      state.renderedGrabberDomSig = "";
      state.renderedHistorySig = "";
      state.renderedQuotaKeys = [];
      state.renderedInspectorId = null;
      syncOmnibarEmptyState();
      if (UI.renderCaptureAssistantPill) UI.renderCaptureAssistantPill();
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

    const shownObj = activeObj || bestObj || (avail.length ? avail[0] : null);
    if (sub && !shownObj) {
      // e.g. Windows with no Chromium-based browser (no WebKitGTK fallback): never stay on "Auto-selecting…".
      sub.textContent = t(
        "settings.browser.none_sub",
        "No verification browser found — install Google Chrome, Microsoft Edge, or Brave to verify protected links in-app"
      );
    } else if (sub && shownObj) {
      if (shownObj.id !== "webkit") {
        sub.textContent = t(
          "settings.browser.active_chromium_sub",
          "Active: {name} • Full Cloudflare Turnstile support; closes automatically once download starts",
          { name: shownObj.name }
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
            <button type="button" class="archive-pw-rm" data-rm-pw-idx="${idx}" title="Remove password" aria-label="Remove password">×</button>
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
    if ($("#pill-max-concurrent")) $("#pill-max-concurrent").textContent = state.settings.max_concurrent;
    const clampedChunks = Math.max(1, Math.min(32, Math.round(Number(state.settings.chunks_per_download) || 8)));
    $("#set-chunks").value = clampedChunks;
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
    setInputIfUnfocused("#set-torrent-max-peers", Number(state.settings.torrent_max_peers ?? 200));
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

  let settingsUpdateSeq = 0;
  const settingKeySeq = new Map();
  const settingKeyInFlight = new Map();

  function mergeIncomingSettings(incoming) {
    if (!incoming || typeof incoming !== "object" || Array.isArray(incoming)) {
      return false;
    }
    let changedAny = false;
    for (const [k, v] of Object.entries(incoming)) {
      if ((settingKeyInFlight.get(k) || 0) > 0) continue;
      state.settings[k] = v;
      changedAny = true;
    }
    if (changedAny) applyVisualSettings();
    return changedAny;
  }

  function updateSetting(patch, val) {
    if (typeof patch === "string" && patch) {
      patch = { [patch]: val };
    }
    if (!patch || typeof patch !== "object" || Array.isArray(patch)) {
      return Promise.resolve(null);
    }
    const seq = ++settingsUpdateSeq;
    const keys = Object.keys(patch);
    const keysSet = new Set(keys);
    const prevVals = {};
    for (const k of keys) {
      prevVals[k] = state.settings[k];
      settingKeySeq.set(k, seq);
      settingKeyInFlight.set(k, (settingKeyInFlight.get(k) || 0) + 1);
    }
    Object.assign(state.settings, patch);
    applyVisualSettings();
    return callBackend("update_settings", patch)
      .then((res) => {
        const keyNotSuperseded = (k) => {
          const cur = settingKeySeq.get(k);
          return cur === undefined || cur <= seq;
        };
        if (res && res.engines && seq === settingsUpdateSeq) state.engines = res.engines;
        if (res && res.torrent_engines && keyNotSuperseded("torrent_engine")) {
          state.torrentEngines = res.torrent_engines;
          syncTorrentEngineUi();
        }
        if (res && res.capture_browsers && keyNotSuperseded("capture_browser")) {
          state.captureBrowsers = res.capture_browsers;
          syncCaptureBrowserUi();
        }
        if (res && res.settings && typeof res.settings === "object") {
          let changedAny = false;
          for (const [k, v] of Object.entries(res.settings)) {
            if (keyNotSuperseded(k) && (keysSet.has(k) || !(settingKeyInFlight.get(k) > 0))) {
              state.settings[k] = v;
              changedAny = true;
            }
          }
          if (changedAny) applyVisualSettings();
        }
        if (res && (res.proxies || res.proxy_summary) && keyNotSuperseded("proxy_mode")) {
          applyProxyPayload(res);
        }
        return res;
      })
      .catch((e) => {
        let rolledBack = false;
        for (const k of keys) {
          if (settingKeySeq.get(k) === seq) {
            state.settings[k] = prevVals[k];
            rolledBack = true;
          }
        }
        if (rolledBack) applyVisualSettings();
        showToast("Settings Error", e.message, "error");
      })
      .finally(() => {
        for (const k of keys) {
          const rem = (settingKeyInFlight.get(k) || 0) - 1;
          if (rem > 0) settingKeyInFlight.set(k, rem);
          else settingKeyInFlight.delete(k);
        }
      });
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
    const speedWidgetEl = $("#speed-widget");
    if (speedWidgetEl) {
      speedWidgetEl.dataset.idle = peakHist > 0 ? "false" : "true";
    }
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
      const h = 44;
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
      const areaD = `${lineD} L${w} 48 L0 48 Z`;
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
  let settingsLastSearchActive = false;
  let settingsResizeObs = null;
  let settingsLayoutRaf = 0;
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
      if (!low.startsWith(base)) return false;
      const suffix = low.slice(base.length);
      return /^(?:\.part\d+\.rar|\.(?:7z|zip|rar)\.\d{3}|\.r\d{2}|\.rar)$/i.test(suffix);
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
      settingsCardsOrder = Array.from(grid.querySelectorAll(".settings-card[data-settings-cat]"));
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
        // Observe the grid container width (not individual card heights) so expanding
        // <details> or adding proxy rows never teleports cards across columns mid-edit.
        settingsResizeObs = new ResizeObserver(() => {
          if (state.activeView !== "settings") return;
          if (settingsLayoutRaf) return;
          settingsLayoutRaf = window.requestAnimationFrame(() => {
            settingsLayoutRaf = 0;
            layoutSettingsMasonry(false);
          });
        });
        settingsResizeObs.observe(grid);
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
    const q = String(state.searchSettings || "").trim().toLowerCase();
    const visibleCards = [];
    const hiddenCards = [];
    cards.forEach((card) => {
      const cardCat = normalizeSettingsCat(card.dataset.settingsCat || "downloads");
      let match = q ? true : (group === "all" || cardCat === group);
      const rows = Array.from(card.querySelectorAll(".setting-row, .switch-row, .theme-picker-row"));
      const subpanels = Array.from(card.querySelectorAll(".settings-subpanel"));
      const detailsEls = Array.from(card.querySelectorAll("details.glass-details"));
      const proxyLists = Array.from(card.querySelectorAll(".proxy-list"));
      if (q) {
        const titleEl = card.querySelector(".settings-card-title");
        const titleMatches = titleEl ? String(titleEl.textContent || "").toLowerCase().includes(q) : false;
        let anyRowMatch = false;
        rows.forEach((row) => {
          if (row.classList.contains("hidden")) {
            row.classList.remove("setting-search-hidden");
            return;
          }
          const rMatch = titleMatches || String(row.textContent || "").toLowerCase().includes(q);
          row.classList.toggle("setting-search-hidden", !rMatch);
          if (rMatch) anyRowMatch = true;
        });
        detailsEls.forEach((det) => {
          const sumEl = det.querySelector("summary");
          const sumMatches = sumEl ? String(sumEl.textContent || "").toLowerCase().includes(q) : false;
          if (sumMatches) {
            Array.from(det.querySelectorAll(".setting-row, .switch-row")).forEach((r) => {
              if (!r.classList.contains("hidden")) r.classList.remove("setting-search-hidden");
            });
            anyRowMatch = true;
          }
          const bodyMatch = Array.from(det.querySelectorAll(".setting-row, .switch-row")).some(
            (r) => !r.classList.contains("hidden") && !r.classList.contains("setting-search-hidden")
          );
          if ((bodyMatch || sumMatches) && det.dataset.searchAutoQ !== q) {
            det.dataset.searchAutoQ = q;
            if (!det.open) {
              det.dataset.searchOpened = "1";
              det.open = true;
            }
          }
          det.classList.toggle("setting-search-hidden", !titleMatches && !bodyMatch && !sumMatches);
        });
        subpanels.forEach((sp) => {
          const hasVisibleChild = Array.from(sp.querySelectorAll(".setting-row, .switch-row")).some(
            (r) => !r.classList.contains("hidden") && !r.classList.contains("setting-search-hidden")
          );
          sp.classList.toggle("setting-search-hidden", !hasVisibleChild);
        });
        proxyLists.forEach((pl) => {
          const bulkInput = card.querySelector("#proxy-bulk-input");
          const bulkRow = bulkInput && bulkInput.closest ? bulkInput.closest(".setting-row") : null;
          const bulkVisible = !!(
            bulkRow &&
            !bulkRow.classList.contains("hidden") &&
            !bulkRow.classList.contains("setting-search-hidden")
          );
          const proxyRows = Array.from(pl.querySelectorAll(".proxy-row"));
          let hasMatchedProxyRow = false;
          proxyRows.forEach((pr) => {
            const prMatch = titleMatches || bulkVisible || String(pr.textContent || "").toLowerCase().includes(q);
            pr.classList.toggle("setting-search-hidden", !prMatch);
            if (String(pr.textContent || "").toLowerCase().includes(q)) hasMatchedProxyRow = true;
          });
          if (hasMatchedProxyRow) anyRowMatch = true;
          pl.classList.toggle("setting-search-hidden", !titleMatches && !bulkVisible && !hasMatchedProxyRow);
        });
        match = match && (titleMatches || anyRowMatch);
      } else {
        rows.forEach((row) => row.classList.remove("setting-search-hidden"));
        subpanels.forEach((sp) => sp.classList.remove("setting-search-hidden"));
        proxyLists.forEach((pl) => {
          pl.classList.remove("setting-search-hidden");
          Array.from(pl.querySelectorAll(".proxy-row")).forEach((pr) => pr.classList.remove("setting-search-hidden"));
        });
        detailsEls.forEach((det) => {
          det.classList.remove("setting-search-hidden");
          delete det.dataset.searchAutoQ;
          if (det.dataset.searchOpened === "1") {
            delete det.dataset.searchOpened;
            det.open = false;
          }
        });
      }
      card.classList.toggle("hidden-group", !match);
      if (match) visibleCards.push(card);
      else hiddenCards.push(card);
    });
    const catBar = $("#settings-cat-bar");
    if (catBar) {
      catBar.classList.toggle("is-searching", Boolean(q));
    }
    const emptyEl = $("#settings-search-empty");
    if (emptyEl) {
      emptyEl.classList.toggle("hidden", !(q && visibleCards.length === 0));
    }

    const gridW = grid.clientWidth || Math.max(0, window.innerWidth - 280);
    const useTwoCols = visibleCards.length > 1 && gridW >= 740;
    const isSearching = Boolean(q);
    if (
      !force &&
      !isSearching &&
      !settingsLastSearchActive &&
      settingsLastTwoCol === useTwoCols &&
      settingsLastGroup === group
    ) {
      return;
    }
    settingsLastTwoCol = useTwoCols;
    settingsLastGroup = group;
    settingsLastSearchActive = isSearching;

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

  function setSettingsGroup(group, { preserveSearch = false } = {}) {
    if (settingsLayoutRaf && typeof window.cancelAnimationFrame === "function") {
      window.cancelAnimationFrame(settingsLayoutRaf);
      settingsLayoutRaf = 0;
    }
    if (!preserveSearch && state.searchSettings) {
      state.searchSettings = "";
      const sInp = $("#search-settings");
      if (sInp) sInp.value = "";
    }
    state.settingsGroup = normalizeSettingsCat(group || "all");
    $$("#view-settings .settings-filter-pill").forEach((p) => {
      const pillCat = normalizeSettingsCat(p.dataset.settingsCat || p.dataset.sgroup || "all");
      const isAct = pillCat === state.settingsGroup;
      p.classList.toggle("active", isAct);
      p.setAttribute("aria-pressed", isAct ? "true" : "false");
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
    closeAllMenus();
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
    $$(".nav-btn").forEach((b) => {
      const isAct = b.dataset.view === viewName;
      b.classList.toggle("active", isAct);
      if (isAct) b.setAttribute("aria-current", "page");
      else b.removeAttribute("aria-current");
    });
    const sideCats = $("#sidebar-categories");
    if (sideCats) {
      sideCats.classList.toggle("sidebar-cats-muted", viewName !== "downloads" && viewName !== "history");
    }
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
    if (viewName === "downloads") {
      renderDownloads();
    } else if (viewName === "history") {
      renderHistory();
    }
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
    const dlBadge = $("#badge-downloads");
    dlBadge.textContent = unfinishedN;
    dlBadge.classList.toggle("is-zero", unfinishedN === 0);
    const grabBadge = $("#badge-grabber");
    grabBadge.textContent = state.grabbed.length;
    grabBadge.classList.toggle("is-zero", state.grabbed.length === 0);
    const histBadge = $("#badge-history");
    histBadge.textContent = completed;
    histBadge.classList.toggle("is-zero", completed === 0);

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
    const batchBar = $("#grabber-batch-bar");
    if (batchBar) batchBar.classList.toggle("hidden", !hasGrabbed);
    const batchSummary = $("#grabber-batch-summary");
    const exceedsDisk = state.diskFreeBytes > 0 && selectedBytes > state.diskFreeBytes;
    if (batchSummary && hasGrabbed) {
      const selStr = t("grabber.batch_summary", "{sel} of {total} ready selected", {
        sel: selectedReadyCount,
        total: readyGrabbed.length,
      });
      const sizePart = selectedBytes > 0 ? ` • ${anyEst ? "~" : ""}${formatBytes(selectedBytes)}` : "";
      const diskWarnPart = exceedsDisk
        ? ` • <span class="disk-warn-inline">${esc(t("grabber.disk_exceeds", "Exceeds {free} free", { free: formatBytes(state.diskFreeBytes) }))}</span>`
        : "";
      batchSummary.innerHTML = `${esc(selStr)}${esc(sizePart)}${diskWarnPart}`;
    }
    const grabStartBtn = $("#btn-grabber-start");
    if (grabStartBtn) {
      grabStartBtn.classList.toggle("hidden", !hasGrabbed);
      grabStartBtn.disabled = selectedReadyCount === 0;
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
      counts[normalizeCategory(d.category)]++;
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


  function getActiveSelectTrigger() {
    return activeSelectTrigger;
  }

  Object.assign(UI, { closeSelectPortal, syncCookiesUi, engineLabel, syncDebridUi, setCookiesStatus, testCookies, enhanceSelect, syncAllCustomSelects, closeContextMenu, showContextMenu, closeTelemetryPopover, openTelemetryPopover, applyLanguageIfChanged, applyVisualSettings, syncPlatformDataset, syncTorrentEngineUi, syncCaptureBrowserUi, renderArchivePasswordsList, addArchivePasswordsFromInput, resetClearArchivePwConfirm, syncSettingsForm, mergeIncomingSettings, updateSetting, renderThroughput, getProxySummary, renderTelemetry, pendingGrabNamePromises, needsArchivePassword, isTargetInsideSelection, _placeColumnCardsPreservingFocus, layoutSettingsMasonry, rebalanceSettingsMasonry, setSettingsGroup, setSettingsCategory, syncActiveCategoryChips, clearCategoryFilter, resetRemoveConfirm, switchView, resetAllArmedConfirms, handleClearCompletedClick, handleGrabberClearClick, getVisibleGrabbedItems, renderQueueSummary, updateBadges, getActiveSelectTrigger });
})();
