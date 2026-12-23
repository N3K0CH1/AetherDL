/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 N3K0CH1
 * Portions contributed by flychscake under the MIT License — see LICENSE and NOTICE.
 * Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply to N3K0CH1's work — see NOTICE.
 */

(() => {
  "use strict";
  const UI = (window.AetherUI = window.AetherUI || {});
  const { callBackend, state, $, $$, cssEsc, esc, t, renderCaptureAssistantPill, redactProxyDisplay, formatBytes, formatEta, formatCountdown, dismissToastByKey, showToast, closeSelectPortal, getActiveSelectTrigger, closeContextMenu, closeTelemetryPopover, applyVisualSettings, syncPlatformDataset, syncTorrentEngineUi, syncCaptureBrowserUi, syncSettingsForm, mergeIncomingSettings, updateSetting, renderThroughput, getProxySummary, renderTelemetry, rebalanceSettingsMasonry, setSettingsGroup, switchView, updateBadges, renderDownloads, renderGrabber, renderHistory, renderInspector } = UI;
  const runCommand = (...args) => UI.runCommand(...args);
  const applyWindowState = (...args) => UI.applyWindowState(...args);
  const closeAllMenus = (...args) => UI.closeAllMenus(...args);

  // ---------------- Modals ----------------
  let modalSessionSeq = 0;

  function openModal(title, html, openerOverride = null) {
    modalSessionSeq += 1;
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

  function closeModal(restoreFocus = true) {
    modalSessionSeq += 1;
    state.updaterModalOpen = false;
    $("#modal-backdrop").classList.add("hidden");
    const opener = state.modalOpenerEl;
    state.modalOpenerEl = null;
    if (
      restoreFocus &&
      opener &&
      opener.isConnected !== false &&
      opener.offsetParent !== null &&
      typeof opener.focus === "function"
    ) {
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

    const pwSeq = modalSessionSeq;
    if (pwInput) setTimeout(() => {
      if (modalSessionSeq === pwSeq && pwInput.isConnected !== false && !$("#modal-backdrop").classList.contains("hidden")) {
        pwInput.focus();
      }
    }, 30);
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
            mergeIncomingSettings(res.settings);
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
    const hasDualStackDirect = routeCds.some((rc) => rc && (rc.route_id === "direct_ipv4" || rc.route_id === "direct_ipv6") && Number(rc.reset_at || 0) > nowSec);
    if (!coolingProxyRoutes.length && !hasDualStackDirect && (!routeCds.length || ps.total_proxies <= 0)) return "";

    const directEntries = routeCds.filter((rc) => rc && isDirectRouteId(rc.route_id) && Number(rc.reset_at || 0) > nowSec);
    const directEntry = directEntries.find((rc) => rc.route_id === "direct" || !rc.route_id)
      || (directEntries.length ? directEntries.reduce((a, b) => (Number(a.reset_at) <= Number(b.reset_at) ? a : b)) : null);
    const directResetAt = directEntry && Number(directEntry.reset_at || 0) > nowSec
      ? Number(directEntry.reset_at)
      : (Number(h.direct_reset_at || 0) > nowSec ? Number(h.direct_reset_at) : 0);
    const directRem = directResetAt > nowSec ? Math.ceil(directResetAt - nowSec) : 0;
    const directFamSuffix = directEntry && directEntry.route_id === "direct_ipv4"
      ? " (IPv4)"
      : directEntry && directEntry.route_id === "direct_ipv6"
        ? " (IPv6)"
        : "";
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
    if (directRem > 0) state.hasRenderedQuotaTimer = true;
    const directPill = directRem > 0
      ? `<span class="chip status-quota-wait" data-route-direct-reset="${esc(directResetAt)}" data-route-direct-fam="${esc(directFamSuffix)}">${esc(directFamSuffix ? t("quotas.direct_cooling", "Direct: {time}", { time: formatEta(directRem) }).replace(/(\s*[:：])/, `${directFamSuffix}$1`) : t("quotas.direct_cooling", "Direct: {time}", { time: formatEta(directRem) }))}</span>`
      : `<span class="chip status-completed">${esc(t("quotas.direct_ready", "Direct: Ready"))}</span>`;
    const proxyPill = ps.total_proxies > 0
      ? `<span class="chip chip-route">${esc(t("quotas.proxies_ready", "{count} proxies ready", { count: readyProxies }))}</span>`
      : "";
    const coolingPill = coolingProxyRoutes.length
      ? `<span class="chip status-quota-wait" data-route-proxy-cooling="${coolingProxyRoutes.length}">${esc(t("quotas.proxies_cooling", "{count} proxy route(s) cooling", { count: coolingProxyRoutes.length }))}</span>`
      : "";
    return `${directPill}${proxyPill}${coolingPill}`;
  }

  function renderQuotasSummaryStrip(allHosts, nowSec) {
    const cdEl = $("#quota-stat-cooldowns");
    const useEl = $("#quota-stat-usage");
    const pxEl = $("#quota-stat-proxies");
    if (!cdEl && !useEl && !pxEl) return;
    const coolingCnt = allHosts.filter((h) => hostCooldownResetAt(h, nowSec) > 0).length;
    const totalUsed = allHosts.reduce((acc, h) => acc + Math.max(0, Number(h.used_bytes || 0)), 0);
    const ps = getProxySummary();
    if (cdEl) {
      cdEl.textContent = String(coolingCnt);
      cdEl.classList.toggle("has-warn", coolingCnt > 0);
    }
    if (useEl) useEl.textContent = formatBytes(totalUsed);
    if (pxEl) {
      pxEl.textContent = ps.total_proxies > 0
        ? t("quotas.stat.proxies_ratio", "{ready} / {total}", { ready: ps.healthy_proxies, total: ps.total_proxies })
        : t("proxy.badge.direct_only", "Direct Only");
    }
  }

  function renderQuotasView() {
    const container = $("#quotas-list");
    if (!container) return;
    const nowSec = Date.now() / 1000;
    const allHosts = (state.quotas && state.quotas.hosts) || [];
    renderQuotasSummaryStrip(allHosts, nowSec);
    const q = state.searchQuotas.trim().toLowerCase();
    const hosts = allHosts.filter((h) => {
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
          <div class="empty-orb">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M12 2a10 10 0 1 0 10 10H12V2Z" stroke-linejoin="round"/><path d="M21.2 8.2A10 10 0 0 0 15.8 2.8" stroke-linecap="round"/></svg>
          </div>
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
        if (badgeSlot) {
          const existingCd = badgeSlot.querySelector("span[data-quota-reset]");
          if (rem > 0) {
            state.hasRenderedQuotaTimer = true;
            const ra = hostCooldownResetAt(h, nowSec);
            const cdText = t("dl.card.resets_in", "Resets in {time}", { time: formatCountdown(rem) });
            if (existingCd) {
              existingCd.dataset.quotaReset = String(ra);
              if (existingCd.textContent !== cdText) existingCd.textContent = cdText;
            } else {
              badgeSlot.innerHTML = `<span class="chip status-quota-wait" data-quota-reset="${esc(ra)}">${esc(cdText)}</span>`;
            }
          } else {
            const readyText = t("quotas.ready", "Ready");
            const existingReady = !existingCd ? badgeSlot.querySelector("span.status-completed") : null;
            if (existingReady) {
              if (existingReady.textContent !== readyText) existingReady.textContent = readyText;
            } else {
              badgeSlot.innerHTML = `<span class="chip status-completed">${esc(readyText)}</span>`;
            }
          }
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
      if (rem > 0) state.hasRenderedQuotaTimer = true;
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
    if (state.activeView === "settings" && state.searchSettings.trim()) {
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
    const ae = document.activeElement;
    let restoreAttr = null;
    let restoreId = null;
    if (ae && typeof listEl.contains === "function" && listEl.contains(ae)) {
      const togId = (ae.dataset && ae.dataset.proxyToggle) || (typeof ae.getAttribute === "function" && ae.getAttribute("data-proxy-toggle"));
      const testId = (ae.dataset && ae.dataset.proxyTest) || (typeof ae.getAttribute === "function" && ae.getAttribute("data-proxy-test"));
      const rmId = (ae.dataset && ae.dataset.proxyRm) || (typeof ae.getAttribute === "function" && ae.getAttribute("data-proxy-rm"));
      if (togId) {
        restoreAttr = "data-proxy-toggle";
        restoreId = togId;
      } else if (testId) {
        restoreAttr = "data-proxy-test";
        restoreId = testId;
      } else if (rmId) {
        restoreAttr = "data-proxy-rm";
        restoreId = rmId;
      }
    }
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
            <input type="checkbox" class="grab-checkbox" data-proxy-toggle="${esc(p.id)}" aria-label="Enable proxy ${esc(displayLabel)}" ${enabled ? "checked" : ""} />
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
              <button type="button" class="icon-btn" data-proxy-test="${esc(p.id)}" title="Test Proxy" aria-label="Test proxy ${esc(displayLabel)}" ${isTesting ? "disabled" : ""}>
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 12h-4l-3 9L9 3l-3 9H2" stroke-linecap="round" stroke-linejoin="round"/></svg>
              </button>
              <button type="button" class="icon-btn danger" data-proxy-rm="${esc(p.id)}" title="Remove Proxy" aria-label="Remove proxy ${esc(displayLabel)}">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 6 6 18M6 6l12 12"/></svg>
              </button>
            </div>
          </div>`;
      })
      .join("");
    if (restoreAttr && restoreId) {
      let focusTarget = listEl.querySelector(`[${restoreAttr}="${cssEsc(restoreId)}"]`);
      if (focusTarget && focusTarget.disabled && restoreAttr === "data-proxy-test") {
        focusTarget = listEl.querySelector(`[data-proxy-toggle="${cssEsc(restoreId)}"]`);
      }
      if (focusTarget && !focusTarget.disabled && typeof focusTarget.focus === "function") {
        try { focusTarget.focus({ preventScroll: true }); } catch (_) {}
      }
    }
  }

  let proxyAddInFlight = false;

  function addProxiesFromBulkInput() {
    if (proxyAddInFlight) return;
    const inp = $("#proxy-bulk-input");
    if (!inp) return;
    const text = inp.value.trim();
    if (!text) {
      inp.focus();
      return;
    }
    const addBtn = $("#btn-proxy-add");
    proxyAddInFlight = true;
    if (addBtn) addBtn.disabled = true;
    callBackend("proxy_add", { text })
      .then((res) => {
        inp.value = "";
        applyProxyPayload(res, { mode: "upsert" });
      })
      .catch((err) => showToast("Proxy Import Error", redactProxyDisplay(err.message), "error"))
      .finally(() => {
        proxyAddInFlight = false;
        if (addBtn && addBtn.isConnected !== false) addBtn.disabled = false;
      });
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
        <button type="button" class="cmd-item${isAct ? " active" : ""}${it.current ? " is-current" : ""}" data-cmd-idx="${idx}" data-cmd-id="${esc(it.id)}" tabindex="-1" role="option" aria-selected="${isAct ? "true" : "false"}">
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

  function openCommandPalette(openerOverride = null) {
    const backdrop = $("#cmd-palette-backdrop");
    const inp = $("#cmd-palette-input");
    if (!backdrop || !inp) return;
    const modalBackdrop = $("#modal-backdrop");
    const modalWasOpen = modalBackdrop && !modalBackdrop.classList.contains("hidden");
    if (!state.cmdPaletteOpen) {
      let resolvedOpener = null;
      if (openerOverride) {
        const inMenu = openerOverride.closest ? openerOverride.closest(".menu-root") : null;
        resolvedOpener = inMenu ? (inMenu.querySelector(".menu-trigger") || openerOverride) : openerOverride;
      } else if (modalWasOpen && state.modalOpenerEl) {
        resolvedOpener = state.modalOpenerEl;
      } else if (state.telemetryPopAnchor) {
        resolvedOpener = state.telemetryPopAnchor;
      } else if (getActiveSelectTrigger()) {
        resolvedOpener = getActiveSelectTrigger();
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
    modalSessionSeq += 1;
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

  function openCapturePromptModal(openerOverride = null) {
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
       <div id="capture-url-hint" class="hidden" style="font-size:12px;color:var(--accent-amber)"></div>
       <div style="display:flex;justify-content:flex-end;gap:8px">
         <button class="glass-btn subtle" id="btn-cap-cancel" type="button">${esc(t("common.cancel", "Cancel"))}</button>
         <button class="glass-btn primary glow-cta" id="btn-cap-open" type="button">${esc(t("modal.capture.open_btn", "Open Capture Window"))}</button>
       </div>`,
      openerOverride
    );
    const inp = $("#capture-url-input");
    const hintEl = $("#capture-url-hint");
    const openBtn = $("#btn-cap-open");
    const capSeq = modalSessionSeq;
    let submitting = false;
    const submit = () => {
      if (submitting) return;
      const url = inp.value.trim();
      if (!url) {
        if (hintEl) {
          hintEl.textContent = t("modal.capture.empty_url", "Enter an http:// or https:// URL to open.");
          hintEl.classList.remove("hidden");
        }
        inp.focus();
        return;
      }
      if (hintEl) hintEl.classList.add("hidden");
      submitting = true;
      if (openBtn) openBtn.disabled = true;
      callBackend("capture_open_url", { url })
        .then(() => {
          submitting = false;
          if (modalSessionSeq === capSeq) closeModal();
        })
        .catch((e) => {
          submitting = false;
          if (openBtn && openBtn.isConnected !== false) openBtn.disabled = false;
          showToast("Capture Error", redactProxyDisplay(e.message), "error");
        });
    };
    inp.addEventListener("input", () => {
      if (hintEl && !hintEl.classList.contains("hidden")) hintEl.classList.add("hidden");
    });
    $("#btn-cap-cancel").onclick = closeModal;
    openBtn.onclick = submit;
    inp.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        submit();
      }
    });
    setTimeout(() => {
      if (modalSessionSeq === capSeq && inp.isConnected !== false && !$("#modal-backdrop").classList.contains("hidden")) {
        inp.focus();
      }
    }, 40);
  }

  function openBatchGeneratorModal(openerOverride = null) {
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
       </div>`,
      openerOverride
    );
    const patIn = $("#batch-pattern-input");
    const preview = $("#batch-preview");
    const grabBtn = $("#btn-batch-grab");
    const dlBtn = $("#btn-batch-dl-now");
    let validPattern = false;
    const updatePreview = () => {
      const val = patIn.value.trim();
      const hasValidScheme = /^(?:https?|ftps?|hxxps?):\/\/\S+$/i.test(val);
      const tokenRe = /\[(\d{1,5})-(\d{1,5})\]/g;
      const tokens = [];
      let tm;
      while ((tm = tokenRe.exec(val)) !== null) {
        tokens.push({ raw: tm[0], index: tm.index, s: Number(tm[1]), e: Number(tm[2]), w: tm[1].startsWith("0") ? tm[1].length : 0 });
      }
      if (!tokens.length || !hasValidScheme) {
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
      let totalCount = 1;
      for (const tk of tokens) {
        const span = tk.e - tk.s + 1;
        if (tk.e < tk.s || span < 1 || totalCount * span > 200) {
          validPattern = false;
          grabBtn.disabled = true;
          dlBtn.disabled = true;
          preview.textContent = t("modal.batch.hint_range", "Range must be between 1 and 200 items.");
          return;
        }
        totalCount *= span;
      }
      validPattern = true;
      grabBtn.disabled = false;
      dlBtn.disabled = false;
      const sample = [];
      const curVals = tokens.map((tk) => tk.s);
      for (let n = 0; n < Math.min(totalCount, 5); n++) {
        let out = "";
        let cursor = 0;
        for (let idx = 0; idx < tokens.length; idx++) {
          const tk = tokens[idx];
          out += val.slice(cursor, tk.index);
          out += tk.w ? String(curVals[idx]).padStart(tk.w, "0") : String(curVals[idx]);
          cursor = tk.index + tk.raw.length;
        }
        out += val.slice(cursor);
        sample.push(out);
        for (let idx = tokens.length - 1; idx >= 0; idx--) {
          curVals[idx]++;
          if (curVals[idx] <= tokens[idx].e) break;
          curVals[idx] = tokens[idx].s;
        }
      }
      if (totalCount > 5) {
        sample.push(t("modal.batch.total_urls", "… ({count} total URLs)", { count: totalCount }));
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
    const batchSeq = modalSessionSeq;
    setTimeout(() => {
      if (modalSessionSeq === batchSeq && patIn.isConnected !== false && !$("#modal-backdrop").classList.contains("hidden")) {
        patIn.focus();
      }
    }, 40);
  }

  function openLegalDocModal(docName) {
    const clean = String(docName || "").toUpperCase() === "NOTICE" ? "NOTICE" : "LICENSE";
    const title = clean === "NOTICE"
      ? t("legal.notice_title", "Legal Notice & Additional Terms (GPL-3.0 §7)")
      : t("legal.gpl_title", "GNU General Public License v3.0");
    openModal(
      title,
      `<div class="about-legal-actions" style="margin-top:0">
         <button type="button" class="glass-btn subtle compact-btn" id="btn-legal-back">${esc(t("legal.back_about", "← Back to About"))}</button>
       </div>
       <pre class="legal-doc-pre" id="legal-doc-pre">${esc(t("legal.loading", "Loading {doc}…", { doc: clean }))}</pre>`
    );
    const backBtn = $("#btn-legal-back");
    if (backBtn) backBtn.addEventListener("click", () => openAboutModal());
    const legalSeq = modalSessionSeq;
    const pre = $("#legal-doc-pre");
    callBackend("get_legal_doc", { name: clean })
      .then((res) => {
        if (modalSessionSeq !== legalSeq) return;
        if (pre && pre.isConnected !== false) pre.textContent = (res && res.content) || `Unable to load ${clean}.`;
      })
      .catch((err) => {
        if (modalSessionSeq !== legalSeq) return;
        if (pre && pre.isConnected !== false) pre.textContent = `Could not load ${clean}: ${err.message || err}`;
      });
  }

  function openAboutModal(openerOverride = null) {
    const dev = state.app.developer || "N3K0CH1";
    const copy = state.app.copyright || "Copyright (C) 2026 N3K0CH1";
    const lic = state.app.license || "GPL-3.0-or-later";
    const shellLabel = syncPlatformDataset() === "windows" ? "Microsoft Edge WebView2" : "GTK4 + WebKitGTK 6.0";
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
       <p>Powered by a multi-chunk HTTP/HTTPS &amp; FTP engine, native <strong>MEGA AES-CTR</strong> decryption, transparent host quota timers, <strong>BitTorrent (libtorrent-rasterbar / qBittorrent / Transmission / rTorrent / aria2c)</strong> magnet/.torrent transfers, 30+ file host resolvers with <strong>AllDebrid, Real-Debrid, Debrid-Link, Premiumize &amp; TorBox</strong> acceleration, Chromium/WebKit in-app verification capture, <strong>yt-dlp</strong> (1,000+ streaming platforms &amp; playlists), <strong>FFmpeg</strong> muxing, SHA-256 verification, and automatic archive extraction inside a native ${esc(shellLabel)} shell.</p>
       <div class="about-legal-box">
         <div class="about-legal-head">
           <strong>${esc(copy)}</strong>
           <span class="chip">${esc(lic)}</span>
         </div>
         <p class="about-legal-copy">AetherDL is free software licensed under the <strong>GNU General Public License v3.0 or later</strong>, with Additional Terms under <strong>Section 5(d) &amp; Section 7(b)/(c)</strong> requiring preservation of attribution to <strong>${esc(dev)}</strong> and clear marking of modified versions (see <code>NOTICE</code>). This program comes with <strong>ABSOLUTELY NO WARRANTY</strong>; you may redistribute it under the terms of GNU GPL v3.0 or later.</p>
         <div class="about-legal-actions">
           <button type="button" class="glass-btn subtle compact-btn" id="btn-about-license">${esc(t("about.view_license", "View License (GPL-3.0)"))}</button>
           <button type="button" class="glass-btn subtle compact-btn" id="btn-about-notice">${esc(t("about.view_notice", "View Notice & Terms"))}</button>
         </div>
       </div>`,
      openerOverride
    );
    const licBtn = $("#btn-about-license");
    const notBtn = $("#btn-about-notice");
    if (licBtn) licBtn.addEventListener("click", () => openLegalDocModal("LICENSE"));
    if (notBtn) notBtn.addEventListener("click", () => openLegalDocModal("NOTICE"));
  }

  function openShortcutsModal(openerOverride = null) {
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
      rows.map(([label, key]) => `<div class="shortcut-row"><span>${esc(label)}</span><kbd class="chip">${esc(key)}</kbd></div>`).join(""),
      openerOverride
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
    const enginesSeq = modalSessionSeq;
    callBackend("get_engines").then((res) => {
      state.engines = res.engines || [];
      if (res.torrent_engines) {
        state.torrentEngines = res.torrent_engines;
        syncTorrentEngineUi();
      }
      if (res.capture_browsers) {
        state.captureBrowsers = res.capture_browsers;
        syncCaptureBrowserUi();
      }
      // If the user opened another modal or Command Palette while get_engines probed binaries, never hijack it.
      if (modalSessionSeq !== enginesSeq || state.cmdPaletteOpen) return;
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
              <div style="font-weight:600;color:var(--text-primary)">${esc(e.name)}</div>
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

  function renderUpdaterModal(openerOverride = null) {
    const data = state.updaterData;
    const envInfo = (data && data.environment && typeof data.environment === "object") ? data.environment : {};
    const isFrozen = Boolean(envInfo.frozen || (data && data.frozen));
    const canUpdateInApp = !isFrozen && envInfo.can_update_in_app !== false;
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
          ${canUpdateInApp && availNames.length ? `<button class="glass-btn primary glow-cta" id="btn-upd-all" type="button" ${isBusy ? "disabled" : ""}>${esc(t("updater.update_all", "Update All ({count})", { count: availNames.length }))}</button>` : ""}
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
    // The backend hint is English-only: localized UIs must show the translated readonly hint.
    const readonlyMsg =
      state.lastAppliedEffLang && state.lastAppliedEffLang !== "en" && window.AetherI18n
        ? t("updater.readonly_hint", "In-app package updates are disabled for this installation environment.")
        : (envInfo.hint || t("updater.readonly_hint", "In-app package updates are disabled for this installation environment."));
    const envWarnHtml = !isFrozen && envInfo.can_update_in_app === false
      ? `<div class="updater-banner warn">${esc(readonlyMsg)}</div>`
      : (!isFrozen && envInfo.externally_managed && !envInfo.in_venv
        ? `<div class="updater-banner warn">${pepText}</div>`
        : "");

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
            statusRight = canUpdateInApp
              ? `
              <button class="glass-btn primary glow-cta" type="button" data-upd-pkg="${esc(p.name)}" ${isBusy ? "disabled" : ""}>
                ${esc(isUpdating ? t("updater.updating", "Updating…") : p.current_version ? t("updater.update_btn", "Update") : t("updater.install_btn", "Install"))}
              </button>`
              : `<span class="chip status-downloading">${esc(p.current_version ? t("updater.update_avail_chip", "Update available") : t("updater.not_installed", "Not installed"))}</span>`;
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
    openModal(t("updater.title", "Package & Engine Updater"), `${toolbarHtml}${frozenBannerHtml}${envWarnHtml}${bannerHtml}${rowsHtml}`, openerOverride);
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

  let checkUpdatesInFlight = null;

  function runCheckUpdates(skipInitialRender = false) {
    // Never race an active pip update (pre-update check results could overwrite freshly upgraded versions).
    if (state.updatingNames && state.updatingNames.size > 0) return Promise.resolve();
    state.updaterChecking = true;
    if (!skipInitialRender && state.updaterModalOpen) renderUpdaterModal();
    // Re-opening the modal / "Check Again" while a check is pending must not stack RPCs.
    if (checkUpdatesInFlight) return checkUpdatesInFlight;
    checkUpdatesInFlight = callBackend("check_updates")
      .then((res) => {
        checkUpdatesInFlight = null;
        state.updaterChecking = false;
        if (state.updatingNames && state.updatingNames.size > 0) {
          if (state.updaterModalOpen) renderUpdaterModal();
          return;
        }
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
        checkUpdatesInFlight = null;
        state.updaterChecking = false;
        if (state.updaterModalOpen) renderUpdaterModal();
        showToast("Update Check Failed", err.message, "error");
      });
    return checkUpdatesInFlight;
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

  function openUpdaterModal(openerOverride = null) {
    state.updaterModalOpen = false;
    const shouldCheck = !state.updatingNames || state.updatingNames.size === 0;
    if (shouldCheck) state.updaterChecking = true;
    renderUpdaterModal(openerOverride);
    if (shouldCheck) runCheckUpdates(true);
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
      if (state.collapsedPackages && state.collapsedPackages.size) {
        const livePkgs = new Set(state.grabbed.map((g) => g.package_name || "Grabbed Links"));
        for (const p of Array.from(state.collapsedPackages)) {
          if (!livePkgs.has(p)) state.collapsedPackages.delete(p);
        }
      }
      updateBadges();
      renderGrabber(false);
    } else if (name === "settings_updated") {
      const cleanPayload = { ...(payload || {}) };
      const hasDiskFree = typeof cleanPayload.disk_free_bytes === "number";
      if (hasDiskFree) state.diskFreeBytes = cleanPayload.disk_free_bytes;
      delete cleanPayload.disk_free_bytes;
      delete cleanPayload.disk_total_bytes;
      const merged = mergeIncomingSettings(cleanPayload);
      if (!merged && hasDiskFree) renderTelemetry();
    } else if (name === "proxies_updated") {
      applyProxyPayload(payload || {});
    } else if (name === "updates_checked") {
      if (payload && Array.isArray(payload.packages)) {
        state.updaterData = payload;
        payload.packages.forEach((p) => {
          if (p && p.current_version) state.installedPackages[p.name] = p.current_version;
        });
        if (state.updaterModalOpen) renderUpdaterModal();
      }
    } else if (name === "window_state_changed") {
      applyWindowState(payload || {});
    } else if (name === "capture_assistant_status" && payload) {
      const secs = Math.max(0, Number(payload.seconds) || 0);
      const phase = String(payload.phase || (payload.active ? "loading" : "idle"));
      const prev = state.captureAssistant || {};
      // Host countdowns and human gates that carry remaining seconds both get a live timer.
      const timed = phase === "countdown" || (phase === "human_gate" && (secs > 0 || Number(payload.continue_at_ms) > 0));
      const initSecs = Math.max(
        secs,
        Number(payload.initial_seconds) || (timed && prev.phase === phase ? Number(prev.initial_seconds) || 0 : secs)
      );
      const contMs = Number(payload.continue_at_ms) || (timed && secs > 0 ? Date.now() + secs * 1000 : 0);
      state.captureAssistant = {
        active: !!payload.active,
        hidden: !!payload.hidden,
        phase,
        host: String(payload.host || ""),
        step: String(payload.step || ""),
        seconds: secs,
        initial_seconds: timed ? initSecs : 0,
        continue_at_ms: timed ? contMs : 0,
        step_count: Math.max(0, Number(payload.step_count) || 0),
        browser: String(payload.browser || ""),
      };
      renderCaptureAssistantPill();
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
            ? t("toast.pw_has_saved", "{name} is encrypted — will try your saved Archive Passwords on extract.", { name: fname })
            : t("toast.pw_none_saved", "{name} is encrypted and no Archive Passwords are saved yet.", { name: fname });
          showToast(t("modal.pw.title", "Password-Protected Archive"), msg, "warning", {
            key: `pw:${did}`,
            persistent: true,
            dismissOnClick: true,
            onClick: () => openArchivePasswordModal(did, payload),
            hint: t("toast.pw_click_hint", "Click to enter password →"),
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
          opts = { ...(opts || {}), onClick: () => switchView("grabber"), hint: t("toast.hint_open_grabber", "Click to open LinkGrabber →") };
        }
      } else if (lowTitle.includes("download") || lowTitle.includes("capture")) {
        if (state.activeView !== "downloads") {
          opts = { ...(opts || {}), onClick: () => switchView("downloads"), hint: t("toast.hint_view_downloads", "Click to view Downloads →") };
        }
      } else if (lowTitle.includes("quota")) {
        if (state.activeView !== "quotas") {
          opts = { ...(opts || {}), onClick: () => switchView("quotas"), hint: t("toast.hint_open_quotas", "Click to inspect Host Quotas →") };
        }
      }
      showToast(title, msg, payload.type || "info", opts);
    }
  }


  Object.assign(UI, { openModal, closeModal, openArchivePasswordModal, hostCooldownResetAt, buildQuotaRoutesHtml, renderQuotasView, resetClearProxiesConfirm, applyProxyPayload, renderProxyList, addProxiesFromBulkInput, discoverLocalProxies, testAllProxies, testSingleProxy, renderCommandPalette, openCommandPalette, closeCommandPalette, executeCommandPaletteSelection, openQuotasModal, openCapturePromptModal, openBatchGeneratorModal, openAboutModal, openShortcutsModal, openEnginesModal, renderUpdaterModal, runUpdatePackages, openUpdaterModal, handleBackendEvent });
})();
