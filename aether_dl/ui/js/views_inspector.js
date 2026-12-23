/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 N3K0CH1
 * Portions contributed by flychscake under the MIT License — see LICENSE and NOTICE.
 * Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply to N3K0CH1's work — see NOTICE.
 */

(() => {
  "use strict";
  const UI = (window.AetherUI = window.AetherUI || {});
  const { callBackend, state, $, $$, cssEsc, esc, t, normalizeCategory, redactProxyDisplay, routeChipHtml, finiteNonNeg, formatBytes, formatSpeed, formatBitrate, formatEta, formatCountdown, formatDate, renderThumb, categoryIcon, canVerifyInApp, joinSavePath, sameSaveDir, downloadFolderTarget, primaryActionButtonHtml, showToast, closeSelectPortal, getActiveSelectTrigger, engineLabel, enhanceSelect, needsArchivePassword, switchView, renderQueueSummary } = UI;
  const openArchivePasswordModal = (...args) => UI.openArchivePasswordModal(...args);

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
    const isTiny = !isIndet && !isConnecting && !isEmpty && pct < 2.0;
    const pctText = isExtract
      ? t("dl.status.extracting_ellipsis", "Extracting…")
      : d.status === "seeding"
        ? t("dl.status.seeding", "Seeding")
        : isIndet
          ? (d.status === "downloading" && cur > 0 ? formatBytes(cur) : "…")
          : `${pct.toFixed(0)}%`;
    return { pct, isConnecting, isExtract, isIndet, isEmpty, isTiny, pctText };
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
    const totalSpan = spans.reduce((a, b) => a + b, 0) || 1;
    const cols = spans.map((s) => `${Math.max(0.02, (s / totalSpan) * 100).toFixed(2)}fr`).join(" ");
    const denseCls = d.chunks.length > 12 ? " dense" : "";
    const isDl = d.status === "downloading";
    return `<div class="chunk-strip${denseCls}" style="grid-template-columns: ${cols}">
      ${d.chunks.map((c, idx) => {
        const span = spans[idx];
        const done = Math.max(0, Math.min(span, Number(c.current || 0) - Number(c.start || 0)));
        const cpct = Math.max(0, Math.min(100, (done / span) * 100));
        const segCls = cpct >= 99.9 ? " is-done" : (isDl && cpct > 0 ? " is-active" : "");
        const tip = `Chunk ${idx + 1}: ${cpct.toFixed(0)}% (${formatBytes(done)} / ${formatBytes(span)})`;
        return `<div class="chunk-seg" title="${esc(tip)}"><div class="chunk-seg-fill${segCls}" style="width:${cpct.toFixed(1)}%"></div></div>`;
      }).join("")}
     </div>`;
  }

  function buildDownloadCardHtml(d, queueRanks) {
    const { pct, isConnecting, isIndet, isEmpty, isTiny, pctText } = progressVisualState(d);
    const statusLabel = downloadStatusLabel(d, queueRanks);
    const sizeStr = d.total_bytes > 0
      ? `${formatBytes(d.downloaded_bytes)} / ${formatBytes(d.total_bytes)}`
      : formatBytes(d.downloaded_bytes);
    const thumbHtml = renderThumb(d);
    const nowSec = Date.now() / 1000;
    const quotaRem = d.status === "paused" && d.quota_reset_at > nowSec ? Math.ceil(d.quota_reset_at - nowSec) : 0;
    if (quotaRem > 0) state.hasRenderedQuotaTimer = true;
    const quotaChipHtml = quotaRem > 0
      ? `<button type="button" class="chip status-quota-wait clickable" data-dl-act="open-quotas" data-id="${esc(d.id)}" data-quota-reset="${esc(d.quota_reset_at)}" title="Click to view Host Quotas">${esc(t("dl.card.resets_in", "Resets in {time}", { time: formatCountdown(quotaRem) }))}</button>`
      : "";
    const torrentMetaHtml = d.engine === "torrent" && (d.status === "downloading" || d.status === "seeding")
      ? `${d.status === "downloading" && !d.total_bytes ? `<span>•</span><span>${esc(t("dl.card.fetching_meta", "Fetching metadata…"))}</span>` : ""}<span>•</span><span>${esc(t("dl.card.swarm_short", "S: {seeders} P: {peers}", { seeders: d.seeders || 0, peers: d.peers || 0 }))}</span>${d.upload_bps > 0 || d.status === "seeding" ? `<span>•</span><span class="dl-meta-mono">↑ ${esc(formatSpeed(d.upload_bps || 0))}</span>` : ""}${d.share_ratio > 0 ? `<span>•</span><span>${esc(t("dl.card.ratio", "Ratio {ratio}", { ratio: Number(d.share_ratio).toFixed(2) }))}</span>` : ""}`
      : "";
    const chunkCountBadge = d.status === "downloading" && d.chunks && d.chunks.length > 1
      ? `<span>•</span><span class="chip chip-chunks" title="${d.chunks.length} parallel connections">${d.chunks.length}×</span>`
      : "";

    const chunkStrip = buildChunkStripHtml(d);
    const routeChip = routeChipHtml(d);
    const showLock = needsArchivePassword(d);
    const lockChipHtml = showLock
      ? `<button type="button" class="chip status-locked clickable" data-dl-act="archive-password" data-id="${esc(d.id)}" title="Password-protected archive — click to enter password">${esc(t("dl.card.password_chip", "🔒 Password"))}</button>`
      : "";

    const inspectedCls = state.inspectedId === d.id ? " inspected" : "";
    const isConfirmingRm = state.removeConfirmId === d.id && (d.status === "downloading" || d.status === "extracting");
    const qualityMeta = d.quality_label && d.quality_label !== "Direct" ? `<span>•</span><span>${esc(d.quality_label)}</span>` : "";
    const bitrateMeta = d.bitrate_kbps > 0 ? `<span>•</span><span class="dl-meta-mono">${esc(formatBitrate(d.bitrate_kbps))}</span>` : "";
    const metaHtml = `
        ${d.status === "downloading" ? `<span class="dl-meta-mono dl-speed-active">${esc(formatSpeed(d.speed_bps))}</span><span>•</span><span class="dl-meta-mono dl-eta-active">${esc(t("dl.card.eta", "ETA {time}", { time: formatEta(d.eta_seconds) }))}</span><span>•</span>` : ""}
        <span class="dl-meta-mono">${esc(sizeStr)}</span>
        <span>•</span>
        <span>${esc(d.package_name)}</span>
        ${chunkCountBadge}
        ${qualityMeta}
        ${bitrateMeta}
        ${torrentMetaHtml}`;
    const hasExtracted = d.status === "completed" && !!(d.extracted_dir && String(d.extracted_dir).trim());
    const openExtLbl = t("dl.card.open_extracted", "Open Extracted Folder");
    const inspectLbl = t("ctx.inspect_chunks", "Inspect Details");
    const folderLbl = d.status === "completed" ? t("inspector.show_folder", "Show in Folder") : t("history.open_folder", "Open Folder");
    const rmTitle = isConfirmingRm ? "Click again to cancel & remove transfer" : "Remove (Shift+Click skips confirm)";
    const rmAria = isConfirmingRm ? t("dl.card.cancel_confirm", "Cancel?") : t("ctx.remove_list", "Remove from List");
    const extractedBtnHtml = hasExtracted
      ? `<button type="button" class="icon-btn" data-dl-act="open-extracted" data-id="${esc(d.id)}" title="${esc(openExtLbl)}" aria-label="${esc(openExtLbl)}"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 8v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8"/><path d="M1 3h22v5H1z"/><path d="M10 12h4"/></svg></button>`
      : "";
    return `
      <article class="dl-card glass-card status-${esc(d.status)}${inspectedCls}" tabindex="0" data-id="${esc(d.id)}" data-status="${esc(d.status)}" data-can-verify="${canVerifyInApp(d) ? "1" : "0"}" data-has-extracted="${hasExtracted ? "1" : "0"}" data-category="${esc(d.status === "failed" ? "failed" : d.category)}" data-thumb="${esc(d.thumbnail || "")}" data-live="${d.is_live ? "1" : "0"}">
        <div class="dl-top">
          <div class="cat-thumb">${thumbHtml}</div>
          <div class="dl-info">
            <div class="dl-title-row">
              <span class="dl-filename" title="${esc(d.filename)}">${esc(d.filename)}</span>
              <span data-role="live-chip-wrap">${d.is_live ? `<span class="chip status-live">● LIVE</span>` : ""}</span>
              <span data-role="lock-chip-wrap" data-prev-lock="${showLock ? "1" : "0"}">${lockChipHtml}</span>
              <span data-role="route-chip-wrap" data-prev-route="${esc(routeChip)}">${routeChip}</span>
              <span class="chip status-${esc(d.status)}" data-role="status-chip">${esc(statusLabel)}</span>
              <span data-role="quota-chip-wrap">${quotaChipHtml}</span>
            </div>
            <div class="dl-meta-row" data-role="meta-row" data-prev-meta="${esc(metaHtml)}">${metaHtml}</div>
            <div class="dl-error-line" data-role="error-line" title="${esc(redactProxyDisplay(d.error || ""))}">${d.error ? esc(redactProxyDisplay(d.error)) : ""}</div>
          </div>
          <div class="dl-actions">
            <span class="dl-meta-mono" data-role="pct">${esc(pctText)}</span>
            <span data-role="primary-btn">${primaryActionButtonHtml(d)}</span>
            <span data-role="extracted-btn">${extractedBtnHtml}</span>
            <button type="button" class="icon-btn dl-inspect-btn" data-dl-act="inspect" data-id="${esc(d.id)}" title="${esc(inspectLbl)}" aria-label="${esc(inspectLbl)}">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 10v6M12 7h.01" stroke-linecap="round"/></svg>
            </button>
            <button type="button" class="icon-btn" data-dl-act="open-folder" data-id="${esc(d.id)}" title="${esc(folderLbl)}" aria-label="${esc(folderLbl)}">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z"/></svg>
            </button>
            <button type="button" class="icon-btn danger${isConfirmingRm ? " confirming" : ""}" data-dl-act="remove" data-id="${esc(d.id)}" title="${esc(rmTitle)}" aria-label="${esc(rmAria)}">
              ${isConfirmingRm ? esc(t("dl.card.cancel_confirm", "Cancel?")) : `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 6 6 18M6 6l12 12"/></svg>`}
            </button>
          </div>
        </div>
        <div class="progress-track ${isIndet ? "indeterminate" : ""} ${isConnecting ? "connecting" : ""} ${isEmpty ? "is-empty" : ""} ${isTiny ? "is-tiny" : ""}" data-role="track">
          <div class="progress-fill" data-role="fill" style="width:${pct.toFixed(1)}%"></div>
        </div>
        <div data-role="chunks-wrap">${chunkStrip}</div>
      </article>`;
  }

  function patchDownloadCard(card, d, queueRanks) {
    const { pct, isConnecting, isIndet, isEmpty, isTiny, pctText } = progressVisualState(d);
    const prevStatus = card.dataset.status;
    const nextCatAttr = d.status === "failed" ? "failed" : (d.category || "other");
    const nextThumb = d.thumbnail || "";
    const nextLive = d.is_live ? "1" : "0";
    const nextCanVerify = canVerifyInApp(d) ? "1" : "0";
    const hasExtracted = d.status === "completed" && !!(d.extracted_dir && String(d.extracted_dir).trim());
    const nextExtracted = hasExtracted ? "1" : "0";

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
    if (prevStatus !== d.status || card.dataset.canVerify !== nextCanVerify) {
      card.className = `dl-card glass-card status-${d.status}${state.inspectedId === d.id ? " inspected" : ""}`;
      card.dataset.status = d.status;
      card.dataset.canVerify = nextCanVerify;
      if (chip) {
        chip.className = `chip status-${d.status}`;
        chip.textContent = statusLabel;
      }
      const pWrap = card.querySelector('[data-role="primary-btn"]');
      if (pWrap) pWrap.innerHTML = primaryActionButtonHtml(d);
      const folderBtn = card.querySelector('[data-dl-act="open-folder"]');
      if (folderBtn) {
        const fl = d.status === "completed" ? t("inspector.show_folder", "Show in Folder") : t("history.open_folder", "Open Folder");
        folderBtn.title = fl;
        folderBtn.setAttribute("aria-label", fl);
      }
    } else if (chip && chip.textContent !== statusLabel) {
      chip.textContent = statusLabel;
    }

    if (card.dataset.hasExtracted !== nextExtracted) {
      card.dataset.hasExtracted = nextExtracted;
      const extWrap = card.querySelector('[data-role="extracted-btn"]');
      if (extWrap) {
        const extLbl = t("dl.card.open_extracted", "Open Extracted Folder");
        extWrap.innerHTML = hasExtracted
          ? `<button type="button" class="icon-btn" data-dl-act="open-extracted" data-id="${esc(d.id)}" title="${esc(extLbl)}" aria-label="${esc(extLbl)}"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 8v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8"/><path d="M1 3h22v5H1z"/><path d="M10 12h4"/></svg></button>`
          : "";
      }
    }

    const qWrap = card.querySelector('[data-role="quota-chip-wrap"]');
    if (qWrap) {
      const nowSec = Date.now() / 1000;
      const quotaRem = d.status === "paused" && d.quota_reset_at > nowSec ? Math.ceil(d.quota_reset_at - nowSec) : 0;
      const existingQBtn = qWrap.querySelector("button[data-quota-reset]");
      if (quotaRem > 0) {
        state.hasRenderedQuotaTimer = true;
        const qText = t("dl.card.resets_in", "Resets in {time}", { time: formatCountdown(quotaRem) });
        if (existingQBtn) {
          existingQBtn.dataset.quotaReset = String(d.quota_reset_at);
          if (existingQBtn.textContent !== qText) existingQBtn.textContent = qText;
        } else {
          qWrap.innerHTML = `<button type="button" class="chip status-quota-wait clickable" data-dl-act="open-quotas" data-id="${esc(d.id)}" data-quota-reset="${esc(d.quota_reset_at)}" title="Click to view Host Quotas">${esc(qText)}</button>`;
        }
      } else if (existingQBtn || qWrap.innerHTML) {
        qWrap.innerHTML = "";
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
      ? `${d.status === "downloading" && !d.total_bytes ? `<span>•</span><span>${esc(t("dl.card.fetching_meta", "Fetching metadata…"))}</span>` : ""}<span>•</span><span>${esc(t("dl.card.swarm_short", "S: {seeders} P: {peers}", { seeders: d.seeders || 0, peers: d.peers || 0 }))}</span>${d.upload_bps > 0 || d.status === "seeding" ? `<span>•</span><span class="dl-meta-mono">↑ ${esc(formatSpeed(d.upload_bps || 0))}</span>` : ""}${d.share_ratio > 0 ? `<span>•</span><span>${esc(t("dl.card.ratio", "Ratio {ratio}", { ratio: Number(d.share_ratio).toFixed(2) }))}</span>` : ""}`
      : "";
    const chunkCountBadge = d.status === "downloading" && d.chunks && d.chunks.length > 1
      ? `<span>•</span><span class="chip chip-chunks" title="${d.chunks.length} parallel connections">${d.chunks.length}×</span>`
      : "";
    const metaEl = card.querySelector('[data-role="meta-row"]');
    if (metaEl) {
      const nextMeta = `
        ${d.status === "downloading" ? `<span class="dl-meta-mono dl-speed-active">${esc(formatSpeed(d.speed_bps))}</span><span>•</span><span class="dl-meta-mono dl-eta-active">${esc(t("dl.card.eta", "ETA {time}", { time: formatEta(d.eta_seconds) }))}</span><span>•</span>` : ""}
        <span class="dl-meta-mono">${esc(sizeStr)}</span>
        <span>•</span>
        <span>${esc(d.package_name)}</span>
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
        rmBtn.setAttribute("aria-label", wantConfirm ? t("dl.card.cancel_confirm", "Cancel?") : t("ctx.remove_list", "Remove from List"));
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
      trackEl.classList.toggle("is-tiny", isTiny);
    }

    const fillEl = card.querySelector('[data-role="fill"]');
    if (fillEl) fillEl.style.width = `${pct.toFixed(1)}%`;

    const chunksWrap = card.querySelector('[data-role="chunks-wrap"]');
    if (chunksWrap) {
      if (d.chunks && d.chunks.length > 1 && d.status !== "completed" && d.status !== "extracting") {
        const spans = d.chunks.map((c) => Math.max(1, Number(c.end || 0) - Number(c.start || 0) + 1));
        const totalSpan = spans.reduce((a, b) => a + b, 0) || 1;
        const cols = spans.map((s) => `${Math.max(0.02, (s / totalSpan) * 100).toFixed(2)}fr`).join(" ");
        const stripEl = chunksWrap.querySelector(".chunk-strip");
        const existingSegs = chunksWrap.querySelectorAll(".chunk-seg-fill");
        const existingParents = chunksWrap.querySelectorAll(".chunk-seg");
        if (stripEl && existingSegs.length === d.chunks.length) {
          stripEl.classList.toggle("dense", d.chunks.length > 12);
          if (stripEl.style.gridTemplateColumns !== cols) {
            stripEl.style.gridTemplateColumns = cols;
          }
          const isDl = d.status === "downloading";
          d.chunks.forEach((c, idx) => {
            const span = spans[idx];
            const done = Math.max(0, Math.min(span, Number(c.current || 0) - Number(c.start || 0)));
            const cpct = Math.max(0, Math.min(100, (done / span) * 100));
            existingSegs[idx].style.width = `${cpct.toFixed(1)}%`;
            existingSegs[idx].classList.toggle("is-done", cpct >= 99.9);
            existingSegs[idx].classList.toggle("is-active", isDl && cpct > 0 && cpct < 99.9);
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
      if (state.filterCategory !== "all" && normalizeCategory(d.category) !== state.filterCategory) return false;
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
          ${hasFilteredItems ? "" : `
          <div class="empty-capabilities" aria-hidden="true">
            <span class="empty-cap-pill">HTTP 32×</span>
            <span class="empty-cap-pill">MEGA</span>
            <span class="empty-cap-pill">BitTorrent</span>
            <span class="empty-cap-pill">yt-dlp</span>
            <span class="empty-cap-pill">Auto-Extract</span>
          </div>
          <div class="empty-kbd-hint">${esc(t("dl.empty.kbd_hint", "Press"))} <kbd>Ctrl+K</kbd> ${esc(t("dl.empty.kbd_hint_tail", "for Command Palette"))}</div>`}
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
            <button type="button" class="icon-btn danger" data-grab-rm="${esc(g.id)}" title="${esc(t("ctx.remove_grabber", "Remove"))}" aria-label="${esc(t("ctx.remove_grabber", "Remove"))}">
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
        <input type="checkbox" class="grab-checkbox" data-grab-sel="${esc(g.id)}" aria-label="Select ${esc(g.filename || g.url || "item")}" ${g.selected ? "checked" : ""} />
        <div class="cat-thumb">${thumbHtml}</div>
        <div class="grab-fields">
          <div class="grab-title-wrap">
            <input type="text" class="grab-name-input" data-grab-name="${esc(g.id)}" aria-label="Filename for ${esc(g.filename || g.url || "item")}" value="${esc(g.filename)}" />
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
          <button type="button" class="icon-btn" data-grab-start-one="${esc(g.id)}" title="Download this item immediately" aria-label="Download this item immediately">
            <svg viewBox="0 0 24 24" fill="currentColor"><path d="M8 5v14l11-7z"/></svg>
          </button>
          <button type="button" class="icon-btn" data-grab-dir="${esc(g.id)}" title="Save folder: ${esc(g.save_dir || state.settings.download_dir)}" aria-label="${esc(t("ctx.set_save_folder", "Set Save Folder…"))}">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z"/></svg>
          </button>
          <button type="button" class="icon-btn danger" data-grab-rm="${esc(g.id)}" title="${esc(t("ctx.remove_grabber", "Remove"))}" aria-label="${esc(t("ctx.remove_grabber", "Remove"))}">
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
    const closeGrabberSelectPortalIfOwned = () => {
      const curSelectTrigger = getActiveSelectTrigger();
      if (curSelectTrigger && container.contains(curSelectTrigger)) {
        closeSelectPortal();
      }
    };

    const setEmptyGrabberHtml = (emptyHtml) => {
      const emptySig = `empty@@${emptyHtml}`;
      if (!force && state.renderedGrabberDomSig === emptySig && container.children && container.children.length > 0) {
        return;
      }
      closeGrabberSelectPortalIfOwned();
      state.renderedGrabberDomSig = emptySig;
      if (container.dataset) container.dataset.structSig = "";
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
        const pkgChipText = `${selectedInPkg > 0 && selectedInPkg < readyItems.length ? `${selectedInPkg}/${readyItems.length} • ` : ""}${t("grabber.pkg_files", "{count} files", { count: items.length })}${totalBytes > 0 ? ` • ${items.some((i) => i.size_estimated) ? "~" : ""}${formatBytes(totalBytes)}` : ""}`;
        htmlParts.push(`
          <section class="pkg-group grabber-pkg glass-surface ${collapsed ? "collapsed" : ""}" data-pkg="${esc(pkgName)}">
            <div class="pkg-header" data-pkg-toggle="${esc(pkgName)}" tabindex="0" role="button" aria-expanded="${collapsed ? "false" : "true"}">
              <svg class="pkg-chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="m6 9 6 6 6-6" stroke-linecap="round"/></svg>
              <input type="checkbox" class="grab-checkbox" data-pkg-check="${esc(pkgName)}" aria-label="Select all in ${esc(pkgName)}" ${allChecked ? "checked" : ""} ${readyItems.length === 0 ? "disabled" : ""} />
              <span class="pkg-title" title="${esc(pkgName)}">${esc(pkgName)}</span>
              <span class="chip" data-pkg-chip="${esc(pkgName)}">${esc(pkgChipText)}</span>
              ${readyItems.length > 0 ? `<button class="icon-btn" data-pkg-start="${esc(pkgName)}" title="${pkgStartTip}" aria-label="${pkgStartTip}" type="button"><svg viewBox="0 0 24 24" fill="currentColor"><path d="M8 5v14l11-7z"/></svg></button>` : ""}
              <button class="icon-btn" data-pkg-dir="${esc(pkgName)}" title="${pkgDirTip}" aria-label="${pkgDirTip}" type="button">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z"/></svg>
              </button>
              <button class="icon-btn danger" data-pkg-rm="${esc(pkgName)}" title="${pkgRmTip}" aria-label="${pkgRmTip}" type="button">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 6 6 18M6 6l12 12"/></svg>
              </button>
            </div>
            <div class="pkg-items">
              ${items.map(buildGrabberRowHtml).join("")}
            </div>
          </section>`);
      }
    }

    const structSig = `${state.lastAppliedEffLang}|${gq}|${state.grabbed.length > 1 ? "M" : "S"}|${state.settings.download_dir || ""}|` +
      Array.from(groups.entries()).map(([pkgName, items]) => {
        return `${pkgName}:` + items.map((g) => [
          g.id, g.status, g.filename, g.url, g.category, g.engine, g.can_open_browser ? 1 : 0,
          g.is_live ? 1 : 0, g.was_live ? 1 : 0, g.selected_format, g.selected_container, g.selected_codec,
          g.live_from_start ? 1 : 0, g.size_bytes, g.size_estimated ? 1 : 0, g.save_dir, g.error, g.route_id, g.route_label,
          g.speed_tier, g.bitrate_kbps, g.fps, g.duration, g.thumbnail,
          (g.formats || []).map((f) => `${f.id}:${f.label || ""}:${f.available === false ? 0 : 1}`).join(","),
          (g.available_containers || []).map((c) => `${c.id}:${c.label || ""}`).join(","),
          (g.available_codecs || []).map((c) => `${c.id}:${c.label || ""}`).join(","),
        ].join("\x1f")).join("\x1e");
      }).join("\x1d");

    const nextHtml = htmlParts.join("");
    const nextDomSig = `${nextHtml}@@${Array.from(partialPackages).join("|")}`;
    if (!force && state.renderedGrabberDomSig === nextDomSig && container.children && container.children.length > 0) {
      const byId = new Map(state.grabbed.map((g) => [g.id, g]));
      container.querySelectorAll("[data-grab-name]").forEach((inp) => {
        if (document.activeElement === inp) return;
        const g = byId.get(inp.dataset.grabName);
        if (g && typeof g.filename === "string" && inp.value !== g.filename) {
          inp.value = g.filename;
        }
      });
      return;
    }
    if (!force && container.dataset && container.dataset.structSig === structSig && container.children && container.children.length > 0) {
      // Only selection checkboxes / package selection summary / collapse state changed: patch in place to preserve focus & scroll!
      const byId = new Map(visibleGrabbed.map((g) => [g.id, g]));
      container.querySelectorAll("[data-grab-sel]").forEach((chk) => {
        const g = byId.get(chk.dataset.grabSel);
        if (g) chk.checked = !!g.selected;
      });
      for (const [pkgName, items] of groups.entries()) {
        if (items.length <= 1) continue;
        const isCollapsed = state.collapsedPackages.has(pkgName);
        const pkgGrp = container.querySelector(`.pkg-group[data-pkg="${cssEsc(pkgName)}"]`);
        if (pkgGrp) {
          pkgGrp.classList.toggle("collapsed", isCollapsed);
          const pkgHdr = pkgGrp.querySelector("[data-pkg-toggle]");
          if (pkgHdr) pkgHdr.setAttribute("aria-expanded", isCollapsed ? "false" : "true");
        }
        const readyItems = items.filter((i) => i.status !== "error");
        const selectedInPkg = readyItems.filter((i) => i.selected).length;
        const allChecked = readyItems.length > 0 && selectedInPkg === readyItems.length;
        const totalBytes = items.reduce((acc, i) => acc + (i.size_bytes || 0), 0);
        const pkgChk = container.querySelector(`[data-pkg-check="${cssEsc(pkgName)}"]`);
        if (pkgChk) {
          pkgChk.checked = allChecked;
          pkgChk.indeterminate = partialPackages.has(pkgName);
        }
        const pkgChip = container.querySelector(`[data-pkg-chip="${cssEsc(pkgName)}"]`);
        if (pkgChip) {
          pkgChip.textContent = `${selectedInPkg > 0 && selectedInPkg < readyItems.length ? `${selectedInPkg}/${readyItems.length} • ` : ""}${t("grabber.pkg_files", "{count} files", { count: items.length })}${totalBytes > 0 ? ` • ${items.some((i) => i.size_estimated) ? "~" : ""}${formatBytes(totalBytes)}` : ""}`;
        }
      }
      state.renderedGrabberDomSig = nextDomSig;
      return;
    }
    closeGrabberSelectPortalIfOwned();
    state.renderedGrabberDomSig = nextDomSig;
    if (container.dataset) container.dataset.structSig = structSig;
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
      if (state.filterCategory !== "all" && normalizeCategory(d.category) !== state.filterCategory) return false;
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
      completed.map((d) => `${d.id}:${d.filename}:${d.total_bytes}:${d.completed_at}:${d.save_dir}:${d.extracted_dir || ""}:${needsArchivePassword(d) ? 1 : 0}:${d.route_id || ""}:${d.route_label || ""}:${d.error || ""}`).join(",");
    if (sig === state.renderedHistorySig) return;
    state.renderedHistorySig = sig;
    const prevScroll = state.activeView === "history" ? (container.scrollTop || 0) : 0;

    if (!completed.length) {
      const hasFiltered = allCompleted.length > 0;
      container.innerHTML = `
        <div class="empty-state glass-surface">
          <div class="empty-orb">${categoryIcon("archive")}</div>
          <h3>${esc(hasFiltered ? t("history.empty_filtered_title", "No Matching Completed Downloads") : t("history.empty_title", "No Completed Downloads Yet"))}</h3>
          <p>${esc(hasFiltered
            ? t("history.empty_filtered_desc", "No finished transfers match the active category or search query.")
            : t("history.empty_desc", "Finished transfers will appear here with quick open, SHA-256 checksum verification, folder reveal, and re-download controls."))}</p>
          ${hasFiltered ? `<div class="empty-actions"><button class="glass-btn subtle" data-hist-empty-act="clear-search" type="button">${esc(t("history.clear_filter", "Clear Filter"))}</button></div>` : ""}
        </div>`;
      return;
    }

    container.innerHTML = completed.map((d) => `
      <div class="grab-card glass-card${state.inspectedId === d.id ? " inspected" : ""}" tabindex="0" data-id="${esc(d.id)}" data-history-card="1" data-category="${esc(d.category)}">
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
          <button type="button" class="glass-btn subtle" data-dl-act="open-file" data-id="${esc(d.id)}">${esc(t("history.open_btn", "Open"))}</button>
          <button type="button" class="icon-btn" data-dl-act="open-folder" data-id="${esc(d.id)}" title="${esc(t("history.open_folder", "Open Folder"))}" aria-label="${esc(t("history.open_folder", "Open Folder"))}">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z"/></svg>
          </button>
          ${d.extracted_dir ? `<button type="button" class="icon-btn hist-sec-btn" data-dl-act="open-extracted" data-id="${esc(d.id)}" title="${esc(t("dl.card.open_extracted", "Open Extracted Folder"))}" aria-label="${esc(t("dl.card.open_extracted", "Open Extracted Folder"))}"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 8v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8"/><path d="M1 3h22v5H1z"/><path d="M10 12h4"/></svg></button>` : ""}
          <button type="button" class="icon-btn hist-sec-btn" data-dl-act="inspect" data-id="${esc(d.id)}" title="${esc(t("ctx.inspect_sha", "Inspect & Verify SHA-256"))}" aria-label="${esc(t("ctx.inspect_sha", "Inspect & Verify SHA-256"))}">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
          </button>
          <button type="button" class="icon-btn hist-sec-btn" data-dl-act="redownload" data-id="${esc(d.id)}" title="${esc(t("inspector.redownload", "Re-download"))}" aria-label="${esc(t("inspector.redownload", "Re-download"))}">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/></svg>
          </button>
          <button type="button" class="icon-btn hist-sec-btn" data-dl-act="copy-url" data-id="${esc(d.id)}" title="${esc(t("ctx.copy_url", "Copy URL"))}" aria-label="${esc(t("ctx.copy_url", "Copy URL"))}">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
          </button>
          <button type="button" class="icon-btn danger hist-sec-btn" data-dl-act="remove" data-id="${esc(d.id)}" title="${esc(t("ctx.remove_history", "Remove from History"))}" aria-label="${esc(t("ctx.remove_history", "Remove from History"))}">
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
    const isDl = item.status === "downloading";
    return `<div class="insp-block" id="insp-chunks-block">
      <div class="insp-label">${esc(t("inspector.parallel_chunks", "Parallel Chunk Connections ({count})", { count: item.chunks.length }))}</div>
      <div class="chunk-bars-list" id="insp-chunks">
        ${item.chunks.map((c, idx) => {
          const start = Number(c.start || 0);
          const end = Number(c.end || 0);
          const cur = Number(c.current || 0);
          const span = Math.max(1, end - start + 1);
          const cpct = Math.max(0, Math.min(100, ((cur - start) / span) * 100));
          const fillCls = cpct >= 99.9 ? " is-done" : (isDl && cpct > 0 ? " is-active" : "");
          const num = (c.id !== undefined ? c.id : idx) + 1;
          return `<div class="chunk-bar-row">
            <span class="chunk-label">${esc(t("inspector.chunk_num", "Chunk {num}", { num }))}</span>
            <div class="progress-track"><div class="progress-fill${fillCls}" style="width:${cpct.toFixed(1)}%"></div></div>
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

  // Below 1261px the Inspector floats over the stage like a dialog: move focus into it on
  // open and give focus back to the opener (card / button) when it closes.
  let inspectorOpenerEl = null;
  const isFloatingInspector = () => typeof window.innerWidth === "number" && window.innerWidth <= 1260;

  function restoreInspectorFocus(drawer, wasHidden) {
    if (wasHidden) return;
    const opener = inspectorOpenerEl;
    inspectorOpenerEl = null;
    const ae = document.activeElement;
    const focusInside = !!(ae && drawer && typeof drawer.contains === "function" && drawer.contains(ae));
    if (!focusInside && !isFloatingInspector()) return;
    if (opener && opener.isConnected !== false && opener.offsetParent !== null && typeof opener.focus === "function") {
      try {
        opener.focus({ preventScroll: true });
      } catch (_) {}
    }
  }

  function captureInspectorOpener(drawer) {
    const ae = document.activeElement;
    const inside = !!(ae && typeof drawer.contains === "function" && drawer.contains(ae));
    inspectorOpenerEl = ae && ae !== document.body && !inside ? ae : null;
    if (!isFloatingInspector()) return;
    const closeBtn = $("#btn-close-inspector");
    if (closeBtn && typeof closeBtn.focus === "function") {
      try {
        closeBtn.focus({ preventScroll: true });
      } catch (_) {}
    }
  }

  function renderInspector(forceRebuild = false) {
    syncInspectedCardHighlight();
    const drawer = $("#inspector-drawer");
    const backdrop = $("#inspector-backdrop");
    const footerEl = $("#inspector-footer");
    const wasHidden = drawer.classList.contains("hidden");
    if (!state.inspectedId) {
      clearDeleteConfirmTimer();
      state.renderedInspectorId = null;
      state.renderedInspectorStatus = null;
      state.renderedInspectorHasExt = false;
      state.renderedInspectorHasQuota = false;
      state.deleteConfirmId = null;
      drawer.classList.add("hidden");
      if (backdrop) backdrop.classList.add("hidden");
      if (footerEl) {
        footerEl.classList.add("hidden");
        footerEl.innerHTML = "";
      }
      document.documentElement.classList.remove("inspector-docked");
      restoreInspectorFocus(drawer, wasHidden);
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
      state.renderedInspectorHasExt = false;
      state.renderedInspectorHasQuota = false;
      drawer.classList.add("hidden");
      if (backdrop) backdrop.classList.add("hidden");
      if (footerEl) {
        footerEl.classList.add("hidden");
        footerEl.innerHTML = "";
      }
      document.documentElement.classList.remove("inspector-docked");
      restoreInspectorFocus(drawer, wasHidden);
      return;
    }
    drawer.classList.remove("hidden");
    if (backdrop) backdrop.classList.remove("hidden");
    document.documentElement.classList.add("inspector-docked");
    if (wasHidden) captureInspectorOpener(drawer);
    const fnEl = $("#insp-filename");
    fnEl.textContent = item.filename;
    fnEl.title = item.filename;

    const queueRanks = getQueuedRankMap();
    const statusUpper = downloadStatusLabel(item, queueRanks).toUpperCase();
    const qualSuffix = item.quality_label && String(item.quality_label).trim() ? ` (${item.quality_label})` : "";
    const nowSecInsp = Date.now() / 1000;
    const quotaRemInsp = item.status === "paused" && Number(item.quota_reset_at || 0) > nowSecInsp
      ? Math.ceil(Number(item.quota_reset_at) - nowSecInsp)
      : 0;
    const hasQuotaInsp = quotaRemInsp > 0;
    const { pct, isConnecting, isIndet, isEmpty, isTiny, pctText } = progressVisualState(item);
    const mediaProfileStr = [
      item.container && item.container !== "auto" ? item.container.toUpperCase() : "",
      item.codec && item.codec !== "auto" ? item.codec.toUpperCase() : "",
      formatBitrate(item.bitrate_kbps),
    ].filter(Boolean).join(" • ");
    const showChunks = !!(item.chunks && item.chunks.length > 1 && item.status !== "completed" && item.status !== "extracting");
    const showVerifyInsp = (item.engine === "webkit" && ["paused", "failed"].includes(item.status))
      || (item.status === "failed" && canVerifyInApp(item));
    const hasShaInsp = !!(item.status === "completed" && item.sha256);
    const hasExtInsp = !!(item.status === "completed" && item.extracted_dir && String(item.extracted_dir).trim());

    if (
      !forceRebuild &&
      state.renderedInspectorId === item.id &&
      state.renderedInspectorStatus === item.status &&
      state.renderedInspectorCanVerify === showVerifyInsp &&
      state.renderedInspectorHasSha === hasShaInsp &&
      state.renderedInspectorHasExt === hasExtInsp &&
      state.renderedInspectorHasQuota === hasQuotaInsp
    ) {
      const statusEl = $("#insp-status-val");
      const engineMetaEl = $("#insp-engine-meta");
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
      const quotaChipEl = $("#insp-quota-chip");
      if (statusEl) {
        statusEl.className = `chip status-${item.status}`;
        statusEl.textContent = statusUpper;
      }
      if (engineMetaEl) {
        engineMetaEl.textContent = `${engineLabel(item)}${qualSuffix}`;
      }
      if (quotaChipEl && hasQuotaInsp) {
        state.hasRenderedQuotaTimer = true;
        quotaChipEl.dataset.quotaReset = String(item.quota_reset_at);
        const qText = t("dl.card.resets_in", "Resets in {time}", { time: formatCountdown(quotaRemInsp) });
        if (quotaChipEl.textContent !== qText) quotaChipEl.textContent = qText;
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
          ? `${formatSpeed(item.speed_bps)} • ${t("dl.card.eta", "ETA {time}", { time: formatEta(item.eta_seconds) })}`
          : item.status === "seeding"
            ? `↑ ${formatSpeed(item.upload_bps || 0)} • ${t("dl.card.ratio", "Ratio {ratio}", { ratio: Number(item.share_ratio || 0).toFixed(2) })}`
            : "";
      }
      if (swarmEl && item.engine === "torrent") {
        swarmEl.textContent = formatSwarmStats(item);
      }
      if (inspPctEl) inspPctEl.textContent = pctText;
      if (inspTrackEl) {
        inspTrackEl.className = `progress-track insp-progress-track status-${item.status}${isIndet ? " indeterminate" : ""}${isConnecting ? " connecting" : ""}${isEmpty ? " is-empty" : ""}${isTiny ? " is-tiny" : ""}`;
      }
      if (inspFillEl) inspFillEl.style.width = `${pct.toFixed(1)}%`;

      // Patch chunk bars in place (even when Stream-First scales chunk count!) without disturbing scroll or inputs
      const chunksSlot = $("#insp-chunks-slot");
      if (showChunks) {
        const labels = $$("#insp-chunks .chunk-label");
        const fills = $$("#insp-chunks .progress-fill");
        const pcts = $$("#insp-chunks .chunk-pct");
        if (fills.length === item.chunks.length) {
          const isDlChunk = item.status === "downloading";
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
            fills[idx].classList.toggle("is-done", cpct >= 99.9);
            fills[idx].classList.toggle("is-active", isDlChunk && cpct > 0 && cpct < 99.9);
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
    state.renderedInspectorHasExt = hasExtInsp;
    state.renderedInspectorHasQuota = hasQuotaInsp;
    const chunksHtml = buildInspectorChunksBlockHtml(item);

    const shaVerifyBadge = shaBadgeHtml(item.sha256, state.shaExpected);
    const shaBlock = item.status === "completed"
      ? `<div class="insp-block">
           <div class="insp-label">${esc(t("inspector.sha_title", "SHA-256 Integrity Checksum"))}</div>
           ${item.sha256
             ? `<div class="sha-hash-box">${esc(item.sha256)}</div>
                <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
                  <button type="button" class="glass-btn subtle compact-btn" id="btn-insp-copy-sha">${esc(t("inspector.sha_copy", "Copy Hash"))}</button>
                  <span id="insp-sha-badge">${shaVerifyBadge}</span>
                </div>
                <input type="text" class="glass-input" id="insp-sha-expected" placeholder="${esc(t("inspector.sha_placeholder", "Paste expected SHA-256 to compare…"))}" value="${esc(state.shaExpected)}" style="margin-top:4px;font-size:12px" />`
             : `<button type="button" class="glass-btn subtle" id="btn-insp-calc-sha" ${state.shaComputingIds.has(item.id) ? "disabled" : ""}>
                  ${esc(state.shaComputingIds.has(item.id) ? t("inspector.sha_computing", "Computing SHA-256…") : t("inspector.sha_compute", "Compute SHA-256 Checksum"))}
                </button>`}
         </div>`
      : "";

    const errorBlock = `<div class="insp-block${item.error ? "" : " hidden"}" id="insp-error-block">
           <div class="insp-label">${esc(t("inspector.error_details", "Error Details"))}</div>
           <div class="insp-value" id="insp-error-val" style="color:var(--accent-rose)">${esc(redactProxyDisplay(item.error || ""))}</div>
         </div>`;

    if (hasQuotaInsp) state.hasRenderedQuotaTimer = true;
    const quotaBlock = hasQuotaInsp
      ? `<div class="insp-block" id="insp-quota-block">
           <div class="insp-block-head">
             <div class="insp-label">${esc(t("inspector.quota_cooldown", "Host Quota Cooldown"))}</div>
             <button type="button" class="glass-btn subtle compact-btn" id="btn-insp-open-quotas">${esc(t("inspector.view_quotas", "Host Quotas →"))}</button>
           </div>
           <div class="insp-value">
             <span class="chip status-quota-wait" id="insp-quota-chip" data-quota-reset="${esc(item.quota_reset_at)}">${esc(t("dl.card.resets_in", "Resets in {time}", { time: formatCountdown(quotaRemInsp) }))}</span>
           </div>
         </div>`
      : "";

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
      <div class="insp-hero">
        <div class="insp-hero-head">
          <div class="insp-status-line">
            <span class="chip status-${esc(item.status)}" id="insp-status-val">${esc(statusUpper)}</span>
            <span class="insp-engine-meta" id="insp-engine-meta">${esc(engineLabel(item))}${esc(qualSuffix)}</span>
          </div>
          <span class="dl-meta-mono insp-hero-pct" id="insp-progress-pct">${esc(pctText)}</span>
        </div>
        <div class="insp-hero-metrics">
          <span class="dl-meta-mono insp-bytes" id="insp-bytes-val">${esc(formatBytes(item.downloaded_bytes))} / ${item.total_bytes > 0 ? esc(formatBytes(item.total_bytes)) : esc(t("common.unknown", "Unknown"))}</span>
          <span class="dl-meta-mono insp-speed-eta" id="insp-speed-eta">${item.status === "downloading" ? `${esc(formatSpeed(item.speed_bps))} • ${esc(t("dl.card.eta", "ETA {time}", { time: formatEta(item.eta_seconds) }))}` : item.status === "seeding" ? `↑ ${esc(formatSpeed(item.upload_bps || 0))} • ${esc(t("dl.card.ratio", "Ratio {ratio}", { ratio: Number(item.share_ratio || 0).toFixed(2) }))}` : ""}</span>
        </div>
        <div class="progress-track insp-progress-track status-${esc(item.status)} ${isIndet ? "indeterminate" : ""} ${isConnecting ? "connecting" : ""} ${isEmpty ? "is-empty" : ""} ${isTiny ? "is-tiny" : ""}" id="insp-progress-track">
          <div class="progress-fill" id="insp-progress-fill" style="width:${pct.toFixed(1)}%"></div>
        </div>
      </div>
      ${quotaBlock}
      ${routeBlock}
      ${errorBlock}
      ${lockBlock}
      ${torrentBlock}
      <div class="insp-block${mediaProfileStr ? "" : " hidden"}" id="insp-media-block">
        <div class="insp-label">${esc(t("inspector.media_profile", "Media Stream Profile"))}</div>
        <div class="insp-value" id="insp-media-val">${esc(mediaProfileStr)}</div>
      </div>
      <div class="insp-block">
        <div class="insp-block-head">
          <div class="insp-label">${esc(t("inspector.source_url", "Source URL"))}</div>
          <button type="button" class="glass-btn subtle compact-btn" id="btn-insp-copy">${esc(t("inspector.copy_url", "Copy URL"))}</button>
        </div>
        <div class="insp-value insp-url-val" title="${esc(item.url)}">${esc(item.url)}</div>
      </div>
      <div class="insp-block">
        <div class="insp-block-head">
          <div class="insp-label">${esc(t("inspector.destination", "Destination"))}</div>
          <button type="button" class="glass-btn subtle compact-btn" id="btn-insp-copy-path">${esc(t("inspector.copy_path", "Copy Path"))}</button>
        </div>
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
        ${hasExtInsp ? `<button class="glass-btn subtle compact-btn" id="btn-insp-open-extracted" type="button">${esc(t("dl.card.open_extracted", "Open Extracted"))}</button>` : ""}
        ${["downloading", "queued"].includes(item.status) ? `<button class="glass-btn subtle compact-btn" id="btn-insp-pause" type="button">${esc(t("inspector.pause", "Pause"))}</button>` : ""}
        ${item.status === "seeding" ? `<button class="glass-btn subtle compact-btn" id="btn-insp-stop-seeding" type="button">${esc(t("dl.card.stop_seeding", "Stop Seeding"))}</button>` : ""}
        ${item.status === "paused" && item.engine !== "webkit" ? `<button class="glass-btn primary compact-btn" id="btn-insp-resume" type="button">${esc(t("inspector.resume", "Resume"))}</button>` : ""}
        ${item.status === "failed" && item.engine !== "webkit" ? `<button class="glass-btn primary compact-btn" id="btn-insp-retry" type="button">${esc(t("inspector.retry", "Retry"))}</button>` : ""}
        <button class="glass-btn subtle compact-btn" id="btn-insp-open-folder" type="button">${esc(t("inspector.show_folder", "Show in Folder"))}</button>
        ${["queued", "paused"].includes(item.status) && item.engine !== "webkit" ? `<button class="glass-btn subtle compact-btn" id="btn-insp-force" type="button">${esc(t("inspector.force_start", "Force Start"))}</button>` : ""}
        ${showVerifyInsp ? `<button class="glass-btn primary compact-btn" id="btn-insp-verify-app" type="button">${esc(t("dl.card.verify_in_app", "Verify in App"))}</button>` : ""}
        <button class="glass-btn subtle compact-btn" id="btn-insp-redownload" type="button">${esc(t("inspector.redownload", "Re-download"))}</button>
      </div>
      <div class="inspector-footer-danger">
        <button class="glass-btn btn-danger-outline compact-btn" id="btn-insp-delete-disk" type="button">${esc(confirmDelete ? t("inspector.confirm_delete", "Confirm Delete File?") : t("inspector.delete_file", "Delete File"))}</button>
      </div>`;
    if (footerEl) {
      footerEl.innerHTML = controlsHtml;
      footerEl.classList.remove("hidden");
    } else {
      bodyEl.insertAdjacentHTML("beforeend", `<div class="insp-block">${controlsHtml}</div>`);
    }

    // Handlers resolve the live item at click time: fast-path renders (renames, new errors)
    // don't rebuild the footer, so the `item` captured here can go stale.
    const liveItem = () => state.downloads.find((d) => d.id === item.id) || item;
    const openQuotasInspBtn = $("#btn-insp-open-quotas");
    if (openQuotasInspBtn) {
      openQuotasInspBtn.onclick = () => switchView("quotas");
    }
    const copyBtn = $("#btn-insp-copy");
    if (copyBtn) {
      copyBtn.onclick = () => {
        const cur = liveItem();
        callBackend("copy_text", { text: cur.url })
          .then(() => showToast(t("toast.copied", "Copied"), t("toast.url_copied", "URL copied to clipboard"), "success"))
          .catch((err) => showToast("Copy Failed", err.message, "error"));
      };
    }
    const copyPathBtn = $("#btn-insp-copy-path");
    if (copyPathBtn) {
      copyPathBtn.onclick = () => {
        const cur = liveItem();
        callBackend("copy_text", { text: joinSavePath(cur.save_dir, cur.filename) })
          .then(() => showToast(t("toast.copied", "Copied"), t("inspector.path_copied", "Destination path copied to clipboard"), "success"))
          .catch((err) => showToast("Copy Failed", err.message, "error"));
      };
    }
    const openExtBtn = $("#btn-insp-open-extracted");
    if (openExtBtn) {
      openExtBtn.onclick = () => {
        const cur = liveItem();
        callBackend("open_folder", { path: cur.extracted_dir || downloadFolderTarget(cur), id: cur.id, extracted: true }).catch((err) =>
          showToast("Open Folder Failed", err.message, "error")
        );
      };
    }
    const pauseInspBtn = $("#btn-insp-pause");
    if (pauseInspBtn) {
      pauseInspBtn.onclick = () => {
        const cur = liveItem();
        callBackend("download_pause", { id: cur.id }).catch((err) => showToast("Pause Failed", err.message, "error"));
      };
    }
    const stopSeedInspBtn = $("#btn-insp-stop-seeding");
    if (stopSeedInspBtn) {
      stopSeedInspBtn.onclick = () => {
        const cur = liveItem();
        callBackend("torrent_stop_seeding", { id: cur.id }).catch((err) => showToast("Stop Seeding Failed", err.message, "error"));
      };
    }
    const resumeInspBtn = $("#btn-insp-resume");
    if (resumeInspBtn) {
      resumeInspBtn.onclick = () => {
        const cur = liveItem();
        callBackend("download_resume", { id: cur.id }).catch((err) => showToast("Resume Failed", err.message, "error"));
      };
    }
    const retryInspBtn = $("#btn-insp-retry");
    if (retryInspBtn) {
      retryInspBtn.onclick = () => {
        const cur = liveItem();
        callBackend("download_retry", { id: cur.id }).catch((err) => showToast("Retry Failed", err.message, "error"));
      };
    }
    const openFileBtn = $("#btn-insp-open-file");
    if (openFileBtn) {
      openFileBtn.onclick = () => {
        const cur = liveItem();
        callBackend("open_file", { path: joinSavePath(cur.save_dir, cur.filename), id: cur.id }).catch((err) =>
          showToast("Open Failed", err.message, "error")
        );
      };
    }
    const openDirBtn = $("#btn-insp-open-folder");
    if (openDirBtn) {
      openDirBtn.onclick = () => {
        const cur = liveItem();
        callBackend("open_folder", { path: downloadFolderTarget(cur), id: cur.id }).catch((err) =>
          showToast("Open Folder Failed", err.message, "error")
        );
      };
    }
    const calcShaBtn = $("#btn-insp-calc-sha");
    if (calcShaBtn) {
      calcShaBtn.onclick = () => {
        const cur = liveItem();
        const hashId = cur.id;
        if (state.shaComputingIds.has(hashId)) return;
        state.shaComputingIds.add(hashId);
        // Update button in place so focus is never lost while SHA-256 computes
        calcShaBtn.disabled = true;
        calcShaBtn.textContent = t("inspector.sha_computing", "Computing SHA-256…");
        const settle = () => {
          state.shaComputingIds.delete(hashId);
          if (state.inspectedId === hashId) renderInspector(true);
        };
        callBackend("download_compute_sha256", { id: hashId })
          .then((res) => {
            const target = state.downloads.find((d) => d.id === hashId);
            if (target && res && res.sha256) target.sha256 = res.sha256;
            settle();
          })
          .catch((err) => {
            settle();
            showToast("Checksum Error", err.message, "error");
          });
      };
    }
    const copyShaBtn = $("#btn-insp-copy-sha");
    if (copyShaBtn) {
      copyShaBtn.onclick = () => {
        const cur = liveItem();
        callBackend("copy_text", { text: cur.sha256 })
          .then(() => showToast(t("toast.copied", "Copied"), t("toast.sha_copied", "SHA-256 digest copied to clipboard"), "success"))
          .catch((err) => showToast("Copy Failed", err.message, "error"));
      };
    }
    const shaExpIn = $("#insp-sha-expected");
    if (shaExpIn) {
      shaExpIn.oninput = (ev) => {
        state.shaExpected = ev.target.value;
        const badgeEl = $("#insp-sha-badge");
        const cur = liveItem();
        if (badgeEl) badgeEl.innerHTML = shaBadgeHtml(cur.sha256, state.shaExpected);
      };
    }
    const forceBtn = $("#btn-insp-force");
    if (forceBtn) {
      forceBtn.onclick = () => {
        const cur = liveItem();
        callBackend("download_force_start", { id: cur.id })
          .then(() => showToast("Force Started", `Starting ${cur.filename} immediately`, "info"))
          .catch((err) => showToast("Force Start Failed", err.message, "error"));
      };
    }
    const verifyInspBtn = $("#btn-insp-verify-app");
    if (verifyInspBtn) {
      verifyInspBtn.onclick = () => {
        const cur = liveItem();
        callBackend("capture_open_url", {
          url: cur.url,
          download_id: cur.id,
          save_dir: cur.save_dir,
          error: cur.error || "",
          hidden_first: true,
        }).catch((err) => showToast("Capture Failed", err.message, "error"));
      };
    }
    const redlBtn = $("#btn-insp-redownload");
    if (redlBtn) {
      redlBtn.onclick = () => {
        const cur = liveItem();
        callBackend("download_redownload", { id: cur.id })
          .then(() => showToast("Queued", `Re-downloading ${cur.filename}`, "info", { onClick: () => switchView("downloads"), hint: t("toast.hint_view_downloads", "Click to view Downloads →") }))
          .catch((err) => showToast("Re-download Failed", err.message, "error"));
      };
    }
    const inspLockBtn = $("#btn-insp-archive-pw");
    if (inspLockBtn) {
      inspLockBtn.onclick = () => openArchivePasswordModal(liveItem().id);
    }
    const delBtn = $("#btn-insp-delete-disk");
    if (delBtn) {
      delBtn.onclick = () => {
        const cur = liveItem();
        if (state.deleteConfirmId !== cur.id) {
          clearDeleteConfirmTimer();
          state.deleteConfirmId = cur.id;
          // Patch button label in place so keyboard focus stays on the armed confirmation button
          delBtn.textContent = t("inspector.confirm_delete", "Confirm Delete File?");
          delBtn.classList.add("confirming");
          state.deleteConfirmTimer = setTimeout(() => {
            state.deleteConfirmTimer = null;
            if (state.deleteConfirmId === cur.id) {
              state.deleteConfirmId = null;
              const liveDel = $("#btn-insp-delete-disk");
              if (liveDel && state.inspectedId === cur.id) {
                liveDel.textContent = t("inspector.delete_file", "Delete File");
                liveDel.classList.remove("confirming");
              }
            }
          }, 4000);
          return;
        }
        clearDeleteConfirmTimer();
        state.deleteConfirmId = null;
        state.inspectedId = null;
        renderInspector(false);
        callBackend("download_remove", { id: cur.id, delete_file: true })
          .then(() => showToast("Deleted", `${cur.filename} removed from disk`, "warning"))
          .catch((err) => showToast("Delete Failed", err.message, "error"));
      };
    }
  }


  Object.assign(UI, { progressVisualState, buildChunkStripHtml, buildDownloadCardHtml, patchDownloadCard, renderDownloads, renderGrabber, renderHistory, inspectDownload, clearDeleteConfirmTimer, renderInspector });
})();
