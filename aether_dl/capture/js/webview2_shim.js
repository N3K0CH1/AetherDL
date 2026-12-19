/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 N3K0CH1
 * Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.
 */

(function () {
  if (window.__aetherWinShimInstalled) return;
  window.__aetherWinShimInstalled = true;

  var _msgQueue = [];
  var _lastMouseDownDetail = 1;
  var _lastMouseDownTs = 0;
  var _resizeReqSeq = 0;

  var _docEl = document && document.documentElement ? document.documentElement : null;
  if (_docEl && _docEl.dataset) {
    _docEl.dataset.platform = "windows";
    if (!_docEl.dataset.maximized) {
      _docEl.dataset.maximized = (_docEl.classList && _docEl.classList.contains("is-maximized")) ? "true" : "false";
    }
  }

  function _isMaximizedOrFullscreen() {
    var root = document && document.documentElement;
    if (!root) return false;
    var hasCls = !!(root.classList && typeof root.classList.contains === "function" &&
      (root.classList.contains("is-maximized") || root.classList.contains("is-fullscreen")));
    var hasData = !!(root.dataset && root.dataset.maximized === "true");
    return hasCls || hasData;
  }

  window.__aetherSetMaximizedState = function (isMax) {
    var maxBool = !!isMax;
    var root = document && document.documentElement;
    if (!root) return;
    if (root.dataset) {
      root.dataset.maximized = maxBool ? "true" : "false";
    }
    if (root.classList && typeof root.classList.toggle === "function") {
      root.classList.toggle("is-maximized", maxBool);
    }
  };

  if (typeof MutationObserver === "function" && _docEl && _docEl.nodeType === 1) {
    try {
      var _clsObserver = new MutationObserver(function () {
        if (!_docEl.dataset || !_docEl.classList) return;
        var want = _docEl.classList.contains("is-maximized") ? "true" : "false";
        if (_docEl.dataset.maximized !== want) {
          _docEl.dataset.maximized = want;
        }
      });
      _clsObserver.observe(_docEl, { attributes: true, attributeFilter: ["class"] });
    } catch (_obsErr) {}
  }

  function _apiReady() {
    return !!(window.pywebview && window.pywebview.api && typeof window.pywebview.api.post_message === "function");
  }
  function _flushQueue() {
    if (!_apiReady()) return false;
    while (_msgQueue.length > 0) {
      var nextMsg = _msgQueue.shift();
      try {
        window.pywebview.api.post_message(nextMsg);
      } catch (err) {
        console.error("AetherDL WebView2 bridge post_message error:", err);
      }
    }
    return true;
  }

  window.webkit = window.webkit || {};
  window.webkit.messageHandlers = window.webkit.messageHandlers || {};
  window.webkit.messageHandlers.aether = {
    postMessage: function (msg) {
      var raw = typeof msg === "string" ? msg : JSON.stringify(msg);
      if (_lastMouseDownDetail >= 2 && (Date.now() - _lastMouseDownTs) < 600 && raw.indexOf('"window_begin_drag"') !== -1) {
        try {
          var parsed = typeof msg === "string" ? JSON.parse(msg) : msg;
          if (parsed && parsed.action === "window_begin_drag") {
            if (parsed.reqId && window.AetherBridge && typeof window.AetherBridge.onResponse === "function") {
              var rid = parsed.reqId;
              setTimeout(function () {
                window.AetherBridge.onResponse(rid, true, {}, null);
              }, 0);
            }
            return;
          }
        } catch (_ignore) {}
      }
      if (_apiReady() && _msgQueue.length === 0) {
        window.pywebview.api.post_message(raw);
      } else {
        _msgQueue.push(raw);
        _flushQueue();
      }
    }
  };

  function window_begin_resize(opts) {
    var edge = typeof opts === "string" ? opts : (opts && opts.edge ? String(opts.edge) : "");
    if (!edge || _isMaximizedOrFullscreen()) return false;
    if (
      window.pywebview &&
      window.pywebview.api &&
      typeof window.pywebview.api.start_resize === "function" &&
      typeof window.pywebview.api.post_message !== "function"
    ) {
      window.pywebview.api.start_resize(edge);
      return true;
    }
    window.webkit.messageHandlers.aether.postMessage(
      JSON.stringify({
        reqId: "win_resize_" + (++_resizeReqSeq),
        action: "window_begin_resize",
        payload: { edge: edge }
      })
    );
    return true;
  }
  window.window_begin_resize = window_begin_resize;

  window.addEventListener("pywebviewready", _flushQueue);
  var _pollTries = 0;
  var _pollTimer = setInterval(function () {
    _pollTries += 1;
    if (_flushQueue() || _pollTries >= 400) clearInterval(_pollTimer);
  }, 15);

  // Suppress native browser context menu outside editable inputs & text selections (matches Linux GTK)
  document.addEventListener("contextmenu", function (e) {
    var t = e.target;
    var isEditable = !!(t && (t.isContentEditable || (t.closest && t.closest("input, textarea, [contenteditable='true']"))));
    var sel = window.getSelection ? String(window.getSelection() || "") : "";
    if (!isEditable && !sel) {
      e.preventDefault();
    }
  });

  // Track primary mousedown detail count to prevent titlebar double-click maximize from starting a Win32 drag
  document.addEventListener("mousedown", function (e) {
    if (e.button !== 0) return;
    _lastMouseDownDetail = e.detail || 1;
    _lastMouseDownTs = Date.now();
  }, true);

  // Inject 8 invisible frameless resize hit-zones (5px edges, 10px corners, z-index 9998; hidden when maximized)
  var _RESIZE_CSS = [
    ".aether-win-resize-zone{position:fixed;z-index:9998;background:transparent;pointer-events:auto;user-select:none;-webkit-app-region:no-drag;}",
    ".aether-win-resize-zone[data-resize-edge='n']{top:0;left:10px;right:10px;height:5px;cursor:ns-resize;}",
    ".aether-win-resize-zone[data-resize-edge='s']{bottom:0;left:10px;right:10px;height:5px;cursor:ns-resize;}",
    ".aether-win-resize-zone[data-resize-edge='w']{top:10px;bottom:10px;left:0;width:5px;cursor:ew-resize;}",
    ".aether-win-resize-zone[data-resize-edge='e']{top:10px;bottom:10px;right:0;width:5px;cursor:ew-resize;}",
    ".aether-win-resize-zone[data-resize-edge='nw']{top:0;left:0;width:10px;height:10px;cursor:nwse-resize;}",
    ".aether-win-resize-zone[data-resize-edge='ne']{top:0;right:0;width:10px;height:10px;cursor:nesw-resize;}",
    ".aether-win-resize-zone[data-resize-edge='sw']{bottom:0;left:0;width:10px;height:10px;cursor:nesw-resize;}",
    ".aether-win-resize-zone[data-resize-edge='se']{bottom:0;right:0;width:10px;height:10px;cursor:nwse-resize;}",
    "html.is-maximized .aether-win-resize-zone,html.is-fullscreen .aether-win-resize-zone,html.is-tiled .aether-win-resize-zone,html[data-maximized='true'] .aether-win-resize-zone{display:none!important;pointer-events:none!important;}"
  ].join("\n");

  function _syncControlsClearance(zonesByEdge) {
    if (!document || typeof document.querySelector !== "function") return;
    var wc = document.querySelector(".window-controls");
    if (!wc || typeof wc.getBoundingClientRect !== "function") return;
    var r = wc.getBoundingClientRect();
    var vw = window.innerWidth || 0;
    if (!r || r.width <= 0 || r.height <= 0 || vw <= 0) return;
    var overlapsTopRight = r.top < 10 && (vw - r.right) < 10;
    var zN = zonesByEdge.n;
    var zE = zonesByEdge.e;
    var zNe = zonesByEdge.ne;
    if (overlapsTopRight) {
      var clearRight = Math.max(10, Math.ceil(vw - r.left + 4));
      var clearTop = Math.max(10, Math.ceil(r.bottom + 4));
      if (zN) zN.style.right = clearRight + "px";
      if (zE) zE.style.top = clearTop + "px";
      if (zNe) zNe.style.display = "none";
    } else {
      if (zN) zN.style.right = "";
      if (zE) zE.style.top = "";
      if (zNe) zNe.style.display = "";
    }
  }

  function _installResizeHitZones() {
    if (!document || typeof document.createElement !== "function") return;
    var styleHost = document.head || document.documentElement;
    if (styleHost && typeof styleHost.appendChild === "function") {
      var hasStyle = typeof document.getElementById === "function" && document.getElementById("aether-win-resize-style");
      if (!hasStyle) {
        var st = document.createElement("style");
        st.id = "aether-win-resize-style";
        st.textContent = _RESIZE_CSS;
        styleHost.appendChild(st);
      }
    }
    if (!document.body || typeof document.body.appendChild !== "function") {
      document.addEventListener("DOMContentLoaded", _installResizeHitZones, { once: true });
      return;
    }
    if (typeof document.querySelector === "function" && document.querySelector(".aether-win-resize-zone")) {
      return;
    }
    var edges = ["n", "s", "e", "w", "nw", "ne", "sw", "se"];
    var zonesByEdge = {};
    for (var i = 0; i < edges.length; i++) {
      (function (edgeName) {
        var z = document.createElement("div");
        z.className = "aether-win-resize-zone";
        if (typeof z.setAttribute === "function") {
          z.setAttribute("data-resize-edge", edgeName);
          z.setAttribute("aria-hidden", "true");
        }
        if (z.dataset) z.dataset.resizeEdge = edgeName;
        z.addEventListener("mousedown", function (e) {
          if (e.button !== 0 || _isMaximizedOrFullscreen()) return;
          if (typeof document.querySelector === "function") {
            var wc = document.querySelector(".window-controls");
            if (wc && typeof wc.getBoundingClientRect === "function") {
              var wr = wc.getBoundingClientRect();
              if (wr && e.clientX >= wr.left && e.clientX <= wr.right && e.clientY >= wr.top && e.clientY <= wr.bottom) {
                return;
              }
            }
          }
          if (typeof e.preventDefault === "function") e.preventDefault();
          if (typeof e.stopPropagation === "function") e.stopPropagation();
          window_begin_resize({ edge: edgeName });
        });
        document.body.appendChild(z);
        zonesByEdge[edgeName] = z;
      })(edges[i]);
    }
    _syncControlsClearance(zonesByEdge);
    window.addEventListener("resize", function () {
      _syncControlsClearance(zonesByEdge);
    });
  }

  _installResizeHitZones();
})();
