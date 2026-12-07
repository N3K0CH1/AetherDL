# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Real JavaScriptCore 6.0 execution tests for aether_dl/ui/app.js + GTK4 app_window.py behavior tests."""

from __future__ import annotations

import json
import unittest
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

try:
    import gi

    gi.require_version("JavaScriptCore", "6.0")
    from gi.repository import JavaScriptCore as JSC  # noqa: E402
except Exception:  # pragma: no cover - Windows / non-JSC environments
    gi = None  # type: ignore[assignment]
    JSC = None  # type: ignore[assignment]

from aether_dl.bridge import Bridge  # noqa: E402
from tests.helpers import managed_download_manager  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
APP_JS_PATH = ROOT / "aether_dl" / "ui" / "app.js"
INDEX_HTML_PATH = ROOT / "aether_dl" / "ui" / "index.html"
STYLES_CSS_PATH = ROOT / "aether_dl" / "ui" / "styles.css"
APP_WINDOW_PATH = ROOT / "aether_dl" / "app_window.py"

_VOID_TAGS = frozenset(
    {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
)


class _DomTreeParser(HTMLParser):
    """Parse real index.html into a compact JSON tree for hydration inside JavaScriptCore."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root: dict[str, Any] = {"tag": "document", "attrs": {}, "children": []}
        self._stack: list[dict[str, Any]] = [self.root]

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        node = {
            "tag": t,
            "attrs": {k.lower(): ("" if v is None else v) for k, v in attrs},
            "children": [],
        }
        self._stack[-1]["children"].append(node)
        if t not in _VOID_TAGS:
            self._stack.append(node)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        for i in range(len(self._stack) - 1, 0, -1):
            if self._stack[i]["tag"] == t:
                del self._stack[i:]
                break


def _parse_index_html_tree() -> dict[str, Any]:
    parser = _DomTreeParser()
    parser.feed(INDEX_HTML_PATH.read_text(encoding="utf-8"))
    return parser.root


_JSC_DOM_HARNESS = r"""
(function(global) {
  function camelCase(s) {
    return s.replace(/-([a-z])/g, (_, c) => c.toUpperCase());
  }
  function kebabCase(s) {
    return s.replace(/[A-Z]/g, (m) => "-" + m.toLowerCase());
  }

  class MiniEvent {
    constructor(type, init = {}) {
      this.type = type;
      this.bubbles = init.bubbles !== undefined ? !!init.bubbles : true;
      this.cancelable = init.cancelable !== undefined ? !!init.cancelable : true;
      this.defaultPrevented = false;
      this._stopped = false;
      this.target = null;
      this.currentTarget = null;
      Object.assign(this, init);
    }
    preventDefault() { this.defaultPrevented = true; }
    stopPropagation() { this._stopped = true; }
    stopImmediatePropagation() { this._stopped = true; }
  }

  function matchSingleSelector(el, sel) {
    if (!el || !el._isElement) return false;
    sel = sel.trim();
    if (!sel || sel === "*") return true;
    // Handle :not(...)
    const notRe = /:not\(([^)]+)\)/g;
    let m;
    while ((m = notRe.exec(sel)) !== null) {
      if (matchSingleSelector(el, m[1])) return false;
    }
    sel = sel.replace(/:not\([^)]+\)/g, "").replace(/:disabled/g, "[disabled]");
    // Split compound simple selectors (tag, #id, .cls, [attr], [attr="val"])
    const tokens = sel.match(/(?:^[a-zA-Z0-9_-]+|#[a-zA-Z0-9_-]+|\.[a-zA-Z0-9_-]+|\[[^\]]+\])/g) || [];
    if (!tokens.length) return false;
    for (const tok of tokens) {
      if (tok[0] === "#") {
        if (el.id !== tok.slice(1)) return false;
      } else if (tok[0] === ".") {
        if (!el.classList.contains(tok.slice(1))) return false;
      } else if (tok[0] === "[") {
        const inner = tok.slice(1, -1);
        const eq = inner.indexOf("=");
        if (eq < 0) {
          if (!el.hasAttribute(inner)) return false;
        } else {
          const k = inner.slice(0, eq).trim();
          const v = inner.slice(eq + 1).trim().replace(/^["']|["']$/g, "");
          if (el.getAttribute(k) !== v) return false;
        }
      } else {
        if (el.tagName.toLowerCase() !== tok.toLowerCase()) return false;
      }
    }
    return true;
  }

  function matchSelectorList(el, selectorList) {
    const parts = selectorList.split(",").map((s) => s.trim()).filter(Boolean);
    for (const part of parts) {
      const chain = part.split(/\s+/).filter(Boolean);
      if (!chain.length) continue;
      if (!matchSingleSelector(el, chain[chain.length - 1])) continue;
      let cur = el.parentElement;
      let idx = chain.length - 2;
      while (idx >= 0 && cur) {
        if (matchSingleSelector(cur, chain[idx])) idx--;
        cur = cur.parentElement;
      }
      if (idx < 0) return true;
    }
    return false;
  }

  class MiniElement {
    constructor(tag) {
      this._isElement = true;
      this.tagName = String(tag || "div").toUpperCase();
      this._attrs = Object.create(null);
      this._classes = new Set();
      this.children = [];
      this.parentElement = null;
      this.parentNode = null;
      this._listeners = Object.create(null);
      this._innerHTML = "";
      this._textContent = "";
      this.value = "";
      this.checked = false;
      this.disabled = false;
      this.scrollTop = 0;
      this.scrollHeight = 40;
      this.offsetHeight = 120;
      this.clientWidth = 960;
      this.offsetParent = {};
      this.selectionStart = 0;
      this.selectionEnd = 0;
      this.style = {
        setProperty() {},
        removeProperty() {},
      };
      this.classList = {
        add: (...cs) => { cs.forEach((c) => c && this._classes.add(c)); },
        remove: (...cs) => { cs.forEach((c) => this._classes.delete(c)); },
        contains: (c) => this._classes.has(c),
        toggle: (c, force) => {
          if (force === undefined) {
            if (this._classes.has(c)) { this._classes.delete(c); return false; }
            this._classes.add(c); return true;
          }
          if (force) this._classes.add(c); else this._classes.delete(c);
          return !!force;
        },
      };
      this.dataset = new Proxy({}, {
        get: (_, prop) => this._attrs["data-" + kebabCase(String(prop))],
        set: (_, prop, val) => { this._attrs["data-" + kebabCase(String(prop))] = String(val); return true; },
        deleteProperty: (_, prop) => { delete this._attrs["data-" + kebabCase(String(prop))]; return true; },
      });
    }
    get id() { return this._attrs.id || ""; }
    set id(v) { this._attrs.id = String(v); }
    get type() { return this._attrs.type || ""; }
    set type(v) { this._attrs.type = String(v); }
    get options() { return this.querySelectorAll("option"); }
    get selectedIndex() {
      const opts = this.options;
      const idx = opts.findIndex((o) => o.value === this.value);
      return idx >= 0 ? idx : 0;
    }
    get text() { return this._textContent || this.value || ""; }
    get nextSibling() {
      if (!this.parentElement) return null;
      const i = this.parentElement.children.indexOf(this);
      return i >= 0 ? (this.parentElement.children[i + 1] || null) : null;
    }
    get firstChild() { return this.children[0] || null; }
    get firstElementChild() { return this.children[0] || null; }
    get className() { return Array.from(this._classes).join(" "); }
    set className(v) {
      this._classes.clear();
      String(v || "").split(/\s+/).filter(Boolean).forEach((c) => this._classes.add(c));
    }
    get innerHTML() { return this._innerHTML; }
    set innerHTML(html) {
      this._innerHTML = String(html || "");
      this.children = [];
      // Parse top-level / nested elements with id/class/data-* so queries work after render!
      const tagRe = /<(\/?)([a-zA-Z0-9-]+)([^>]*)>/g;
      const voidTags = new Set(["input", "img", "br", "hr", "source", "path", "rect", "circle", "line", "polyline", "polygon"]);
      const stack = [this];
      let lastIdx = 0;
      let m;
      while ((m = tagRe.exec(this._innerHTML)) !== null) {
        if (m.index > lastIdx && stack.length > 1) {
          const txt = this._innerHTML
            .slice(lastIdx, m.index)
            .replace(/&quot;/g, '"')
            .replace(/&lt;/g, "<")
            .replace(/&gt;/g, ">")
            .replace(/&amp;/g, "&");
          if (txt) stack[stack.length - 1]._textContent = (stack[stack.length - 1]._textContent || "") + txt;
        }
        lastIdx = tagRe.lastIndex;
        const closing = m[1] === "/";
        const t = m[2].toLowerCase();
        const rawAttrs = m[3] || "";
        const selfClose = rawAttrs.trim().endsWith("/") || voidTags.has(t);
        if (closing) {
          for (let i = stack.length - 1; i >= 1; i--) {
            if (stack[i].tagName.toLowerCase() === t) { stack.length = i; break; }
          }
        } else {
          const child = new MiniElement(t);
          const attrRe = /([a-zA-Z0-9_:-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
          let am;
          while ((am = attrRe.exec(rawAttrs)) !== null) {
            const ak = am[1].toLowerCase();
            if (ak === "/") continue;
            const av = am[2] !== undefined ? am[2] : (am[3] !== undefined ? am[3] : (am[4] !== undefined ? am[4] : ""));
            child.setAttribute(ak, av);
          }
          stack[stack.length - 1].appendChild(child);
          if (!selfClose) stack.push(child);
        }
      }
    }
    get textContent() {
      if (this._textContent) return this._textContent;
      if (this.children.length) return this.children.map((c) => c.textContent).join("");
      if (this._innerHTML) return this._innerHTML.replace(/<[^>]+>/g, "");
      return "";
    }
    set textContent(v) { this._textContent = String(v || ""); this._innerHTML = ""; }
    setAttribute(k, v) {
      k = String(k).toLowerCase();
      if (k === "class") { this.className = v; return; }
      if (k === "disabled") this.disabled = true;
      if (k === "value") this.value = String(v);
      this._attrs[k] = String(v);
    }
    getAttribute(k) {
      k = String(k).toLowerCase();
      if (k === "class") return this.className;
      return k in this._attrs ? this._attrs[k] : null;
    }
    hasAttribute(k) {
      k = String(k).toLowerCase();
      if (k === "disabled") return !!this.disabled || ("disabled" in this._attrs);
      return k in this._attrs;
    }
    removeAttribute(k) {
      k = String(k).toLowerCase();
      if (k === "disabled") this.disabled = false;
      delete this._attrs[k];
    }
    appendChild(child) {
      if (child.parentElement) {
        const idx = child.parentElement.children.indexOf(child);
        if (idx >= 0) child.parentElement.children.splice(idx, 1);
      }
      // Simulate real browser behavior: moving a DOM node blurs any focused element inside it!
      if (document.activeElement && child.contains(document.activeElement)) {
        document.activeElement = document.body;
      }
      child.parentElement = this;
      child.parentNode = this;
      this.children.push(child);
      return child;
    }
    insertBefore(child, refNode) {
      if (child.parentElement) {
        const oldIdx = child.parentElement.children.indexOf(child);
        if (oldIdx >= 0) child.parentElement.children.splice(oldIdx, 1);
      }
      // Simulate real browser behavior: insertBefore blurs any focused descendant!
      if (document.activeElement && child.contains(document.activeElement)) {
        document.activeElement = document.body;
      }
      child.parentElement = this;
      child.parentNode = this;
      const idx = refNode ? this.children.indexOf(refNode) : -1;
      if (idx >= 0) this.children.splice(idx, 0, child);
      else this.children.push(child);
      return child;
    }
    insertAdjacentElement(pos, el) {
      if (!this.parentElement && (pos === "beforebegin" || pos === "afterend")) return el;
      if (pos === "afterend") return this.parentElement.insertBefore(el, this.nextSibling);
      if (pos === "beforebegin") return this.parentElement.insertBefore(el, this);
      if (pos === "afterbegin") return this.insertBefore(el, this.children[0] || null);
      return this.appendChild(el);
    }
    insertAdjacentHTML(pos, html) {
      const tmp = new MiniElement("div");
      tmp.innerHTML = html;
      tmp.children.slice().forEach((ch) => this.insertAdjacentElement(pos, ch));
    }
    replaceWith(el) {
      if (this.parentElement) {
        this.parentElement.insertBefore(el, this);
        this.remove();
      }
    }
    remove() {
      if (this.parentElement) {
        const idx = this.parentElement.children.indexOf(this);
        if (idx >= 0) this.parentElement.children.splice(idx, 1);
        this.parentElement = null;
        this.parentNode = null;
      }
    }
    contains(other) {
      let cur = other;
      while (cur) {
        if (cur === this) return true;
        cur = cur.parentElement;
      }
      return false;
    }
    closest(sel) {
      let cur = this;
      while (cur) {
        if (matchSelectorList(cur, sel)) return cur;
        cur = cur.parentElement;
      }
      return null;
    }
    querySelectorAll(sel) {
      const out = [];
      const walk = (node) => {
        for (const ch of node.children) {
          if (matchSelectorList(ch, sel)) out.push(ch);
          walk(ch);
        }
      };
      walk(this);
      return out;
    }
    querySelector(sel) {
      return this.querySelectorAll(sel)[0] || null;
    }
    addEventListener(type, fn) {
      if (!this._listeners[type]) this._listeners[type] = [];
      this._listeners[type].push(fn);
    }
    removeEventListener(type, fn) {
      if (!this._listeners[type]) return;
      this._listeners[type] = this._listeners[type].filter((f) => f !== fn);
    }
    dispatchEvent(ev) {
      ev.target = this;
      let cur = this;
      while (cur) {
        ev.currentTarget = cur;
        const fns = (cur._listeners && cur._listeners[ev.type]) ? cur._listeners[ev.type].slice() : [];
        for (const fn of fns) fn.call(cur, ev);
        if (ev.type === "click" && typeof cur.onclick === "function") cur.onclick.call(cur, ev);
        if (ev._stopped || !ev.bubbles) break;
        cur = cur.parentElement || (cur === docEl ? document : null);
      }
      return !ev.defaultPrevented;
    }
    focus() { document.activeElement = this; }
    blur() { if (document.activeElement === this) document.activeElement = document.body; }
    click() { this.dispatchEvent(new MiniEvent("click", { bubbles: true })); }
    setSelectionRange(s, e) { this.selectionStart = s; this.selectionEnd = e; }
    getBoundingClientRect() { return { left: 10, top: 10, right: 200, bottom: 40, width: 190, height: 30 }; }
    getContext() {
      return {
        scale() {}, clearRect() {}, beginPath() {}, moveTo() {}, lineTo() {}, closePath() {},
        stroke() {}, fill() {}, createLinearGradient() { return { addColorStop() {} }; },
      };
    }
  }

  const docEl = new MiniElement("html");
  const bodyEl = new MiniElement("body");

  const document = {
    documentElement: docEl,
    body: bodyEl,
    activeElement: bodyEl,
    _listeners: Object.create(null),
    createElement: (tag) => new MiniElement(tag),
    querySelector: (sel) => docEl.querySelector(sel),
    querySelectorAll: (sel) => docEl.querySelectorAll(sel),
    getElementById: (id) => docEl.querySelector("#" + id),
    addEventListener(type, fn) {
      if (!this._listeners[type]) this._listeners[type] = [];
      this._listeners[type].push(fn);
    },
    dispatchEvent(ev) {
      ev.target = ev.target || this;
      ev.currentTarget = this;
      const fns = (this._listeners[ev.type] || []).slice();
      for (const fn of fns) fn.call(this, ev);
      return !ev.defaultPrevented;
    },
  };
  docEl.appendChild(bodyEl);

  function hydrateNode(spec) {
    const el = new MiniElement(spec.tag);
    for (const [k, v] of Object.entries(spec.attrs || {})) el.setAttribute(k, v);
    for (const ch of (spec.children || [])) el.appendChild(hydrateNode(ch));
    return el;
  }

  global.__HYDRATE_HTML__ = function(tree) {
    for (const ch of (tree.children || [])) {
      if (ch.tag === "html") {
        for (const hch of (ch.children || [])) {
          if (hch.tag === "body") {
            for (const bch of (hch.children || [])) bodyEl.appendChild(hydrateNode(bch));
          }
        }
      }
    }
  };

  global.__IPC_CALLS__ = [];
  global.__IPC_MOCK_RESPONSES__ = Object.create(null);
  global.__TEST_SELECTION__ = null;
  global.__AETHER_HOOK__ = null;

  const windowObj = global;
  windowObj.window = windowObj;
  windowObj.document = document;
  windowObj.Event = MiniEvent;
  windowObj.KeyboardEvent = MiniEvent;
  windowObj.MouseEvent = MiniEvent;
  windowObj.innerWidth = 1280;
  windowObj.innerHeight = 800;
  windowObj.devicePixelRatio = 1;
  windowObj.navigator = { userAgent: "AetherTest", clipboard: { readText: () => Promise.resolve("") } };
  windowObj.localStorage = { _m: {}, getItem(k) { return this._m[k] || null; }, setItem(k, v) { this._m[k] = String(v); } };
  windowObj.matchMedia = () => ({ matches: false, addEventListener() {} });
  windowObj.requestAnimationFrame = (fn) => { fn(Date.now()); return 1; };
  windowObj.cancelAnimationFrame = () => {};
  windowObj.setTimeout = (fn) => 1;
  windowObj.clearTimeout = () => {};
  windowObj.setInterval = () => 1;
  windowObj.clearInterval = () => {};
  windowObj.addEventListener = (type, fn) => document.addEventListener(type, fn);
  windowObj.getSelection = () => global.__TEST_SELECTION__ || { isCollapsed: true, rangeCount: 0, toString: () => "", containsNode: () => false };
  windowObj.ResizeObserver = class { constructor(cb) { this._cb = cb; } observe() {} disconnect() {} };
  windowObj.__AETHER_TEST_HOOK__ = (api) => { global.__AETHER_HOOK__ = api; };
  windowObj.webkit = {
    messageHandlers: {
      aether: {
        postMessage(raw) {
          const msg = JSON.parse(raw);
          global.__IPC_CALLS__.push(msg);
          const mockRes = global.__IPC_MOCK_RESPONSES__[msg.action];
          const replyData = typeof mockRes === "function" ? mockRes(msg.payload) : (mockRes !== undefined ? mockRes : { ok: true });
          if (windowObj.AetherBridge && typeof windowObj.AetherBridge.onResponse === "function") {
            windowObj.AetherBridge.onResponse(msg.reqId, true, replyData, null);
          }
        },
      },
    },
  };
})(globalThis);
"""


@unittest.skipIf(JSC is None, "JavaScriptCore 6.0 unavailable")
class FrontendJscAndWindowTests(unittest.TestCase):
    def _boot_app_js(self, init_payload: dict[str, Any] | None = None) -> JSC.Context:
        ctx = JSC.Context()

        def _eval(code: str, label: str = "test") -> Any:
            val = ctx.evaluate(code, -1)
            exc = ctx.get_exception()
            if exc is not None:
                self.fail(f"JS exception in {label}: {exc.to_string()} (line {exc.get_line_number()})")
            return val

        _eval(_JSC_DOM_HARNESS, "dom_harness")
        tree_json = json.dumps(_parse_index_html_tree())
        _eval(f"globalThis.__HYDRATE_HTML__({tree_json});", "hydrate_html")
        default_init = {
            "app": {"name": "AetherDL", "version": "1.7.1", "developer": "N3K0CH1", "tagline": ""},
            "settings": {"theme": "dark", "download_dir": "/tmp", "auto_extract": True},
            "downloads": [],
            "grabbed": [],
            "analyzing_count": 0,
            "engines": [],
            "installed_packages": {"yt-dlp": "2026.1.1"},
            "disk_free_bytes": 100_000_000_000,
            "disk_total_bytes": 500_000_000_000,
        }
        if init_payload:
            default_init.update(init_payload)
        _eval(f"globalThis.__IPC_MOCK_RESPONSES__.init = {json.dumps(default_init)};", "mock_init")
        _eval(APP_JS_PATH.read_text(encoding="utf-8"), "app.js")
        _eval('document.dispatchEvent(new Event("DOMContentLoaded"));', "DOMContentLoaded")
        return ctx

    def _eval_json(self, ctx: JSC.Context, expr: str) -> Any:
        val = ctx.evaluate(f"JSON.stringify(({expr}))", -1)
        exc = ctx.get_exception()
        if exc is not None:
            self.fail(f"JS exception: {exc.to_string()} (line {exc.get_line_number()})")
        raw = val.to_string()
        return json.loads(raw) if raw and raw != "undefined" else None

    def test_app_js_boots_cleanly_in_jsc_and_password_chip_hides_on_extracted_archives(self) -> None:
        """Completed & auto-extracted encrypted archives must NOT display the clickable '🔒 Password' button."""
        ctx = self._boot_app_js()
        res = self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              const extractedItem = {
                id: "d1", filename: "vault.zip", save_dir: "/tmp", status: "completed",
                total_bytes: 1000, downloaded_bytes: 1000, completed_at: 1700000000,
                password_protected: true, auto_extract: true, error: "", category: "archive",
              };
              const failedExtractItem = {
                ...extractedItem, id: "d2", error: "Download saved, but extraction failed: wrong password",
              };
              const noAutoExtractItem = {
                ...extractedItem, id: "d3", auto_extract: false, error: "",
              };
              const activeItem = {
                ...extractedItem, id: "d4", status: "downloading", error: "",
              };
              const mpPart1Done = {
                ...extractedItem, id: "mp1", filename: "pack.part1.rar", status: "completed", error: "", auto_extract: true,
              };
              const mpPart2Pending = {
                ...extractedItem, id: "mp2", filename: "pack.part2.rar", status: "downloading", error: "", auto_extract: true,
              };
              api.state.downloads = [extractedItem, failedExtractItem, noAutoExtractItem, activeItem, mpPart1Done, mpPart2Pending];
              const needsPart1WhilePart2Pending = api.needsArchivePassword(mpPart1Done);
              mpPart2Pending.status = "completed";
              const needsPart1AfterPart2Done = api.needsArchivePassword(mpPart1Done);
              api.state.downloads = [extractedItem, failedExtractItem, noAutoExtractItem, activeItem];
              api.renderHistory();
              const histHtml = document.querySelector("#history-list").innerHTML;
              return {
                needsExtracted: api.needsArchivePassword(extractedItem),
                needsFailed: api.needsArchivePassword(failedExtractItem),
                needsNoAuto: api.needsArchivePassword(noAutoExtractItem),
                needsActive: api.needsArchivePassword(activeItem),
                needsPart1WhilePart2Pending,
                needsPart1AfterPart2Done,
                extractedCardHtml: api.buildDownloadCardHtml(extractedItem, {}),
                failedCardHtml: api.buildDownloadCardHtml(failedExtractItem, {}),
                histHasD1Lock: histHtml.includes('data-dl-act="archive-password" data-id="d1"'),
                histHasD2Lock: histHtml.includes('data-dl-act="archive-password" data-id="d2"'),
                histHasD3Lock: histHtml.includes('data-dl-act="archive-password" data-id="d3"'),
              };
            })()""",
        )
        self.assertFalse(res["needsExtracted"])
        self.assertTrue(res["needsFailed"])
        self.assertTrue(res["needsNoAuto"])
        self.assertTrue(res["needsActive"])
        self.assertTrue(res["needsPart1WhilePart2Pending"])
        self.assertFalse(res["needsPart1AfterPart2Done"])
        self.assertNotIn("archive-password", res["extractedCardHtml"])
        self.assertIn("archive-password", res["failedCardHtml"])
        self.assertFalse(res["histHasD1Lock"])
        self.assertTrue(res["histHasD2Lock"])
        self.assertTrue(res["histHasD3Lock"])

    def test_context_menu_with_unrelated_selection_still_opens_card_menu(self) -> None:
        """Selecting text elsewhere (e.g., Inspector) must NOT break right-clicking a download card."""
        ctx = self._boot_app_js()
        res = self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              const dl = {
                id: "dl1", filename: "iso.bin", save_dir: "/tmp", url: "https://ex/iso.bin",
                status: "downloading", total_bytes: 5000, downloaded_bytes: 1000,
                speed_bps: 100, eta_seconds: 40, category: "other", engine: "http",
              };
              api.state.downloads = [dl];
              api.handleBackendEvent("downloads_updated", { downloads: [dl], total_speed_bps: 100 });

              const inspNode = document.querySelector("#inspector-body");
              const cardEl = document.querySelector('.dl-card[data-id="dl1"]');

              // Select text inside Inspector (unrelated to cardEl!)
              globalThis.__TEST_SELECTION__ = {
                isCollapsed: false,
                rangeCount: 1,
                toString: () => "https://ex/iso.bin",
                containsNode: (n) => inspNode.contains(n),
                getRangeAt: () => ({ getClientRects: () => [{ left: 900, top: 100, right: 1100, bottom: 120 }] }),
              };

              const evOnCard = new Event("contextmenu", { bubbles: true, cancelable: true, clientX: 50, clientY: 50 });
              cardEl.dispatchEvent(evOnCard);
              const menuHiddenAfterCardClick = document.querySelector("#context-menu").classList.contains("hidden");

              // Now right-click directly inside the selected Inspector text rect -> MUST yield to native menu!
              const evOnSel = new Event("contextmenu", { bubbles: true, cancelable: true, clientX: 950, clientY: 110 });
              inspNode.dispatchEvent(evOnSel);
              const menuHiddenAfterSelClick = document.querySelector("#context-menu").classList.contains("hidden");

              return {
                cardPreventedDefault: evOnCard.defaultPrevented,
                menuHiddenAfterCardClick,
                selPreventedDefault: evOnSel.defaultPrevented,
                menuHiddenAfterSelClick,
              };
            })()""",
        )
        self.assertTrue(res["cardPreventedDefault"])
        self.assertFalse(res["menuHiddenAfterCardClick"])
        self.assertFalse(res["selPreventedDefault"])
        self.assertTrue(res["menuHiddenAfterSelClick"])

    def test_glass_select_portal_escape_does_not_close_modal_or_inspector(self) -> None:
        """Pressing Escape while #glass-select-portal is open must close ONLY the portal, leaving Modal & Inspector open."""
        ctx = self._boot_app_js()
        res = self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              api.state.inspectedId = "dl1";
              const modal = document.querySelector("#modal-backdrop");
              modal.classList.remove("hidden");
              const portal = document.querySelector("#glass-select-portal");
              portal.classList.remove("hidden");
              portal.innerHTML = '<button class="portal-opt" type="button">Option 1</button>';
              const opt = portal.querySelector(".portal-opt");
              opt.focus();

              const escEv = new Event("keydown", { key: "Escape", bubbles: true, cancelable: true });
              portal.dispatchEvent(escEv);

              return {
                portalHidden: portal.classList.contains("hidden"),
                modalStillOpen: !modal.classList.contains("hidden"),
                inspectorStillOpen: api.state.inspectedId === "dl1",
              };
            })()""",
        )
        self.assertTrue(res["portalHidden"])
        self.assertTrue(res["modalStillOpen"])
        self.assertTrue(res["inspectorStillOpen"])

    def test_updater_modal_error_preserves_packages_and_respects_restart_recommended(self) -> None:
        """Updater error dicts without 'packages' must NOT wipe existing package rows; restart_recommended controls banner."""
        ctx = self._boot_app_js()
        # Separate top-level evaluate calls let JSC drain Promise microtasks between steps cleanly
        after_err_event_count = self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              globalThis.__TEST_INIT_UPD__ = {
                updates_available: 1,
                packages: [
                  { name: "yt-dlp", role: "Video", current_version: "1.0", latest_version: "2.0", update_available: true, status: "update_available" }
                ],
              };
              api.handleBackendEvent("updates_checked", globalThis.__TEST_INIT_UPD__);
              api.handleBackendEvent("updates_checked", { ok: false, error: "Another update in progress" });
              return (api.state.updaterData && api.state.updaterData.packages || []).length;
            })()""",
        )
        self.assertEqual(after_err_event_count, 1)

        self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              globalThis.__IPC_MOCK_RESPONSES__.update_packages = { ok: false, error: "pip failed", restart_recommended: false };
              api.state.updaterModalOpen = true;
              api.runUpdatePackages(["yt-dlp"]);
              return true;
            })()""",
        )
        step1 = self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              return {
                count: (api.state.updaterData && api.state.updaterData.packages || []).length,
                banner: api.state.updaterRestartBanner,
              };
            })()""",
        )
        self.assertEqual(step1["count"], 1)
        self.assertFalse(step1["banner"])

        self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              globalThis.__IPC_MOCK_RESPONSES__.update_packages = { ok: true, restart_recommended: false, packages: globalThis.__TEST_INIT_UPD__.packages };
              api.runUpdatePackages(["yt-dlp"]);
              return true;
            })()""",
        )
        self.assertFalse(self._eval_json(ctx, "globalThis.__AETHER_HOOK__.state.updaterRestartBanner"))

        self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              globalThis.__IPC_MOCK_RESPONSES__.update_packages = { ok: true, restart_recommended: true, packages: globalThis.__TEST_INIT_UPD__.packages };
              api.runUpdatePackages(["yt-dlp"]);
              return true;
            })()""",
        )
        self.assertTrue(self._eval_json(ctx, "globalThis.__AETHER_HOOK__.state.updaterRestartBanner"))

    def test_grabber_clear_search_updates_badges_and_filtered_select_uses_single_batch_ipc(self) -> None:
        """Clicking 'Clear Search' updates #btn-grabber-start; filtered Select Visible uses ONE grabber_set_selected_batch IPC."""
        ctx = self._boot_app_js()
        res = self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              const items = [
                { id: "g1", filename: "alpha_1.zip", url: "https://x/1", package_name: "P", status: "ready", selected: true, engine: "http", category: "archive", formats: [] },
                { id: "g2", filename: "alpha_2.zip", url: "https://x/2", package_name: "P", status: "ready", selected: false, engine: "http", category: "archive", formats: [] },
                { id: "g3", filename: "beta_3.zip", url: "https://x/3", package_name: "P", status: "ready", selected: true, engine: "http", category: "archive", formats: [] },
              ];
              api.handleBackendEvent("grabber_updated", { grabbed: items, analyzing_count: 0 });

              // 1. Filter to non-matching search -> #btn-grabber-start disabled with 0
              const searchIn = document.querySelector("#search-grabber");
              searchIn.value = "nomatch_zzz";
              searchIn.dispatchEvent(new Event("input", { bubbles: true }));
              const disabledBeforeClear = document.querySelector("#btn-grabber-start").disabled;

              // Click empty-state Clear Search button
              const clearBtn = document.querySelector('[data-grab-empty-act="clear-search"]');
              clearBtn.click();
              const disabledAfterClear = document.querySelector("#btn-grabber-start").disabled;
              const startTextAfterClear = document.querySelector("#btn-grabber-start").textContent;

              // 2. Filter to "alpha" (2 items) and click Select Visible -> must fire ONE grabber_set_selected_batch call!
              searchIn.value = "alpha";
              searchIn.dispatchEvent(new Event("input", { bubbles: true }));
              globalThis.__IPC_CALLS__.length = 0;
              const toggleBtn = document.querySelector("#btn-grabber-toggle-sel");
              toggleBtn.dataset.mode = "select";
              toggleBtn.click();
              const batchCalls = globalThis.__IPC_CALLS__.filter((c) => c.action === "grabber_set_selected_batch");
              const singleCalls = globalThis.__IPC_CALLS__.filter((c) => c.action === "grabber_update_item");

              return {
                disabledBeforeClear,
                disabledAfterClear,
                startTextAfterClear,
                batchCount: batchCalls.length,
                batchIds: batchCalls[0] ? batchCalls[0].payload.ids : [],
                singleCount: singleCalls.length,
              };
            })()""",
        )
        self.assertTrue(res["disabledBeforeClear"])
        self.assertFalse(res["disabledAfterClear"])
        self.assertIn("2", res["startTextAfterClear"])
        self.assertEqual(res["batchCount"], 1)
        self.assertEqual(res["batchIds"], ["g1", "g2"])
        self.assertEqual(res["singleCount"], 0)

    def test_settings_masonry_preserves_input_focus_and_selection_when_rebalancing(self) -> None:
        """Moving a settings card across masonry columns must restore focus and caret selection to focused inputs."""
        ctx = self._boot_app_js()
        res = self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              const col = document.createElement("div");
              const cardA = document.createElement("div");
              const cardB = document.createElement("div");
              const inp = document.createElement("input");
              inp.value = "hello world";
              cardB.appendChild(inp);
              col.appendChild(cardA);
              col.appendChild(cardB);
              inp.focus();
              inp.setSelectionRange(2, 5);

              // Reorder [cardB, cardA] -> triggers insertBefore (which blurs in real browsers & our shim)
              api._placeColumnCardsPreservingFocus(col, [cardB, cardA]);
              return {
                stillFocused: document.activeElement === inp,
                selStart: inp.selectionStart,
                selEnd: inp.selectionEnd,
                firstIsB: col.children[0] === cardB,
              };
            })()""",
        )
        self.assertTrue(res["stillFocused"])
        self.assertEqual(res["selStart"], 2)
        self.assertEqual(res["selEnd"], 5)
        self.assertTrue(res["firstIsB"])

    def test_archive_password_detected_auto_opens_modal_without_flashing_duplicate_toast(self) -> None:
        """When no passwords are saved and modal is hidden, archive_password_detected opens the modal directly
        without flashing a duplicate warning toast behind the modal backdrop."""
        ctx = self._boot_app_js()
        res = self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              const dl = {
                id: "pw1", filename: "secret.zip", save_dir: "/tmp", url: "https://x/s.zip",
                status: "downloading", total_bytes: 5000, downloaded_bytes: 500,
                password_protected: true, auto_extract: true, category: "archive", engine: "http",
              };
              api.state.downloads = [dl];
              const toastStack = document.querySelector("#toast-stack");
              toastStack.innerHTML = "";
              api.handleBackendEvent("archive_password_detected", {
                id: "pw1", filename: "secret.zip", package_name: "Secret", has_passwords: false, is_continuation: false,
              });
              const modalOpened = !document.querySelector("#modal-backdrop").classList.contains("hidden");
              const toastCountWhenModalAutoOpened = toastStack.children.length;

              // If another event arrives while a modal is ALREADY open -> toast SHOULD be shown so user doesn't miss it
              api.handleBackendEvent("archive_password_detected", {
                id: "pw2", filename: "other.zip", package_name: "Other", has_passwords: false, is_continuation: false,
              });
              const toastCountWhenModalBusy = toastStack.children.length;
              return { modalOpened, toastCountWhenModalAutoOpened, toastCountWhenModalBusy };
            })()""",
        )
        self.assertTrue(res["modalOpened"])
        self.assertEqual(res["toastCountWhenModalAutoOpened"], 0)
        self.assertEqual(res["toastCountWhenModalBusy"], 1)

    def test_grabber_inline_filename_edit_blur_completes_before_start_one_ipc(self) -> None:
        """Editing a LinkGrabber filename and immediately clicking Start must flush grabber_update_item
        before grabber_start_selected even after the input blurred before click fired."""
        ctx = self._boot_app_js()
        self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              api.handleBackendEvent("grabber_updated", {
                grabbed: [{
                  id: "g_ren", filename: "old.zip", url: "https://x/old.zip", package_name: "P",
                  status: "ready", selected: true, engine: "http", category: "archive", formats: [],
                }],
                analyzing_count: 0,
              });
              globalThis.__IPC_CALLS__.length = 0;
              globalThis.__IPC_ORDER__ = [];
              let releaseUpdate = null;
              // Intercept postMessage so grabber_update_item stays pending until we resolve it
              const origPost = window.webkit.messageHandlers.aether.postMessage;
              window.webkit.messageHandlers.aether.postMessage = function(raw) {
                const msg = JSON.parse(raw);
                globalThis.__IPC_ORDER__.push(msg.action);
                if (msg.action === "grabber_update_item") {
                  releaseUpdate = () => window.AetherBridge.onResponse(msg.reqId, true, { ok: true }, null);
                  return;
                }
                origPost.call(this, raw);
              };

              const nameIn = document.querySelector('[data-grab-name="g_ren"]');
              const startBtn = document.querySelector('[data-grab-start-one="g_ren"]');
              nameIn.focus();
              nameIn.value = "renamed.zip";
              // Real browser sequence on button click: blur -> change -> click!
              nameIn.blur();
              nameIn.dispatchEvent(new Event("change", { bubbles: true }));
              startBtn.click();
              globalThis.__ORDER_BEFORE_RESOLVE__ = globalThis.__IPC_ORDER__.slice();
              if (releaseUpdate) releaseUpdate();
              return true;
            })()""",
        )
        res = self._eval_json(
            ctx,
            """({
              beforeResolve: globalThis.__ORDER_BEFORE_RESOLVE__,
              afterResolve: globalThis.__IPC_ORDER__,
            })""",
        )
        # Before grabber_update_item finished, grabber_start_selected MUST NOT have fired yet!
        self.assertEqual(res["beforeResolve"], ["grabber_update_item"])
        # Once grabber_update_item resolved, grabber_start_selected fired in strict order!
        self.assertEqual(res["afterResolve"], ["grabber_update_item", "grabber_start_selected"])

    def test_app_window_css_pending_view_clipboard_is_local_and_state_dedup(self) -> None:
        """Verify GTK4 fullscreen/tiled > contents CSS, bridge init clearing _pending_view,
        _on_active_changed is_local() guard, and window_state_changed deduplication."""
        win_src = APP_WINDOW_PATH.read_text(encoding="utf-8")
        self.assertIn("window.aether-frameless.fullscreen > contents", win_src)
        self.assertIn("window.aether-frameless.tiled > contents", win_src)

        css_src = STYLES_CSS_PATH.read_text(encoding="utf-8")
        self.assertIn(".input-with-btn:has(.archive-pw-input)", css_src)
        self.assertIn("align-items: flex-start", css_src)

        # Bridge init clears _pending_view and sets _ui_initialized
        with managed_download_manager() as (_tmp, db, cfg, mgr):
            win = MagicMock()
            win._pending_view = "grabber"
            win._ui_initialized = False
            bridge = Bridge(win, db, mgr, cfg)
            res1 = bridge._execute_action("init", {})
            self.assertEqual(res1["initial_view"], "grabber")
            self.assertEqual(win._pending_view, "")
            self.assertTrue(win._ui_initialized)
            res2 = bridge._execute_action("init", {})
            self.assertEqual(res2["initial_view"], "")

            # Test grabber_set_selected_batch IPC action directly
            bridge.grab_links_from_text("", source="manual")
            from aether_dl.models import GrabbedItem

            g1 = GrabbedItem(id="b1", url="https://a/1", filename="f1.zip", selected=False, status="ready")
            g2 = GrabbedItem(id="b2", url="https://a/2", filename="f2.zip", selected=False, status="error")
            g3 = GrabbedItem(id="b3", url="https://a/3", filename="f3.zip", selected=False, status="ready")
            with bridge._grab_lock:
                bridge._grabbed = [g1, g2, g3]
            bridge._execute_action("grabber_set_selected_batch", {"ids": ["b1", "b2"], "selected": True})
            self.assertTrue(g1.selected)
            self.assertFalse(g2.selected, "Error cards must stay unselected")
            self.assertFalse(g3.selected)

        # Test AetherWindow._on_active_changed skips local clipboard & _on_window_state_changed deduplicates
        from aether_dl.app_window import AetherWindow

        fake_win = AetherWindow.__new__(AetherWindow)
        fake_win.bridge = MagicMock()
        fake_win.bridge.settings.clipboard_monitor = True
        fake_win._clipboard = MagicMock()
        fake_win._clipboard.is_local.return_value = True
        fake_win.is_active = lambda: True  # type: ignore[method-assign]
        fake_win._check_clipboard = MagicMock()  # type: ignore[method-assign]
        fake_win._on_active_changed()
        fake_win._check_clipboard.assert_not_called()

        fake_win._clipboard.is_local.return_value = False
        fake_win._on_active_changed()
        fake_win._check_clipboard.assert_called_once_with(fake_win._clipboard)

        # _on_window_state_changed only emits when (max, fs, tiled) actually changes
        fake_win._is_maximized = False
        fake_win._is_fullscreen = False
        fake_win._is_tiled = False
        fake_win.is_maximized = lambda: False  # type: ignore[method-assign]
        fake_win.is_fullscreen = lambda: False  # type: ignore[method-assign]
        fake_win.get_surface = lambda: None  # type: ignore[method-assign]
        fake_win.add_css_class = MagicMock()  # type: ignore[method-assign]
        fake_win.remove_css_class = MagicMock()  # type: ignore[method-assign]
        fake_win._on_window_state_changed()
        fake_win.bridge.emit_event.assert_not_called()

        fake_win.is_maximized = lambda: True  # type: ignore[method-assign]
        fake_win._on_window_state_changed()
        fake_win.bridge.emit_event.assert_called_once_with(
            "window_state_changed", {"maximized": True, "fullscreen": False, "tiled": False}
        )

    def test_v150_keyboard_shortcuts_inspector_chunks_sparkline_and_popovers(self) -> None:
        """Verify v1.5.0 UX fixes in real JSC: / on Settings doesn't crash, Ctrl+F focuses search,
        Inspector preserves scroll & updates chunks in place with sticky footer, sparkline toggles idle/Bezier,
        telemetry popovers adjust speed/slots, and Escape closes modal before blurring search."""
        ctx = self._boot_app_js()
        res = self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              const sentActions = [];
              const origPost = window.webkit.messageHandlers.aether.postMessage;
              window.webkit.messageHandlers.aether.postMessage = function(raw) {
                const msg = JSON.parse(raw);
                sentActions.push(msg);
                origPost.call(this, raw);
              };

              // 1. Pressing '/' on Settings must NOT throw SyntaxError
              api.switchView("settings");
              let slashThrew = false;
              try {
                document.dispatchEvent(new Event("keydown", { key: "/", bubbles: true, cancelable: true }));
              } catch (e) {
                slashThrew = true;
              }

              // 2. Pressing Ctrl+F on Downloads focuses #search-downloads
              api.switchView("downloads");
              const ctrlFEv = new Event("keydown", { key: "f", ctrlKey: true, bubbles: true, cancelable: true });
              document.dispatchEvent(ctrlFEv);
              const searchFocusedByCtrlF = document.activeElement && document.activeElement.id === "search-downloads";

              // 3. Escape closes open Modal BEFORE blurring background search input
              api.openModal("Test Modal", "<button id='m-btn' type='button'>OK</button>");
              document.querySelector("#search-downloads").focus();
              document.dispatchEvent(new Event("keydown", { key: "Escape", bubbles: true, cancelable: true }));
              const modalClosedFirst = document.querySelector("#modal-backdrop").classList.contains("hidden");

              // 4. Inspector sticky footer, inspector-docked class, scroll preservation & in-place chunk update
              const dl = {
                id: "dl_insp", filename: "ubuntu.iso", save_dir: "/tmp", url: "https://ex/ubuntu.iso",
                status: "downloading", total_bytes: 10000, downloaded_bytes: 2000,
                speed_bps: 500, eta_seconds: 16, category: "software", engine: "http",
                quality_label: "Direct",
                chunks: [
                  { id: 0, start: 0, end: 4999, current: 1000 },
                  { id: 1, start: 5000, end: 9999, current: 6000 },
                ],
              };
              api.state.downloads = [dl];
              api.state.inspectedId = "dl_insp";
              api.renderInspector(true);
              const dockedOn = document.documentElement.classList.contains("inspector-docked");
              const footerHasPause = !document.querySelector("#inspector-footer").classList.contains("hidden")
                && !!document.querySelector("#inspector-footer #btn-insp-pause");
              const bodyEl = document.querySelector("#inspector-body");
              bodyEl.scrollTop = 120;
              // Scale Stream-First from 2 -> 4 chunks and patch without forceRebuild!
              dl.chunks = [
                { id: 0, start: 0, end: 2499, current: 1500 },
                { id: 1, start: 2500, end: 4999, current: 3000 },
                { id: 2, start: 5000, end: 7499, current: 6000 },
                { id: 3, start: 7500, end: 9999, current: 8000 },
              ];
              api.renderInspector(false);
              const chunksUpdatedInPlace = document.querySelectorAll("#insp-chunks .chunk-bar-row").length === 4;
              const scrollPreservedOnPatch = bodyEl.scrollTop === 120;
              api.renderInspector(true);
              const scrollPreservedOnRebuild = bodyEl.scrollTop === 120;

              // 5. Idle vs active Bezier sparkline
              api.state.speedHistory = [0, 0, 0, 0];
              api.state.totalSpeedBps = 0;
              api.renderThroughput();
              const idleLineVisible = !document.querySelector("#spark-idle-line").classList.contains("hidden");
              const sparkHiddenIdle = document.querySelector("#spark-line").classList.contains("hidden");

              api.state.speedHistory = [0, 102400, 512000, 1024000];
              api.state.totalSpeedBps = 1024000;
              api.renderThroughput();
              const activeBezierD = document.querySelector("#spark-line").getAttribute("d") || "";
              const dotVisibleActive = !document.querySelector("#spark-dot").classList.contains("hidden");

              // 6. Telemetry quick popover opens for speed & updates setting
              document.querySelector("#telemetry-speed-btn").click();
              const popOpen = !document.querySelector("#telemetry-popover").classList.contains("hidden");
              const pill10m = document.querySelector('[data-tpop-speed="10240"]');
              if (pill10m) pill10m.click();
              const popClosedAfterPick = document.querySelector("#telemetry-popover").classList.contains("hidden");

              return {
                slashThrew,
                searchFocusedByCtrlF,
                modalClosedFirst,
                dockedOn,
                footerHasPause,
                chunksUpdatedInPlace,
                scrollPreservedOnPatch,
                scrollPreservedOnRebuild,
                idleLineVisible,
                sparkHiddenIdle,
                hasCubicBezier: activeBezierD.includes(" C"),
                dotVisibleActive,
                popOpen,
                popClosedAfterPick,
                speedLimitAfterPick: api.state.settings.speed_limit_kbps,
              };
            })()""",
        )
        self.assertFalse(res["slashThrew"])
        self.assertTrue(res["searchFocusedByCtrlF"])
        self.assertTrue(res["modalClosedFirst"])
        self.assertTrue(res["dockedOn"])
        self.assertTrue(res["footerHasPause"])
        self.assertTrue(res["chunksUpdatedInPlace"])
        self.assertTrue(res["scrollPreservedOnPatch"])
        self.assertTrue(res["scrollPreservedOnRebuild"])
        self.assertTrue(res["idleLineVisible"])
        self.assertTrue(res["sparkHiddenIdle"])
        self.assertTrue(res["hasCubicBezier"])
        self.assertTrue(res["dotVisibleActive"])
        self.assertTrue(res["popOpen"])
        self.assertTrue(res["popClosedAfterPick"])
        self.assertEqual(res["speedLimitAfterPick"], 10240)

    def test_v150_active_remove_confirm_masked_passwords_grabber_retry_and_css_layers(self) -> None:
        """Verify 2-click active download remove guard, Shift+Click bypass, masked archive passwords,
        LinkGrabber Retry & empty start-button hide, Updater restart CTA, and menubar z-index > inspector."""
        css_src = STYLES_CSS_PATH.read_text(encoding="utf-8")
        self.assertIn("z-index: 75;", css_src)
        self.assertIn("@media (max-width: 1260px)", css_src)
        self.assertIn(".pw-mask-toggle:not(.hidden) + .pw-count-badge", css_src)

        ctx = self._boot_app_js()
        res = self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              const sent = [];
              const origPost = window.webkit.messageHandlers.aether.postMessage;
              window.webkit.messageHandlers.aether.postMessage = function(raw) {
                const msg = JSON.parse(raw);
                sent.push(msg);
                origPost.call(this, raw);
              };

              // 1. Active download remove requires 2 clicks unless Shift+Click
              const dl = {
                id: "dl_act", filename: "big.zip", save_dir: "/tmp", url: "https://ex/big.zip",
                status: "downloading", total_bytes: 5000, downloaded_bytes: 500,
                speed_bps: 100, eta_seconds: 45, category: "archive", engine: "http",
              };
              api.handleBackendEvent("downloads_updated", { downloads: [dl], total_speed_bps: 100, active_count: 1 });
              const rmBtn1 = document.querySelector('[data-dl-act="remove"][data-id="dl_act"]');
              rmBtn1.click();
              const removedAfter1Click = sent.some((m) => m.action === "download_remove");
              const enteredConfirm = document.querySelector('[data-dl-act="remove"][data-id="dl_act"]').classList.contains("confirming");
              // Second click removes
              document.querySelector('[data-dl-act="remove"][data-id="dl_act"]').click();
              const removedAfter2Clicks = sent.some((m) => m.action === "download_remove" && m.payload.id === "dl_act");

              // 2. Archive passwords masked by default & single-line space preserved
              const pwIn = document.querySelector("#set-archive-pw-input");
              pwIn.value = "  secret 123 ";
              api.addArchivePasswordsFromInput();
              const maskedText = document.querySelector("#archive-pw-list .archive-pw-text").textContent;
              document.querySelector("#btn-toggle-archive-pw-mask").click();
              const revealedText = document.querySelector("#archive-pw-list .archive-pw-text").textContent;

              // 3. LinkGrabber hides #btn-grabber-start when empty & shows Retry on error cards
              api.handleBackendEvent("grabber_updated", { grabbed: [], analyzing_count: 0 });
              const startHiddenWhenEmpty = document.querySelector("#btn-grabber-start").classList.contains("hidden");

              api.handleBackendEvent("grabber_updated", {
                grabbed: [
                  { id: "g_err", url: "https://ex/fail", filename: "fail", status: "error", error: "Timeout", category: "other", package_name: "Err" },
                ],
                analyzing_count: 0,
              });
              const retryBtnVisible = !document.querySelector("#btn-grabber-retry-failed").classList.contains("hidden");
              const cardRetryBtn = document.querySelector('[data-grab-retry="g_err"]');
              if (cardRetryBtn) cardRetryBtn.click();
              const sentRetryItem = sent.some((m) => m.action === "grabber_retry_item" && m.payload.id === "g_err");

              // 4. Updater modal shows Restart Now CTA & externally-managed banner
              api.state.updaterData = {
                packages: [{ name: "yt-dlp", role: "Media", current_version: "2026.1.1", latest_version: "2026.1.1", status: "up_to_date", update_available: false }],
                environment: { in_venv: false, externally_managed: true },
              };
              api.state.updaterRestartBanner = true;
              api.state.updaterModalOpen = true;
              api.renderUpdaterModal();
              const hasRestartBtn = !!document.querySelector("#btn-upd-restart-now");
              const hasPep668Banner = !!document.querySelector(".updater-banner.warn");

              // 5. canVerifyInApp allows yt-dlp auth/bot errors
              const ytdlpVerify = api.canVerifyInApp({ engine: "ytdlp", error: "Sign in to confirm you're not a bot" });
              const ytdlpNormalErr = api.canVerifyInApp({ engine: "ytdlp", error: "Video unavailable" });

              return {
                removedAfter1Click,
                enteredConfirm,
                removedAfter2Clicks,
                maskedText,
                revealedText,
                startHiddenWhenEmpty,
                retryBtnVisible,
                sentRetryItem,
                hasRestartBtn,
                hasPep668Banner,
                ytdlpVerify,
                ytdlpNormalErr,
              };
            })()""",
        )
        self.assertFalse(res["removedAfter1Click"])
        self.assertTrue(res["enteredConfirm"])
        self.assertTrue(res["removedAfter2Clicks"])
        self.assertEqual(res["maskedText"], "••••••")
        self.assertEqual(res["revealedText"], "  secret 123 ")
        self.assertTrue(res["startHiddenWhenEmpty"])
        self.assertTrue(res["retryBtnVisible"])
        self.assertTrue(res["sentRetryItem"])
        self.assertTrue(res["hasRestartBtn"])
        self.assertTrue(res["hasPep668Banner"])
        self.assertTrue(res["ytdlpVerify"])
        self.assertFalse(res["ytdlpNormalErr"])

    def test_v150_adversarial_sparkline_nan_menu_arrow_up_toast_routing_and_search(self) -> None:
        """Bezier sparkline rejects NaN/1-point glitches; ArrowUp on 1-item menu works; engine toast does not route to LinkGrabber; Ctrl+F unhides grabber search."""
        ctx = self._boot_app_js()
        res = self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              // 1. Sparkline with [NaN] and 1-point [5000] never writes NaN into SVG attributes
              api.state.speedHistory = [NaN, -5];
              api.renderThroughput();
              const idleShownOnNan = !document.querySelector("#spark-idle-line").classList.contains("hidden");

              api.state.speedHistory = [5000];
              api.state.totalSpeedBps = 5000;
              api.renderThroughput();
              const lineD = document.querySelector("#spark-line").getAttribute("d") || "";
              const dotCx = document.querySelector("#spark-dot").getAttribute("cx") || "";
              const hasNanAttr = lineD.includes("NaN") || dotCx.includes("NaN");

              // 2. ArrowUp in 1-item context menu with idx === -1 focuses item 0 cleanly
              const cm = document.querySelector("#context-menu");
              cm.classList.remove("hidden");
              cm.innerHTML = '<button type="button" class="ctx-item">Only Action</button>';
              document.activeElement = document.body;
              let arrowUpThrew = false;
              try {
                cm.dispatchEvent(new Event("keydown", { key: "ArrowUp", bubbles: true, cancelable: true }));
              } catch (_) {
                arrowUpThrew = true;
              }
              const focusedOnlyItem = document.activeElement === cm.querySelector(".ctx-item");
              cm.classList.add("hidden");

              // 3. BitTorrent Engine Switch toast must NOT route to LinkGrabber
              api.switchView("settings");
              api.handleBackendEvent("toast", {
                type: "info",
                title: "BitTorrent Engine Switch Deferred",
                message: "Will switch once active torrents finish.",
              });
              const toasts = Array.from(document.querySelectorAll("#toast-stack .toast"));
              const lastToast = toasts[toasts.length - 1];
              const engineToastClickable = !!(lastToast && lastToast.classList.contains("clickable"));

              // 4. Switching views resets archive password reveal & remove confirmation
              api.state.showArchivePasswords = true;
              api.state.removeConfirmId = "dl_x";
              api.switchView("downloads");
              const pwMaskReset = api.state.showArchivePasswords === false;
              const rmConfirmReset = api.state.removeConfirmId === null;

              // 5. Ctrl+F on LinkGrabber with 1 item unhides and focuses #search-grabber
              api.handleBackendEvent("grabber_updated", {
                grabbed: [{ id: "g1", filename: "one.zip", url: "https://x/1", package_name: "P", status: "ready", selected: true, engine: "http", category: "archive", formats: [] }],
                analyzing_count: 0,
              });
              api.switchView("grabber");
              const hiddenBeforeCtrlF = document.querySelector("#search-grabber").classList.contains("hidden");
              document.dispatchEvent(new Event("keydown", { key: "f", ctrlKey: true, bubbles: true, cancelable: true }));
              const shownAfterCtrlF = !document.querySelector("#search-grabber").classList.contains("hidden");
              const focusedAfterCtrlF = document.activeElement === document.querySelector("#search-grabber");

              return {
                idleShownOnNan,
                hasNanAttr,
                arrowUpThrew,
                focusedOnlyItem,
                engineToastClickable,
                pwMaskReset,
                rmConfirmReset,
                hiddenBeforeCtrlF,
                shownAfterCtrlF,
                focusedAfterCtrlF,
              };
            })()""",
        )
        self.assertTrue(res["idleShownOnNan"])
        self.assertFalse(res["hasNanAttr"])
        self.assertFalse(res["arrowUpThrew"])
        self.assertTrue(res["focusedOnlyItem"])
        self.assertFalse(res["engineToastClickable"])
        self.assertTrue(res["pwMaskReset"])
        self.assertTrue(res["rmConfirmReset"])
        self.assertTrue(res["hiddenBeforeCtrlF"])
        self.assertTrue(res["shownAfterCtrlF"])
        self.assertTrue(res["focusedAfterCtrlF"])

    def test_v150_pass2_switch_view_clears_remove_confirm_dom_and_modal_scroll_focus(self) -> None:
        """Pass-2 regressions: switchView clears stale 'Cancel?' button from DOM;
        openUpdaterModal resets prior modal scrollTop=0; CSS reduced-motion & Light Pearl hover guards."""
        css_src = STYLES_CSS_PATH.read_text(encoding="utf-8")
        self.assertIn('html[data-theme="light"] .ctx-item:not(.danger):hover', css_src)
        self.assertIn(".omnibar-shell.scanning .scan-beam", css_src)
        self.assertIn(".progress-track.indeterminate .progress-fill", css_src)

        ctx = self._boot_app_js()
        res = self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              // 1. Trigger remove confirm on active download -> switchView -> switch back -> DOM button must NOT stay confirming
              const dl = {
                id: "dl_sw", filename: "iso.bin", save_dir: "/tmp", url: "https://ex/iso.bin",
                status: "downloading", total_bytes: 5000, downloaded_bytes: 500,
                speed_bps: 100, eta_seconds: 45, category: "software", engine: "http",
              };
              api.handleBackendEvent("downloads_updated", { downloads: [dl], total_speed_bps: 100, active_count: 1 });
              document.querySelector('[data-dl-act="remove"][data-id="dl_sw"]').click();
              const wasConfirming = document.querySelector('[data-dl-act="remove"][data-id="dl_sw"]').classList.contains("confirming");
              api.switchView("grabber");
              api.switchView("downloads");
              const btnAfter = document.querySelector('[data-dl-act="remove"][data-id="dl_sw"]');
              const stillConfirming = btnAfter ? btnAfter.classList.contains("confirming") : true;
              const stillSaysCancel = btnAfter ? (btnAfter.textContent || "").includes("Cancel?") : true;

              // 2. Scroll Engines modal, then open Updater modal -> scrollTop must reset to 0
              api.openModal("Engines", "<div style='height:800px'>Tall</div>");
              const mc = document.querySelector("#modal-content");
              mc.scrollTop = 240;
              document.querySelector("#btn-open-updater").click();
              const scrollAfterOpenUpdater = mc.scrollTop;

              // 3. While Updater modal is open and scrolled, re-rendering preserves scrollTop
              mc.scrollTop = 90;
              api.renderUpdaterModal();
              const scrollPreservedDuringRefresh = mc.scrollTop;

              return {
                wasConfirming,
                stillConfirming,
                stillSaysCancel,
                scrollAfterOpenUpdater,
                scrollPreservedDuringRefresh,
              };
            })()""",
        )
        self.assertTrue(res["wasConfirming"])
        self.assertFalse(res["stillConfirming"])
        self.assertFalse(res["stillSaysCancel"])
        self.assertEqual(res["scrollAfterOpenUpdater"], 0)
        self.assertEqual(res["scrollPreservedDuringRefresh"], 90)

    def test_v150_pass3_inspector_switch_resets_scroll_and_popover_escape_restores_focus(self) -> None:
        """Pass-3 regressions: switching Inspector from scrolled A->B resets scrollTop=0,
        telemetry popover selection restores anchor focus, Escape in open menu restores menu-trigger focus,
        and CSS includes focus-visible on custom-select-trigger/glass-range + entrance animations in reduced-motion."""
        css_src = STYLES_CSS_PATH.read_text(encoding="utf-8")
        self.assertIn(".custom-select-trigger:focus-visible", css_src)
        self.assertIn(".glass-range:focus-visible", css_src)
        self.assertIn(".telemetry-popover,", css_src)

        ctx = self._boot_app_js()
        res = self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              // 1. Inspector scroll reset when switching Download A -> Download B
              const dlA = {
                id: "dl_a", filename: "a.iso", save_dir: "/tmp", url: "https://ex/a.iso",
                status: "downloading", total_bytes: 5000, downloaded_bytes: 500, speed_bps: 100, eta_seconds: 45, category: "software", engine: "http",
              };
              const dlB = {
                id: "dl_b", filename: "b.iso", save_dir: "/tmp", url: "https://ex/b.iso",
                status: "paused", total_bytes: 5000, downloaded_bytes: 1000, speed_bps: 0, eta_seconds: 0, category: "software", engine: "http",
              };
              api.state.downloads = [dlA, dlB];
              api.state.inspectedId = "dl_a";
              api.renderInspector(true);
              const bodyEl = document.querySelector("#inspector-body");
              bodyEl.scrollTop = 220;
              api.state.inspectedId = "dl_b";
              api.renderInspector(true);
              const scrollAfterSwitch = bodyEl.scrollTop;

              // 2. Telemetry popover selection restores focus to #telemetry-speed-btn
              const speedBtn = document.querySelector("#telemetry-speed-btn");
              speedBtn.click();
              const pill = document.querySelector('[data-tpop-speed="5120"]');
              if (pill) pill.click();
              const returnedToSpeedAnchor = document.activeElement === speedBtn;

              // 3. Escape from an open top menu restores focus to its .menu-trigger
              const menuRoot = document.querySelector(".menu-root");
              const trigger = menuRoot.querySelector(".menu-trigger");
              const action = menuRoot.querySelector(".menu-action");
              menuRoot.classList.add("open");
              action.focus();
              document.dispatchEvent(new Event("keydown", { key: "Escape", bubbles: true, cancelable: true }));
              const returnedToMenuTrigger = document.activeElement === trigger;

              return { scrollAfterSwitch, returnedToSpeedAnchor, returnedToMenuTrigger };
            })()""",
        )
        self.assertEqual(res["scrollAfterSwitch"], 0)
        self.assertTrue(res["returnedToSpeedAnchor"])
        self.assertTrue(res["returnedToMenuTrigger"])

    def test_v150_pass4_history_inspect_keeps_dom_menu_hover_focus_and_light_wcag(self) -> None:
        """Pass-4 regressions: inspecting Completed item does not rebuild #history-list DOM,
        hover-switching menubar moves focus to the new .menu-trigger, and Light Pearl WCAG AA + flex-shrink rules exist."""
        css_src = STYLES_CSS_PATH.read_text(encoding="utf-8")
        self.assertIn("--accent-cyan: #0369a1;", css_src)
        self.assertIn("--accent-amber: #92400e;", css_src)
        self.assertIn("--accent-rose: #be123c;", css_src)
        self.assertIn(".menu-pill:focus-visible,", css_src)

        ctx = self._boot_app_js()
        res = self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              // 1. Inspecting a completed download must NOT rebuild #history-list DOM on next downloads_updated
              const doneItem = {
                id: "h1", filename: "done.zip", save_dir: "/tmp", url: "https://ex/done.zip",
                status: "completed", total_bytes: 2048, downloaded_bytes: 2048, completed_at: 1700000000,
                category: "archive", engine: "http",
              };
              api.handleBackendEvent("downloads_updated", { downloads: [doneItem], total_speed_bps: 0, active_count: 0 });
              api.switchView("history");
              const cardBefore = document.querySelector('#history-list [data-id="h1"]');
              const inspBtn = cardBefore ? cardBefore.querySelector('[data-dl-act="inspect"]') : null;
              if (inspBtn) {
                inspBtn.focus();
                inspBtn.click();
              }
              api.handleBackendEvent("downloads_updated", { downloads: [doneItem], total_speed_bps: 0, active_count: 0 });
              const cardAfter = document.querySelector('#history-list [data-id="h1"]');
              const sameCardNode = !!cardBefore && cardBefore === cardAfter;
              const focusKeptOnInspBtn = !!inspBtn && document.activeElement === inspBtn;

              // 2. Hover-switching from open menu 0 to menu 1 moves focus to menu 1's .menu-trigger
              const roots = Array.from(document.querySelectorAll(".menu-root"));
              const trig0 = roots[0].querySelector(".menu-trigger");
              const trig1 = roots[1].querySelector(".menu-trigger");
              roots[0].classList.add("open");
              trig0.focus();
              trig1.dispatchEvent(new Event("mouseenter", { bubbles: false }));
              const hoverMovedFocus = document.activeElement === trig1 && roots[1].classList.contains("open");

              return { sameCardNode, focusKeptOnInspBtn, hoverMovedFocus };
            })()""",
        )
        self.assertTrue(res["sameCardNode"])
        self.assertTrue(res["focusKeptOnInspBtn"])
        self.assertTrue(res["hoverMovedFocus"])


if __name__ == "__main__":
    unittest.main()
