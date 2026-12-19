# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""v1.7.2 Out-of-the-box Dual-Stack IPv4/IPv6 failover, local VPN/proxy auto-discovery,
Windows archive auto-extraction matrix, and background-first CDP/JSC Guided Capture Flow tests."""

from __future__ import annotations

import base64
import hashlib
import http.server
import io
import json
import os
import socket
import socketserver
import struct
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

import httpx

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

try:
    import gi

    gi.require_version("JavaScriptCore", "6.0")
    from gi.repository import JavaScriptCore as JSC  # noqa: E402
except Exception:  # pragma: no cover - Windows / non-JSC environments
    gi = None  # type: ignore[assignment]
    JSC = None  # type: ignore[assignment]

try:
    import py7zr  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    py7zr = None  # type: ignore[assignment]

try:
    import zstandard  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    zstandard = None  # type: ignore[assignment]

import aether_dl.downloader as dl_mod
import aether_dl.mega_engine as mega_mod
import aether_dl.platform_utils as pu_mod
import aether_dl.proxy_manager as pm_mod
import aether_dl.web_capture as wc_mod
from aether_dl.bridge import Bridge
from aether_dl.database import Database
from aether_dl.downloader import (
    DownloadManager,
    _open_with_win_lock_retry,
    _sanitize_archive_member_for_windows,
    _win_long_fs_path,
    extract_archive,
)
from aether_dl.models import AppSettings, DownloadItem
from aether_dl.net_utils import make_http_client
from aether_dl.proxy_manager import (
    DUAL_STACK_DIRECT_IDS,
    PROXY_PRESETS,
    ProxyManager,
    RouteSpec,
    _is_usable_global_ipv6,
    _parse_wininet_proxy_server,
    _probe_socks5_noauth_handshake,
)
from aether_dl.quotas import QuotaTracker
from aether_dl.web_capture import (
    CHROMIUM_NEW_DOC_GUARD_JS,
    FLOW_ASSISTANT_PROBE_JS,
    ChromiumCaptureManager,
    should_use_hidden_first,
)


# ── Helpers: Enhanced JSC DOM Shim & Real RFC 6455 Mock CDP Server ────────

_V172_JSC_DOM_SHIM = r"""
(function(global) {
  global.__clickedElements = [];
  global.__hitTargetOverride = undefined;

  function parseInlineStyle(raw) {
    const map = Object.create(null);
    String(raw || "").split(";").forEach((part) => {
      const idx = part.indexOf(":");
      if (idx > 0) {
        const k = part.slice(0, idx).trim().toLowerCase();
        const v = part.slice(idx + 1).trim().replace(/\s*!important\s*$/i, "");
        if (k) map[k] = v;
      }
    });
    return map;
  }

  function matchAttrToken(el, inner) {
    let flags = "";
    let expr = inner.trim();
    const flagMatch = expr.match(/\s+([iIsS])$/);
    if (flagMatch && (expr.includes('"') || expr.includes("'"))) {
      flags = flagMatch[1].toLowerCase();
      expr = expr.slice(0, expr.length - flagMatch[0].length).trim();
    }
    const opMatch = expr.match(/^([a-zA-Z0-9_:-]+)\s*(\*=|\^=|\$=|=)\s*(.*)$/);
    if (!opMatch) return el.hasAttribute(expr);
    const attrName = opMatch[1].toLowerCase();
    const op = opMatch[2];
    let expected = opMatch[3].trim().replace(/^["']|["']$/g, "");
    let actual = el.getAttribute(attrName);
    if (actual === null) return false;
    if (flags.includes("i")) {
      actual = actual.toLowerCase();
      expected = expected.toLowerCase();
    }
    if (op === "=") return actual === expected;
    if (op === "*=") return expected.length > 0 && actual.includes(expected);
    if (op === "^=") return expected.length > 0 && actual.startsWith(expected);
    if (op === "$=") return expected.length > 0 && actual.endsWith(expected);
    return false;
  }

  function matchSingleSelector(el, sel) {
    if (!el || !el._isElement) return false;
    sel = sel.trim();
    if (!sel || sel === "*") return true;
    const notRe = /:not\(([^)]+)\)/g;
    let nm;
    while ((nm = notRe.exec(sel)) !== null) {
      if (matchSingleSelector(el, nm[1])) return false;
    }
    sel = sel.replace(/:not\([^)]+\)/g, "").replace(/:disabled/g, "[disabled]");
    const tokens = sel.match(/(?:^[a-zA-Z0-9_-]+|#[a-zA-Z0-9_-]+|\.[a-zA-Z0-9_-]+|\[[^\]]+\])/g) || [];
    if (!tokens.length) return false;
    for (const tok of tokens) {
      if (tok[0] === "#") {
        if (el.id !== tok.slice(1)) return false;
      } else if (tok[0] === ".") {
        if (!el._classes.has(tok.slice(1))) return false;
      } else if (tok[0] === "[") {
        if (!matchAttrToken(el, tok.slice(1, -1))) return false;
      } else if (el.tagName.toLowerCase() !== tok.toLowerCase()) {
        return false;
      }
    }
    return true;
  }

  function matchSelectorList(el, selectorList) {
    const parts = String(selectorList || "").split(",").map((s) => s.trim()).filter(Boolean);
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
      this.nodeType = 1;
      this.tagName = String(tag || "div").toUpperCase();
      this._attrs = Object.create(null);
      this._classes = new Set();
      this._styles = Object.create(null);
      this.children = [];
      this.parentElement = null;
      this.parentNode = null;
      this._textContent = "";
      this.value = "";
      this.disabled = false;
      this._rect = { left: 120, top: 240, width: 200, height: 44 };
      const self = this;
      this.style = {
        set display(v) { self._styles.display = String(v); },
        get display() { return self._styles.display || ""; },
        set visibility(v) { self._styles.visibility = String(v); },
        get visibility() { return self._styles.visibility || ""; },
        setProperty(k, v) { self._styles[String(k).toLowerCase()] = String(v); },
        getPropertyValue(k) { return self._styles[String(k).toLowerCase()] || ""; },
      };
    }
    get id() { return this._attrs.id || ""; }
    set id(v) { this._attrs.id = String(v); }
    get type() { return this._attrs.type || ""; }
    set type(v) { this._attrs.type = String(v); }
    get className() { return Array.from(this._classes).join(" "); }
    set className(v) {
      this._classes.clear();
      String(v || "").split(/\s+/).filter(Boolean).forEach((c) => this._classes.add(c));
    }
    setAttribute(k, v) {
      k = String(k).toLowerCase();
      const sv = String(v === undefined ? "" : v);
      if (k === "class") { this.className = sv; return; }
      if (k === "style") {
        const parsed = parseInlineStyle(sv);
        this._styles = parsed;
      }
      if (k === "disabled") this.disabled = true;
      if (k === "value") this.value = sv;
      this._attrs[k] = sv;
    }
    getAttribute(k) {
      k = String(k).toLowerCase();
      if (k === "class") return this.className;
      if (k === "style") {
        return Object.entries(this._styles).map(([sk, sv]) => `${sk}:${sv}`).join(";");
      }
      return Object.prototype.hasOwnProperty.call(this._attrs, k) ? this._attrs[k] : null;
    }
    hasAttribute(k) {
      k = String(k).toLowerCase();
      if (k === "disabled") return !!this.disabled || Object.prototype.hasOwnProperty.call(this._attrs, "disabled");
      return Object.prototype.hasOwnProperty.call(this._attrs, k);
    }
    removeAttribute(k) {
      k = String(k).toLowerCase();
      if (k === "disabled") this.disabled = false;
      delete this._attrs[k];
    }
    appendChild(ch) {
      ch.parentElement = this;
      ch.parentNode = this;
      this.children.push(ch);
      return ch;
    }
    contains(other) {
      let cur = other;
      while (cur) {
        if (cur === this) return true;
        cur = cur.parentElement;
      }
      return false;
    }
    scrollIntoView() {}
    get textContent() {
      let out = this._textContent || "";
      for (const ch of this.children) out += ch.textContent;
      return out;
    }
    set textContent(v) {
      this._textContent = String(v || "");
      this.children = [];
    }
    get innerText() {
      if (["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE"].includes(this.tagName)) return "";
      if (this.hasAttribute("hidden") || this._styles.display === "none" || this._styles.visibility === "hidden") return "";
      let out = this._textContent || "";
      for (const ch of this.children) {
        const sub = ch.innerText;
        if (sub) out += (out ? " " : "") + sub;
      }
      return out;
    }
    closest(sel) {
      let cur = this;
      while (cur && cur._isElement) {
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
    querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
    getBoundingClientRect() {
      return {
        left: this._rect.left,
        top: this._rect.top,
        width: this._rect.width,
        height: this._rect.height,
        right: this._rect.left + this._rect.width,
        bottom: this._rect.top + this._rect.height,
      };
    }
    click() {
      global.__clickedElements.push({
        tag: this.tagName,
        id: this.id,
        className: this.className,
        text: (this.tagName === "INPUT" ? this.value : this.innerText).trim(),
      });
    }
    set innerHTML(html) {
      this.children = [];
      this._textContent = "";
      const src = String(html || "");
      const tagRe = /<(\/?)([a-zA-Z0-9-]+)([^>]*)>/g;
      const voidTags = new Set(["input", "img", "br", "hr", "source", "meta", "link"]);
      const stack = [this];
      let lastIdx = 0;
      let m;
      while ((m = tagRe.exec(src)) !== null) {
        if (m.index > lastIdx) {
          const txt = src.slice(lastIdx, m.index)
            .replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"');
          if (txt.trim() || txt.includes("\n")) stack[stack.length - 1]._textContent += txt;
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
      if (lastIdx < src.length) stack[stack.length - 1]._textContent += src.slice(lastIdx);
    }
  }

  const docEl = new MiniElement("html");
  const headEl = new MiniElement("head");
  const bodyEl = new MiniElement("body");
  docEl.appendChild(headEl);
  docEl.appendChild(bodyEl);

  global.innerWidth = 1040;
  global.innerHeight = 760;
  docEl.clientWidth = 1040;
  docEl.clientHeight = 760;
  global.location = { href: "https://rapidgator.net/file/1", hostname: "rapidgator.net" };
  global.getComputedStyle = function(el) {
    const s = (el && el._styles) || {};
    return {
      display: s.display || "block",
      visibility: s.visibility || "visible",
      opacity: s.opacity !== undefined ? s.opacity : "1",
    };
  };
  global.document = {
    title: "",
    readyState: "complete",
    documentElement: docEl,
    head: headEl,
    body: bodyEl,
    createElement: (tag) => new MiniElement(tag),
    querySelectorAll: (sel) => docEl.querySelectorAll(sel),
    querySelector: (sel) => docEl.querySelector(sel),
    getElementById: (id) => docEl.querySelector("#" + id),
    addEventListener: () => {},
    elementFromPoint(x, y) {
      if (global.__hitTargetOverride !== undefined) return global.__hitTargetOverride;
      const all = docEl.querySelectorAll("*");
      for (let i = all.length - 1; i >= 0; i--) {
        const el = all[i];
        const r = el.getBoundingClientRect();
        if (x >= r.left && x <= r.right && y >= r.top && y <= r.bottom) return el;
      }
      return bodyEl;
    },
  };
  global.window = global;
})(globalThis);
"""


def _ws_read_frame(sock: socket.socket) -> tuple[int, bytes] | None:
    hdr = bytearray()
    while len(hdr) < 2:
        ch = sock.recv(2 - len(hdr))
        if not ch:
            return None
        hdr.extend(ch)
    opcode = hdr[0] & 0x0F
    masked = (hdr[1] & 0x80) != 0
    length = hdr[1] & 0x7F
    if length == 126:
        ext = sock.recv(2)
        if len(ext) < 2:
            return None
        length = struct.unpack("!H", ext)[0]
    elif length == 127:
        ext = sock.recv(8)
        if len(ext) < 8:
            return None
        length = struct.unpack("!Q", ext)[0]
    mask_key = sock.recv(4) if masked else b""
    payload = bytearray()
    while len(payload) < length:
        ch = sock.recv(length - len(payload))
        if not ch:
            return None
        payload.extend(ch)
    if masked and mask_key:
        for i in range(len(payload)):
            payload[i] ^= mask_key[i % 4]
    return opcode, bytes(payload)


def _ws_send_text(sock: socket.socket, text: str) -> None:
    raw = text.encode("utf-8")
    n = len(raw)
    if n < 126:
        header = bytes([0x81, n])
    elif n < 65536:
        header = bytes([0x81, 126]) + struct.pack("!H", n)
    else:
        header = bytes([0x81, 127]) + struct.pack("!Q", n)
    sock.sendall(header + raw)


class _MockCdpServer:
    """Real localhost HTTP (/json/version) + RFC 6455 WebSocket CDP server for testing ChromiumCaptureManager."""

    def __init__(self, port: int) -> None:
        self.port = port
        self.lock = threading.Lock()
        self.calls: list[dict[str, Any]] = []
        self.window_bounds: dict[str, Any] = {
            "windowState": "normal",
            "left": -2400,
            "top": -2400,
            "width": 1040,
            "height": 760,
        }
        self.targets: list[dict[str, Any]] = [
            {"targetId": "tid-edge-welcome", "type": "page", "url": "edge://welcome"},
            {"targetId": "tid-app-main", "type": "page", "url": "about:blank"},
        ]
        self.probe_responses_by_session: dict[str, list[dict[str, Any]]] = {}
        self._client_socks: list[socket.socket] = []
        self._stop = threading.Event()
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", port))
        self._srv.listen(8)
        self._srv.settimeout(0.2)
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(5.0)
            req = bytearray()
            while b"\r\n\r\n" not in req:
                ch = conn.recv(4096)
                if not ch:
                    conn.close()
                    return
                req.extend(ch)
            req_text = req.decode("latin-1", errors="replace")
            lines = req_text.split("\r\n")
            first = lines[0]
            headers: dict[str, str] = {}
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            if " /json/version " in first:
                body = json.dumps(
                    {
                        "Browser": "Edg/132.0.0.0",
                        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edg/132.0.0.0",
                        "webSocketDebuggerUrl": f"ws://127.0.0.1:{self.port}/devtools/browser/mock",
                    }
                ).encode("utf-8")
                resp = (
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                    + body
                )
                conn.sendall(resp)
                conn.close()
                return

            ws_key = headers.get("sec-websocket-key", "")
            accept = base64.b64encode(
                hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
            ).decode("ascii")
            conn.sendall(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("ascii")
            )
            with self.lock:
                self._client_socks.append(conn)
            conn.settimeout(0.5)
            while not self._stop.is_set():
                try:
                    fr = _ws_read_frame(conn)
                except TimeoutError:
                    continue
                except OSError:
                    break
                if fr is None:
                    break
                opcode, payload = fr
                if opcode == 0x8:
                    break
                if opcode != 0x1:
                    continue
                msg = json.loads(payload.decode("utf-8"))
                self._dispatch_rpc(conn, msg)
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _dispatch_rpc(self, conn: socket.socket, msg: dict[str, Any]) -> None:
        mid = msg.get("id")
        method = str(msg.get("method") or "")
        params = msg.get("params") or {}
        sid = str(msg.get("sessionId") or "")
        with self.lock:
            self.calls.append({"method": method, "params": params, "sessionId": sid})
            bounds_snap = dict(self.window_bounds)
            targets_snap = [dict(t) for t in self.targets]

        result: dict[str, Any] = {}
        if method == "Target.getTargets":
            result = {"targetInfos": targets_snap}
        elif method == "Target.attachToTarget":
            tid = str(params.get("targetId") or "tid")
            result = {"sessionId": f"sid-{tid}"}
        elif method == "Target.createTarget":
            result = {"targetId": "tid-created"}
        elif method == "Page.navigate":
            nav_u = str(params.get("url") or "")
            with self.lock:
                for t in self.targets:
                    if f"sid-{t['targetId']}" == sid or t["targetId"] == "tid-app-main":
                        t["url"] = nav_u
            result = {"frameId": "frame-1"}
        elif method == "Browser.getWindowForTarget":
            result = {"windowId": 42, "bounds": bounds_snap}
        elif method == "Browser.setWindowBounds":
            new_b = params.get("bounds") or {}
            with self.lock:
                self.window_bounds.update(new_b)
            result = {}
        elif method == "Runtime.evaluate":
            expr = str(params.get("expression") or "")
            if "FLOW_ASSISTANT" in expr or "strictGateSelectors" in expr:
                with self.lock:
                    q = self.probe_responses_by_session.get(sid) or self.probe_responses_by_session.get("*") or []
                    val_obj = q.pop(0) if q else {"state": "idle", "reason": "no_match"}
                result = {"result": {"type": "string", "value": json.dumps(val_obj)}}
            else:
                result = {"result": {"type": "undefined"}}
        elif method == "Network.getAllCookies":
            result = {"cookies": []}

        reply: dict[str, Any] = {"id": mid, "result": result}
        if sid:
            reply["sessionId"] = sid
        _ws_send_text(conn, json.dumps(reply))

    def emit_event(self, method: str, params: dict[str, Any], session_id: str = "") -> None:
        ev: dict[str, Any] = {"method": method, "params": params}
        if session_id:
            ev["sessionId"] = session_id
        raw = json.dumps(ev)
        with self.lock:
            socks = list(self._client_socks)
        for s in socks:
            try:
                _ws_send_text(s, raw)
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        with self.lock:
            socks = list(self._client_socks)
        for s in socks:
            try:
                s.close()
            except OSError:
                pass


# ── 1. Windows Archive Auto-Extraction Matrix ─────────────────────────────


class TestV172WindowsArchiveExtractionMatrix(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="aether_v172_arc_"))
        self.db = Database(self.tmp / "test.db")
        self.mgr = DownloadManager(self.db, AppSettings(download_dir=str(self.tmp)))

    def tearDown(self) -> None:
        self.mgr.shutdown()
        self.db.close()

    def test_windows_registry_7zip_winrar_discovery_and_bsdtar_detection(self) -> None:
        fake_7z_dir = self.tmp / "Reg7Zip"
        fake_rar_dir = self.tmp / "RegWinRAR"
        fake_7z_dir.mkdir()
        fake_rar_dir.mkdir()
        (fake_7z_dir / "7z.exe").write_bytes(b"MZ")
        (fake_rar_dir / "UnRAR.exe").write_bytes(b"MZ")

        class _FakeWinReg:
            HKEY_CURRENT_USER = 1
            HKEY_LOCAL_MACHINE = 2
            KEY_READ = 0x20019
            KEY_WOW64_64KEY = 0x0100
            KEY_WOW64_32KEY = 0x0200

            @staticmethod
            def OpenKey(_hive: int, subkey: str, _res: int = 0, _acc: int = 0) -> str:
                if "7-Zip" in subkey or "WinRAR" in subkey:
                    return subkey
                raise OSError("missing")

            def __enter__(self) -> str:
                return ""

            @staticmethod
            def QueryValueEx(key_obj: str, val_name: str) -> tuple[str, int]:
                if "7-Zip" in key_obj and val_name in ("Path", "Path64"):
                    return (str(fake_7z_dir), 1)
                if "WinRAR.exe" in key_obj and val_name == "":
                    return (str(fake_rar_dir / "WinRAR.exe"), 1)
                raise OSError("no val")

        class _RegKeyCtx:
            def __init__(self, sk: str) -> None:
                self.sk = sk

            def __enter__(self) -> str:
                return self.sk

            def __exit__(self, *_a: object) -> None:
                return None

        _FakeWinReg.OpenKey = staticmethod(  # type: ignore[assignment]
            lambda _h, sk, _r=0, _a=0: _RegKeyCtx(sk) if ("7-Zip" in sk or "WinRAR.exe" in sk) else (_ for _ in ()).throw(OSError())
        )

        with patch.object(pu_mod, "IS_WINDOWS", True), patch.dict(sys.modules, {"winreg": _FakeWinReg}):  # type: ignore[dict-item]
            reg_dirs = pu_mod._windows_registry_tool_dirs()
            self.assertIn(fake_7z_dir, reg_dirs)
            self.assertIn(fake_rar_dir, reg_dirs)

        # Verify find_bsdtar accepts libarchive bsdtar and rejects GNU tar
        fake_sys32 = self.tmp / "System32"
        fake_sys32.mkdir()
        fake_tar = fake_sys32 / "tar.exe"
        fake_tar.write_bytes(b"MZ")

        with (
            patch.object(pu_mod, "IS_WINDOWS", True),
            patch.dict(os.environ, {"SystemRoot": str(self.tmp)}),
            patch.dict(pu_mod._BSDTAR_PROBE_CACHE, {}, clear=True),
            patch(
                "subprocess.run",
                return_value=SimpleNamespace(returncode=0, stdout=b"bsdtar 3.7.2 - libarchive 3.7.2 zlib/1.2.13"),
            ),
        ):
            self.assertEqual(pu_mod.find_bsdtar(), str(fake_tar))

        with (
            patch.object(pu_mod, "IS_WINDOWS", True),
            patch.dict(os.environ, {"SystemRoot": str(self.tmp)}),
            patch.dict(pu_mod._BSDTAR_PROBE_CACHE, {}, clear=True),
            patch(
                "subprocess.run",
                return_value=SimpleNamespace(returncode=0, stdout=b"tar (GNU tar) 1.35"),
            ),
            patch.object(pu_mod, "find_binary", return_value=None),
        ):
            self.assertIsNone(pu_mod.find_bsdtar())

    def test_windows_zip_sanitization_long_paths_dest_collision_and_defender_lock_retry(self) -> None:
        # 1. Member sanitizer rejects traversal/drive colons while cleaning Win32 reserved names & illegal chars
        with self.assertRaises((ValueError, RuntimeError)):
            _sanitize_archive_member_for_windows("../escape.txt")
        with self.assertRaises((ValueError, RuntimeError)):
            _sanitize_archive_member_for_windows("C:evil.txt")
        with self.assertRaises((ValueError, RuntimeError)):
            _sanitize_archive_member_for_windows("/abs/escape.txt")
        self.assertEqual(_sanitize_archive_member_for_windows("folder. /CON.txt "), ("folder/_CON.txt", True))
        self.assertEqual(_sanitize_archive_member_for_windows('dir\\file*name?.bin'), ("dir/file_name_.bin", True))

        # 2. Extended-length \\?\ prefix on Windows >= 235 chars
        long_win = "C:\\Users\\Test\\" + ("a" * 240) + "\\payload.bin"
        with patch.object(dl_mod.os, "name", "nt"), patch.object(dl_mod.sys, "builtin_module_names", (*sys.builtin_module_names, "nt")):
            prefixed = _win_long_fs_path(long_win)
            self.assertTrue(str(prefixed).startswith("\\\\?\\C:\\"))

        # 3. Transient WinError 32 (Defender/SmartScreen file-sharing lock) retry
        target_locked = self.tmp / "defender_scan.zip"
        target_locked.write_bytes(b"PK_TEST")
        attempts = [0]
        real_open = open

        def _flaky_open(path: Any, mode: str = "rb", *a: Any, **kw: Any) -> Any:
            if Path(str(path)).name == "defender_scan.zip" and attempts[0] < 3:
                attempts[0] += 1
                err = PermissionError("The process cannot access the file because it is being used by another process")
                err.winerror = 32  # type: ignore[attr-defined]
                raise err
            return real_open(path, mode, *a, **kw)

        with patch.object(dl_mod.os, "name", "nt"), patch("builtins.open", side_effect=_flaky_open):
            with _open_with_win_lock_retry(lambda: open(target_locked, "rb")) as fh:
                self.assertEqual(fh.read(), b"PK_TEST")
        self.assertEqual(attempts[0], 3)

        # 4. Extract .zip under simulated Windows when a file already collides with dest_dir name
        (self.tmp / "bundle").write_text("existing file colliding with folder name", encoding="utf-8")
        zpath = self.tmp / "bundle.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr("docs /AUX.txt", b"safe-windows-aux")
            zf.writestr("sub/read?me*.md", b"hello-win")

        with patch.object(dl_mod.os, "name", "nt"), patch.object(dl_mod.sys, "platform", "win32"):
            extract_archive(zpath)

        extracted_dir = self.tmp / "bundle_extracted"
        self.assertTrue(extracted_dir.is_dir())
        self.assertEqual((extracted_dir / "docs" / "_AUX.txt").read_bytes(), b"safe-windows-aux")
        self.assertEqual((extracted_dir / "sub" / "read_me_.md").read_bytes(), b"hello-win")

    def test_7z_py7zr_tar_zst_and_split_001_pure_python_fallbacks_without_7z_cli(self) -> None:
        # 1. Pure-Python .7z extraction when 7z CLI and bsdtar are absent
        if py7zr is not None:
            seven_path = self.tmp / "native_bundle.7z"
            src_file = self.tmp / "hello7z.txt"
            src_file.write_bytes(b"py7zr-out-of-the-box-windows")
            with py7zr.SevenZipFile(seven_path, "w") as sz:
                sz.write(src_file, "nested/hello7z.txt")
            with (
                patch.object(dl_mod, "find_7z", return_value=None),
                patch.object(dl_mod, "find_bsdtar", return_value=None),
                patch.object(dl_mod, "find_binary", return_value=None),
            ):
                extract_archive(seven_path)
            self.assertEqual(
                (self.tmp / "native_bundle" / "nested" / "hello7z.txt").read_bytes(),
                b"py7zr-out-of-the-box-windows",
            )

        # 2. Pure-Python .tar.zst streaming extraction when 7z CLI and bsdtar are absent
        if zstandard is not None:
            raw_tar_buf = io.BytesIO()
            with tarfile.open(fileobj=raw_tar_buf, mode="w") as tf:
                payload = b"zstandard-tar-stream-payload"
                ti = tarfile.TarInfo("pkg/data.txt")
                ti.size = len(payload)
                tf.addfile(ti, io.BytesIO(payload))
            tzst_path = self.tmp / "release_pkg.tar.zst"
            cctx = zstandard.ZstdCompressor()
            tzst_path.write_bytes(cctx.compress(raw_tar_buf.getvalue()))

            with (
                patch.object(dl_mod, "find_7z", return_value=None),
                patch.object(dl_mod, "find_bsdtar", return_value=None),
                patch.object(dl_mod, "find_binary", return_value=None),
            ):
                extract_archive(tzst_path)
            self.assertEqual(
                (self.tmp / "release_pkg" / "pkg" / "data.txt").read_bytes(),
                b"zstandard-tar-stream-payload",
            )

        # 3. Contiguous .zip.001 + .zip.002 pure-Python split-volume reassembly when 7z CLI is absent
        mem_zip = io.BytesIO()
        with zipfile.ZipFile(mem_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("split_inner.txt", b"reassembled-without-7zip!" * 200)
        full_bytes = mem_zip.getvalue()
        mid = len(full_bytes) // 2
        p1 = self.tmp / "multi_vol.zip.001"
        p2 = self.tmp / "multi_vol.zip.002"
        p1.write_bytes(full_bytes[:mid])
        p2.write_bytes(full_bytes[mid:])

        with (
            patch.object(dl_mod, "find_7z", return_value=None),
            patch.object(dl_mod, "find_bsdtar", return_value=None),
            patch.object(dl_mod, "find_binary", return_value=None),
        ):
            extract_archive(p1)
        self.assertEqual(
            (self.tmp / "multi_vol" / "split_inner.txt").read_bytes(),
            b"reassembled-without-7zip!" * 200,
        )

        # 4. Non-silent RuntimeError when a .rar has zero extractors installed
        fake_rar = self.tmp / "missing_tools.rar"
        fake_rar.write_bytes(b"Rar!\x1a\x07\x01\x00" + b"\x00" * 32)
        with (
            patch.object(dl_mod, "find_7z", return_value=None),
            patch.object(dl_mod, "find_unrar", return_value=None),
            patch.object(dl_mod, "find_bsdtar", return_value=None),
            patch.object(dl_mod, "find_binary", return_value=None),
        ):
            with self.assertRaises(RuntimeError) as ctx:
                extract_archive(fake_rar)
            self.assertIn("RAR", str(ctx.exception))


# ── 2. Background-First Capture Policy & JSC Flow Assistant Hardening ─────


class TestV172BackgroundFirstCaptureAndFlowAssistantJsc(unittest.TestCase):
    def test_should_use_hidden_first_background_for_all_filehosters(self) -> None:
        for host_url in (
            "https://rapidgator.net/file/abc123/archive.zip.html",
            "https://rg.to/file/abc123",
            "https://1fichier.com/?xyz9876543",
            "https://workupload.com/file/AbCdEfGh",
            "https://buzzheavier.com/f12345678",
            "https://katfile.com/12345/sample.rar.html",
            "https://ddownload.com/999/test.7z",
            "https://www.mediafire.com/file/abc/file.zip/file",
            "https://drive.google.com/uc?id=123&export=download",
            "https://send.cm/abcd1234",
            "https://datanodes.to/xyz/archive.rar",
        ):
            self.assertTrue(
                should_use_hidden_first(host_url, "Requires interactive verification (CAPTCHA/timer)"),
                f"Expected hidden_first=True for {host_url}",
            )

        # Ad shorteners & explicit account login / folder password gates must show visibly
        self.assertFalse(should_use_hidden_first("https://ouo.io/abc123"))
        self.assertFalse(should_use_hidden_first("https://linkvertise.com/123/pkg"))
        self.assertFalse(should_use_hidden_first("https://example.com/private", "Sign in required to access"))
        self.assertFalse(should_use_hidden_first("https://1fichier.com/dir/abc", "This folder is password-protected"))
        self.assertFalse(should_use_hidden_first("ftp://files.example.com/pub.zip"))

    @unittest.skipIf(JSC is None, "JavaScriptCore 6.0 unavailable")
    def test_hidden_step2_captcha_modal_does_not_block_step1_but_halts_immediately_when_shown(self) -> None:
        ctx = JSC.Context.new()
        ctx.evaluate(_V172_JSC_DOM_SHIM, -1)

        # Rapidgator Step 1 DOM containing an unrevealed Step-2 reCAPTCHA modal (display:none)
        setup_rg = r"""
        location.href = "https://rapidgator.net/file/999/test.rar.html";
        location.hostname = "rapidgator.net";
        document.body.innerHTML = `
          <div class="table-download">
            <a class="btn-premium" href="/premium">High speed download</a>
            <a id="rg-free-btn" class="act-link btn-free" href="#">Slow speed download</a>
          </div>
          <div id="step2-captcha-modal" style="display: none">
            <div class="g-recaptcha" data-sitekey="abc"></div>
            <img src="/captcha/securimage_show.php" alt="captcha" />
            <input type="text" name="captcha_code" />
          </div>
        `;
        """
        ctx.evaluate(setup_rg, -1)
        res1 = json.loads(ctx.evaluate(FLOW_ASSISTANT_PROBE_JS, -1).to_string())
        self.assertEqual(res1["state"], "clicked")
        self.assertEqual(res1["step"], "rg_slow_download")
        clicks = json.loads(ctx.evaluate("JSON.stringify(__clickedElements)", -1).to_string())
        self.assertEqual(len(clicks), 1)
        self.assertEqual(clicks[0]["id"], "rg-free-btn")

        # Step 2: Modal becomes visible -> MUST halt immediately with human_gate and ZERO additional clicks!
        ctx.evaluate('document.getElementById("step2-captcha-modal").setAttribute("style", "display: block");', -1)
        res2 = json.loads(ctx.evaluate(FLOW_ASSISTANT_PROBE_JS, -1).to_string())
        self.assertEqual(res2["state"], "human_gate")
        clicks_after = json.loads(ctx.evaluate("JSON.stringify(__clickedElements)", -1).to_string())
        self.assertEqual(len(clicks_after), 1)

    @unittest.skipIf(JSC is None, "JavaScriptCore 6.0 unavailable")
    def test_cdp_trusted_click_hit_testing_and_mediafire_gdrive_generic_recipes(self) -> None:
        ctx = JSC.Context.new()
        ctx.evaluate(_V172_JSC_DOM_SHIM, -1)
        ctx.evaluate(CHROMIUM_NEW_DOC_GUARD_JS, -1)

        # 1. MediaFire with __aetherCdpTrustedClick === true emits cdp_click coordinates
        ctx.evaluate(
            r"""
            location.href = "https://www.mediafire.com/file/xyz/data.7z/file";
            location.hostname = "www.mediafire.com";
            document.body.innerHTML = `
              <a id="downloadButton" href="https://download1500.mediafire.com/tok/xyz/data.7z">Download (42 MB)</a>
            `;
            """,
            -1,
        )
        res_mf = json.loads(ctx.evaluate(FLOW_ASSISTANT_PROBE_JS, -1).to_string())
        self.assertEqual(res_mf["state"], "cdp_click")
        self.assertEqual(res_mf["step"], "mediafire_download")
        self.assertEqual(res_mf["x"], 220)
        self.assertEqual(res_mf["y"], 262)

        # 2. If an IFRAME covers the hit point (e.g. third-party frame), never blindly cdp_click into the iframe
        ctx.evaluate(
            r"""
            __clickedElements = [];
            location.href = "https://drive.google.com/uc?id=123&export=download";
            location.hostname = "drive.google.com";
            document.body.innerHTML = `
              <form id="download-form" action="https://drive.usercontent.google.com/download" method="get">
                <input id="uc-download-link" type="submit" value="Download anyway" />
              </form>
            `;
            __hitTargetOverride = document.createElement("iframe");
            """,
            -1,
        )
        res_gd = json.loads(ctx.evaluate(FLOW_ASSISTANT_PROBE_JS, -1).to_string())
        self.assertEqual(res_gd["state"], "clicked")
        self.assertEqual(res_gd["step"], "gdrive_confirm_download")

        # 3. Generic unknown filehoster free-download button vs premium/ad decoys
        ctx.evaluate(
            r"""
            __hitTargetOverride = undefined;
            __clickedElements = [];
            location.href = "https://customhost.example/f/8812";
            location.hostname = "customhost.example";
            document.body.innerHTML = `
              <a class="btn-vip" href="/upgrade">Fast VIP Download</a>
              <a class="ad-dl" href="https://popads.net/click">Free Download</a>
              <button id="real-free" type="button">Free Download</button>
            `;
            """,
            -1,
        )
        res_gen = json.loads(ctx.evaluate(FLOW_ASSISTANT_PROBE_JS, -1).to_string())
        self.assertEqual(res_gen["state"], "cdp_click")
        self.assertTrue(res_gen["step"].startswith(("dynamic_", "generic_")), res_gen["step"])


# ── 3. Live Mock-CDP Server End-to-End Background & Stuck-Reveal Test ─────


class TestV172LiveMockCdpBackgroundAndStuckReveal(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="aether_v172_cdp_"))
        self.bridge = MagicMock()
        self.bridge.settings = AppSettings(download_dir=str(self.tmp), capture_auto_advance=True)
        self.bridge.downloader = MagicMock()

    def test_chromium_hidden_launch_skips_edge_welcome_dispatches_trusted_click_and_reveals_only_when_needed(self) -> None:
        sock_tmp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock_tmp.bind(("127.0.0.1", 0))
        free_port = int(sock_tmp.getsockname()[1])
        sock_tmp.close()

        cdp_srv = _MockCdpServer(free_port)
        # Queue: 1st probe -> cdp_click, 2nd & 3rd -> ticking countdown (stays hidden!), 4th -> human_gate (reveals!)
        cdp_srv.probe_responses_by_session["sid-tid-app-main"] = [
            {"state": "cdp_click", "step": "rg_slow_download", "x": 310, "y": 420, "url": "https://rapidgator.net/file/1"},
            {"state": "countdown", "seconds": 25, "host_key": "rapidgator", "url": "https://rapidgator.net/file/1"},
            {"state": "countdown", "seconds": 24, "host_key": "rapidgator", "url": "https://rapidgator.net/file/1"},
        ]

        fake_proc = MagicMock()
        fake_proc.poll.return_value = None
        fake_proc.pid = 999991
        spawned_cmds: list[list[str]] = []

        def _fake_popen(cmd: list[str], **_kw: Any) -> Any:
            spawned_cmds.append(list(cmd))
            return fake_proc

        mgr = ChromiumCaptureManager(self.bridge)
        try:
            with (
                patch.object(wc_mod, "_chromium_capture_root", return_value=self.tmp / "cap_root"),
                patch.object(wc_mod, "_free_local_port", return_value=free_port),
                patch.object(wc_mod.subprocess, "Popen", side_effect=_fake_popen),
                patch.object(mgr, "_start_flow_assistant"),  # Drive probe results deterministically without 1.2s sleeps
            ):
                mgr.open_url(
                    "https://rapidgator.net/file/1",
                    {"id": "edge", "short_name": "Edge", "kind": "native", "command": ["msedge.exe"]},
                    save_dir=str(self.tmp),
                    hidden_first=True,
                )

                self.assertEqual(len(spawned_cmds), 1)
                launched = spawned_cmds[0]
                pos_args = [arg for arg in launched if arg.startswith("--window-position=")]
                self.assertEqual(len(pos_args), 1)
                pos_x, pos_y = (int(v) for v in pos_args[0].split("=", 1)[1].split(",", 1))
                self.assertLessEqual(pos_x, -1800)
                self.assertLessEqual(pos_y, -1800)
                if sys.platform != "win32":
                    self.assertEqual((pos_x, pos_y), (-2400, -2400))
                self.assertIn("--disable-background-timer-throttling", launched)
                self.assertIn("--disable-backgrounding-occluded-windows", launched)
                self.assertTrue(any("profile-edge" in arg for arg in launched))

                # Must bind about:blank (tid-app-main), NEVER edge://welcome!
                self.assertEqual(mgr._primary_target_id, "tid-app-main")
                self.assertEqual(mgr._primary_session_id, "sid-tid-app-main")
                self.assertTrue(mgr._window_hidden)

                seq = mgr._session_seq
                # 1. cdp_click -> dispatches Input.dispatchMouseEvent and keeps window hidden
                mgr._handle_flow_probe_result(
                    json.dumps(cdp_srv.probe_responses_by_session["sid-tid-app-main"].pop(0)),
                    seq,
                    session_id="sid-tid-app-main",
                )
                mouse_calls = [c for c in cdp_srv.calls if c["method"] == "Input.dispatchMouseEvent"]
                self.assertEqual([c["params"]["type"] for c in mouse_calls], ["mouseMoved", "mousePressed", "mouseReleased"])
                self.assertEqual(mouse_calls[1]["params"]["x"], 310)
                self.assertEqual(mouse_calls[1]["params"]["y"], 420)
                self.assertEqual(cdp_srv.window_bounds["left"], pos_x)

                # 2. Ticking countdowns -> stays hidden offscreen!
                for cd_obj in list(cdp_srv.probe_responses_by_session["sid-tid-app-main"]):
                    mgr._handle_flow_probe_result(json.dumps(cd_obj), seq, session_id="sid-tid-app-main")
                self.assertTrue(mgr._window_hidden)
                self.assertEqual(cdp_srv.window_bounds["left"], pos_x)

                # 3. 6 idle ticks -> still hidden; 7th stuck tick -> reveals window onto screen (left=140, top=90)!
                for _ in range(6):
                    mgr._handle_flow_probe_result(
                        json.dumps({"state": "already_clicked", "url": "https://rapidgator.net/file/1"}),
                        seq,
                        session_id="sid-tid-app-main",
                    )
                self.assertTrue(mgr._window_hidden)
                mgr._handle_flow_probe_result(
                    json.dumps({"state": "already_clicked", "url": "https://rapidgator.net/file/1"}),
                    seq,
                    session_id="sid-tid-app-main",
                )
                self.assertFalse(mgr._window_hidden)
                self.assertEqual(cdp_srv.window_bounds["left"], 140)
                self.assertEqual(cdp_srv.window_bounds["top"], 90)

                # 4. Re-hide and test immediate reveal on human_gate
                with mgr._lock:
                    mgr._window_hidden = True
                cdp_srv.window_bounds["left"] = -2400
                mgr._handle_flow_probe_result(
                    json.dumps({"state": "human_gate", "reason": "gate_selector", "url": "https://rapidgator.net/file/1"}),
                    seq,
                    session_id="sid-tid-app-main",
                )
                self.assertFalse(mgr._window_hidden)
                self.assertEqual(cdp_srv.window_bounds["left"], 140)

                # 5. Same-domain target="_blank" Step-2 tab via real CDP WebSocket Target.attachedToTarget event
                cdp_srv.emit_event(
                    "Target.attachedToTarget",
                    {
                        "sessionId": "sid-step2-tab",
                        "targetInfo": {
                            "targetId": "tid-step2-tab",
                            "type": "page",
                            "url": "https://rapidgator.net/download/captcha/step2",
                        },
                    },
                )
                deadline_tab = time.monotonic() + 2.0
                while time.monotonic() < deadline_tab:
                    with mgr._lock:
                        if mgr._allowed_target_sessions.get("tid-step2-tab") == "sid-step2-tab":
                            break
                    time.sleep(0.02)
                with mgr._lock:
                    self.assertEqual(mgr._allowed_target_sessions.get("tid-step2-tab"), "sid-step2-tab")

                # 6. Delayed Windows SmartScreen <guid>.crdownload -> <guid> finalization in _promote_completed_stream
                staging_part = self.tmp / "guid-win-stream"
                cr_part = Path(f"{staging_part}.crdownload")
                cr_part.write_bytes(b"smartscreen-verified-binary")
                dest_file = self.tmp / "verified_out.bin"

                def _delayed_rename() -> None:
                    time.sleep(0.12)
                    cr_part.replace(staging_part)

                threading.Thread(target=_delayed_rename, daemon=True).start()
                mgr._promote_completed_stream("guid-win-stream", "dl-123", staging_part, dest_file)
                self.bridge.downloader.finish_webkit_download.assert_called_once_with(
                    "dl-123", staging_part, dest_file
                )
        finally:
            with patch.object(wc_mod, "_terminate_process_tree"):
                mgr.shutdown()
            cdp_srv.close()


# ── 4. Dual-Stack Direct Failover (IPv4 <-> IPv6) & Engine Plumbing ───────


class TestV172DualStackDirectFailoverAndLocalAddress(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="aether_v172_ds_"))
        self.db = Database(self.tmp / "test.db")
        self.quotas = QuotaTracker(self.db)
        self.pm = ProxyManager(self.db, self.quotas)

    def tearDown(self) -> None:
        self.pm.shutdown()
        self.db.close()

    def test_global_ipv6_validation_dual_stack_order_and_httpx_local_address_transport(self) -> None:
        # Global unicast vs non-usable IPv6 ranges (loopback, link-local, ULA, 6to4, Teredo)
        self.assertTrue(_is_usable_global_ipv6("2606:4700:4700::1111"))
        self.assertTrue(_is_usable_global_ipv6("2a00:1450:4001:81b::200e%eth0"))
        self.assertFalse(_is_usable_global_ipv6("::1"))
        self.assertFalse(_is_usable_global_ipv6("fe80::1"))
        self.assertFalse(_is_usable_global_ipv6("fd12:3456:789a::1"))
        self.assertFalse(_is_usable_global_ipv6("2001:0000:4136:e378:8000:63bf:3fff:fdd2"))  # Teredo
        self.assertFalse(_is_usable_global_ipv6("2002:c000:0204::1"))  # 6to4

        # make_http_client mounts HTTPTransport with exact local_address (and skips loopback)
        with make_http_client(local_address="0.0.0.0", target_url="https://mega.nz/file/abc") as cli4:
            self.assertEqual(getattr(cli4._transport._pool, "_local_address", None), "0.0.0.0")  # type: ignore[attr-defined]
        with make_http_client(local_address="::", target_url="https://mega.nz/file/abc") as cli6:
            self.assertEqual(getattr(cli6._transport._pool, "_local_address", None), "::")  # type: ignore[attr-defined]
        with make_http_client(local_address="::", target_url="http://127.0.0.1:8080/file") as cli_lo:
            self.assertIsNone(getattr(cli_lo._transport._pool, "_local_address", None))  # type: ignore[attr-defined]

        # Dual-stack DNS resolution: MEGA probes g.api.mega.co.nz; IPv4-first returns only the alternate ('direct_ipv6',)
        fake_dual_v4_first = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("66.203.125.11", 443)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2a0b:e46:1:145::11", 443, 0, 0)),
        ]
        fake_dual_v6_first = [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2a0b:e46:1:145::11", 443, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("66.203.125.11", 443)),
        ]
        fake_v4_only = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("195.211.222.2", 443)),
        ]

        def _fake_getaddrinfo(host: str, *_a: Any, **_kw: Any) -> list[Any]:
            if host == "g.api.mega.co.nz":
                return fake_dual_v4_first
            if host == "v6first.1fichier.com":
                return fake_dual_v6_first
            return fake_v4_only

        with patch.object(pm_mod.socket, "getaddrinfo", side_effect=_fake_getaddrinfo):
            self.assertEqual(
                self.pm.resolve_target_dual_stack_order("https://mega.nz/file/AbCd#Key123", "mega"),
                ("direct_ipv6",),
            )
            self.assertEqual(
                self.pm.resolve_target_dual_stack_order("https://v6first.1fichier.com/?abc", "1fichier"),
                ("direct_ipv4",),
            )
            # IPv4-only Rapidgator returns empty tuple (never falsely advertises IPv6 failover)
            self.assertEqual(
                self.pm.resolve_target_dual_stack_order("https://rapidgator.net/file/123/a.zip.html", "rapidgator"),
                (),
            )

    def test_out_of_box_proxy_mode_off_mega_509_dual_stack_failover_resumes_and_completes(self) -> None:
        # Out-of-the-box default settings: proxy_mode="off", 0 proxies configured, dual_stack_failover=True!
        settings = AppSettings(download_dir=str(self.tmp), proxy_mode="off", dual_stack_failover=True)
        mgr = DownloadManager(self.db, settings)

        plain_payload = b"MEGA-DUAL-STACK-IPV6-FAILOVER-PAYLOAD-" * 1024
        seen_routes: list[tuple[str | None, str | None]] = []

        def _fake_stream_mega(
            url: str,
            resolved_url: str,
            part_path: Path,
            consume_rate: Any,
            should_stop: Any,
            on_chunk: Any,
            *,
            proxy_url: str | None = None,
            local_address: str | None = None,
            ** _kw: Any,
        ) -> tuple[str, int]:
            seen_routes.append((proxy_url, local_address))
            half = len(plain_payload) // 2
            if local_address is None:
                # Plain 'direct' writes first half then hits MEGA per-IP HTTP 509 bandwidth limit!
                part_path.write_bytes(plain_payload[:half])
                on_chunk(half, len(plain_payload))
                raise mega_mod.MegaQuotaExceeded(3600)
            # Dual-stack failover on '::' (IPv6) resumes seamlessly from existing half!
            self.assertEqual(local_address, "::")
            self.assertEqual(part_path.stat().st_size, half)
            with open(part_path, "ab") as fp:
                fp.write(plain_payload[half:])
            on_chunk(len(plain_payload), len(plain_payload))
            return "dualstack.bin", len(plain_payload)

        fake_fam = {
            "has_ipv4": True,
            "has_ipv6": True,
            "dual_stack": True,
            "ipv4": "192.0.2.10",
            "ipv6": "2001:db8::10",
        }
        try:
            with (
                patch.object(mgr.proxies, "detect_local_ip_families", return_value=fake_fam),
                patch.object(
                    mgr.proxies,
                    "resolve_target_dual_stack_order",
                    return_value=("direct_ipv6",),
                ),
                patch.object(dl_mod, "stream_mega_file", side_effect=_fake_stream_mega),
            ):
                item = DownloadItem(
                    url="https://mega.nz/file/TestId12#AAAAAAAAAAAAAAAAAAAAAA",
                    resolved_url="https://gfs208n100.userstorage.mega.co.nz/dl/ticket1",
                    filename="dualstack.bin",
                    save_dir=str(self.tmp),
                    engine="mega",
                    host_key="mega",
                    total_bytes=len(plain_payload),
                    supports_range=True,
                )
                mgr.enqueue_items([item])
                deadline = time.monotonic() + 8.0
                while time.monotonic() < deadline:
                    snap_it = mgr._items.get(item.id)
                    if snap_it and snap_it.status in ("completed", "failed", "paused"):
                        break
                    time.sleep(0.05)

                final_it = mgr._items[item.id]
                self.assertEqual(final_it.status, "completed", f"Unexpected error: {final_it.error}")
                self.assertEqual(final_it.route_id, "direct_ipv6")
                self.assertEqual(final_it.route_label, "Direct (IPv6)")
                self.assertEqual(seen_routes, [(None, None), (None, "::")])
                self.assertEqual((self.tmp / "dualstack.bin").read_bytes(), plain_payload)
                self.assertGreater(mgr.quotas.get_active_cooldown("mega", "direct"), time.time())
        finally:
            mgr.shutdown()

    def test_resolvers_analyzer_local_address_propagation_and_ipv6_transport_quarantine(self) -> None:
        import aether_dl.host_resolvers as hr_mod
        import aether_dl.link_analyzer as la_mod

        # 1. ContextVar propagation of local_address through resolve_file_host -> _make_resolver_client
        observed_locals: list[str | None] = []
        orig_make = hr_mod._net_utils.make_http_client

        def _spy_make_client(*, proxy_url: str | None = None, local_address: str | None = None, **kw: Any) -> Any:
            observed_locals.append(local_address)
            return orig_make(proxy_url=proxy_url, local_address=local_address, **kw)

        with patch.object(hr_mod._net_utils, "make_http_client", side_effect=_spy_make_client):
            cli = hr_mod._make_resolver_client(local_address="::", target_url="https://pixeldrain.com/u/abc")
            cli.close()
        self.assertEqual(observed_locals, ["::"])

        # 2. analyze_url forwards local_address to resolve_mega_url
        mega_seen_local: list[str | None] = []

        def _spy_mega(u: str, *, proxy_url: str | None = None, local_address: str | None = None, **_kw: Any) -> list[Any]:
            mega_seen_local.append(local_address)
            return []

        with patch.object(la_mod, "resolve_mega_url", side_effect=_spy_mega):
            la_mod.analyze_url("https://mega.nz/file/AbCd#Key123", local_address="0.0.0.0")
        self.assertEqual(mega_seen_local, ["0.0.0.0"])

        # 3. If ISP IPv6 path throws ConnectError after 'direct' hit quota, quarantine direct_ipv6 & pause on quota cleanly
        settings = AppSettings(download_dir=str(self.tmp), proxy_mode="off", dual_stack_failover=True)
        mgr = DownloadManager(self.db, settings)
        fake_fam = {"has_ipv4": True, "has_ipv6": True, "dual_stack": True, "ipv4": "192.0.2.1", "ipv6": "2001:db8::1"}

        def _failing_ipv6_mega(
            url: str,
            resolved_url: str,
            part_path: Path,
            consume_rate: Any,
            should_stop: Any,
            on_chunk: Any,
            *,
            proxy_url: str | None = None,
            local_address: str | None = None,
            **_kw: Any,
        ) -> tuple[str, int]:
            if local_address is None:
                raise mega_mod.MegaQuotaExceeded(1800)
            raise httpx.ConnectError("Network is unreachable for IPv6")

        try:
            with (
                patch.object(mgr.proxies, "detect_local_ip_families", return_value=fake_fam),
                patch.object(mgr.proxies, "resolve_target_dual_stack_order", return_value=("direct_ipv6",)),
                patch.object(dl_mod, "stream_mega_file", side_effect=_failing_ipv6_mega),
            ):
                it = DownloadItem(
                    url="https://mega.nz/file/FailV6#AAAAAAAAAAAAAAAAAAAAAA",
                    resolved_url="https://gfs.userstorage.mega.co.nz/dl/t2",
                    filename="v6fail.bin",
                    save_dir=str(self.tmp),
                    engine="mega",
                    host_key="mega",
                    total_bytes=4096,
                    supports_range=True,
                )
                mgr.enqueue_items([it])
                deadline = time.monotonic() + 6.0
                while time.monotonic() < deadline:
                    cur = mgr._items.get(it.id)
                    if cur and cur.status in ("paused", "failed", "completed"):
                        break
                    time.sleep(0.05)
                fin = mgr._items[it.id]
                # Pauses cleanly on quota timer instead of crashing into 'failed'
                self.assertEqual(fin.status, "paused")
                self.assertGreater(fin.quota_reset_at, time.time())
        finally:
            mgr.shutdown()


# ── 5. Local VPN / System Proxy Auto-Discovery, Bridge & 12-Lang UI ───────


class _MiniSocks5GreetingServer:
    """Real loopback TCP listener speaking RFC 1928 SOCKS5 no-auth greeting (0x05 0x00)."""

    def __init__(self) -> None:
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(8)
        self.port = int(self._srv.getsockname()[1])
        self._stop = threading.Event()
        self._srv.settimeout(0.2)
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                cli, _ = self._srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                cli.settimeout(1.0)
                greeting = cli.recv(16)
                if len(greeting) >= 3 and greeting[0] == 0x05 and 0x00 in greeting[2:]:
                    cli.sendall(b"\x05\x00")
                else:
                    cli.sendall(b"\x05\xff")
            except OSError:
                pass
            finally:
                try:
                    cli.close()
                except OSError:
                    pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass


class _NonSocksHttpServer:
    """Quiet non-SOCKS5 TCP listener returning HTTP/1.1 bytes to verify 0 false positives."""

    def __init__(self) -> None:
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(8)
        self.port = int(self._srv.getsockname()[1])
        self._stop = threading.Event()
        self._srv.settimeout(0.2)
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                cli, _ = self._srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                cli.settimeout(0.5)
                _ = cli.recv(16)
                cli.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            except OSError:
                pass
            finally:
                try:
                    cli.close()
                except OSError:
                    pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass


class TestV172LocalProxyAutoDiscoveryAndUiParity(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="aether_v172_disc_"))
        self.db = Database(self.tmp / "test.db")

    def tearDown(self) -> None:
        self.db.close()

    def test_socks5_handshake_rejects_http_port_and_bridge_auto_promotes_untouched_proxy_mode(self) -> None:
        socks_srv = _MiniSocks5GreetingServer()
        http_srv = _NonSocksHttpServer()
        settings = AppSettings(download_dir=str(self.tmp))
        mgr = DownloadManager(self.db, settings)
        win = MagicMock()
        bridge = Bridge(win, self.db, mgr, settings)
        try:
            # 1. RFC 1928 handshake accepts real SOCKS5 and strictly rejects plain HTTP port
            self.assertIsNotNone(_probe_socks5_noauth_handshake("127.0.0.1", socks_srv.port, timeout=0.3))
            self.assertIsNone(_probe_socks5_noauth_handshake("127.0.0.1", http_srv.port, timeout=0.3))

            # 2. WinINET multi-protocol ProxyServer parser prefers SOCKS5h -> HTTPS -> HTTP
            parsed_win = _parse_wininet_proxy_server(
                "http=127.0.0.1:7890;https=127.0.0.1:7890;socks=127.0.0.1:10808"
            )
            self.assertEqual(parsed_win[0]["scheme"], "socks5h")
            self.assertEqual(parsed_win[0]["port"], 10808)

            # 3. Saving an unrelated setting (e.g. theme="light") does NOT block out-of-the-box auto_rotate promotion!
            bridge._execute_action("update_settings", {"theme": "light"})
            self.assertEqual(bridge.settings.proxy_mode, "off")
            self.assertFalse(self.db.get_meta_flag("proxy_mode_user_set"))

            custom_probes = (
                ("auto_clash_test", "Clash Local (Auto)", "127.0.0.1", socks_srv.port, False, 15, 0.25),
                ("auto_false_http", "HTTP Dev Port", "127.0.0.1", http_srv.port, False, 10, 0.25),
            )
            with (
                patch.object(pm_mod, "_LOCAL_SOCKS5_DISCOVERY_PROBES", custom_probes),
                patch.object(pm_mod, "_detect_os_system_proxies", return_value=[]),
            ):
                disc = bridge._execute_action("proxies_discover_local", {"notify": True})
                self.assertEqual(disc["added"], 1)
                self.assertEqual(disc["active_auto"], 1)
                self.assertTrue(disc["auto_promoted_mode"])
                self.assertEqual(bridge.settings.proxy_mode, "auto_rotate")
                ui_list = disc["proxies"]
                self.assertEqual(len(ui_list), 1)
                self.assertEqual(ui_list[0]["id"], "auto_clash_test")
                self.assertTrue(ui_list[0]["auto_discovered"])

                # 4. If user explicitly selects proxy_mode="off", subsequent scans respect user's choice!
                bridge._execute_action("update_settings", {"proxy_mode": "off"})
                self.assertTrue(self.db.get_meta_flag("proxy_mode_user_set"))
                disc2 = bridge._execute_action("proxies_discover_local", {"notify": False})
                self.assertFalse(disc2["auto_promoted_mode"])
                self.assertEqual(bridge.settings.proxy_mode, "off")

                # 5. Toggling auto_discover_local_proxies=False removes ephemeral auto_* rows cleanly
                upd_off = bridge._execute_action("update_settings", {"auto_discover_local_proxies": False})
                self.assertEqual(upd_off["proxies"], [])

                # 6. Re-enable auto-discover, then manually add same endpoint -> promotes to permanent user proxy
                bridge._execute_action("update_settings", {"auto_discover_local_proxies": True})
                self.assertEqual(len(mgr.proxies.list_proxies()), 1)
                promoted = mgr.proxies.add_proxies(f"socks5h://127.0.0.1:{socks_srv.port}")
                self.assertEqual(len(promoted), 1)
                self.assertFalse(promoted[0]["auto_discovered"])
                # Disabling auto-discovery now preserves the promoted user proxy!
                bridge._execute_action("update_settings", {"auto_discover_local_proxies": False})
                remaining = mgr.proxies.list_proxies()
                self.assertEqual(len(remaining), 1)
                self.assertFalse(remaining[0]["auto_discovered"])

                # 7. Browser capture route selection never returns direct_ipv4/direct_ipv6 (Chromium CLI cannot bind local_address)
                bridge._execute_action("update_settings", {"proxy_mode": "auto_rotate"})
                mgr.proxies.clear_proxies()
                mgr.quotas.set_cooldown("mega", 1800, route_id="direct")
                fake_fam = {"has_ipv4": True, "has_ipv6": True, "dual_stack": True, "ipv4": "1.2.3.4", "ipv6": "2001:db8::9"}
                with (
                    patch.object(mgr.proxies, "detect_local_ip_families", return_value=fake_fam),
                    patch.object(mgr.proxies, "resolve_target_dual_stack_order", return_value=("direct_ipv6",)),
                ):
                    cap_rt, cap_ep = bridge._select_capture_route("https://mega.nz/file/Abc#123")
                    self.assertEqual(cap_rt.route_id, "direct")
                    self.assertIsNone(cap_ep)
        finally:
            bridge.shutdown()
            mgr.shutdown()
            socks_srv.close()
            http_srv.close()

    def test_new_presets_and_12_language_i18n_parity_and_hydrated_ui_controls(self) -> None:
        for preset_key in ("tor_local", "socks5_local", "mullvad_wg", "clash_local", "v2ray_local", "warp_local"):
            self.assertIn(preset_key, PROXY_PRESETS)

        if JSC is None:
            return
        from tests.test_frontend_jsc import _JSC_DOM_HARNESS, _parse_index_html_tree

        ctx = JSC.Context.new()
        from tests.ui_bundle import read_ui_app_js, read_ui_i18n_js
        i18n_src = read_ui_i18n_js()
        app_src = read_ui_app_js()

        # Syntax-check both JS bundles in JavaScriptCore 6.0
        res_i18n, exc_i18n = ctx.check_syntax(i18n_src, -1, JSC.CheckSyntaxMode.SCRIPT, "i18n.js", 1)
        self.assertEqual(res_i18n, JSC.CheckSyntaxResult.SUCCESS, f"i18n.js syntax error: {exc_i18n}")
        res_app, exc_app = ctx.check_syntax(app_src, -1, JSC.CheckSyntaxMode.SCRIPT, "app.js", 1)
        self.assertEqual(res_app, JSC.CheckSyntaxResult.SUCCESS, f"app.js syntax error: {exc_app}")

        ctx.evaluate(_JSC_DOM_HARNESS, -1)
        tree_json = json.dumps(_parse_index_html_tree())
        ctx.evaluate(f"globalThis.__HYDRATE_HTML__({tree_json});", -1)
        mock_init = {
            "app": {"name": "AetherDL", "version": "1.7.2", "developer": "N3K0CH1", "tagline": ""},
            "settings": {
                "language": "en",
                "theme": "dark",
                "download_dir": "/tmp",
                "auto_extract": True,
                "proxy_mode": "off",
                "dual_stack_failover": True,
                "auto_discover_local_proxies": True,
                "proxy_bypass_debrid": True,
                "proxy_capture_affinity": True,
                "capture_auto_advance": True,
            },
            "downloads": [],
            "grabbed": [],
            "proxies": [],
            "proxy_summary": {"mode": "off", "total_proxies": 0, "enabled_proxies": 0, "healthy_proxies": 0},
            "analyzing_count": 0,
            "engines": [],
            "installed_packages": {"yt-dlp": "2026.3.1"},
            "disk_free_bytes": 120_000_000_000,
            "disk_total_bytes": 500_000_000_000,
        }
        mock_scan_resp = {
            "discovered": [{"id": "auto_clash_7890", "label": "Clash / Mihomo (Auto)"}],
            "added": 1,
            "removed": 0,
            "active_auto": 1,
            "auto_promoted_mode": True,
            "proxy_mode": "auto_rotate",
            "proxies": [
                {
                    "id": "auto_clash_7890",
                    "label": "Clash / Mihomo (Auto)",
                    "scheme": "socks5h",
                    "host": "127.0.0.1",
                    "port": 7890,
                    "enabled": True,
                    "healthy": True,
                    "auto_discovered": True,
                    "last_latency_ms": 2,
                    "last_ok_at": 1700000000.0,
                    "redacted_url": "socks5h://127.0.0.1:7890",
                }
            ],
            "summary": {"mode": "auto_rotate", "total_proxies": 1, "enabled_proxies": 1, "healthy_proxies": 1},
        }
        ctx.evaluate(
            f"globalThis.__IPC_MOCK_RESPONSES__.init = {json.dumps(mock_init)};"
            f"globalThis.__IPC_MOCK_RESPONSES__.proxies_discover_local = {json.dumps(mock_scan_resp)};",
            -1,
        )
        ctx.evaluate(i18n_src, -1)
        self.assertIsNone(ctx.get_exception())
        ctx.evaluate(app_src, -1)
        self.assertIsNone(ctx.get_exception())
        ctx.evaluate('document.dispatchEvent(new Event("DOMContentLoaded"));', -1)
        self.assertIsNone(ctx.get_exception())
        ctx.evaluate('document.querySelector("#btn-proxy-discover-local").click();', -1)
        self.assertIsNone(ctx.get_exception())

        ui_json = ctx.evaluate(
            r"""
            JSON.stringify((() => {
              const api = globalThis.AetherI18n;
              const langs = api.SUPPORTED_LANGUAGES.map(l => l.code);
              const reqKeys = [
                "cmd.item.scan_local_proxies",
                "proxy.preset.clash",
                "proxy.preset.v2ray",
                "proxy.preset.warp",
                "proxy.btn_scan_local",
                "proxy.btn_scanning",
                "proxy.row.auto_badge",
                "proxy.dual_stack.title",
                "proxy.dual_stack.sub",
                "proxy.auto_discover.title",
                "proxy.auto_discover.sub"
              ];
              const missing = [];
              for (const code of langs) {
                const dict = api.TRANSLATIONS[code] || {};
                for (const k of reqKeys) {
                  if (!dict[k]) missing.push(`${code}:${k}`);
                }
              }
              const dsChk = document.querySelector("#set-dual-stack-failover");
              const adChk = document.querySelector("#set-auto-discover-proxies");
              const presetCount = document.querySelectorAll("[data-proxy-preset]").length;
              const listHtml = document.querySelector("#proxy-list").innerHTML;
              const modeVal = document.querySelector("#set-proxy-mode").value;
              return {
                langCount: langs.length,
                missing,
                dsChecked: !!(dsChk && dsChk.checked),
                adChecked: !!(adChk && adChk.checked),
                presetCount,
                modeVal,
                hasAutoChip: listHtml.includes("Auto-Detected"),
              };
            })())
            """,
            -1,
        ).to_string()
        self.assertIsNone(ctx.get_exception())
        ui_snap = json.loads(ui_json)
        self.assertEqual(parity_check := ui_snap["langCount"], 12)
        self.assertEqual(ui_snap["missing"], [])
        self.assertTrue(ui_snap["dsChecked"])
        self.assertTrue(ui_snap["adChecked"])
        self.assertEqual(ui_snap["presetCount"], 6)
        self.assertEqual(ui_snap["modeVal"], "auto_rotate")
        self.assertTrue(ui_snap["hasAutoChip"])

    def test_qa_round1_regressions_webkit_timers_script_text_quotas_and_non_proxy_schemes(self) -> None:
        # 1. WebKitGTK _on_capture_load_finished must NOT schedule legacy 450ms HIDDEN_PROBE_JS when Flow Assistant is active;
        #    and disabling capture_auto_advance mid-capture must immediately reveal the hidden window!
        fake_parent = MagicMock()
        fake_bridge = MagicMock()
        fake_bridge.settings = AppSettings(download_dir=str(self.tmp), capture_auto_advance=True)
        csm = wc_mod.CaptureSessionManager(fake_parent, fake_bridge)
        csm._hidden_mode = True
        csm._window = MagicMock(_unwrap_mode=False)
        scheduled: list[int] = []
        csm._schedule_timer_ms = lambda ms, cb, repeat=False: (scheduled.append(ms), 77)[1]  # type: ignore[assignment]
        csm._on_capture_load_finished()
        self.assertEqual(scheduled, [], "Legacy 450ms hidden probe must not run while Flow Assistant owns session")

        with csm._lock:
            csm._session_seq = 3
        fake_bridge.settings.capture_auto_advance = False
        revealed = [False]
        csm._reveal_hidden_window = lambda: (revealed.__setitem__(0, True), False)[1]  # type: ignore[assignment]
        self.assertFalse(csm._run_webkit_flow_tick(3))
        self.assertTrue(revealed[0], "Disabling Flow Assistant mid-capture must reveal hidden WebKitGTK window")

        # 2. FLOW_ASSISTANT_PROBE_JS must NOT read <script> text ('verify you are human') when visible controls are <input> only
        if JSC is not None:
            ctx = JSC.Context.new()
            ctx.evaluate(_V172_JSC_DOM_SHIM, -1)
            ctx.evaluate(
                r"""
                location.href = "https://katfile.com/1234/pkg.zip.html";
                location.hostname = "katfile.com";
                document.body.innerHTML = `
                  <script>var msg = "Please verify you are human and complete the captcha";</script>
                  <form method="post" action="https://katfile.com/1234/pkg.zip.html">
                    <input type="hidden" name="op" value="download1" />
                    <input type="submit" name="method_free" value="Free Download" />
                  </form>
                `;
                """,
                -1,
            )
            res_xfs = json.loads(ctx.evaluate(FLOW_ASSISTANT_PROBE_JS, -1).to_string())
            self.assertEqual(res_xfs["state"], "clicked")
            self.assertEqual(res_xfs["step"], "xfs_method_free")

        # 3. QuotaTracker.get_snapshot must NOT count direct_ipv6 / direct_ipv4 as proxy_cooling_count
        qt = QuotaTracker(self.db)
        qt.set_cooldown("mega", 1800, "509 v4", route_id="direct")
        qt.set_cooldown("mega", 1800, "509 v6", route_id="direct_ipv6")
        q_snap = qt.get_snapshot()
        mega_row = next(h for h in q_snap["hosts"] if h["host"] == "mega")
        self.assertEqual(mega_row["proxy_cooling_count"], 0)
        self.assertEqual(mega_row["route_cooling_count"], 2)

        # 4. Bridge: magnet: links must analyze cleanly under always_proxy even when 0 proxies exist;
        #    and _select_capture_route under proxy_mode="off" resets stale route_id="direct_ipv6" & cooled state
        settings = AppSettings(download_dir=str(self.tmp), proxy_mode="always_proxy")
        mgr = DownloadManager(self.db, settings)
        win = MagicMock()
        bridge = Bridge(win, self.db, mgr, settings)
        try:
            cnt = bridge.grab_links_from_text("magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=Ubuntu")
            self.assertEqual(cnt, 1)
            deadline = time.monotonic() + 4.0
            while time.monotonic() < deadline:
                with bridge._grab_lock:
                    if bridge._analyzing_count == 0 and bridge._grabbed:
                        break
                time.sleep(0.03)
            with bridge._grab_lock:
                self.assertEqual(len(bridge._grabbed), 1)
                g0 = bridge._grabbed[0]
                self.assertNotEqual(g0.status, "error", f"Magnet failed under always_proxy: {g0.error}")
                self.assertEqual(g0.route_id, "direct")
                g0.route_id = "direct_ipv6"
                g0.route_label = "Direct (IPv6)"
                gid = g0.id
            bridge._capture_cooled_routes[gid] = {"direct"}
            bridge._execute_action("update_settings", {"proxy_mode": "off"})
            rt_cap, _ = bridge._select_capture_route("https://rapidgator.net/file/1/a.zip.html", grabbed_id=gid, reset_rotation_state=True)
            self.assertEqual(rt_cap.route_id, "direct")
            self.assertNotIn(gid, bridge._capture_cooled_routes)
            with bridge._grab_lock:
                self.assertEqual(g0.route_id, "direct")
                self.assertEqual(g0.route_label, "")
        finally:
            bridge.shutdown()
            mgr.shutdown()

    def test_qa_round1_core_extraction_dual_stack_and_discovery_regressions(self) -> None:
        import tarfile
        import types
        import zipfile
        from aether_dl import net_utils as nu_mod
        from aether_dl import platform_utils as pu_mod

        # [BUG-1] Malicious .tar.zst raising tarfile.FilterError / ValueError MUST NOT fall through to bsdtar or 7z!
        evil_tzst = self.tmp / "evil_slip.tar.zst"
        tar_buf = io.BytesIO()
        with tarfile.open(fileobj=tar_buf, mode="w") as tf_evil:
            d_sub = tarfile.TarInfo("sub")
            d_sub.type = tarfile.DIRTYPE
            tf_evil.addfile(d_sub)
            s1 = tarfile.TarInfo("sub/up")
            s1.type = tarfile.SYMTYPE
            s1.linkname = ".."
            tf_evil.addfile(s1)
            s2 = tarfile.TarInfo("sub/up/escape")
            s2.type = tarfile.SYMTYPE
            s2.linkname = ".."
            tf_evil.addfile(s2)
            f_escape = tarfile.TarInfo("sub/up/escape/pwned_outside.txt")
            f_escape.size = 4
            tf_evil.addfile(f_escape, io.BytesIO(b"evil"))
        if dl_mod.zstandard is not None:
            evil_tzst.write_bytes(dl_mod.zstandard.ZstdCompressor().compress(tar_buf.getvalue()))
        else:
            evil_tzst.write_bytes(b"fake-zst-header")
        cli_called: list[list[str]] = []
        filter_err_cls = getattr(tarfile, "FilterError", ValueError)
        with (
            patch.object(dl_mod, "find_7z", return_value="/usr/bin/7z"),
            patch.object(dl_mod, "find_binary", return_value="/usr/bin/bsdtar"),
            patch.object(dl_mod, "_run_extractor_cmd", side_effect=lambda cmd, **_k: cli_called.append(cmd)),
        ):
            if dl_mod.zstandard is not None:
                with self.assertRaises((ValueError, filter_err_cls)):
                    dl_mod.extract_archive(evil_tzst)
            with patch.object(dl_mod, "_safe_extract_tar", side_effect=filter_err_cls("link outside destination")):
                with self.assertRaises((ValueError, filter_err_cls)):
                    dl_mod.extract_archive(evil_tzst)
        self.assertEqual(cli_called, [], "Tar-slip FilterError must NEVER fall back to external bsdtar/7z!")
        self.assertFalse((self.tmp / "pwned_outside.txt").exists())

        # [BUG-2] Tar extraction under os.name="nt" sanitizes reserved DOS device stems (docs/AUX.txt + hardlink) BEFORE .resolve()
        win_tar = self.tmp / "win_reserved.tar"
        with tarfile.open(win_tar, "w") as tf_w:
            data_b = b"windows-aux-safe"
            ti = tarfile.TarInfo("docs/AUX.txt")
            ti.size = len(data_b)
            tf_w.addfile(ti, io.BytesIO(data_b))
            hl = tarfile.TarInfo("docs/copy_of_aux.txt")
            hl.type = tarfile.LNKTYPE
            hl.linkname = "docs/AUX.txt"
            tf_w.addfile(hl)
        with patch.object(dl_mod.os, "name", "nt"):
            out_win_tar = dl_mod.extract_archive(win_tar)
        self.assertIsNotNone(out_win_tar)
        assert out_win_tar is not None
        self.assertEqual((out_win_tar / "docs" / "_AUX.txt").read_bytes(), b"windows-aux-safe")
        self.assertEqual((out_win_tar / "docs" / "copy_of_aux.txt").read_bytes(), b"windows-aux-safe")

        # [BUG-2] _safe_extract_py7zr rejects symlinks and sanitizes Windows reserved member names before extraction
        class _Fake7zInfo:
            def __init__(self, filename: str, uncompressed: int = 10, is_symlink: bool = False) -> None:
                self.filename = filename
                self.uncompressed = uncompressed
                self.is_symlink = is_symlink

        class _FakeSevenZipSymlink:
            def __init__(self, *_a: Any, **_kw: Any) -> None:
                self.files = [_Fake7zInfo("escape_link", is_symlink=True)]

            def __enter__(self) -> "_FakeSevenZipSymlink":
                return self

            def __exit__(self, *_a: Any) -> None:
                return None

            def needs_password(self) -> bool:
                return False

            def list(self) -> list[_Fake7zInfo]:
                return list(self.files)

            def extractall(self, path: Any = None) -> None:
                raise AssertionError("extractall must never run when 7z contains a symlink")

        fake_py7zr_mod = types.SimpleNamespace(SevenZipFile=_FakeSevenZipSymlink)
        fake_7z = self.tmp / "sym.7z"
        fake_7z.write_bytes(b"7z\xbc\xaf\x27\x1c" + b"\x00" * 32)
        dest_sym = self.tmp / "sym_out"
        dest_sym.mkdir()
        with patch.object(dl_mod, "py7zr", fake_py7zr_mod):
            with self.assertRaises(ValueError):
                dl_mod._safe_extract_py7zr(fake_7z, dest_sym)

        # [BUG-3] Encrypted .rar and .7z with ONLY System32\tar.exe (bsdtar) must NOT invoke bsdtar --passphrase or claim wrong password
        enc_rar = self.tmp / "secret.rar"
        # RAR5 magic + Archive Encryption header (type=4)
        enc_rar.write_bytes(b"Rar!\x1a\x07\x01\x00" + b"\x00\x00\x00\x00\x04\x00\x00")
        bsdtar_invocations: list[list[str]] = []
        with (
            patch.object(dl_mod, "detect_archive_file_encryption", return_value=True),
            patch.object(dl_mod, "find_unrar", return_value=None),
            patch.object(dl_mod, "find_7z", return_value=None),
            patch.object(dl_mod, "find_binary", return_value=None),
            patch.object(dl_mod, "find_bsdtar", return_value=r"C:\Windows\System32\tar.exe"),
            patch.object(dl_mod, "_run_extractor_cmd", side_effect=lambda cmd, **_k: bsdtar_invocations.append(cmd)),
        ):
            with self.assertRaises(RuntimeError) as rar_ctx:
                dl_mod.extract_archive(enc_rar, passwords=["correct-password"])
        self.assertIn("7-Zip or WinRAR", str(rar_ctx.exception))
        self.assertEqual(bsdtar_invocations, [])

        # [BUG-4] Split archive regexes (.tzst, .tar.001, .tgz.001) + missing middle volume detection (.001 + .003)
        self.assertIn(".tzst", nu_mod.ARCHIVE_EXTS)
        for sname in ("backup.tar.001", "backup.tzst.001", "backup.tgz.001"):
            self.assertEqual(nu_mod.infer_category(sname), "archive", sname)
            self.assertIsNotNone(dl_mod._SPLIT_NUM_RE.match(sname), sname)

        full_zip = self.tmp / "whole.zip"
        with zipfile.ZipFile(full_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("hello.txt", b"split-volume-integrity-" * 100)
        raw_zip_bytes = full_zip.read_bytes()
        full_zip.unlink()
        third = len(raw_zip_bytes) // 3
        (self.tmp / "gap.zip.001").write_bytes(raw_zip_bytes[:third])
        (self.tmp / "gap.zip.003").write_bytes(raw_zip_bytes[2 * third :])
        with (
            patch.object(dl_mod, "find_7z", return_value=None),
            patch.object(dl_mod, "find_binary", return_value=None),
            patch.object(dl_mod, "find_bsdtar", return_value=None),
        ):
            with self.assertRaises(RuntimeError) as gap_ctx:
                dl_mod.extract_archive(self.tmp / "gap.zip.001")
        self.assertIn("Missing split archive volume: gap.zip.002", str(gap_ctx.exception))

        # [BUG-5] Windows Registry App Paths semicolon-delimited "Path" parsing + 30s TTL cache
        winrar_dir = self.tmp / "WinRAR_Reg"
        winrar_dir.mkdir()
        (winrar_dir / "UnRAR.exe").write_bytes(b"MZ-fake")
        open_key_calls = [0]

        class _FakeRegKey:
            def __enter__(self) -> "_FakeRegKey":
                return self

            def __exit__(self, *_a: Any) -> None:
                return None

        class _FakeWinreg:
            HKEY_LOCAL_MACHINE = 1
            HKEY_CURRENT_USER = 2
            KEY_READ = 0x20019
            KEY_WOW64_64KEY = 0x0100
            KEY_WOW64_32KEY = 0x0200

            @staticmethod
            def OpenKey(hive: int, subkey: str, _res: int, _acc: int) -> _FakeRegKey:
                open_key_calls[0] += 1
                if hive == 1 and "WinRAR.exe" in subkey:
                    return _FakeRegKey()
                raise OSError("not found")

            @staticmethod
            def QueryValueEx(_key: _FakeRegKey, vname: str) -> tuple[str, int]:
                if vname == "Path":
                    return f"{winrar_dir};", 1
                raise OSError("no val")

        pu_mod._WIN_REG_TOOLS_CACHE = None
        with (
            patch.object(pu_mod, "_on_windows", return_value=True),
            patch.dict(sys.modules, {"winreg": _FakeWinreg}),
        ):
            dirs1 = pu_mod._windows_registry_tool_dirs()
            calls_after_first = open_key_calls[0]
            dirs2 = pu_mod._windows_registry_tool_dirs()
            self.assertIn(winrar_dir, dirs1)
            self.assertEqual(dirs1, dirs2)
            self.assertEqual(open_key_calls[0], calls_after_first, "Second Registry call within TTL must hit cache")

        # [BUG-6] Target DNS gaierror on direct_ipv6 must NOT globally quarantine direct_ipv6
        self.assertTrue(
            DownloadManager._is_target_addr_family_error(
                httpx.ConnectError("[Errno -9] Address family for hostname not supported")
            )
        )
        gai_wrapped = httpx.ConnectError("connect failed")
        gai_wrapped.__cause__ = socket.gaierror(-9, "Address family for hostname not supported")
        self.assertTrue(DownloadManager._is_target_addr_family_error(gai_wrapped))

        # [BUG-7] probe_http reuses local_address-bound httpx.Client (preserving cookies) & rejects unbound client
        with make_http_client(local_address="0.0.0.0") as bound_cli, make_http_client() as unbound_cli:
            self.assertTrue(nu_mod._can_reuse_probe_client(bound_cli, "https://example.com/a.bin", None, "0.0.0.0"))
            self.assertFalse(nu_mod._can_reuse_probe_client(unbound_cli, "https://example.com/a.bin", None, "0.0.0.0"))
            self.assertFalse(nu_mod._can_reuse_probe_client(bound_cli, "https://example.com/a.bin", None, "::"))

        # [BUG-8] & [BUG-9] proxy_hosts_filter does NOT block Dual-Stack Direct failover when proxy_mode == "off",
        # and _prewarm_dual_stack_for_paused warms uncached sibling domains for queued items when 'direct' is cooling
        pm_local = ProxyManager(self.db, QuotaTracker(self.db))
        self.addCleanup(pm_local.shutdown)
        st_filtered_off = AppSettings(
            download_dir=str(self.tmp),
            proxy_mode="off",
            dual_stack_failover=True,
            proxy_hosts_filter="only-some-other-host.example",
        )
        fake_fam = {"has_ipv4": True, "has_ipv6": True, "dual_stack": True, "ipv4": "1.2.3.4", "ipv6": "2001:db8::1"}
        with (
            patch.object(pm_local, "detect_local_ip_families", return_value=fake_fam),
            patch.object(pm_local, "resolve_target_dual_stack_order", return_value=("direct_ipv6",)),
        ):
            pm_local.quotas.set_cooldown("mega", 1800, "509", route_id="direct")
            rt_ds_off = pm_local.select_route(st_filtered_off, host_key="mega", url="https://mega.nz/file/A#B")
            self.assertEqual(rt_ds_off.route_id, "direct_ipv6")

        # [BUG-10] Mixed Clash port (127.0.0.1:7890 in both SOCKS5 and OS HTTP_PROXY) deduplicates by (host, port)
        socks_mixed = _MiniSocks5GreetingServer()
        try:
            mixed_probes = (
                ("auto_clash_test", "Clash Mixed (Auto)", "127.0.0.1", socks_mixed.port, False, 15, 0.25),
            )
            with (
                patch.object(pm_mod, "_LOCAL_SOCKS5_DISCOVERY_PROBES", mixed_probes),
                patch.dict(os.environ, {"HTTP_PROXY": f"http://127.0.0.1:{socks_mixed.port}"}, clear=False),
            ):
                found_mixed = pm_local.discover_local_proxies(timeout=0.25)
                matching_port = [x for x in found_mixed if int(x["port"]) == socks_mixed.port]
                self.assertEqual(len(matching_port), 1, f"Mixed port must not duplicate as SOCKS5 + HTTP: {matching_port}")
                self.assertEqual(matching_port[0]["scheme"], "socks5h")
                pm_local.sync_auto_discovered_proxies(enabled=True, timeout=0.25)
                pm_local.quotas.set_cooldown("1fichier", 900, "cd on auto", route_id="auto_clash_test")
                self.assertGreater(pm_local.quotas.get_active_cooldown("1fichier", "auto_clash_test"), 0.0)
                pm_local.add_proxies(f"socks5h://127.0.0.1:{socks_mixed.port}")
                self.assertEqual(pm_local.quotas.get_active_cooldown("1fichier", "auto_clash_test"), 0.0)
        finally:
            socks_mixed.close()

        # [BUG-11] Verify packaging manifests pin py7zr>=1.1.3 and include zstandard & py7zr C-extensions
        req_win = (REPO_ROOT / "requirements-windows.txt").read_text(encoding="utf-8")
        req_lin = (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8")
        spec_src = (REPO_ROOT / "aether_dl.spec").read_text(encoding="utf-8")
        win_wf = (REPO_ROOT / ".github" / "workflows" / "build-windows.yml").read_text(encoding="utf-8")
        self.assertIn("py7zr>=1.1.3", req_win)
        self.assertIn("zstandard", req_win)
        self.assertIn("py7zr>=1.1.3", req_lin)
        self.assertIn("zstandard", req_lin)
        for mod_token in ("_brotli", "zstandard.backend_c", "psutil", "texttable", "pycryptodomex", "bcj", "bcj._bcj"):
            self.assertIn(f'"{mod_token}"', spec_src)
        self.assertIn("Cryptodome", win_wf)

    def test_qa_round2_regressions_all_10_findings(self) -> None:
        import types
        from aether_dl import net_utils as nu_mod

        # 1. [Auditor-A BUG-1] ChromiumCaptureManager.clear_session_data wipes profile-edge, profile-chromium, profile-brave, etc.
        cap_root = self.tmp / "chromium-capture-root"
        for sub_p in ("profile-edge", "profile-chromium", "profile-brave", "profile-session-123", "profile", "staging"):
            d = cap_root / sub_p
            d.mkdir(parents=True, exist_ok=True)
            (d / "Cookies").write_bytes(b"secret-session")
        fake_bridge = MagicMock()
        fake_bridge.settings = AppSettings(download_dir=str(self.tmp))
        ccm = wc_mod.ChromiumCaptureManager(fake_bridge)
        with patch.object(wc_mod, "_chromium_capture_root", return_value=cap_root):
            ccm.clear_session_data()
        for wiped in ("profile-edge", "profile-chromium", "profile-brave", "profile-session-123"):
            self.assertFalse((cap_root / wiped).exists(), f"{wiped} must be wiped by clear_session_data()")
        self.assertFalse((cap_root / "profile" / "Cookies").exists())

        # 2. [Auditor-A BUG-2] _restore_and_focus_window also restores any offscreen secondary window in _allowed_target_sessions
        ccm._window_hidden = True
        ccm._allowed_target_sessions = {"t_primary": "s_primary", "t_popup": "s_popup"}
        fake_ws = MagicMock()
        fake_ws.call.side_effect = lambda method, params, **_kw: (
            {"windowId": 22, "bounds": {"left": -2400, "top": -2400, "windowState": "normal"}}
            if method == "Browser.getWindowForTarget" and params.get("targetId") == "t_popup"
            else (
                {"windowId": 11, "bounds": {"left": -2400, "top": -2400, "windowState": "normal"}}
                if method == "Browser.getWindowForTarget"
                else {}
            )
        )
        ccm._restore_and_focus_window(fake_ws, "t_primary", "s_primary")
        restored_wids = [
            c.args[1].get("windowId")
            for c in fake_ws.call.call_args_list
            if len(c.args) >= 2 and c.args[0] == "Browser.setWindowBounds" and "left" in (c.args[1].get("bounds") or {})
        ]
        self.assertIn(22, restored_wids, "Offscreen secondary popup window must also be restored onto screen")
        self.assertIn(11, restored_wids)

        # 3. [Auditor-A BUG-3] Explicit-render Turnstile (<input type="hidden" name="cf-turnstile-response">) + empty innerText fallback
        if JSC is not None:
            ctx = JSC.Context.new()
            ctx.evaluate(_V172_JSC_DOM_SHIM, -1)
            # Hidden Step-2 modal containing cf-turnstile-response must NOT block Step-1 click
            ctx.evaluate(
                r"""
                location.href = "https://hoster.example/file/abc";
                location.hostname = "hoster.example";
                document.body.innerHTML = `
                  <button id="free-btn">Free Download</button>
                  <div style="display: none"><input type="hidden" name="cf-turnstile-response" /></div>
                `;
                """,
                -1,
            )
            r_hidden_ts = json.loads(ctx.evaluate(FLOW_ASSISTANT_PROBE_JS, -1).to_string())
            self.assertEqual(r_hidden_ts["state"], "clicked")
            # Visible explicit-render Turnstile container MUST halt with 0 clicks (state='human_gate')
            ctx.evaluate(
                r"""
                document.body.innerHTML = `
                  <div id="custom-turnstile-box"><input type="hidden" name="cf-turnstile-response" /></div>
                  <button id="submit-btn">Download Now</button>
                `;
                """,
                -1,
            )
            r_vis_ts = json.loads(ctx.evaluate(FLOW_ASSISTANT_PROBE_JS, -1).to_string())
            self.assertEqual(r_vis_ts["state"], "human_gate")
            self.assertEqual(r_vis_ts["reason"], "turnstile_widget")

            # Empty innerText (e.g. unmapped hidden WebKitGTK window) falls back to walk(document.body)
            ctx.evaluate(
                r"""
                document.body.innerHTML = `<div>Please verify you are human to proceed</div>`;
                Object.defineProperty(document.body, 'innerText', { value: '', configurable: true });
                """,
                -1,
            )
            r_empty_it = json.loads(ctx.evaluate(FLOW_ASSISTANT_PROBE_JS, -1).to_string())
            self.assertEqual(r_empty_it["state"], "human_gate")

        # 4. [Auditor-B BUG-2] _target_url_for_item returns "" for MEGA single-file items so g.api.mega.co.nz is probed,
        #    and select_route(..., exclude_routes={"direct"}, allow_direct_fallback=False) raises NoHealthyProxyError
        mega_it = DownloadItem(
            url="https://mega.nz/file/AbCdEf#1234567890abcdef",
            resolved_url="https://gfs208n100.userstorage.mega.co.nz/dl/ticket_v4",
            filename="m.bin",
            save_dir=str(self.tmp),
            engine="mega",
            host_key="mega",
        )
        self.assertEqual(DownloadManager._target_url_for_item(mega_it), "")
        pm_r2 = ProxyManager(self.db, QuotaTracker(self.db))
        self.addCleanup(pm_r2.shutdown)
        st_off = AppSettings(download_dir=str(self.tmp), proxy_mode="off", dual_stack_failover=False)
        with self.assertRaises(pm_mod.NoHealthyProxyError):
            pm_r2.select_route(
                st_off,
                host_key="mega",
                url=mega_it.url,
                exclude_routes={"direct"},
                allow_direct_fallback=False,
            )

        # 5. [Auditor-B BUG-3] resolve_mega_url(..., raise_on_cooldown=True, local_address="::") re-raises ConnectError
        valid_mega_u = "https://mega.nz/file/AbCdEf#" + mega_mod.mega_b64encode(b"\x11" * 32)
        with patch.object(mega_mod, "_mega_api_call", side_effect=httpx.ConnectError("Network is unreachable")):
            with self.assertRaises(httpx.ConnectError):
                mega_mod.resolve_mega_url(valid_mega_u, raise_on_cooldown=True, local_address="::")

        # 6. [Auditor-B BUG-4] _try_curl_cffi_stream with local_address disables env proxies and configures Session curl_options
        seen_cffi_get: list[dict[str, Any]] = []
        seen_cffi_sess: list[dict[str, Any]] = []

        class _FakeCurlHandle:
            def __init__(self) -> None:
                self.opts: dict[Any, Any] = {}

            def setopt(self, k: Any, v: Any) -> None:
                self.opts[k] = v

        class _FakeCffiResp:
            status_code = 403
            headers: dict[str, str] = {}

            def close(self) -> None:
                return None

        class _FakeCffiSession:
            def __init__(self, **_kw: Any) -> None:
                seen_cffi_sess.append(dict(_kw))
                self.curl = _FakeCurlHandle()
                self.cookies: dict[str, str] = {}

            def __enter__(self) -> "_FakeCffiSession":
                return self

            def __exit__(self, *_a: Any) -> None:
                return None

            def get(self, _u: str, **kw: Any) -> _FakeCffiResp:
                seen_cffi_get.append(dict(kw))
                return _FakeCffiResp()

        fake_cffi_pkg = types.ModuleType("curl_cffi")
        fake_cffi_pkg.CurlOpt = types.SimpleNamespace(IPRESOLVE=113, INTERFACE=10062)  # type: ignore[attr-defined]
        fake_cffi_req = types.ModuleType("curl_cffi.requests")
        fake_cffi_req.Session = _FakeCffiSession  # type: ignore[attr-defined]
        fake_cffi_pkg.requests = fake_cffi_req  # type: ignore[attr-defined]

        mgr_r2 = DownloadManager(self.db, AppSettings(download_dir=str(self.tmp)))
        try:
            with patch.dict(sys.modules, {"curl_cffi": fake_cffi_pkg, "curl_cffi.requests": fake_cffi_req}):
                mgr_r2._try_curl_cffi_stream(
                    "d1",
                    "https://example.com/file.bin",
                    {},
                    self.tmp / "f.aetherpart",
                    0,
                    lambda: False,
                    "http",
                    True,
                    [0],
                    [False],
                    local_address="::",
                )
            self.assertEqual(len(seen_cffi_get), 1)
            self.assertEqual(seen_cffi_get[0].get("proxies"), {"http": None, "https": None})
            self.assertEqual(len(seen_cffi_sess), 1)
            self.assertEqual(seen_cffi_sess[0].get("trust_env"), False)
            self.assertEqual((seen_cffi_sess[0].get("curl_options") or {}).get(113), 2)
        finally:
            mgr_r2.shutdown()

        # 7. [Auditor-B BUG-5] _can_reuse_probe_client rejects local_address-bound client for unbound ("") or loopback probes
        with make_http_client(local_address="::") as v6_cli:
            self.assertTrue(nu_mod._can_reuse_probe_client(v6_cli, "https://example.com/a.bin", None, "::"))
            self.assertFalse(nu_mod._can_reuse_probe_client(v6_cli, "https://example.com/a.bin", None, ""))
            self.assertFalse(nu_mod._can_reuse_probe_client(v6_cli, "http://127.0.0.1:8080/a.bin", None, ""))
            self.assertFalse(nu_mod._can_reuse_probe_client(v6_cli, "http://127.0.0.1:8080/a.bin", None, "::"))

    @unittest.skipIf(JSC is None, "JavaScriptCore 6.0 required")
    def test_qa_round3_generic_fallback_isolation_and_site_chrome_guard(self) -> None:
        assert JSC is not None
        ctx = JSC.Context.new()
        ctx.evaluate(_V172_JSC_DOM_SHIM, -1)

        # 1. Rapidgator intermediate /download/wait anchor rejected by rgFinal MUST NOT be clicked by Step 5 genericCands
        ctx.evaluate(
            r"""
            location.href = "https://rapidgator.net/file/12345/archive.zip.html";
            location.hostname = "rapidgator.net";
            document.body.innerHTML = `<a class="btn-download" href="/download/wait">Download</a>`;
            """,
            -1,
        )
        r_rg = json.loads(ctx.evaluate(FLOW_ASSISTANT_PROBE_JS, -1).to_string())
        self.assertEqual(r_rg["state"], "idle")

        # 2. XFS placeholder <a id="dl_link" href="#">Download</a> MUST NOT be clicked or stamped data-aether-clicked="1"
        ctx.evaluate(
            r"""
            location.href = "https://katfile.com/12345/archive.zip.html";
            location.hostname = "katfile.com";
            document.body.innerHTML = `<a id="dl_link" class="download-btn" href="#">Download</a>`;
            """,
            -1,
        )
        r_xfs_ph = json.loads(ctx.evaluate(FLOW_ASSISTANT_PROBE_JS, -1).to_string())
        self.assertEqual(r_xfs_ph["state"], "idle")
        # Once XFS JS populates the real URL, xfsFinal clicks it cleanly!
        ctx.evaluate(r"""document.querySelector('#dl_link').setAttribute('href', 'https://cdn.katfile.com/d/tok/archive.zip');""", -1)
        r_xfs_ok = json.loads(ctx.evaluate(FLOW_ASSISTANT_PROBE_JS, -1).to_string())
        self.assertEqual(r_xfs_ok["state"], "clicked")
        self.assertEqual(r_xfs_ok["step"], "xfs_final_link")

        # 3. Generic host ignores <header>/<nav>/<footer> "Download" links and hash placeholders, clicking the main file button!
        ctx.evaluate(
            r"""
            location.href = "https://vaultshare.example/f/999";
            location.hostname = "vaultshare.example";
            document.body.innerHTML = `
              <header><nav><a id="nav-dl" href="https://vaultshare.example/download">Download</a></nav></header>
              <main>
                <a id="hash-ph" href="#">Download</a>
                <button id="real-file-btn">Download (150 MB)</button>
              </main>
              <footer><a id="foot-dl" href="https://vaultshare.example/download">Download</a></footer>
            `;
            """,
            -1,
        )
        r_gen = json.loads(ctx.evaluate(FLOW_ASSISTANT_PROBE_JS, -1).to_string())
        self.assertEqual(r_gen["state"], "clicked")
        self.assertTrue(r_gen["step"].startswith(("dynamic_", "generic_")), r_gen["step"])
        clicked_id = ctx.evaluate("window.__aetherLastClickedEl ? window.__aetherLastClickedEl.id : ''", -1).to_string()
        self.assertEqual(clicked_id, "real-file-btn")


if __name__ == "__main__":
    unittest.main()
