# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""v1.8.3 regression tests: live countdown activity feedback, upgraded Capture Assistant
for complex unknown webpages, and full-codebase QA bug fixes."""

from __future__ import annotations

import errno
import http.server
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import httpx

try:
    import gi

    gi.require_version("JavaScriptCore", "6.0")
    from gi.repository import JavaScriptCore as JSC
except Exception:
    JSC = None

from aether_dl import debrid as debrid_mod
from aether_dl import fs_io
from aether_dl import link_analyzer as la_mod
from aether_dl import mega_engine
from aether_dl import platform_utils as pu_mod
from aether_dl.capture.js_loader import FLOW_ASSISTANT_PROBE_JS
from aether_dl.capture.policy import is_allowed_capture_navigation
from aether_dl.capture.session_manager import CaptureSessionManager
from aether_dl.database import Database
from aether_dl.downloader import DownloadManager
from aether_dl.models import AppSettings, DownloadItem
from aether_dl.proxy_manager import DUAL_STACK_DIRECT_IDS, ProxyManager
from aether_dl.quotas import QuotaTracker
from aether_dl.resolvers import dispatch as res_dispatch
from aether_dl.torrents.aria2 import Aria2RpcManager
from aether_dl.web_capture import ChromiumCaptureManager

REPO_ROOT = Path(__file__).resolve().parent.parent


def _eval_jsc_json(ctx: Any, code: str) -> Any:
    val = ctx.evaluate(code, -1)
    exc = ctx.get_exception()
    if exc is not None:
        raise AssertionError(f"JSC exception: {exc.to_string()}")
    return json.loads(val.to_string())


class TestV183LiveCountdownFeedback(unittest.TestCase):
    """Live 1-second countdown activity pill, progress bar, timer cleanup & backend payload."""

    @unittest.skipIf(JSC is None, "JavaScriptCore 6.0 GI typelib required")
    def test_live_countdown_pill_ticks_smoothly_updates_progress_and_stops_at_zero(self) -> None:
        assert JSC is not None
        ctx = JSC.Context.new()
        en_js = (REPO_ROOT / "aether_dl" / "ui" / "i18n" / "en.js").read_text(encoding="utf-8")
        core_js = (REPO_ROOT / "aether_dl" / "ui" / "js" / "core_state.js").read_text(encoding="utf-8")
        harness = r"""
        var window = globalThis;
        var __nowMs = 1700000000000;
        Date.now = function () { return __nowMs; };
        var __timers = {};
        var __nextTid = 1;
        var __intervalStarts = 0;
        var __intervalStops = 0;
        function setInterval(fn, ms) {
          var id = __nextTid++;
          __timers[id] = { fn: fn, ms: ms };
          __intervalStarts++;
          return id;
        }
        function clearInterval(id) {
          if (__timers[id]) {
            delete __timers[id];
            __intervalStops++;
          }
        }
        function __tickIntervals() {
          Object.keys(__timers).forEach(function (k) {
            if (__timers[k]) __timers[k].fn();
          });
        }
        window.webkit = { messageHandlers: { aether: { postMessage: function () {} } } };
        function makeEl(id, cls) {
          var set = new Set((cls || '').split(/\s+/).filter(Boolean));
          var attrs = {};
          return {
            id: id,
            textContent: '',
            style: { width: '' },
            setAttribute: function (k, v) { attrs[k] = String(v); },
            getAttribute: function (k) { return attrs[k] || ''; },
            classList: {
              add: function (c) { set.add(c); },
              remove: function (c) { set.delete(c); },
              contains: function (c) { return set.has(c); },
              toggle: function (c, force) {
                if (force === undefined) { if (set.has(c)) set.delete(c); else set.add(c); }
                else if (force) set.add(c); else set.delete(c);
              }
            }
          };
        }
        var __els = {
          '#capture-assistant-pill': makeEl('capture-assistant-pill', 'capture-assistant-pill glass-pill hidden'),
          '#capture-assistant-text': makeEl('capture-assistant-text', 'cap-pill-label'),
          '#capture-assistant-countdown': makeEl('capture-assistant-countdown', 'cap-pill-countdown hidden'),
          '#capture-assistant-progress': makeEl('capture-assistant-progress', 'cap-pill-progress hidden'),
          '#capture-assistant-progress-bar': makeEl('capture-assistant-progress-bar', 'cap-pill-progress-bar'),
          '#btn-cap-pill-show': makeEl('btn-cap-pill-show', 'cap-pill-btn'),
          '#btn-cap-pill-cancel': makeEl('btn-cap-pill-cancel', 'cap-pill-close'),
        };
        var document = {
          documentElement: { dataset: {}, getAttribute: function(){return 'dark';}, setAttribute: function(){} },
          querySelector: function (sel) { return __els[sel] || null; },
          querySelectorAll: function () { return []; }
        };
        var navigator = { language: 'en-US' };
        """
        ctx.evaluate(harness, -1)
        ctx.evaluate(en_js, -1)
        ctx.evaluate(core_js, -1)
        ctx.evaluate(
            r"""
            window.AetherUI.t = function (key, fallback, vars) {
              var dict = (window.__AETHER_I18N_DATA && window.__AETHER_I18N_DATA.en) || {};
              var s = dict[key] || fallback || key;
              if (vars) {
                Object.keys(vars).forEach(function (k) {
                  s = s.replace(new RegExp('\\{' + k + '\\}', 'g'), String(vars[k]));
                });
              }
              return s;
            };
            """,
            -1,
        )

        res = _eval_jsc_json(
            ctx,
            r"""
            (() => {
              const UI = window.AetherUI;
              const fmt = [
                UI.formatCaptureCountdown(7),
                UI.formatCaptureCountdown(60),
                UI.formatCaptureCountdown(90),
                UI.formatCaptureCountdown(65),
              ];
              UI.state.captureAssistant = {
                active: true,
                hidden: true,
                phase: 'countdown',
                host: 'fileq.net',
                seconds: 20,
                initial_seconds: 20,
                continue_at_ms: __nowMs + 20000,
              };
              UI.renderCaptureAssistantPill();
              const snap0 = {
                text: __els['#capture-assistant-text'].textContent,
                badge: __els['#capture-assistant-countdown'].textContent,
                badgeHidden: __els['#capture-assistant-countdown'].classList.contains('hidden'),
                progWidth: __els['#capture-assistant-progress-bar'].style.width,
                isCountdown: __els['#capture-assistant-pill'].classList.contains('is-countdown'),
                tip: __els['#capture-assistant-pill'].getAttribute('title'),
                activeTimers: Object.keys(__timers).length,
              };

              // Advance 5 seconds via local ticker
              __nowMs += 5000;
              __tickIntervals();
              const snap5 = {
                text: __els['#capture-assistant-text'].textContent,
                badge: __els['#capture-assistant-countdown'].textContent,
                progWidth: __els['#capture-assistant-progress-bar'].style.width,
                activeTimers: Object.keys(__timers).length,
              };

              // Advance past expiry (remaining = 0) -> renders "Continuing now" AND stops interval cleanly
              __nowMs += 16000;
              __tickIntervals();
              const snapEnd = {
                text: __els['#capture-assistant-text'].textContent,
                badgeHidden: __els['#capture-assistant-countdown'].classList.contains('hidden'),
                progWidth: __els['#capture-assistant-progress-bar'].style.width,
                activeTimers: Object.keys(__timers).length,
              };

              // Preparing phase renders localized "Preparing link… • host"
              UI.state.captureAssistant = {
                active: true,
                hidden: true,
                phase: 'preparing',
                host: 'fileq.net',
                seconds: 0,
              };
              UI.renderCaptureAssistantPill();
              const snapPrep = {
                text: __els['#capture-assistant-text'].textContent,
                isCountdown: __els['#capture-assistant-pill'].classList.contains('is-countdown'),
                progHidden: __els['#capture-assistant-progress'].classList.contains('hidden'),
              };

              return JSON.stringify({ fmt, snap0, snap5, snapEnd, snapPrep, starts: __intervalStarts, stops: __intervalStops });
            })()
            """,
        )

        self.assertEqual(res["fmt"], ["7s", "1m", "1m 30s", "1m 05s"])
        self.assertEqual(res["snap0"]["text"], "Continuing in 20s • fileq.net")
        self.assertEqual(res["snap0"]["badge"], "20s")
        self.assertFalse(res["snap0"]["badgeHidden"])
        self.assertTrue(res["snap0"]["isCountdown"])
        self.assertIn("20s", res["snap0"]["tip"])
        self.assertEqual(res["snap0"]["activeTimers"], 1)

        self.assertEqual(res["snap5"]["text"], "Continuing in 15s • fileq.net")
        self.assertEqual(res["snap5"]["badge"], "15s")
        self.assertEqual(res["snap5"]["progWidth"], "25%")
        self.assertEqual(res["snap5"]["activeTimers"], 1)

        self.assertEqual(res["snapEnd"]["text"], "Continuing now • fileq.net")
        self.assertTrue(res["snapEnd"]["badgeHidden"])
        self.assertEqual(res["snapEnd"]["progWidth"], "100%")
        self.assertEqual(res["snapEnd"]["activeTimers"], 0)
        self.assertEqual(res["starts"], 1)
        self.assertEqual(res["stops"], 1)

        self.assertEqual(res["snapPrep"]["text"], "Preparing link… • fileq.net")
        self.assertFalse(res["snapPrep"]["isCountdown"])
        self.assertTrue(res["snapPrep"]["progHidden"])

    def test_chromium_and_webkit_countdown_stall_reveal_reset_and_cooldown_events(self) -> None:
        events: list[tuple[str, dict[str, Any]]] = []
        bridge = MagicMock()
        bridge.settings = AppSettings(capture_auto_advance=True)
        bridge.emit_event.side_effect = lambda ev, data: events.append((ev, dict(data)))

        # 1. ChromiumCaptureManager: countdown tracks initial_seconds, stall reveal sets hidden=False,
        # human_gate resets initial_seconds, and idle after countdown emits loading (not stuck!).
        cm = ChromiumCaptureManager(bridge)
        cm._session_seq = 1
        cm._window_hidden = True
        fake_ws = MagicMock()
        cm._ws = fake_ws
        cm._primary_target_id = "tid1"
        cm._primary_session_id = "sid1"
        with (
            patch.object(cm, "_is_window_hidden_or_minimized", return_value=True),
            patch.object(cm, "_restore_and_focus_window") as restore_mock,
        ):
            cm._handle_flow_probe_result(
                json.dumps({"state": "countdown", "seconds": 30, "url": "https://fileq.net/abc"}),
                1,
                session_id="sid1",
            )
            cm._handle_flow_probe_result(
                json.dumps({"state": "countdown", "seconds": 30, "url": "https://fileq.net/abc"}),
                1,
                session_id="sid1",
            )
            cm._handle_flow_probe_result(
                json.dumps({"state": "countdown", "seconds": 30, "url": "https://fileq.net/abc"}),
                1,
                session_id="sid1",
            )
            restore_mock.assert_called_once()
            status_evs = [d for ev, d in events if ev == "capture_assistant_status"]
            self.assertEqual(status_evs[0]["initial_seconds"], 30)
            self.assertGreater(status_evs[0]["continue_at_ms"], 0)
            # Stall reveal must emit hidden=False!
            self.assertFalse(status_evs[-1]["hidden"])

            # human_gate resets _countdown_initial_secs so a subsequent 10s countdown starts at 10 (not 30)
            cm._handle_flow_probe_result(
                json.dumps({"state": "human_gate", "reason": "turnstile_widget", "url": "https://fileq.net/abc"}),
                1,
                session_id="sid1",
            )
            self.assertEqual(cm._countdown_initial_secs, 0)

            cm._handle_flow_probe_result(
                json.dumps({"state": "countdown", "seconds": 10, "url": "https://fileq.net/abc"}),
                1,
                session_id="sid1",
            )
            self.assertEqual(cm._countdown_initial_secs, 10)

            # Transition from countdown -> idle emits phase="loading" so pill never freezes on "Continuing now"
            events.clear()
            cm._handle_flow_probe_result(
                json.dumps({"state": "idle", "reason": "no_matching_step", "url": "https://fileq.net/abc"}),
                1,
                session_id="sid1",
            )
            post_idle = [d for ev, d in events if ev == "capture_assistant_status"]
            self.assertTrue(post_idle)
            self.assertEqual(post_idle[-1]["phase"], "loading")

        # 2. CaptureSessionManager (WebKitGTK): cooldown emits phase="cooldown" and _on_manual_navigate resets counters
        events.clear()
        sm = CaptureSessionManager(None, bridge)
        sm._session_seq = 2
        sm._hidden_mode = True
        sm._countdown_initial_secs = 45
        sm._flow_step_count = 3
        sm._in_progress_ticks = 4
        sm._stuck_ticks = 5
        fake_win = MagicMock()
        fake_win.current_uri.return_value = "https://fileq.net/abc"
        fake_win.is_visible.return_value = False
        sm._window = fake_win
        sm._handle_webkit_flow_probe_result(
            json.dumps({"state": "cooldown", "host_key": "fileq", "wait_seconds": 900, "url": "https://fileq.net/abc"}),
            2,
        )
        cd_evs = [d for ev, d in events if ev == "capture_assistant_status"]
        self.assertTrue(any(d["phase"] == "cooldown" for d in cd_evs))
        self.assertEqual(sm._countdown_initial_secs, 0)

        sm._countdown_initial_secs = 25
        sm._flow_step_count = 2
        sm._stuck_ticks = 4
        sm._blank_ticks = 3
        with patch.object(sm, "_start_webkit_flow_assistant"):
            sm._on_manual_navigate("https://example.org/newfile")
        self.assertEqual(sm._countdown_initial_secs, 0)
        self.assertEqual(sm._flow_step_count, 0)
        self.assertEqual(sm._stuck_ticks, 0)
        self.assertEqual(sm._blank_ticks, 0)


class TestV183SmartCaptureAssistantUnknownPages(unittest.TestCase):
    """Upgraded Flow Assistant probe: same-origin iframes, overlays, multi-line CTAs, TOS scoping & modal safety."""

    @staticmethod
    def _build_probe_ctx(url: str = "https://unknownhost.org/f/abc123") -> Any:
        assert JSC is not None
        ctx = JSC.Context.new()
        shim = r"""
        var window = globalThis;
        window.location = { href: __INIT_URL__, hostname: __INIT_HOST__ };
        window.innerWidth = 1040;
        window.innerHeight = 760;
        window.__aetherCdpTrustedClick = true;
        window.getComputedStyle = function (el) {
          return (el && el._computedStyle) || { display: 'block', visibility: 'visible', opacity: '1', pointerEvents: 'auto', position: 'static', backgroundColor: 'rgb(20, 20, 20)', paddingLeft: '0px', paddingTop: '0px' };
        };

        function makeNode(tag, opts) {
          opts = opts || {};
          var attrs = Object.assign({}, opts.attrs || {});
          var styleObj = Object.assign({}, opts.style || {});
          styleObj.setProperty = function (k, v, prio) { styleObj[k] = v; styleObj['__' + k + '_prio'] = prio || ''; };
          var n = {
            _isElement: true,
            nodeType: 1,
            tagName: String(tag || 'DIV').toUpperCase(),
            id: attrs.id || opts.id || '',
            className: attrs.class || opts.className || '',
            name: attrs.name || opts.name || '',
            type: attrs.type || opts.type || '',
            value: attrs.value || opts.value || '',
            checked: !!opts.checked,
            disabled: !!opts.disabled,
            innerText: opts.text || '',
            textContent: opts.text || '',
            style: styleObj,
            _computedStyle: opts.computedStyle || null,
            _rect: opts.rect || { left: 100, top: 100, width: 160, height: 42 },
            clientLeft: opts.clientLeft || 0,
            clientTop: opts.clientTop || 0,
            children: [],
            childNodes: [],
            parentElement: null,
            ownerDocument: null,
            shadowRoot: opts.shadowRoot || null,
            contentDocument: opts.contentDocument || null,
            labels: opts.labels || [],
            control: opts.control || null,
            _clicks: 0,
            getAttribute: function (k) {
              if (k === 'id') return n.id || null;
              if (k === 'class') return n.className || null;
              if (k === 'name') return n.name || null;
              if (k === 'type') return n.type || null;
              if (k === 'value') return n.value || null;
              return Object.prototype.hasOwnProperty.call(attrs, k) ? attrs[k] : null;
            },
            setAttribute: function (k, v) {
              attrs[k] = String(v);
              if (k === 'id') n.id = String(v);
              if (k === 'class') n.className = String(v);
            },
            hasAttribute: function (k) {
              if (k === 'disabled') return !!n.disabled || Object.prototype.hasOwnProperty.call(attrs, 'disabled');
              return Object.prototype.hasOwnProperty.call(attrs, k);
            },
            getBoundingClientRect: function () { return typeof n._rect === 'function' ? n._rect() : n._rect; },
            scrollIntoView: opts.scrollIntoView || function () {},
            click: function () {
              n._clicks++;
              if (n.tagName === 'INPUT' && (n.type || '').toLowerCase() === 'checkbox') n.checked = !n.checked;
              if (typeof opts.onClick === 'function') opts.onClick(n);
            },
            contains: function (other) {
              if (other === n) return true;
              for (var i = 0; i < n.children.length; i++) {
                if (n.children[i].contains && n.children[i].contains(other)) return true;
              }
              return false;
            },
            matches: function (sel) { return matchSelectorList(n, sel); },
            closest: function (sel) {
              var cur = n;
              while (cur) {
                if (matchSelectorList(cur, sel)) return cur;
                cur = cur.parentElement;
              }
              return null;
            },
            querySelectorAll: function (sel) { return querySubtree(n, sel, false); },
            querySelector: function (sel) { var r = querySubtree(n, sel, false); return r.length ? r[0] : null; },
            appendChild: function (c) {
              c.parentElement = n;
              if (n.ownerDocument) setDoc(c, n.ownerDocument);
              n.children.push(c);
              n.childNodes.push(c);
              return c;
            },
          };
          return n;
        }

        function setDoc(node, doc) {
          node.ownerDocument = doc;
          for (var i = 0; i < (node.children || []).length; i++) setDoc(node.children[i], doc);
        }

        function matchSingle(el, sel) {
          sel = sel.trim().replace(/\s+i\]/g, ']');
          if (!sel) return false;
          if (sel === '*') return true;
          // Handle simple descendant combinator "a b"
          var parts = sel.split(/\s+/);
          if (parts.length > 1) {
            if (!matchSingle(el, parts[parts.length - 1])) return false;
            var cur = el.parentElement;
            var idx = parts.length - 2;
            while (cur && idx >= 0) {
              if (matchSingle(cur, parts[idx])) idx--;
              cur = cur.parentElement;
            }
            return idx < 0;
          }
          // Tokenize tag, #id, .class, [attr...]
          var rem = sel;
          var tagM = rem.match(/^([a-zA-Z][a-zA-Z0-9-]*)/);
          if (tagM) {
            if ((el.tagName || '').toLowerCase() !== tagM[1].toLowerCase()) return false;
            rem = rem.slice(tagM[0].length);
          }
          var tokRe = /(#[-a-zA-Z0-9_]+)|(\.[-a-zA-Z0-9_]+)|(\[[^\]]+\])|(:not\([^)]+\))|(:checked)/g;
          var m;
          while ((m = tokRe.exec(rem)) !== null) {
            if (m[1]) {
              if (el.id !== m[1].slice(1)) return false;
            } else if (m[2]) {
              var clsList = String(el.className || '').split(/\s+/);
              if (clsList.indexOf(m[2].slice(1)) < 0) return false;
            } else if (m[3]) {
              var inside = m[3].slice(1, -1).trim();
              var am = inside.match(/^([^\s=*^$~|]+)(?:([*^$~|]?=)["']?([^"'\]]*)["']?(?:\s+i)?)?$/);
              if (!am) return false;
              var aname = am[1];
              var op = am[2];
              var aval = am[3] || '';
              var actual = el.getAttribute(aname);
              if (!op) {
                if (!el.hasAttribute(aname) && actual === null) return false;
              } else {
                if (actual === null) return false;
                var aStr = String(actual).toLowerCase();
                var vStr = String(aval).toLowerCase();
                if (op === '=' && aStr !== vStr) return false;
                if (op === '*=' && aStr.indexOf(vStr) < 0) return false;
                if (op === '^=' && aStr.indexOf(vStr) !== 0) return false;
              }
            } else if (m[4]) {
              var innerNot = m[4].slice(5, -1);
              if (matchSingle(el, innerNot)) return false;
            } else if (m[5]) {
              if (!el.checked) return false;
            }
          }
          return true;
        }

        function matchSelectorList(el, sel) {
          var list = String(sel || '').split(',');
          for (var i = 0; i < list.length; i++) {
            if (matchSingle(el, list[i])) return true;
          }
          return false;
        }

        function querySubtree(root, sel, includeSelf) {
          var out = [];
          function walk(n) {
            if (!n) return;
            if (includeSelf || n !== root) {
              if (n._isElement && matchSelectorList(n, sel)) out.push(n);
            }
            for (var i = 0; i < (n.children || []).length; i++) walk(n.children[i]);
          }
          walk(root);
          return out;
        }

        function makeDoc(docUrl, winOverrides) {
          var htmlEl = makeNode('HTML', {});
          var bodyEl = makeNode('BODY', {});
          htmlEl.appendChild(bodyEl);
          var win = Object.assign({
            innerWidth: 1040,
            innerHeight: 760,
            getComputedStyle: window.getComputedStyle,
          }, winOverrides || {});
          var doc = {
            URL: docUrl,
            title: '',
            documentElement: htmlEl,
            body: bodyEl,
            defaultView: win,
            _hitOverride: null,
            querySelectorAll: function (sel) { return querySubtree(htmlEl, sel, false); },
            querySelector: function (sel) { var r = querySubtree(htmlEl, sel, false); return r.length ? r[0] : null; },
            getElementById: function (id) {
              var all = querySubtree(htmlEl, '*', false);
              for (var i = 0; i < all.length; i++) if (all[i].id === id) return all[i];
              return null;
            },
            elementFromPoint: function (x, y) {
              if (typeof doc._hitOverride === 'function') return doc._hitOverride(x, y);
              return null;
            },
          };
          setDoc(htmlEl, doc);
          return doc;
        }

        var document = makeDoc(__INIT_URL__);
        """
        host = url.split("//", 1)[1].split("/", 1)[0]
        ctx.evaluate(f"var __INIT_URL__ = {json.dumps(url)}; var __INIT_HOST__ = {json.dumps(host)};", -1)
        ctx.evaluate(shim, -1)
        return ctx

    @unittest.skipIf(JSC is None, "JavaScriptCore 6.0 GI typelib required")
    def test_same_origin_iframe_live_coordinates_and_strict_zero_click_captcha_gate(self) -> None:
        # 1. Iframe starts below fold (top=900); scrollIntoView moves it to top=120.
        # CDP coordinates MUST use post-scroll live offset (120 + border 2 + pad 4 + button center 70 = 196)!
        ctx = self._build_probe_ctx("https://unknownhost.org/file/999")
        ctx.evaluate(
            r"""
            var iframeTop = 900;
            var subDoc = makeDoc('https://unknownhost.org/embed/download', { innerWidth: 600, innerHeight: 300 });
            var btn = makeNode('A', {
              text: 'Free Download',
              attrs: { href: '/d/archive.zip', class: 'download-btn' },
              rect: { left: 40, top: 50, width: 160, height: 40 },
            });
            subDoc.body.appendChild(btn);
            subDoc._hitOverride = function () { return btn; };

            var ifr = makeNode('IFRAME', {
              contentDocument: subDoc,
              clientLeft: 3,
              clientTop: 2,
              computedStyle: { display: 'block', visibility: 'visible', opacity: '1', paddingLeft: '5px', paddingTop: '4px' },
              rect: function () { return { left: 100, top: iframeTop, width: 600, height: 300 }; },
              scrollIntoView: function () { iframeTop = 120; },
            });
            document.body.appendChild(ifr);
            document._hitOverride = function () { return ifr; };
            """,
            -1,
        )
        res = _eval_jsc_json(ctx, FLOW_ASSISTANT_PROBE_JS)
        self.assertEqual(res["state"], "cdp_click")
        # lx = 40 + 80 = 120; off.x = 100 + 3 + 5 = 108 -> cx = 228
        # ly = 50 + 20 = 70; off.y = 120 + 2 + 4 = 126 -> cy = 196 (NOT 970!)
        self.assertEqual(res["x"], 228)
        self.assertEqual(res["y"], 196)

        # 2. Same-origin iframe containing visible Turnstile MUST halt with human_gate & 0 clicks!
        ctx2 = self._build_probe_ctx("https://unknownhost.org/file/999")
        ctx2.evaluate(
            r"""
            var subDoc = makeDoc('https://unknownhost.org/embed/download', { innerWidth: 600, innerHeight: 300 });
            var gate = makeNode('DIV', { attrs: { class: 'cf-turnstile' } });
            var btn = makeNode('A', { text: 'Free Download', attrs: { href: '/d/archive.zip', class: 'download-btn' } });
            subDoc.body.appendChild(gate);
            subDoc.body.appendChild(btn);
            var ifr = makeNode('IFRAME', { contentDocument: subDoc });
            document.body.appendChild(ifr);
            window.__btn = btn;
            """,
            -1,
        )
        res2 = _eval_jsc_json(ctx2, FLOW_ASSISTANT_PROBE_JS)
        self.assertEqual(res2["state"], "human_gate")
        self.assertEqual(_eval_jsc_json(ctx2, "JSON.stringify(window.__btn._clicks)"), 0)

    @unittest.skipIf(JSC is None, "JavaScriptCore 6.0 GI typelib required")
    def test_multiline_cta_transparent_overlay_and_false_positive_countdown_guards(self) -> None:
        # 1. Multi-line CTA with emoji variation selector + 2 stacked transparent overlays + noise links "(3)" & #time date
        ctx = self._build_probe_ctx("https://unknownhost.org/f/777")
        ctx.evaluate(
            r"""
            var noiseTime = makeNode('SPAN', { id: 'time', text: 'Uploaded 2026-04-10' });
            var noiseLink = makeNode('A', { text: 'Mirrors (3)', attrs: { href: '/mirrors' } });
            var noiseLike = makeNode('BUTTON', { text: 'Like (24)' });
            var cta = makeNode('BUTTON', {
              text: '\u2B07\uFE0F FREE DOWNLOAD\nSlow speed \u2022 1.6 GB',
              attrs: { class: 'dl-btn' },
              rect: { left: 200, top: 200, width: 200, height: 48 },
            });
            var ov1 = makeNode('DIV', {
              text: '',
              computedStyle: { position: 'fixed', opacity: '0', backgroundColor: 'rgba(0, 0, 0, 0)', display: 'block', visibility: 'visible' },
              rect: { left: 0, top: 0, width: 1040, height: 760 },
            });
            var ov2 = makeNode('DIV', {
              text: '',
              computedStyle: { position: 'absolute', opacity: '0.05', backgroundColor: 'transparent', display: 'block', visibility: 'visible' },
              rect: { left: 0, top: 0, width: 1040, height: 760 },
            });
            document.body.appendChild(noiseTime);
            document.body.appendChild(noiseLink);
            document.body.appendChild(noiseLike);
            document.body.appendChild(cta);
            document.body.appendChild(ov1);
            document.body.appendChild(ov2);
            document._hitOverride = function () {
              if (ov1.style['pointer-events'] !== 'none') return ov1;
              if (ov2.style['pointer-events'] !== 'none') return ov2;
              return cta;
            };
            window.__ov1 = ov1;
            window.__ov2 = ov2;
            """,
            -1,
        )
        res = _eval_jsc_json(ctx, FLOW_ASSISTANT_PROBE_JS)
        self.assertEqual(res["state"], "cdp_click")
        self.assertEqual(res["step"], "dynamic_strong_label")
        ov_state = _eval_jsc_json(
            ctx,
            "JSON.stringify({p1: __ov1.style['pointer-events'], pr1: __ov1.style['__pointer-events_prio'], p2: __ov2.style['pointer-events']})",
        )
        self.assertEqual(ov_state, {"p1": "none", "pr1": "important", "p2": "none"})

        # 2. Genuine embedded countdown CTA "Download (12s)" IS recognized as 12s countdown!
        ctx2 = self._build_probe_ctx("https://unknownhost.org/f/777")
        ctx2.evaluate(
            r"""
            var cdBtn = makeNode('BUTTON', {
              text: 'Download (12s)',
              attrs: { class: 'download-btn' },
            });
            document.body.appendChild(cdBtn);
            """,
            -1,
        )
        res2 = _eval_jsc_json(ctx2, FLOW_ASSISTANT_PROBE_JS)
        self.assertEqual(res2["state"], "countdown")
        self.assertEqual(res2["seconds"], 12)

    @unittest.skipIf(JSC is None, "JavaScriptCore 6.0 GI typelib required")
    def test_tos_checkbox_strict_scoping_free_tab_and_cookie_modal_safety(self) -> None:
        # 1. TOS checkbox strictly scoped: must click #tos, NEVER sibling #optin!
        ctx1 = self._build_probe_ctx("https://unknownhost.org/f/tos")
        ctx1.evaluate(
            r"""
            var form = makeNode('FORM', { attrs: { method: 'post' } });
            var optin = makeNode('INPUT', { id: 'optin', type: 'checkbox' });
            var optinLbl = makeNode('LABEL', { text: 'Send me promos', attrs: { for: 'optin' } });
            optin.labels = [optinLbl];
            var tos = makeNode('INPUT', { id: 'tos', type: 'checkbox' });
            var tosLbl = makeNode('LABEL', { text: 'I agree to Terms of Service', attrs: { for: 'tos' } });
            tos.labels = [tosLbl];
            var dl = makeNode('BUTTON', { text: 'Free Download', disabled: true, attrs: { class: 'download-btn' } });
            form.appendChild(optin);
            form.appendChild(optinLbl);
            form.appendChild(tos);
            form.appendChild(tosLbl);
            form.appendChild(dl);
            form.innerText = 'Send me promos I agree to Terms of Service Free Download';
            document.body.appendChild(form);
            window.__optin = optin;
            window.__tos = tos;
            """,
            -1,
        )
        r1 = _eval_jsc_json(ctx1, FLOW_ASSISTANT_PROBE_JS)
        self.assertEqual(r1["state"], "clicked")
        self.assertEqual(r1["step"], "dynamic_tos_checkbox")
        cb_clicks = _eval_jsc_json(ctx1, "JSON.stringify({optin: __optin._clicks, tos: __tos._clicks})")
        self.assertEqual(cb_clicks, {"optin": 0, "tos": 1})

        # 2. Download modal containing plain body countdown + close "×" MUST return countdown, NEVER click "×"!
        ctx2 = self._build_probe_ctx("https://unknownhost.org/f/modal")
        ctx2.evaluate(
            r"""
            var modal = makeNode('DIV', { attrs: { role: 'dialog', class: 'modal' }, text: 'Please wait 15 seconds for your file.' });
            var closeBtn = makeNode('BUTTON', { text: '×' });
            modal.appendChild(closeBtn);
            document.body.innerText = 'Please wait 15 seconds for your file.';
            document.body.appendChild(modal);
            window.__closeBtn = closeBtn;
            """,
            -1,
        )
        r2 = _eval_jsc_json(ctx2, FLOW_ASSISTANT_PROBE_JS)
        self.assertEqual(r2["state"], "countdown")
        self.assertEqual(r2["seconds"], 15)
        self.assertEqual(_eval_jsc_json(ctx2, "JSON.stringify(__closeBtn._clicks)"), 0)

        # 3. Cookie banner with "Accept" before "Reject all" MUST click "Reject all", NEVER "Accept"!
        ctx3 = self._build_probe_ctx("https://unknownhost.org/f/cookie")
        ctx3.evaluate(
            r"""
            var banner = makeNode('DIV', { attrs: { class: 'cookie-consent-banner' }, text: 'We use cookies' });
            var acc = makeNode('BUTTON', { text: 'Accept' });
            var rej = makeNode('BUTTON', { text: 'Reject all' });
            banner.appendChild(acc);
            banner.appendChild(rej);
            document.body.appendChild(banner);
            window.__aetherCdpTrustedClick = false;
            window.__acc = acc;
            window.__rej = rej;
            """,
            -1,
        )
        r3 = _eval_jsc_json(ctx3, FLOW_ASSISTANT_PROBE_JS)
        self.assertEqual(r3["state"], "clicked")
        self.assertEqual(r3["step"], "dynamic_dismiss_modal")
        c3 = _eval_jsc_json(ctx3, "JSON.stringify({acc: __acc._clicks, rej: __rej._clicks})")
        self.assertEqual(c3, {"acc": 0, "rej": 1})

        # 4. Already-selected radio <label> MUST NOT be re-clicked!
        ctx4 = self._build_probe_ctx("https://unknownhost.org/f/radio")
        ctx4.evaluate(
            r"""
            var rad = makeNode('INPUT', { id: 'r-free', type: 'radio', checked: true });
            var lbl = makeNode('LABEL', { text: 'Free Download', attrs: { for: 'r-free' }, control: rad });
            document.body.appendChild(rad);
            document.body.appendChild(lbl);
            window.__lbl = lbl;
            """,
            -1,
        )
        r4 = _eval_jsc_json(ctx4, FLOW_ASSISTANT_PROBE_JS)
        self.assertEqual(r4["state"], "idle")
        self.assertEqual(_eval_jsc_json(ctx4, "JSON.stringify(__lbl._clicks)"), 0)

    @unittest.skipIf(JSC is None, "JavaScriptCore 6.0 GI typelib required")
    def test_same_host_family_multi_tld_mirror_and_ad_tld_blocking(self) -> None:
        # Python policy
        self.assertTrue(is_allowed_capture_navigation("https://fileq.io/dl/123", "https://fileq.net/abc"))
        self.assertFalse(is_allowed_capture_navigation("https://fileq.shop/ad", "https://fileq.net/abc"))
        self.assertFalse(is_allowed_capture_navigation("https://somehost123.click/pop", "https://somehost123.com/abc"))
        self.assertTrue(is_allowed_capture_navigation("https://vik1ngf1le.online/d/x", "https://vikingfile.com/f/x"))

        # JS domain_gate_prelude parity
        assert JSC is not None
        prelude_js = (REPO_ROOT / "aether_dl" / "capture" / "js" / "domain_gate_prelude.js").read_text(encoding="utf-8")
        ctx = JSC.Context.new()
        res = _eval_jsc_json(
            ctx,
            f"""
            (() => {{
              var window = globalThis;
              var document = {{ body: null }};
              {prelude_js}
              return JSON.stringify({{
                fileqMirror: sameFamily('fileq.io', 'fileq.net'),
                fileqAdTld: sameFamily('fileq.shop', 'fileq.net'),
                vikingAlias: sameFamily('vik1ngf1le.online', 'vikingfile.com'),
                qiwiAlias: sameFamily('spyderrock.com', 'qiwi.gg'),
                bunkrFamily: sameFamily('bunkr.cr', 'bunkr.si'),
                genericNoMatch: sameFamily('files.io', 'files.net'),
              }});
            }})()
            """,
        )
        self.assertTrue(res["fileqMirror"])
        self.assertFalse(res["fileqAdTld"])
        self.assertTrue(res["vikingAlias"])
        self.assertTrue(res["qiwiAlias"])
        self.assertTrue(res["bunkrFamily"])
        self.assertFalse(res["genericNoMatch"])


class TestV183FullCodebaseQARegressions(unittest.TestCase):
    """Regression tests for full-codebase QA findings across engine, resolvers, proxies, torrents & packaging."""

    def test_mega_resumed_parallel_crash_recovery_preserves_base_offset(self) -> None:
        # Simulate download_mega_parallel resuming from base_offset=2048 and verify the emitted chunks
        # include the completed [0..2047] prefix chunk so adapters.py crash recovery preserves 2048+ bytes!
        with tempfile.TemporaryDirectory(prefix="aether_v183_mega_") as tmp:
            part_path = Path(tmp) / "video.mp4.aetherpart"
            part_path.write_bytes(b"A" * 2048)
            snaps: list[list[dict[str, int]]] = []

            def _capture_chunks(ch_list: list[dict[str, int]], _done: int, _tot: int) -> None:
                snaps.append(ch_list)

            # Stop immediately on first worker poll so we capture the initial persisted chunk map
            with patch.object(mega_engine, "_make_mega_http_client") as cli_mock:
                cli_mock.return_value.__enter__.return_value = MagicMock()
                mega_engine._stream_mega_parallel(
                    "https://example.invalid/mega",
                    b"\x00" * 16,
                    b"\x00" * 8,
                    part_path,
                    8192,
                    2,
                    lambda _n, _s: None,
                    lambda: True,
                    lambda _d, _t: None,
                    on_chunks_update=_capture_chunks,
                    start_offset=2048,
                )

            self.assertTrue(snaps)
            initial_chunks = snaps[0]
            # Run the exact crash-recovery scan from adapters.py
            keep_prefix = 0
            for ch in sorted(initial_chunks, key=lambda c: c.get("start", 0)):
                if ch.get("start", 0) != keep_prefix:
                    break
                cur = max(ch.get("start", 0), int(ch.get("current", 0)))
                keep_prefix = cur
                if cur <= int(ch.get("end", -1)):
                    break
            self.assertEqual(keep_prefix, 2048)

    def test_http_single_stream_resume_preserves_part_on_503_and_expired_403(self) -> None:
        payload = b"0123456789" * 100  # 1000 bytes
        mode = ["503_once"]
        seen_ranges: list[str | None] = []

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_a: Any) -> None:
                pass

            def do_GET(self) -> None:
                rng = self.headers.get("Range")
                seen_ranges.append(rng)
                if mode[0] == "503_once":
                    mode[0] = "ok_206"
                    self.send_response(503)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if mode[0] == "always_403":
                    self.send_response(403)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if rng and rng.startswith("bytes="):
                    start = int(rng.split("=", 1)[1].split("-", 1)[0])
                    body = payload[start:]
                    self.send_response(206)
                    self.send_header("Content-Range", f"bytes {start}-{len(payload) - 1}/{len(payload)}")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Accept-Ranges", "bytes")
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            with tempfile.TemporaryDirectory(prefix="aether_v183_http_") as tmp:
                db = Database(Path(tmp) / "test.db")
                try:
                    mgr = DownloadManager(db, AppSettings(download_dir=tmp), lambda *_a: None)
                    try:
                        # Case 1: Transient 503 during Range resume MUST NOT unlink .aetherpart!
                        p1 = Path(tmp) / "file503.bin.aetherpart"
                        p1.write_bytes(payload[:300])
                        item1 = DownloadItem(
                            id="dl503",
                            url=f"http://127.0.0.1:{port}/file503.bin",
                            resolved_url=f"http://127.0.0.1:{port}/file503.bin",
                            filename="file503.bin",
                            save_dir=tmp,
                            total_bytes=len(payload),
                            downloaded_bytes=300,
                            supports_range=True,
                            status="downloading",
                        )
                        db.upsert_download(item1)
                        mgr._items[item1.id] = item1
                        mgr._active_part_paths[item1.id] = p1
                        ev_p = threading.Event()
                        ev_c = threading.Event()
                        with patch.object(mgr, "_sleep_interruptible"):
                            mgr._run_single_stream_http(
                                item1.id,
                                item1.resolved_url,
                                {},
                                p1,
                                True,
                                ev_p,
                                ev_c,
                                lambda: False,
                            )
                        self.assertEqual(p1.read_bytes(), payload)
                        self.assertEqual(seen_ranges, ["bytes=300-", "bytes=300-"])

                        # Case 2: Expired-URL 403 on BOTH Range and plain GET MUST preserve .aetherpart & supports_range!
                        mode[0] = "always_403"
                        seen_ranges.clear()
                        p2 = Path(tmp) / "file403.bin.aetherpart"
                        p2.write_bytes(payload[:400])
                        item2 = DownloadItem(
                            id="dl403",
                            url=f"http://127.0.0.1:{port}/file403.bin",
                            resolved_url=f"http://127.0.0.1:{port}/file403.bin",
                            filename="file403.bin",
                            save_dir=tmp,
                            total_bytes=len(payload),
                            downloaded_bytes=400,
                            supports_range=True,
                            status="downloading",
                        )
                        db.upsert_download(item2)
                        mgr._items[item2.id] = item2
                        mgr._active_part_paths[item2.id] = p2
                        with self.assertRaises(Exception):
                            mgr._run_single_stream_http(
                                item2.id,
                                item2.resolved_url,
                                {},
                                p2,
                                True,
                                ev_p,
                                ev_c,
                                lambda: False,
                            )
                        self.assertGreaterEqual(len(seen_ranges), 2)
                        self.assertEqual(seen_ranges[0], "bytes=400-")
                        self.assertIn(None, seen_ranges)
                        self.assertTrue(all(r in ("bytes=400-", None) for r in seen_ranges))
                        self.assertTrue(p2.exists())
                        self.assertEqual(p2.read_bytes(), payload[:400])
                        self.assertTrue(mgr._items[item2.id].supports_range)
                        self.assertEqual(mgr._items[item2.id].downloaded_bytes, 400)
                    finally:
                        mgr.shutdown()
                finally:
                    db.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_resolvers_and_debrid_propagate_proxy_transport_errors_when_engine_resolving(self) -> None:
        # 1. File-host resolver propagates ProxyError when raise_on_cooldown=True (engine), returns error item when False (UI)
        with patch("aether_dl.resolvers.filehosters._make_resolver_client", side_effect=httpx.ProxyError("proxy down")):
            with self.assertRaises(httpx.ProxyError):
                res_dispatch.resolve_file_host(
                    "https://buzzheavier.com/abc123",
                    proxy_url="http://127.0.0.1:8080",
                    raise_on_cooldown=True,
                )
            ui_items = res_dispatch.resolve_file_host(
                "https://buzzheavier.com/abc123",
                proxy_url="http://127.0.0.1:8080",
                raise_on_cooldown=False,
            )
            self.assertIsNotNone(ui_items)
            assert ui_items is not None
            self.assertEqual(ui_items[0].status, "error")

        # 2. Debrid unrestrict_link propagates ConnectError when raise_on_transport_error=True
        with patch.object(debrid_mod, "_make_debrid_client", side_effect=httpx.ConnectError("refused")):
            with self.assertRaises(httpx.ConnectError):
                debrid_mod.unrestrict_link(
                    "realdebrid",
                    "secret_key",
                    "https://rapidgator.net/file/abc",
                    proxy_url="http://127.0.0.1:8080",
                    raise_on_transport_error=True,
                )
            ui_deb = debrid_mod.unrestrict_link(
                "realdebrid",
                "secret_key",
                "https://rapidgator.net/file/abc",
                proxy_url="http://127.0.0.1:8080",
                raise_on_transport_error=False,
            )
            self.assertIsNotNone(ui_deb)
            assert ui_deb is not None
            self.assertEqual(ui_deb.status, "error")

    def test_windows_explorer_select_handles_spaces_and_filename_255_byte_clamping(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aether v183 spaces ") as tmp:
            spaced_file = Path(tmp) / "My File (Final).zip"
            spaced_file.write_bytes(b"zip")
            with (
                patch.object(pu_mod, "_on_windows", return_value=True),
                patch("subprocess.Popen") as popen_mock,
            ):
                self.assertTrue(pu_mod.reveal_in_file_manager(spaced_file))
                cmd = popen_mock.call_args[0][0]
                self.assertEqual(cmd[1:], ["/select,", str(spaced_file.resolve())])
                self.assertTrue(cmd[0].lower().endswith("explorer.exe"), cmd[0])

            # 255-byte UTF-8 clamping on long ASCII & multi-byte collision filenames
            long_name = ("あ" * 90) + ".tar.gz"  # 277 UTF-8 bytes
            p1 = fs_io._unique_target_path(Path(tmp), long_name)
            self.assertLessEqual(len(f"{p1.name}.aetherpart".encode("utf-8")), 255)
            p1.write_bytes(b"1")
            p2 = fs_io._unique_target_path(Path(tmp), long_name)
            self.assertNotEqual(p1.name, p2.name)
            self.assertLessEqual(len(f"{p2.name}.aetherpart".encode("utf-8")), 255)
            self.assertTrue(p2.name.endswith(".tar.gz"))

    def test_reconnect_handles_popen_oserror_and_clears_dual_stack_cooldowns(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aether_v183_rc_") as tmp:
            db = Database(Path(tmp) / "test.db")
            try:
                settings = AppSettings(download_dir=tmp, reconnect_enabled=True, reconnect_command="nonexistent-cmd")
                mgr = DownloadManager(db, settings, lambda *_a: None)
                try:
                    # 1. Popen OSError returns clean dict instead of crashing
                    with (
                        patch.object(mgr, "_probe_direct_ip", return_value="1.2.3.4"),
                        patch("aether_dl.engine.reconnect.subprocess.Popen", side_effect=FileNotFoundError("no cmd")),
                    ):
                        res = mgr._try_safe_reconnect(manual_test=True)
                    self.assertFalse(res["ok"])
                    self.assertIn("Failed to start reconnect command", res["message"])

                    # 2. Successful IP change clears direct + direct_ipv4 + direct_ipv6 cooldowns & invalidates IP cache
                    for rid in ("direct", *DUAL_STACK_DIRECT_IDS):
                        mgr.quotas.set_cooldown("1fichier", 600, "wait", route_id=rid)
                    fake_proc = MagicMock()
                    fake_proc.communicate.return_value = (b"ok", b"")
                    fake_proc.returncode = 0
                    ips = iter(["1.2.3.4", "5.6.7.8"])
                    with (
                        patch.object(mgr, "_probe_direct_ip", side_effect=lambda **_kw: next(ips)),
                        patch("aether_dl.engine.reconnect.subprocess.Popen", return_value=fake_proc),
                        patch.object(mgr.proxies, "invalidate_local_ip_cache") as inv_mock,
                    ):
                        res2 = mgr._try_safe_reconnect(manual_test=True)
                    self.assertTrue(res2["ok"])
                    inv_mock.assert_called_once()
                    for rid in ("direct", *DUAL_STACK_DIRECT_IDS):
                        self.assertEqual(mgr.quotas.get_active_cooldown("1fichier", route_id=rid), 0.0)
                finally:
                    mgr.shutdown()
            finally:
                db.close()

    def test_proxy_batch_concurrent_delete_aria2_oversized_torrent_and_ftps_port(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aether_v183_misc_") as tmp:
            db = Database(Path(tmp) / "test.db")
            try:
                pm = ProxyManager(db, QuotaTracker(db))
                added = pm.add_proxies("http://127.0.0.1:8111\nhttp://127.0.0.1:8112")
                p1, p2 = added[0], added[1]

                def _fake_test(pid: str, *_a: Any, **_kw: Any) -> dict[str, Any]:
                    if pid == p1["id"]:
                        raise KeyError(f"Proxy not found: {pid}")
                    return {"id": pid, "ok": True, "ip": "1.1.1.1", "latency_ms": 5, "error": "", "proxy": p2}

                with patch.object(pm, "test_proxy", side_effect=_fake_test):
                    out = pm.test_all_proxies()
                self.assertEqual(len(out), 1)
                self.assertEqual(out[0]["id"], p2["id"])
            finally:
                db.close()

            # Aria2RpcManager.remove() must not crash on ValueError from oversized .torrent AND must unlink it
            ih40 = "a" * 40
            oversized = Path(tmp) / f"{ih40}.torrent"
            oversized.write_bytes(b"X" * 16)
            rpc = Aria2RpcManager()
            rpc._magnet_gids.add("gid1")
            with (
                patch.object(rpc, "_call", return_value={"dir": tmp, "infoHash": ih40, "files": []}),
                patch("aether_dl.torrents.aria2._read_bounded_torrent_bytes", side_effect=ValueError("too big")),
            ):
                rpc.remove("gid1", delete_files=False)
            self.assertFalse(oversized.exists())

            # _analyze_ftp uses Explicit FTPS default port 21 and unquotes credentials
            seen_ftp: list[tuple[Any, ...]] = []

            class _FakeFTP:
                def connect(self, host: str, port: int, timeout: int = 8) -> None:
                    seen_ftp.append(("connect", host, port))

                def login(self, user: str, passwd: str) -> None:
                    seen_ftp.append(("login", user, passwd))

                def prot_p(self) -> None:
                    seen_ftp.append(("prot_p",))

                def voidcmd(self, cmd: str) -> None:
                    seen_ftp.append(("voidcmd", cmd))

                def size(self, path: str) -> int:
                    return 4096

                def quit(self) -> None:
                    pass

                def close(self) -> None:
                    pass

            with patch.object(la_mod.ftplib, "FTP_TLS", _FakeFTP):
                items = la_mod._analyze_ftp("ftps://user%40mail:p%40ss%21@files.example.org/pub/app.zip")
            self.assertEqual(items[0].size_bytes, 4096)
            self.assertIn(("connect", "files.example.org", 21), seen_ftp)
            self.assertIn(("login", "user@mail", "p@ss!"), seen_ftp)

    def test_windows_build_script_handles_missing_deno_safely(self) -> None:
        ps1 = (REPO_ROOT / "scripts" / "build-windows.ps1").read_text(encoding="utf-8")
        self.assertIn("Out-String", ps1)
        self.assertNotIn("$DenoPath = (& $PythonExe -c $DenoLookupCode).Trim()", ps1)


if __name__ == "__main__":
    unittest.main()
