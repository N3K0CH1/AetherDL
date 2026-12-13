# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Unit and real JavaScriptCore 6.0 tests for guided capture flow, strict human-gate safety,
anti-overlay/popunder guards, and browser proxy route affinity in aether_dl/web_capture.py."""

from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

try:
    import gi

    gi.require_version("JavaScriptCore", "6.0")
    from gi.repository import JavaScriptCore as JSC  # noqa: E402
except Exception:  # pragma: no cover - Windows / non-JSC environments
    gi = None  # type: ignore[assignment]
    JSC = None  # type: ignore[assignment]

import aether_dl.web_capture as wc


@dataclass
class _FakeRouteSpec:
    route_id: str = "direct"
    label: str = ""
    proxy_url: str | None = None
    redacted_url: str = "direct"
    is_direct: bool = True
    scheme: str = ""
    host: str = ""
    port: int = 0
    username: str = ""
    password: str = ""


_CAPTURE_JSC_DOM_SHIM = r"""
(function(global) {
  global.__clickedElements = [];
  global.__openedPopups = [];
  global.__timers = [];

  global.setTimeout = function(fn, ms) {
    global.__timers.push({ fn, ms });
    return global.__timers.length;
  };
  global.clearTimeout = function() {};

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
    if (!opMatch) {
      return el.hasAttribute(expr);
    }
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
      } else {
        if (el.tagName.toLowerCase() !== tok.toLowerCase()) return false;
      }
    }
    return true;
  }

  function matchSelectorList(el, selectorList) {
    const parts = String(selectorList || "").split(",").map((s) => s.trim()).filter(Boolean);
    for (const part of parts) {
      // Split descendant combinators only outside [...] so `[class*="timer" i]` stays a single token.
      const chain = part.match(/(?:\[[^\]]*\]|[^\s\[])+/g) || [];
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
      this._value = "";
      this.disabled = false;
      this._rect = { left: 10, top: 10, width: 180, height: 38 };
      const self = this;
      this.style = {
        setProperty(k, v) { self._styles[String(k).toLowerCase()] = String(v); },
        getPropertyValue(k) { return self._styles[String(k).toLowerCase()] || ""; },
        get pointerEvents() { return self._styles["pointer-events"] || ""; },
      };
    }
    get value() {
      if (this._value) return this._value;
      return this.tagName === "TEXTAREA" ? this.textContent : "";
    }
    set value(v) { this._value = String(v === undefined ? "" : v); }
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
        Object.assign(this._styles, parsed);
        if (parsed.width && parsed.width.endsWith("px")) this._rect.width = parseFloat(parsed.width);
        if (parsed.height && parsed.height.endsWith("px")) this._rect.height = parseFloat(parsed.height);
        if (parsed.width === "100%" || parsed.width === "100vw") this._rect.width = global.innerWidth;
        if (parsed.height === "100%" || parsed.height === "100vh") this._rect.height = global.innerHeight;
      }
      if (k === "disabled") this.disabled = true;
      if (k === "value") this.value = sv;
      this._attrs[k] = sv;
    }
    getAttribute(k) {
      k = String(k).toLowerCase();
      if (k === "class") return this.className;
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
    set innerText(v) {
      this._textContent = String(v || "");
      this.children = [];
    }
    matches(sel) {
      return matchSelectorList(this, sel);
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
    querySelector(sel) {
      return this.querySelectorAll(sel)[0] || null;
    }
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
        name: this.getAttribute("name") || "",
        className: this.className,
        href: this.getAttribute("href") || this.getAttribute("hx-get") || "",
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
          if (txt.trim() || txt.includes("\n")) {
            stack[stack.length - 1]._textContent += txt;
          }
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
      if (lastIdx < src.length) {
        stack[stack.length - 1]._textContent += src.slice(lastIdx);
      }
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

  global.location = { href: "https://example.com/", hostname: "example.com" };
  global.open = function(url, target) {
    global.__openedPopups.push({ url: String(url || ""), target: String(target || "") });
    return { closed: false };
  };
  global.getComputedStyle = function(el) {
    const s = (el && el._styles) || {};
    return {
      display: s.display || "block",
      visibility: s.visibility || "visible",
      opacity: s.opacity !== undefined ? s.opacity : "1",
      position: s.position || "static",
      zIndex: s["z-index"] || "auto",
      pointerEvents: s["pointer-events"] || "auto",
    };
  };
  global.document = {
    title: "",
    readyState: "complete",
    documentElement: docEl,
    head: headEl,
    body: bodyEl,
    createElement: (t) => new MiniElement(t),
    querySelector: (sel) => docEl.querySelector(sel),
    querySelectorAll: (sel) => docEl.querySelectorAll(sel),
    addEventListener() {},
  };
  global.window = global;

  global.__SETUP_PAGE__ = function(url, html, title) {
    global.__clickedElements = [];
    global.__openedPopups = [];
    const m = String(url).match(/^[a-zA-Z]+:\/\/([^/?#:]+)/);
    global.location = {
      href: String(url),
      hostname: m ? m[1].toLowerCase() : "",
    };
    global.document.title = String(title || "");
    bodyEl.innerHTML = String(html || "");
  };
})(globalThis);
"""


def _eval_flow_probe(url: str, html: str, title: str = "") -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Run FLOW_ASSISTANT_PROBE_JS inside real JavaScriptCore 6.0 against a hydrated DOM."""
    if JSC is None:
        raise unittest.SkipTest("JavaScriptCore 6.0 unavailable")
    ctx = JSC.Context()
    ctx.evaluate(_CAPTURE_JSC_DOM_SHIM, -1)
    setup_js = f"__SETUP_PAGE__({json.dumps(url)}, {json.dumps(html)}, {json.dumps(title)});"
    ctx.evaluate(setup_js, -1)
    raw = ctx.evaluate(wc.FLOW_ASSISTANT_PROBE_JS, -1).to_string()
    clicks_raw = ctx.evaluate("JSON.stringify(__clickedElements)", -1).to_string()
    return json.loads(raw), json.loads(clicks_raw)


class CaptureFlowTests(unittest.TestCase):
    def test_jsc_human_gate_strict_bailout_zero_clicks(self) -> None:
        """Any Turnstile, reCAPTCHA, hCaptcha, Arkose, Geetest, Altcha, captcha image/input, password input,
        or human-check phrase MUST immediately return state='human_gate' with ZERO clicks."""
        ready_btn = '<form><input type="hidden" name="op" value="download2"><button id="downloadbtn" type="submit">Download File</button></form>'
        cases = [
            ("turnstile_iframe", f'<iframe src="https://challenges.cloudflare.com/turnstile/v0/api.js"></iframe>{ready_btn}', ""),
            ("turnstile_div", f'<div class="cf-turnstile"></div>{ready_btn}', ""),
            ("recaptcha_iframe", f'<iframe src="https://www.google.com/recaptcha/api2/anchor"></iframe>{ready_btn}', ""),
            ("recaptcha_div", f'<div class="g-recaptcha"></div>{ready_btn}', ""),
            ("hcaptcha_iframe", f'<iframe src="https://newassets.hcaptcha.com/captcha/v1/x"></iframe>{ready_btn}', ""),
            ("hcaptcha_div", f'<div class="h-captcha"></div>{ready_btn}', ""),
            ("arkose_iframe", f'<iframe src="https://client-api.arkoselabs.com/v2/123"></iframe>{ready_btn}', ""),
            ("geetest_iframe", f'<iframe src="https://static.geetest.com/v4/gt.js"></iframe>{ready_btn}', ""),
            ("altcha_widget", f'<altcha-widget></altcha-widget>{ready_btn}', ""),
            ("cf_running", f'<div id="cf-challenge-running"></div>{ready_btn}', ""),
            ("captcha_img_ci", f'<img src="/Img/CaptchaGen.php?id=9">{ready_btn}', ""),
            ("captcha_input_ci", f'<input type="text" name="UserCaptcha">{ready_btn}', ""),
            ("xfs_code_input", f'<input type="text" name="code">{ready_btn}', ""),
            ("password_input", f'<input type="password" name="dl_password">{ready_btn}', ""),
            ("phrase_verify", f'<p>Please verify you are human before continuing.</p>{ready_btn}', ""),
            ("phrase_title_cf", f"{ready_btn}", "Just a moment..."),
            ("phrase_security", f'<div>Security check required to access file</div>{ready_btn}', ""),
        ]
        for label, html, title in cases:
            with self.subTest(gate=label):
                res, clicks = _eval_flow_probe("https://katfile.com/abc123/file.zip.html", html, title=title)
                self.assertEqual(res["state"], "human_gate", f"Failed bailout on {label}: {res}")
                self.assertEqual(clicks, [], f"MUST NOT click anything when {label} is present!")

    def test_jsc_never_clicks_upsell_premium_fast_vpn_or_third_party_ads(self) -> None:
        """Upsell buttons ('Fast Download', 'Premium', 'Pro', 'VIP', 'Turbo', 'VPN', 'Upgrade', 'Register')
        and cross-site ad links are strictly rejected."""
        # Rapidgator page with ONLY upsell/ad buttons -> zero clicks
        upsell_html = """
        <a class="act-link btn-free" href="https://rapidgator.net/premium/buy">Premium Download</a>
        <a id="slow-download" href="https://onclickalgo.com/popunder">Slow Download</a>
        <a class="btn-download" href="/download/fast_plan?vip=1">Fast Download</a>
        <button class="pro-btn">Free Download</button>
        <a href="https://shady-ad-domain.click/d/12345">Download</a>
        <a href="/vpn-installer">Slow Speed Download (VPN)</a>
        """
        res, clicks = _eval_flow_probe("https://rapidgator.net/file/123/test.rar.html", upsell_html)
        self.assertEqual(res["state"], "idle")
        self.assertEqual(clicks, [])

        # Mixed page: skips Fast/Premium/Ad decoys and clicks ONLY the genuine slow/free button
        mixed_html = """
        <a class="btn-fast" href="/premium">High Speed Download</a>
        <a class="btn-download" href="https://popads.net/click">Download</a>
        <a class="act-link btn-free" id="genuine-slow" href="#">Slow speed download</a>
        """
        res2, clicks2 = _eval_flow_probe("https://rg.to/file/999/archive.7z.html", mixed_html)
        self.assertEqual(res2["state"], "clicked")
        self.assertEqual(len(clicks2), 1)
        self.assertEqual(clicks2[0]["id"], "genuine-slow")

    def test_jsc_xfs_steps_method_free_countdown_enabled_downloadbtn_and_ip_storage_final(self) -> None:
        """Verify XFS step-1 method_free (with data-aether-clicked idempotency), step-2 disabled #downloadbtn
        countdown wait, step-2 enabled #downloadbtn click, and step-3 direct-IP storage node link click."""
        if JSC is None:
            self.skipTest("JavaScriptCore 6.0 unavailable")
        # Step 1: download1 form + idempotency check in same JSC context
        ctx = JSC.Context()
        ctx.evaluate(_CAPTURE_JSC_DOM_SHIM, -1)
        step1_html = """
        <form method="POST" action="https://usersdrive.com/abc123.html">
          <input type="hidden" name="op" value="download1">
          <input type="submit" name="method_premium" value="High Speed Download">
          <input type="submit" name="method_free" id="method_free" value="Free Download">
        </form>
        """
        ctx.evaluate(f"__SETUP_PAGE__('https://usersdrive.com/abc123.html', {json.dumps(step1_html)}, '');", -1)
        r1 = json.loads(ctx.evaluate(wc.FLOW_ASSISTANT_PROBE_JS, -1).to_string())
        c1 = json.loads(ctx.evaluate("JSON.stringify(__clickedElements)", -1).to_string())
        self.assertEqual(r1["state"], "clicked")
        self.assertEqual(r1["step"], "xfs_method_free")
        self.assertEqual(len(c1), 1)
        self.assertEqual(c1[0]["name"], "method_free")

        # Second evaluation on exact same DOM must NOT click again (data-aether-clicked="1")
        r1_repeat = json.loads(ctx.evaluate(wc.FLOW_ASSISTANT_PROBE_JS, -1).to_string())
        c1_repeat = json.loads(ctx.evaluate("JSON.stringify(__clickedElements)", -1).to_string())
        self.assertEqual(r1_repeat["state"], "already_clicked")
        self.assertEqual(len(c1_repeat), 1)

        # Step 2a: download2 form while #downloadbtn is disabled and #countdown is ticking
        step2_wait_html = """
        <form method="POST" action="https://dailyuploads.net/xyz987">
          <input type="hidden" name="op" value="download2">
          <span id="countdown">Wait <span class="seconds">17</span> seconds</span>
          <button type="submit" id="downloadbtn" disabled>Create Download Link</button>
        </form>
        """
        r2_wait, c2_wait = _eval_flow_probe("https://dailyuploads.net/xyz987", step2_wait_html)
        self.assertEqual(r2_wait["state"], "countdown")
        self.assertEqual(r2_wait["seconds"], 17)
        self.assertEqual(c2_wait, [])

        # Step 2b: download2 form once #downloadbtn is enabled and NO CAPTCHA exists
        step2_ready_html = """
        <form method="POST" action="https://dailyuploads.net/xyz987">
          <input type="hidden" name="op" value="download2">
          <button type="submit" id="downloadbtn">Create Download Link</button>
        </form>
        """
        r2_go, c2_go = _eval_flow_probe("https://dailyuploads.net/xyz987", step2_ready_html)
        self.assertEqual(r2_go["state"], "clicked")
        self.assertEqual(r2_go["step"], "xfs_download2")
        self.assertEqual(len(c2_go), 1)
        self.assertEqual(c2_go[0]["id"], "downloadbtn")

        # Step 3: final generated link pointing to direct IPv4 storage node (including 'pro'/'fast'/'upgrade'/'vpn' in filenames!)
        for fname in (
            "my_project_v2.zip",
            "logic_pro_presets.zip",
            "fast_tracker.zip",
            "firmware_upgrade.bin",
            "openvpn_client.deb",
        ):
            with self.subTest(filename=fname):
                step3_html = f"""
                <a href="https://exoclick.com/ad" class="download-btn">Download Now</a>
                <a id="dl_link" href="http://185.44.12.90/d/tok9988/{fname}">Click here to download</a>
                """
                r3, c3 = _eval_flow_probe("https://send.cm/xyz987", step3_html)
                self.assertEqual(r3["state"], "clicked")
                self.assertEqual(r3["step"], "xfs_final_link")
                self.assertEqual(len(c3), 1)
                self.assertEqual(c3[0]["id"], "dl_link")

        # Directory segment, query param, or .html upsell links MUST still be rejected!
        for bad_href in (
            "/download/fast/archive.zip",
            "/d/tok99/upgrade.html",
            "/d/tok99/archive.zip?vip=1",
        ):
            with self.subTest(bad_href=bad_href):
                bad_res, bad_clicks = _eval_flow_probe(
                    "https://send.cm/xyz987",
                    f'<a id="dl_link" href="{bad_href}">Click here to download</a>',
                )
                self.assertEqual(bad_res["state"], "idle")
                self.assertEqual(bad_clicks, [])

    def test_jsc_host_cooldown_and_other_hoster_recipes(self) -> None:
        """Verify 1Fichier, Rapidgator, and XFS cooldown extraction + 1Fichier/Workupload/Buzzheavier recipes."""
        # 1. 1Fichier 45-minute IP cooldown
        res_1f, clicks_1f = _eval_flow_probe(
            "https://1fichier.com/?abcdef1234",
            '<div class="ct_warn">Warning ! Without subscription, you can only download one file at a time. You must wait 45 minutes between each download.</div>',
        )
        self.assertEqual(res_1f["state"], "cooldown")
        self.assertEqual(res_1f["host_key"], "1fichier")
        self.assertEqual(res_1f["wait_seconds"], 2700)
        self.assertEqual(clicks_1f, [])

        # 2. Rapidgator 'Delay between free downloads ... Try again in 32 minutes'
        res_rg, clicks_rg = _eval_flow_probe(
            "https://rg.to/file/111/pack.rar",
            '<div class="alert">Delay between free downloads must be not less than 120 minutes. Try again in 32 minutes.</div>',
        )
        self.assertEqual(res_rg["state"], "cooldown")
        self.assertEqual(res_rg["host_key"], "rapidgator")
        self.assertEqual(res_rg["wait_seconds"], 32 * 60)
        self.assertEqual(clicks_rg, [])

        # 3. Rapidgator hourly downloads limit
        res_rg_hr, _ = _eval_flow_probe(
            "https://rapidgator.net/file/222/pack.rar",
            '<div class="alert">You have reached your hourly downloads limit.</div>',
        )
        self.assertEqual(res_rg_hr["state"], "cooldown")
        self.assertEqual(res_rg_hr["host_key"], "rapidgator")
        self.assertEqual(res_rg_hr["wait_seconds"], 3600)

        # 4. XFS compound cooldown ('You have to wait 1 hours, 10 minutes, 5 seconds till next download')
        res_xfs_cd, _ = _eval_flow_probe(
            "https://katfile.cloud/zzz111/demo.zip.html",
            '<div class="err">You have to wait 1 hours, 10 minutes, 5 seconds till next download</div>',
        )
        self.assertEqual(res_xfs_cd["state"], "cooldown")
        self.assertEqual(res_xfs_cd["host_key"], "katfile")
        self.assertEqual(res_xfs_cd["wait_seconds"], 3600 + 600 + 5)

        # 5. 1Fichier clean download page clicks submit once
        res_1f_ok, clicks_1f_ok = _eval_flow_probe(
            "https://1fichier.com/?cleanfile99",
            '<form class="alc" method="POST" action="https://1fichier.com/?cleanfile99"><input type="submit" value="Access to download"></form>',
        )
        self.assertEqual(res_1f_ok["state"], "clicked")
        self.assertEqual(res_1f_ok["step"], "1fichier_submit")
        self.assertEqual(len(clicks_1f_ok), 1)

        # 6. Buzzheavier HTMX download button
        res_bh, clicks_bh = _eval_flow_probe(
            "https://buzzheavier.com/f/bh123",
            '<a class="link-button" hx-get="/bh123/download">Download</a>',
        )
        self.assertEqual(res_bh["state"], "clicked")
        self.assertEqual(res_bh["step"], "buzzheavier_download")
        self.assertEqual(len(clicks_bh), 1)

    def test_jsc_anti_overlay_and_window_open_guard(self) -> None:
        """Verify CHROMIUM_NEW_DOC_GUARD_JS blocks ad window.open popups, neutralizes transparent full-viewport
        clickjack overlays, and never touches Turnstile/forms or pages with an active human gate."""
        if JSC is None:
            self.skipTest("JavaScriptCore 6.0 unavailable")
        ctx = JSC.Context()
        ctx.evaluate(_CAPTURE_JSC_DOM_SHIM, -1)
        html = """
        <a id="evil-overlay" href="https://popads.net/hit" style="position:fixed;left:0;top:0;width:100vw;height:100vh;z-index:99999;opacity:0.01"></a>
        <div id="legit-modal" style="position:fixed;left:0;top:0;width:100vw;height:100vh;z-index:5000;opacity:1"><span>Visible Dialog</span></div>
        <form id="host-form"><div id="inside-form" style="position:fixed;width:100vw;height:100vh;z-index:5000;opacity:0"></div></form>
        """
        ctx.evaluate(f"__SETUP_PAGE__('https://rapidgator.net/file/1/a.zip', {json.dumps(html)}, '');", -1)
        ctx.evaluate(wc.CHROMIUM_NEW_DOC_GUARD_JS, -1)

        evil_pe = ctx.evaluate("document.querySelector('#evil-overlay').style.pointerEvents", -1).to_string()
        legit_pe = ctx.evaluate("document.querySelector('#legit-modal').style.pointerEvents", -1).to_string()
        form_pe = ctx.evaluate("document.querySelector('#inside-form').style.pointerEvents", -1).to_string()
        self.assertEqual(evil_pe, "none")
        self.assertEqual(legit_pe, "")
        self.assertEqual(form_pe, "")

        # window.open blocks ad & unrelated third-party popups, allows alias/CDN/auth URLs
        self.assertTrue(ctx.evaluate("window.open('https://c1.popads.net/p') === null", -1).to_boolean())
        self.assertTrue(ctx.evaluate("window.open('https://abc12345.click/offer') === null", -1).to_boolean())
        self.assertTrue(ctx.evaluate("window.open('https://rg.to/file/1/a.zip') !== null", -1).to_boolean())
        self.assertTrue(ctx.evaluate("window.open('https://challenges.cloudflare.com/turnstile') !== null", -1).to_boolean())
        self.assertTrue(ctx.evaluate("window.open('https://pub-99.r2.dev/pkg.bin') !== null", -1).to_boolean())

    def test_cdp_blocked_urls_script_injection_and_fetch_proxy_auth_loop_guard(self) -> None:
        """Verify Network.setBlockedURLs & Page.addScriptToEvaluateOnNewDocument on primary + allowed targets,
        and Fetch.authRequired one-shot ProvideCredentials + CancelAuth loop guard + Server 401 isolation."""
        for required_pat in (
            "*://*.popads.net/*",
            "*://*.popcash.net/*",
            "*://*.propellerads.com/*",
            "*://*.exoclick.com/*",
            "*://*.hilltopads.net/*",
            "*://*.monetag.com/*",
            "*://*.doubleclick.net/*",
            "*://*.googlesyndication.com/*",
            "*://*.acscdn.com/*",
            "*://*.onclickalgo.com/*",
            "*://*.adnxs.com/*",
        ):
            self.assertIn(required_pat, wc.CDP_BLOCKED_AD_URL_PATTERNS)

        bridge = MagicMock()
        bridge.settings.download_dir = "/tmp"
        bridge.settings.capture_auto_advance = False
        cm = wc.ChromiumCaptureManager(bridge)
        fake_ws = MagicMock(_closed=False)
        fake_ws.call.side_effect = lambda method, params=None, **_kw: (
            {"sessionId": f"sid-{params['targetId']}"} if method == "Target.attachToTarget" else {}
        )
        cm._ws = fake_ws

        # 1. Primary target bind configures Network.setBlockedURLs & Page.addScriptToEvaluateOnNewDocument
        cm._bind_primary_target("tid-main")
        called_methods = [(c.args[0], c.kwargs.get("session_id")) for c in fake_ws.call.call_args_list]
        self.assertIn(("Network.setBlockedURLs", "sid-tid-main"), called_methods)
        self.assertIn(("Page.addScriptToEvaluateOnNewDocument", "sid-tid-main"), called_methods)

        # 2. Allowed secondary page target ALSO gets CDP ad/overlay guards configured
        cm._context = {"orig_url": "https://rapidgator.net/file/1/x.zip"}
        cm._on_cdp_event(
            "Target.targetCreated",
            {"targetInfo": {"type": "page", "targetId": "tid-sub", "url": "https://rg.to/download/step2"}},
        )
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline:
            called_methods = [(c.args[0], c.kwargs.get("session_id")) for c in fake_ws.call.call_args_list]
            if ("Network.setBlockedURLs", "sid-tid-sub") in called_methods:
                break
            time.sleep(0.02)
        self.assertIn(("Network.setBlockedURLs", "sid-tid-sub"), called_methods)
        self.assertIn(("Page.addScriptToEvaluateOnNewDocument", "sid-tid-sub"), called_methods)
        self.assertIn(("Runtime.evaluate", "sid-tid-sub"), called_methods)

        # 3. Fetch.authRequired proxy auth: ProvideCredentials once per requestId, CancelAuth on retry, Default on Server 401
        cm._proxy_auth = ("proxy_user", "s3cr3t_pass")
        cm._on_cdp_event(
            "Fetch.authRequired",
            {"requestId": "auth-req-1", "authChallenge": {"source": "Proxy", "origin": "http://127.0.0.1:8080"}},
        )
        fake_ws.send.assert_called_with(
            "Fetch.continueWithAuth",
            {
                "requestId": "auth-req-1",
                "authChallengeResponse": {
                    "response": "ProvideCredentials",
                    "username": "proxy_user",
                    "password": "s3cr3t_pass",
                },
            },
        )
        # Retry with same requestId -> MUST CancelAuth (no infinite loop!)
        cm._on_cdp_event(
            "Fetch.authRequired",
            {"requestId": "auth-req-1", "isProxy": True},
        )
        fake_ws.send.assert_called_with(
            "Fetch.continueWithAuth",
            {"requestId": "auth-req-1", "authChallengeResponse": {"response": "CancelAuth"}},
        )
        # Origin website HTTP 401 (source == 'Server') -> MUST NOT leak proxy credentials!
        cm._on_cdp_event(
            "Fetch.authRequired",
            {"requestId": "srv-401", "authChallenge": {"source": "Server", "origin": "https://evil.example"}},
        )
        fake_ws.send.assert_called_with(
            "Fetch.continueWithAuth",
            {"requestId": "srv-401", "authChallengeResponse": {"response": "Default"}},
        )

    def test_flow_driver_visibility_stall_guard_human_gate_toast_and_cooldown_hook(self) -> None:
        """Verify Python flow drivers on BOTH WebKitGTK and Chromium reveal stalled hidden/minimized countdowns
        after 3 identical ticks, emit human-gate toast once, and fire on_capture_cooldown with redacted route info."""
        # A. WebKitGTK flow driver
        bridge = MagicMock()
        bridge.settings.download_dir = "/tmp"
        bridge.settings.capture_auto_advance = True
        cooldown_calls: list[tuple[dict[str, Any], str, int, str]] = []
        bridge.on_capture_cooldown = lambda snap, hk, ws, msg: cooldown_calls.append((snap, hk, ws, msg))

        csm = wc.CaptureSessionManager(MagicMock(), bridge)
        fake_win = MagicMock()
        fake_win.is_visible.return_value = False
        fake_win.current_uri.return_value = "https://1fichier.com/?xyz"
        csm._window = fake_win
        csm._hidden_mode = True
        csm._session_seq = 5
        csm._context = {
            "orig_url": "https://1fichier.com/?xyz",
            "save_dir": "/tmp",
            "grabbed_id": "g1",
            "replace_download_id": "",
            "route_id": "px-1",
            "route_label": "socks5://user:SECRET@10.0.0.2:1080",
            "proxy_url": "socks5h://user:SECRET@10.0.0.2:1080",
        }

        # Ticking countdown (20 -> 19) must NOT prematurely reveal hidden window
        csm._handle_webkit_flow_probe_result('{"state":"countdown","seconds":20}', 5)
        csm._handle_webkit_flow_probe_result('{"state":"countdown","seconds":19}', 5)
        fake_win.present.assert_not_called()
        self.assertTrue(csm._hidden_mode)

        # Stalled countdown (19 repeated 3 consecutive times: already at 1, add 2 more) -> reveals window!
        csm._handle_webkit_flow_probe_result('{"state":"countdown","seconds":19}', 5)
        fake_win.present.assert_not_called()
        csm._handle_webkit_flow_probe_result('{"state":"countdown","seconds":19}', 5)
        fake_win.present.assert_called_once()
        self.assertFalse(csm._hidden_mode)

        # Human gate updates banner and emits toast ONLY ONCE across repeated ticks
        bridge.emit_event.reset_mock()
        csm._handle_webkit_flow_probe_result('{"state":"human_gate","reason":"turnstile"}', 5)
        csm._handle_webkit_flow_probe_result('{"state":"human_gate","reason":"turnstile"}', 5)
        fake_win.set_banner_text.assert_called_with(wc.HUMAN_GATE_BANNER_TEXT)
        toast_events = [c for c in bridge.emit_event.call_args_list if c.args[0] == "toast"]
        self.assertEqual(len(toast_events), 1)
        self.assertEqual(toast_events[0].args[1]["message"], wc.HUMAN_GATE_BANNER_TEXT)

        # Cooldown invokes bridge.on_capture_cooldown once with credentials scrubbed from snapshot
        csm._handle_webkit_flow_probe_result(
            '{"state":"cooldown","host_key":"1fichier","wait_seconds":2700,"message":"You must wait 45 minutes"}',
            5,
        )
        csm._handle_webkit_flow_probe_result(
            '{"state":"cooldown","host_key":"1fichier","wait_seconds":2700,"message":"You must wait 45 minutes"}',
            5,
        )
        self.assertEqual(len(cooldown_calls), 1)
        snap, hk, wait_s, msg = cooldown_calls[0]
        self.assertEqual(hk, "1fichier")
        self.assertEqual(wait_s, 2700)
        self.assertEqual(snap["route_id"], "px-1")
        self.assertNotIn("SECRET", json.dumps(snap))
        self.assertNotIn("proxy_url", snap)

        # B. Chromium flow driver visibility-stall guard when window is minimized
        cm = wc.ChromiumCaptureManager(bridge)
        fake_ws = MagicMock(_closed=False)
        fake_ws.call.return_value = {"windowId": 7, "bounds": {"windowState": "minimized"}}
        cm._ws = fake_ws
        cm._primary_target_id = "t1"
        cm._primary_session_id = "s1"
        cm._session_seq = 9
        cm._window_minimized = True

        cm._handle_flow_probe_result('{"state":"countdown","seconds":30}', 9)
        cm._handle_flow_probe_result('{"state":"countdown","seconds":30}', 9)
        fake_ws.send.assert_not_called()
        cm._handle_flow_probe_result('{"state":"countdown","seconds":30}', 9)
        fake_ws.send.assert_any_call("Browser.setWindowBounds", {"windowId": 7, "bounds": {"windowState": "normal"}})
        fake_ws.send.assert_any_call("Page.bringToFront", {}, session_id="s1")

    def test_proxy_args_authenticated_socks5_relay_active_stream_preservation_and_probe_forwarding(self) -> None:
        """Verify Chromium --proxy-server / --proxy-bypass-list=<-loopback>, authenticated SOCKS5 relay endpoint,
        active browser stream preservation (falling back to isolated WebKitGTK proxy session), and probe_http proxy_url."""
        bridge = MagicMock()
        bridge.settings.download_dir = "/tmp"
        bridge.settings.auto_extract = False
        bridge.settings.capture_auto_advance = False

        # 1. Authenticated SOCKS5 uses proxy_manager.ensure_chromium_proxy_endpoint & never leaks user:pass in CLI args
        route_socks_auth = _FakeRouteSpec(
            route_id="socks-auth-1",
            label="SOCKS5 Relay #1",
            proxy_url="socks5h://alice:topsecret@198.51.100.10:1080",
            is_direct=False,
            scheme="socks5h",
            host="198.51.100.10",
            port=1080,
            username="alice",
            password="topsecret",
        )
        fake_pm = MagicMock()
        fake_pm.ensure_chromium_proxy_endpoint.return_value = ("http://127.0.0.1:43123", "relay_u", "relay_p")

        srv_arg, u, p = wc._resolve_chromium_proxy_endpoint(route_socks_auth, proxy_manager=fake_pm)
        self.assertEqual((srv_arg, u, p), ("http://127.0.0.1:43123", "relay_u", "relay_p"))

        cm = wc.ChromiumCaptureManager(bridge)
        cli_args = cm._build_chromium_launch_args(Path("/tmp/prof"), 9222, proxy_server_arg=srv_arg)
        self.assertIn("--proxy-server=http://127.0.0.1:43123", cli_args)
        self.assertIn("--proxy-bypass-list=localhost;127.0.0.1;[::1]", cli_args)
        self.assertNotIn("topsecret", " ".join(cli_args))

        # Direct route omits --proxy-server
        direct_args = cm._build_chromium_launch_args(Path("/tmp/prof"), 9222, proxy_server_arg="")
        self.assertFalse(any(a.startswith("--proxy-server") for a in direct_args))

        # Unauthenticated socks5h normalizes to socks5://host:port for Chromium and WebKitGTK
        route_tor = _FakeRouteSpec(
            route_id="tor",
            label="Tor",
            proxy_url="socks5h://127.0.0.1:9050",
            is_direct=False,
            scheme="socks5h",
            host="127.0.0.1",
            port=9050,
        )
        self.assertEqual(
            wc._resolve_chromium_proxy_endpoint(route_tor),
            ("socks5://127.0.0.1:9050", "", ""),
        )
        self.assertEqual(wc._webkit_proxy_uri_from_route(route_tor), "socks5://127.0.0.1:9050")

        # 2. Active-stream preservation when switching proxy routes!
        csm = wc.CaptureSessionManager(MagicMock(), bridge)
        fake_proc = MagicMock()
        fake_proc.poll.return_value = None
        fake_ws = MagicMock(_closed=False)
        csm._chromium._proc = fake_proc
        csm._chromium._ws = fake_ws
        csm._chromium._active_proxy_sig = ("", "", "")  # Currently running Direct
        csm._chromium._live_downloads["active-guid"] = {
            "handoff_mode": "browser",
            "cancelled": False,
            "session_seq": 1,
        }

        # Direct Chromium.open_url with a different route raises ChromiumProxyBusyError WITHOUT killing proc!
        with patch.object(csm._chromium, "_terminate_proc") as term_mock:
            with self.assertRaises(wc.ChromiumProxyBusyError):
                csm._chromium.open_url(
                    "https://rapidgator.net/file/2/second.zip",
                    {"id": "chrome", "short_name": "Chrome", "command": ["google-chrome"]},
                    route_spec=route_tor,
                )
            term_mock.assert_not_called()

        # CaptureSessionManager.open_url preserves the active Chromium stream and falls back to isolated WebKitGTK proxy session!
        webkit_calls: list[Any] = []
        with (
            patch.object(wc, "_has_webkit_gtk", return_value=True),
            patch.object(csm, "_active_chromium_spec", return_value={"id": "chrome", "short_name": "Chrome", "available": True, "command": ["google-chrome"]}),
            patch.object(csm._chromium, "_terminate_proc") as term_mock2,
            patch.object(csm, "_open_webkit_window", side_effect=lambda *a, **kw: webkit_calls.append((a, kw))),
        ):
            csm.open_url("https://rapidgator.net/file/2/second.zip", route_spec=route_tor)
            term_mock2.assert_not_called()
            self.assertEqual(len(webkit_calls), 1)
            self.assertIs(webkit_calls[0][1]["route_spec"], route_tor)

        # Verify _build_webkit_session_for_route configures WebKit.NetworkSession.new_ephemeral + NetworkProxySettings
        fake_wk = MagicMock()
        fake_ephemeral = MagicMock()
        fake_ps = MagicMock()
        fake_wk.NetworkSession.new_ephemeral.return_value = fake_ephemeral
        fake_wk.NetworkProxySettings.new.return_value = fake_ps
        fake_wk.NetworkProxyMode.CUSTOM = "CUSTOM_MODE"
        with patch.object(wc, "WebKit", fake_wk):
            sess = csm._build_webkit_session_for_route(route_tor)
        self.assertIs(sess, fake_ephemeral)
        fake_wk.NetworkProxySettings.new.assert_called_once_with(
            "socks5://127.0.0.1:9050",
            ["localhost", "127.0.0.1", "::1"],
        )
        fake_ephemeral.set_proxy_settings.assert_called_once_with("CUSTOM_MODE", fake_ps)

        # 3. _probe_with_optional_proxy forwards proxy_url when supported and falls back cleanly on legacy probe_http
        seen_probe_kwargs: dict[str, Any] = {}

        def _modern_probe(url: str, *, extra_headers: Any = None, user_agent: str = "", proxy_url: str | None = None) -> dict[str, Any]:
            seen_probe_kwargs["proxy_url"] = proxy_url
            return {
                "status_code": 200,
                "is_html": False,
                "supports_range": True,
                "content_length": 4096,
                "resolved_url": url,
                "filename": "probed.zip",
            }

        with tempfile.TemporaryDirectory() as stg:
            cap_state = {
                "id": "g_px",
                "orig_url": "https://example.com/dl",
                "save_dir": Path(stg),
                "grabbed_id": "gb_px",
                "replace_download_id": "",
                "route_id": "tor",
                "route_label": "Tor",
                "proxy_url": "socks5h://127.0.0.1:9050",
                "referer": "https://example.com/",
                "final_url": "https://cdn.example.com/probed.zip",
                "filename": "probed.zip",
                "mime": "",
                "total_bytes": 4096,
                "bytes_received": 0,
                "last_bytes": 0,
                "last_tick": time.monotonic(),
                "speed_window": [],
                "part_path": Path(stg) / "g_px",
                "target_path": Path(stg) / "probed.zip",
                "handoff_mode": "probing",
                "finished_early": False,
                "promoted": False,
                "early_file_path": None,
                "cancelled": False,
                "dl_item": None,
                "session_seq": 3,
            }
            cm2 = wc.ChromiumCaptureManager(bridge)
            cm2._ws = MagicMock(_closed=False)
            cm2._ws.call.return_value = {"cookies": []}
            cm2._live_downloads["g_px"] = cap_state
            with patch.object(wc, "probe_http", _modern_probe):
                cm2._handle_download_begin(cap_state)
            self.assertEqual(seen_probe_kwargs.get("proxy_url"), "socks5h://127.0.0.1:9050")
            enq_dl = bridge.downloader.enqueue_items.call_args[0][0][0]
            if hasattr(enq_dl, "route_id"):
                self.assertEqual(enq_dl.route_id, "tor")
                self.assertEqual(enq_dl.route_label, "Tor")

    def test_webkit_window_close_instance_guard_single_export_and_hidden_probe_parity(self) -> None:
        """Verify _close_webkit_window exports cookies once, stale _on_window_closed from a replaced proxy
        window never clobbers the new window/flow timer, and HIDDEN_PROBE_JS has full human-gate parity."""
        if JSC is None:
            self.skipTest("JavaScriptCore 6.0 unavailable")
        bridge = MagicMock()
        bridge.settings.download_dir = "/tmp"
        bridge.settings.capture_auto_advance = True
        csm = wc.CaptureSessionManager(MagicMock(), bridge)

        # 1. _close_webkit_window exports cookies ONCE even if win.close() triggers _on_window_closed synchronously
        old_win = MagicMock()
        old_win.current_uri.return_value = "https://1fichier.com/?old"
        old_sess = MagicMock()
        csm._window = old_win
        csm._window_session = old_sess
        old_win.close.side_effect = lambda: csm._on_window_closed(old_win)

        export_calls: list[tuple[str, Any]] = []
        with patch.object(csm, "_export_session_cookies", side_effect=lambda u, **kw: export_calls.append((u, kw.get("session")))):
            csm._close_webkit_window()
        self.assertEqual(export_calls, [("https://1fichier.com/?old", old_sess)])
        self.assertIsNone(csm._window)

        # 2. Late close callback from an old replaced window must NOT null the new window or cancel its flow timer
        new_win = MagicMock()
        new_sess = MagicMock()
        csm._window = new_win
        csm._window_session = new_sess
        csm._flow_timer_id = 777
        with patch.object(csm, "_cancel_flow_timer") as cancel_flow_mock:
            csm._on_window_closed(old_win)
        self.assertIs(csm._window, new_win)
        self.assertIs(csm._window_session, new_sess)
        self.assertEqual(csm._flow_timer_id, 777)
        cancel_flow_mock.assert_not_called()

        # 3. HIDDEN_PROBE_JS human-gate parity in real JavaScriptCore 6.0
        dl_btn = '<a id="download-btn" href="https://example.com/file.zip">Download</a>'
        for gate_html in (
            f"<altcha-widget></altcha-widget>{dl_btn}",
            f'<iframe src="https://client-api.arkoselabs.com/v2/x"></iframe>{dl_btn}',
            f'<iframe src="https://static.geetest.com/v4/x"></iframe>{dl_btn}',
            f'<img src="/CaptchaImage.png">{dl_btn}',
            f'<input type="text" name="CaptchaAnswer">{dl_btn}',
        ):
            ctx = JSC.Context()
            ctx.evaluate(_CAPTURE_JSC_DOM_SHIM, -1)
            ctx.evaluate(f"__SETUP_PAGE__('https://example.com/dl', {json.dumps(gate_html)}, '');", -1)
            hp_res = json.loads(ctx.evaluate(wc.HIDDEN_PROBE_JS, -1).to_string())
            hp_clicks = json.loads(ctx.evaluate("JSON.stringify(__clickedElements)", -1).to_string())
            self.assertEqual(hp_res["state"], "human_gate")
            self.assertEqual(hp_clicks, [])


if __name__ == "__main__":
    unittest.main()
