/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 N3K0CH1
 * Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.
 */

  const NativeURL = typeof URL === 'function' ? URL : null;
  const _nativeGetOwnPropertyDescriptor = Object.getOwnPropertyDescriptor;
  const _nativeDefineProperty = Object.defineProperty;
  const _nativeIsProtoOf = Object.prototype.isPrototypeOf;
  const _nativeReflectApply = (typeof Reflect === 'object' && typeof Reflect.apply === 'function')
    ? Reflect.apply
    : null;
  const _nativeString = String;
  const _nativeNumber = Number;
  const _nativeError = Error;
  const _nativeDateNow = Date.now;
  const _nativeParseInt = parseInt;
  const _nativeParseFloat = parseFloat;
  const _nativeIsFinite = Number.isFinite;
  const _nativeMathMin = Math.min;
  const _nativeMathMax = Math.max;
  const _nativeStrTrim = String.prototype.trim;
  const _nativeStrToLowerCaseFn = String.prototype.toLowerCase;
  const _nativeStrToUpperCaseFn = String.prototype.toUpperCase;
  const _nativeStrStartsWith = String.prototype.startsWith;
  const _nativeStrEndsWith = String.prototype.endsWith;
  const _nativeStrIncludes = String.prototype.includes;
  const _nativeStrIndexOf = String.prototype.indexOf;
  const _nativeStrLastIndexOf = String.prototype.lastIndexOf;
  const _nativeStrSlice = String.prototype.slice;
  const _nativeStrCharCodeAt = String.prototype.charCodeAt;
  const _nativeRegExpExec = RegExp.prototype.exec;
  const _nativeSet = typeof Set === 'function' ? Set : null;
  const _nativeSetHas = Set.prototype.has;
  const _nativeSetAdd = Set.prototype.add;
  const _nativeNumToString = Number.prototype.toString;
  const _nativeDecodeURIComponent = typeof decodeURIComponent === 'function'
    ? decodeURIComponent
    : null;

  const _safeCall = (fn, thisArg, args) => (
    _nativeReflectApply ? _nativeReflectApply(fn, thisArg, args) : fn.apply(thisArg, args)
  );
  const _safeStr = (v) => (typeof v === 'string' ? v : _nativeString(v));
  const _safeTrim = (v) => _safeCall(_nativeStrTrim, _safeStr(v), []);
  const _safeLower = (v) => _safeCall(_nativeStrToLowerCaseFn, _safeStr(v), []);
  const _safeUpper = (v) => _safeCall(_nativeStrToUpperCaseFn, _safeStr(v), []);
  const _safeStartsWith = (s, prefix) => _safeCall(_nativeStrStartsWith, _safeStr(s), [_safeStr(prefix)]);
  const _safeEndsWith = (s, suffix) => _safeCall(_nativeStrEndsWith, _safeStr(s), [_safeStr(suffix)]);
  const _safeIncludes = (s, sub) => _safeCall(_nativeStrIncludes, _safeStr(s), [_safeStr(sub)]);
  const _safeIndexOf = (s, sub, pos) => (
    pos === undefined
      ? _safeCall(_nativeStrIndexOf, _safeStr(s), [_safeStr(sub)])
      : _safeCall(_nativeStrIndexOf, _safeStr(s), [_safeStr(sub), pos])
  );
  const _safeLastIndexOf = (s, sub) => _safeCall(_nativeStrLastIndexOf, _safeStr(s), [_safeStr(sub)]);
  const _safeSlice = (s, start, end) => (
    end === undefined
      ? _safeCall(_nativeStrSlice, _safeStr(s), [start])
      : _safeCall(_nativeStrSlice, _safeStr(s), [start, end])
  );
  const _safeCharCodeAt = (s, idx) => _safeCall(_nativeStrCharCodeAt, _safeStr(s), [idx]);
  const _safeAppend = (arr, val) => {
    if (_nativeDefineProperty) {
      _nativeDefineProperty(arr, arr.length, {
        __proto__: null,
        value: val,
        writable: true,
        enumerable: true,
        configurable: true
      });
    } else {
      arr[arr.length] = val;
    }
    return arr;
  };
  const _safeSplitStr = (s, sep) => {
    const str = _safeStr(s);
    const out = [];
    if (!sep) return _safeAppend(out, str);
    const sepStr = _safeStr(sep);
    const sepLen = sepStr.length;
    let start = 0;
    let idx = _safeIndexOf(str, sepStr, start);
    while (idx !== -1) {
      _safeAppend(out, _safeSlice(str, start, idx));
      start = idx + sepLen;
      idx = _safeIndexOf(str, sepStr, start);
    }
    _safeAppend(out, _safeSlice(str, start));
    return out;
  };
  const _safeRegexExec = (re, s) => _safeCall(_nativeRegExpExec, re, [_safeStr(s)]);
  const _safeRegexTest = (re, s) => _safeCall(_nativeRegExpExec, re, [_safeStr(s)]) !== null;
  const _safeSetHas = (set, v) => _safeCall(_nativeSetHas, set, [v]);
  const _safeSetAdd = (set, v) => _safeCall(_nativeSetAdd, set, [v]);
  const _safeNumToString = (n, radix) => (
    radix === undefined
      ? _safeCall(_nativeNumToString, n, [])
      : _safeCall(_nativeNumToString, n, [radix])
  );
  const _nativeAssignedSlotGet = (() => {
    try {
      if (typeof Element === 'function' && Element.prototype) {
        const desc = _nativeGetOwnPropertyDescriptor(Element.prototype, 'assignedSlot');
        if (desc && typeof desc.get === 'function') return desc.get;
      }
    } catch (_) {}
    return null;
  })();
  const _safeAssignedSlot = (node) => {
    if (!node) return null;
    if (_nativeAssignedSlotGet) {
      try {
        const slot = _safeCall(_nativeAssignedSlotGet, node, []);
        return (slot && slot !== node) ? slot : null;
      } catch (_) {
        return null;
      }
    }
    try {
      if (node.assignedSlot && node.assignedSlot !== node) return node.assignedSlot;
    } catch (_) {}
    return null;
  };
  // Capture native DOM prototype getters/methods ONCE to defeat [LegacyOverrideBuiltIns]
  // HTMLFormElement / Document DOM clobbering (e.g. <input name="parentElement">, <img name="querySelector">)
  // in both Main World and CDP Isolated World.
  const _captureDomGetter = (ctor, prop) => {
    try {
      if (typeof ctor === 'function' && ctor.prototype) {
        const desc = _nativeGetOwnPropertyDescriptor(ctor.prototype, prop);
        if (desc && typeof desc.get === 'function') return desc.get;
      }
    } catch (_) {}
    return null;
  };
  const _captureDomMethod = (ctor, prop) => {
    try {
      if (typeof ctor === 'function' && ctor.prototype && typeof ctor.prototype[prop] === 'function') {
        return ctor.prototype[prop];
      }
    } catch (_) {}
    return null;
  };
  const _domNodeCtor = typeof Node === 'function' ? Node : null;
  const _domElementCtor = typeof Element === 'function' ? Element : null;
  const _domHtmlElCtor = typeof HTMLElement === 'function' ? HTMLElement : null;
  const _domShadowRootCtor = typeof ShadowRoot === 'function' ? ShadowRoot : null;
  const _domDocCtor = typeof Document === 'function' ? Document : null;
  const _domHtmlDocCtor = typeof HTMLDocument === 'function' ? HTMLDocument : null;
  const _domFragCtor = typeof DocumentFragment === 'function' ? DocumentFragment : null;
  const _domNodeListCtor = typeof NodeList === 'function' ? NodeList : null;
  const _domHtmlCollCtor = typeof HTMLCollection === 'function' ? HTMLCollection : null;
  const _domArrayIsArray = (typeof Array === 'function' && typeof Array.isArray === 'function')
    ? Array.isArray
    : null;

  const _domNodeTypeGet = _captureDomGetter(_domNodeCtor, 'nodeType');
  const _domNodeParentElGet = _captureDomGetter(_domNodeCtor, 'parentElement');
  const _domNodeParentNodeGet = _captureDomGetter(_domNodeCtor, 'parentNode');
  const _domNodeOwnerDocGet = _captureDomGetter(_domNodeCtor, 'ownerDocument');
  const _domNodeBaseUriGet = _captureDomGetter(_domNodeCtor, 'baseURI');
  const _domNodeGetRootNode = _captureDomMethod(_domNodeCtor, 'getRootNode');
  const _domNodeTextContentGet = _captureDomGetter(_domNodeCtor, 'textContent');
  const _domNodeChildNodesGet = _captureDomGetter(_domNodeCtor, 'childNodes');
  const _domNodeValueGet = _captureDomGetter(_domNodeCtor, 'nodeValue');
  const _domNodeContains = _captureDomMethod(_domNodeCtor, 'contains');

  const _domShadowHostGet = _captureDomGetter(_domShadowRootCtor, 'host');
  const _domShadowElementFromPoint = _captureDomMethod(_domShadowRootCtor, 'elementFromPoint');

  const _domElTagNameGet = _captureDomGetter(_domElementCtor, 'tagName');
  const _domElIdGet = _captureDomGetter(_domElementCtor, 'id');
  const _domElClassNameGet = _captureDomGetter(_domElementCtor, 'className');
  const _domElShadowRootGet = _captureDomGetter(_domElementCtor, 'shadowRoot');
  const _domElChildrenGet = _captureDomGetter(_domElementCtor, 'children');
  const _domElHasAttr = _captureDomMethod(_domElementCtor, 'hasAttribute');
  const _domElGetAttr = _captureDomMethod(_domElementCtor, 'getAttribute');
  const _domElSetAttr = _captureDomMethod(_domElementCtor, 'setAttribute');
  const _domElQs = _captureDomMethod(_domElementCtor, 'querySelector');
  const _domElQsa = _captureDomMethod(_domElementCtor, 'querySelectorAll');
  const _domElClosest = _captureDomMethod(_domElementCtor, 'closest');
  const _domElMatches = _captureDomMethod(_domElementCtor, 'matches');

  const _domHtmlElInnerTextGet = _captureDomGetter(_domHtmlElCtor, 'innerText');
  const _domHtmlElClick = _captureDomMethod(_domHtmlElCtor, 'click');

  const _domDocDefaultViewGet = _captureDomGetter(_domDocCtor, 'defaultView') || _captureDomGetter(_domHtmlDocCtor, 'defaultView');
  const _domDocBodyGet = _captureDomGetter(_domDocCtor, 'body') || _captureDomGetter(_domHtmlDocCtor, 'body');
  const _domDocTitleGet = _captureDomGetter(_domDocCtor, 'title') || _captureDomGetter(_domHtmlDocCtor, 'title');
  const _domDocElGet = _captureDomGetter(_domDocCtor, 'documentElement') || _captureDomGetter(_domHtmlDocCtor, 'documentElement');
  const _domDocElementFromPoint = _captureDomMethod(_domDocCtor, 'elementFromPoint') || _captureDomMethod(_domHtmlDocCtor, 'elementFromPoint');
  const _domDocQs = _captureDomMethod(_domDocCtor, 'querySelector') || _captureDomMethod(_domHtmlDocCtor, 'querySelector');
  const _domDocQsa = _captureDomMethod(_domDocCtor, 'querySelectorAll') || _captureDomMethod(_domHtmlDocCtor, 'querySelectorAll');
  const _domDocGetById = _captureDomMethod(_domDocCtor, 'getElementById') || _captureDomMethod(_domHtmlDocCtor, 'getElementById');

  const _domFragQs = _captureDomMethod(_domFragCtor, 'querySelector') || _captureDomMethod(_domShadowRootCtor, 'querySelector');
  const _domFragQsa = _captureDomMethod(_domFragCtor, 'querySelectorAll') || _captureDomMethod(_domShadowRootCtor, 'querySelectorAll');
  const _domFragGetById = _captureDomMethod(_domFragCtor, 'getElementById') || _captureDomMethod(_domShadowRootCtor, 'getElementById');

  const _domNodeListLenGet = _captureDomGetter(_domNodeListCtor, 'length');
  const _domHtmlCollLenGet = _captureDomGetter(_domHtmlCollCtor, 'length');

  const _domDisabledGetters = {
    __proto__: null,
    BUTTON: _captureDomGetter(typeof HTMLButtonElement === 'function' ? HTMLButtonElement : null, 'disabled'),
    INPUT: _captureDomGetter(typeof HTMLInputElement === 'function' ? HTMLInputElement : null, 'disabled'),
    SELECT: _captureDomGetter(typeof HTMLSelectElement === 'function' ? HTMLSelectElement : null, 'disabled'),
    TEXTAREA: _captureDomGetter(typeof HTMLTextAreaElement === 'function' ? HTMLTextAreaElement : null, 'disabled'),
    FIELDSET: _captureDomGetter(typeof HTMLFieldSetElement === 'function' ? HTMLFieldSetElement : null, 'disabled')
  };

  const _safeNodeType = (node) => {
    if (!node) return 0;
    if (_domNodeTypeGet) {
      try { return _safeCall(_domNodeTypeGet, node, []); } catch (_) { return 0; }
    }
    return node.nodeType || 0;
  };
  const _safeIsElement = (node) => !!(
    node && (
      _safeNodeType(node) === 1 ||
      (!_domNodeTypeGet && (node._isElement || (_domElementCtor && _domElementCtor.prototype && _safeCall(_nativeIsProtoOf, _domElementCtor.prototype, [node]))))
    )
  );
  const _safeTagName = (node) => {
    if (!_safeIsElement(node)) return '';
    let raw = '';
    if (_domElTagNameGet) {
      try { raw = _safeCall(_domElTagNameGet, node, []); } catch (_) { raw = ''; }
    } else {
      raw = node.tagName;
    }
    return _safeUpper(raw || '');
  };
  const _safeParentElement = (node) => {
    if (!node) return null;
    if (_domNodeParentElGet) {
      try { return _safeCall(_domNodeParentElGet, node, []) || null; } catch (_) { return null; }
    }
    return node.parentElement || null;
  };
  const _safeParentNode = (node) => {
    if (!node) return null;
    if (_domNodeParentNodeGet) {
      try { return _safeCall(_domNodeParentNodeGet, node, []) || null; } catch (_) { return null; }
    }
    return node.parentNode || null;
  };
  const _safeOwnerDoc = (node) => {
    if (!node) return null;
    if (_domNodeOwnerDocGet) {
      try { return _safeCall(_domNodeOwnerDocGet, node, []) || null; } catch (_) { return null; }
    }
    return node.ownerDocument || null;
  };
  const _safeBaseURI = (node) => {
    if (!node) return '';
    if (_domNodeBaseUriGet) {
      try { return _safeStr(_safeCall(_domNodeBaseUriGet, node, []) || ''); } catch (_) { return ''; }
    }
    try { return _safeStr(node.baseURI || ''); } catch (_) { return ''; }
  };
  const _safeDefaultView = (doc) => {
    if (!doc) return null;
    if (_domDocDefaultViewGet) {
      try { return _safeCall(_domDocDefaultViewGet, doc, []) || null; } catch (_) { return null; }
    }
    try { return doc.defaultView || null; } catch (_) { return null; }
  };
  const _safeGetRootNode = (node) => {
    if (!node) return null;
    if (_domNodeGetRootNode) {
      try { return _safeCall(_domNodeGetRootNode, node, []) || null; } catch (_) { return null; }
    }
    try {
      return typeof node.getRootNode === 'function' ? (node.getRootNode() || null) : null;
    } catch (_) {
      return null;
    }
  };
  const _safeShadowHost = (rn) => {
    if (!rn || _safeNodeType(rn) !== 11) return null;
    if (_domShadowHostGet) {
      try { return _safeCall(_domShadowHostGet, rn, []) || null; } catch (_) { return null; }
    }
    try { return rn.host || null; } catch (_) { return null; }
  };
  const _safeGetAttrRaw = (node, name) => {
    if (!_safeIsElement(node)) return null;
    if (_domElGetAttr) {
      try {
        const val = _safeCall(_domElGetAttr, node, [name]);
        return val === null || val === undefined ? null : _safeStr(val);
      } catch (_) {
        return null;
      }
    }
    try {
      if (typeof node.getAttribute === 'function') {
        const val = node.getAttribute(name);
        return val === null || val === undefined ? null : _safeStr(val);
      }
    } catch (_) {}
    return null;
  };
  const _safeHasAttr = (node, name) => {
    if (!_safeIsElement(node)) return false;
    if (_safeGetAttrRaw(node, name) !== null) return true;
    if (_domElHasAttr) {
      try { return !!(_safeCall(_domElHasAttr, node, [name])); } catch (_) { return false; }
    }
    try {
      if (!_domElGetAttr && typeof node.hasAttribute === 'function') {
        return !!(node.hasAttribute(name));
      }
    } catch (_) {}
    return false;
  };
  const _safeClosest = (node, sel) => {
    if (!_safeIsElement(node)) return null;
    if (_domElClosest) {
      try { return _safeCall(_domElClosest, node, [sel]) || null; } catch (_) { return null; }
    }
    try {
      return typeof node.closest === 'function' ? (node.closest(sel) || null) : null;
    } catch (_) {
      return null;
    }
  };
  const _safeComposedParent = (node) => {
    if (!node) return null;
    const slot = _safeAssignedSlot(node);
    if (slot && slot !== node) return slot;
    const pe = _safeParentElement(node);
    if (pe && pe !== node) return pe;
    const pn = _safeParentNode(node);
    if (pn && pn !== node && _safeIsElement(pn)) return pn;
    const rn = _safeGetRootNode(node);
    const host = _safeShadowHost(rn);
    if (host && host !== node) return host;
    return null;
  };
  const _safeDocQs = (doc, sel) => {
    if (!doc) return null;
    if (_domDocQs) return _safeCall(_domDocQs, doc, [sel]) || null;
    return doc.querySelector(sel) || null;
  };
  const _safeDocQsa = (doc, sel) => {
    if (!doc) return [];
    if (_domDocQsa) return _safeCall(_domDocQsa, doc, [sel]) || [];
    return doc.querySelectorAll(sel) || [];
  };
  const _safeDocBody = (doc) => {
    if (!doc) return null;
    let b = null;
    if (_domDocBodyGet) {
      try { b = _safeCall(_domDocBodyGet, doc, []); } catch (_) { b = null; }
    } else {
      try { b = doc.body; } catch (_) { b = null; }
    }
    return _safeIsElement(b) ? b : null;
  };
  const _safeDocTitle = (doc) => {
    if (!doc) return '';
    if (_domDocTitleGet) {
      try {
        const t = _safeCall(_domDocTitleGet, doc, []);
        return typeof t === 'string' ? t : '';
      } catch (_) {
        return '';
      }
    }
    try {
      const t = doc.title;
      return typeof t === 'string' ? t : '';
    } catch (_) {
      return '';
    }
  };
  const _safeDocElement = (doc) => {
    if (!doc) return null;
    let de = null;
    if (_domDocElGet) {
      try { de = _safeCall(_domDocElGet, doc, []); } catch (_) { de = null; }
    } else {
      try { de = doc.documentElement; } catch (_) { de = null; }
    }
    return _safeIsElement(de) ? de : null;
  };
  const _canElementFromPoint = (root) => {
    if (!root) return false;
    const nt = _safeNodeType(root);
    if ((nt === 9 || (typeof document !== 'undefined' && root === document)) && _domDocElementFromPoint) return true;
    if (nt === 11 && _domShadowElementFromPoint) return true;
    try { return typeof root.elementFromPoint === 'function'; } catch (_) { return false; }
  };
  const _safeElementFromPoint = (root, x, y) => {
    if (!root) return null;
    const nt = _safeNodeType(root);
    if (nt === 9 || (typeof document !== 'undefined' && root === document)) {
      if (_domDocElementFromPoint) {
        try {
          const hit = _safeCall(_domDocElementFromPoint, root, [x, y]);
          return _safeIsElement(hit) ? hit : null;
        } catch (_) {
          return null;
        }
      }
    } else if (nt === 11) {
      if (_domShadowElementFromPoint) {
        try {
          const hit = _safeCall(_domShadowElementFromPoint, root, [x, y]);
          return _safeIsElement(hit) ? hit : null;
        } catch (_) {
          return null;
        }
      }
    }
    try {
      if (typeof root.elementFromPoint === 'function') {
        const hit = root.elementFromPoint(x, y);
        return _safeIsElement(hit) ? hit : null;
      }
    } catch (_) {}
    return null;
  };
  const _safeShadowRoot = (node) => {
    if (!_safeIsElement(node)) return null;
    let sr = null;
    if (_domElShadowRootGet) {
      try { sr = _safeCall(_domElShadowRootGet, node, []); } catch (_) { sr = null; }
    } else {
      try { sr = node.shadowRoot; } catch (_) { sr = null; }
    }
    return (sr && _safeNodeType(sr) === 11) ? sr : null;
  };
  const _safeInnerText = (el) => {
    if (!_safeIsElement(el)) return '';
    if (_domHtmlElInnerTextGet) {
      try {
        const v = _safeCall(_domHtmlElInnerTextGet, el, []);
        return typeof v === 'string' ? v : '';
      } catch (_) {
        return '';
      }
    }
    try {
      const v = el.innerText;
      return typeof v === 'string' ? v : '';
    } catch (_) {
      return '';
    }
  };
  const _safeTextContent = (node) => {
    if (!node) return '';
    if (_domNodeTextContentGet) {
      try {
        const v = _safeCall(_domNodeTextContentGet, node, []);
        return typeof v === 'string' ? v : '';
      } catch (_) {
        return '';
      }
    }
    try {
      const v = node.textContent;
      return typeof v === 'string' ? v : '';
    } catch (_) {
      return '';
    }
  };
  const _safeNodeValue = (node) => {
    if (!node) return '';
    if (_domNodeValueGet) {
      try {
        const v = _safeCall(_domNodeValueGet, node, []);
        return typeof v === 'string' ? v : '';
      } catch (_) {
        return '';
      }
    }
    try {
      const v = node.nodeValue;
      return typeof v === 'string' ? v : '';
    } catch (_) {
      return '';
    }
  };
  const _safeReadText = (el) => {
    const inner = _safeInnerText(el);
    if (_safeTrim(inner).length > 0) return inner;
    return _safeTextContent(el);
  };
  const _safeListLength = (list) => {
    if (!list || (typeof list !== 'object' && typeof list !== 'function')) return -1;
    if (_domNodeListLenGet) {
      try {
        const n = _safeCall(_domNodeListLenGet, list, []);
        if (typeof n === 'number' && n >= 0) return n;
      } catch (_) {}
    }
    if (_domHtmlCollLenGet) {
      try {
        const n = _safeCall(_domHtmlCollLenGet, list, []);
        if (typeof n === 'number' && n >= 0) return n;
      } catch (_) {}
    }
    if (_domArrayIsArray && _domArrayIsArray(list)) {
      return list.length;
    }
    if (!_domNodeListLenGet && !_domHtmlCollLenGet && typeof list.length === 'number' && list.length >= 0) {
      return list.length;
    }
    return -1;
  };
  const _safeChildNodes = (node) => {
    if (!node) return [];
    let ch = null;
    if (_domNodeChildNodesGet) {
      try { ch = _safeCall(_domNodeChildNodesGet, node, []); } catch (_) { ch = null; }
    } else {
      try { ch = node.childNodes || node.children || null; } catch (_) { ch = null; }
    }
    if (_safeListLength(ch) >= 0) return ch;
    if (_domElChildrenGet && _safeIsElement(node)) {
      try {
        const els = _safeCall(_domElChildrenGet, node, []);
        if (_safeListLength(els) >= 0) return els;
      } catch (_) {}
    }
    return [];
  };
  const _safeChildren = (node) => {
    if (!_safeIsElement(node)) return [];
    let ch = null;
    if (_domElChildrenGet) {
      try { ch = _safeCall(_domElChildrenGet, node, []); } catch (_) { ch = null; }
    } else {
      try { ch = node.children || null; } catch (_) { ch = null; }
    }
    return _safeListLength(ch) >= 0 ? ch : [];
  };
  const _safeElId = (el) => {
    if (!_safeIsElement(el)) return '';
    const raw = _safeGetAttrRaw(el, 'id');
    if (raw !== null) return raw;
    if (_domElIdGet) {
      try {
        const v = _safeCall(_domElIdGet, el, []);
        return typeof v === 'string' ? v : '';
      } catch (_) {}
    }
    return '';
  };
  const _safeElClass = (el) => {
    if (!_safeIsElement(el)) return '';
    const raw = _safeGetAttrRaw(el, 'class');
    if (raw !== null) return raw;
    if (_domElClassNameGet) {
      try {
        const v = _safeCall(_domElClassNameGet, el, []);
        return typeof v === 'string' ? v : '';
      } catch (_) {}
    }
    return '';
  };
  const _safeQs = (root, sel) => {
    if (!root) return null;
    const nt = _safeNodeType(root);
    if ((nt === 9 || (typeof document !== 'undefined' && root === document)) && _domDocQs) {
      try { return _safeCall(_domDocQs, root, [sel]) || null; } catch (_) { return null; }
    }
    if (nt === 11 && _domFragQs) {
      try { return _safeCall(_domFragQs, root, [sel]) || null; } catch (_) { return null; }
    }
    if (nt === 1 && _domElQs) {
      try { return _safeCall(_domElQs, root, [sel]) || null; } catch (_) { return null; }
    }
    try {
      if (typeof root.querySelector === 'function') {
        return root.querySelector(sel) || null;
      }
    } catch (_) {}
    return null;
  };
  const _safeSetAttr = (el, name, val) => {
    if (!_safeIsElement(el)) return;
    if (_domElSetAttr) {
      try {
        _safeCall(_domElSetAttr, el, [name, val]);
        return;
      } catch (_) {
        return;
      }
    }
    try {
      if (typeof el.setAttribute === 'function') el.setAttribute(name, val);
    } catch (_) {}
  };
  const _safeMatches = (el, sel) => {
    if (!_safeIsElement(el)) return false;
    if (_domElMatches) {
      try { return !!(_safeCall(_domElMatches, el, [sel])); } catch (_) { return false; }
    }
    try {
      return typeof el.matches === 'function' ? !!(el.matches(sel)) : false;
    } catch (_) {
      return false;
    }
  };
  const _safeContains = (ancestor, node) => {
    if (!ancestor || !node) return false;
    if (_domNodeContains) {
      try { return !!(_safeCall(_domNodeContains, ancestor, [node])); } catch (_) { return false; }
    }
    try {
      return typeof ancestor.contains === 'function' ? !!(ancestor.contains(node)) : false;
    } catch (_) {
      return false;
    }
  };
  const _safeClick = (el) => {
    if (!el) return;
    if (_domHtmlElClick) {
      try {
        _safeCall(_domHtmlElClick, el, []);
        return;
      } catch (_) {}
    }
    if (typeof el.click === 'function') {
      el.click();
    }
  };
  const _safeElDisabled = (el) => {
    if (!_safeIsElement(el)) return true;
    if (_safeHasAttr(el, 'disabled')) return true;
    const ariaDis = _safeGetAttrRaw(el, 'aria-disabled');
    if (ariaDis !== null && _safeLower(_safeTrim(ariaDis)) === 'true') return true;
    const tag = _safeTagName(el);
    const dGet = _domDisabledGetters[tag];
    if (dGet) {
      try {
        if (_safeCall(dGet, el, [])) return true;
      } catch (_) {}
      return false;
    }
    if (tag === 'BUTTON' || tag === 'INPUT' || tag === 'SELECT' || tag === 'TEXTAREA' || tag === 'FIELDSET') {
      try {
        return !!(el.disabled);
      } catch (_) {
        return false;
      }
    }
    return false;
  };
  const _safeQsa = (root, sel) => {
    if (!root) return [];
    const nt = _safeNodeType(root);
    if ((nt === 9 || (typeof document !== 'undefined' && root === document)) && _domDocQsa) {
      return _safeCall(_domDocQsa, root, [sel]) || [];
    }
    if (nt === 11 && _domFragQsa) {
      return _safeCall(_domFragQsa, root, [sel]) || [];
    }
    if (nt === 1 && _domElQsa) {
      return _safeCall(_domElQsa, root, [sel]) || [];
    }
    if (typeof root.querySelectorAll === 'function') {
      return root.querySelectorAll(sel) || [];
    }
    return [];
  };
  const _safeGetById = (root, id) => {
    if (!root || !id) return null;
    const nt = _safeNodeType(root);
    if ((nt === 9 || (typeof document !== 'undefined' && root === document)) && _domDocGetById) {
      try { return _safeCall(_domDocGetById, root, [id]) || null; } catch (_) {}
    }
    if (nt === 11 && _domFragGetById) {
      try { return _safeCall(_domFragGetById, root, [id]) || null; } catch (_) {}
    }
    try {
      if (!_domDocGetById && !_domFragGetById && typeof root.getElementById === 'function') {
        return root.getElementById(id) || null;
      }
    } catch (_) {}
    try {
      const candidates = _safeQsa(root, '[id]');
      for (let i = 0; i < candidates.length; i++) {
        if (candidates[i] && _safeGetAttrRaw(candidates[i], 'id') === id) return candidates[i];
      }
    } catch (_) {}
    return null;
  };
  // Split a string on HTML ASCII whitespace (\t, \n, \f, \r, space) without String.prototype.split(regex).
  const _safeSplitAsciiWs = (raw) => {
    const s = _safeStr(raw || '');
    const out = [];
    let start = -1;
    for (let i = 0; i < s.length; i++) {
      const c = _safeCharCodeAt(s, i);
      const isWs = (c === 9 || c === 10 || c === 12 || c === 13 || c === 32);
      if (isWs) {
        if (start !== -1) {
          _safeAppend(out, _safeSlice(s, start, i));
          start = -1;
        }
      } else if (start === -1) {
        start = i;
      }
    }
    if (start !== -1) {
      _safeAppend(out, _safeSlice(s, start));
    }
    return out;
  };
  // Strip ASCII tabs/CR/LF and trim leading/trailing C0 controls & spaces (matching WHATWG URL preprocessing).
  const _stripUrlCtrlAndTrim = (raw) => {
    const s = _safeStr(raw || '');
    let stripped = '';
    for (let i = 0; i < s.length; i++) {
      const c = _safeCharCodeAt(s, i);
      if (c === 9 || c === 10 || c === 13) continue;
      stripped += _safeSlice(s, i, i + 1);
    }
    let start = 0;
    let end = stripped.length;
    while (start < end && _safeCharCodeAt(stripped, start) <= 0x20) start++;
    while (end > start && _safeCharCodeAt(stripped, end - 1) <= 0x20) end--;
    return _safeSlice(stripped, start, end);
  };
  const _stripUrlHash = (href) => {
    const s = _safeStr(href || '');
    const idx = _safeIndexOf(s, '#');
    return idx === -1 ? s : _safeSlice(s, 0, idx);
  };
  // Extract raw and percent-decoded bodies of a javascript: URL for inline JS inspection.
  // Returns null if not a javascript: URL, { ok: false, bodies: [] } on invalid percent-encoding,
  // or { ok: true, bodies: [...] } containing both raw and UTF-8 percent-decoded forms.
  const _parseJavascriptUrlBodies = (raw) => {
    const clean = _stripUrlCtrlAndTrim(raw);
    if (!_safeStartsWith(_safeLower(clean), 'javascript:')) return null;
    const rawBody = _safeSlice(clean, 11);
    const bodies = [rawBody];
    if (_safeIncludes(rawBody, '%')) {
      if (!_nativeDecodeURIComponent) return { __proto__: null, ok: false, bodies: [] };
      try {
        const decoded = _safeStr(_safeCall(_nativeDecodeURIComponent, undefined, [rawBody]));
        if (decoded !== rawBody) _safeAppend(bodies, decoded);
      } catch (_) {
        return { __proto__: null, ok: false, bodies: [] };
      }
    }
    return { __proto__: null, ok: true, bodies };
  };

  const _captureUrlPropGetter = (prop) => {
    if (!NativeURL || !NativeURL.prototype) return null;
    try {
      const desc = _nativeGetOwnPropertyDescriptor(NativeURL.prototype, prop);
      return desc && typeof desc.get === 'function' ? desc.get : null;
    } catch (_) {
      return null;
    }
  };
  const _nativeUrlGetters = {
    __proto__: null,
    protocol: _captureUrlPropGetter('protocol'),
    hostname: _captureUrlPropGetter('hostname'),
    port: _captureUrlPropGetter('port'),
    origin: _captureUrlPropGetter('origin'),
    pathname: _captureUrlPropGetter('pathname'),
    search: _captureUrlPropGetter('search'),
    hash: _captureUrlPropGetter('hash'),
    href: _captureUrlPropGetter('href')
  };
  const _readNativeUrlProp = (u, prop) => {
    const getter = _nativeUrlGetters[prop];
    if (getter) {
      const val = _safeCall(getter, u, []);
      return typeof val === 'string' ? val : _safeStr(val || '');
    }
    const rawVal = u[prop];
    return typeof rawVal === 'string' ? rawVal : _safeStr(rawVal || '');
  };
  const _nativeLocObj = (typeof window !== 'undefined' && window && window.location)
    || (typeof location !== 'undefined' ? location : null);
  const _captureLocPropGetter = (prop) => {
    try {
      if (_nativeLocObj) {
        const own = _nativeGetOwnPropertyDescriptor(_nativeLocObj, prop);
        if (own && typeof own.get === 'function') return own.get;
      }
      if (typeof Location === 'function' && Location.prototype) {
        const proto = _nativeGetOwnPropertyDescriptor(Location.prototype, prop);
        if (proto && typeof proto.get === 'function') return proto.get;
      }
    } catch (_) {}
    return null;
  };
  const _nativeLocHrefGet = _captureLocPropGetter('href');
  const _nativeLocHostnameGet = _captureLocPropGetter('hostname');
  const _safeLocationHref = () => {
    try {
      const loc = (typeof window !== 'undefined' && window && window.location) || _nativeLocObj;
      if (!loc) return '';
      if (_nativeLocHrefGet) {
        return _safeStr(_safeCall(_nativeLocHrefGet, loc, []) || '');
      }
      return _safeStr(loc.href || '');
    } catch (_) {
      return '';
    }
  };
  const _safeLocationHostname = () => {
    try {
      const loc = (typeof window !== 'undefined' && window && window.location) || _nativeLocObj;
      if (!loc) return '';
      if (_nativeLocHostnameGet) {
        return _safeStr(_safeCall(_nativeLocHostnameGet, loc, []) || '');
      }
      return _safeStr(loc.hostname || '');
    } catch (_) {
      return '';
    }
  };

  const AD_DOMAINS = [
    'popads.net', 'popcash.net', 'propellerads.com', 'exoclick.com',
    'hilltopads.net', 'monetag.com', 'acscdn.com', 'onclickalgo.com',
    'doubleclick.net', 'googlesyndication.com', 'adnxs.com',
    'juicyads.com', 'trafficjunky.com'
  ];
  const AUTH_DOMAINS = [
    'cloudflare.com', 'challenges.cloudflare.com', 'hcaptcha.com',
    'recaptcha.net', 'ddos-guard.net', 'geetest.com', 'arkoselabs.com',
    'friendlycaptcha.com', 'google.com', 'gstatic.com', 'googleapis.com',
    'googleusercontent.com', 'microsoftonline.com', 'live.com'
  ];
  const CDN_DOMAINS = [
    'drive.usercontent.google.com', 'objects.githubusercontent.com',
    'real-debrid.com', 'rdeb.io', 'alldebrid.com', 'debrid.it',
    'torbox.app', 'tb-cdn.st', 'debrid-link.com', 'debrid.link',
    'premiumize.me', 'energycdn.com', 'r2.dev',
    'r2.cloudflarestorage.com', 'backblazeb2.com', 's3.amazonaws.com',
    'b-cdn.net', 'fikper-cdn.net', 'fikper-cdn.com'
  ];
  const ALIAS_GROUPS = [
    ['rg.to', 'rapidgator.net'],
    ['ddl.to', 'ddownload.com'],
    ['k2s.cc', 'keep2share.cc'],
    ['send.cm', 'send.now'],
    ['yadi.sk', 'yandex.com', 'yandex.ru'],
    ['katfile.com', 'katfile.cloud', 'katfile.online', 'katfile.biz', 'katfile.cc'],
    ['vikingfile.com', 'vik1ngf1le.online', 'vik1ngf1le.site', 'vikingf1le.us.to', 'vikingfile.org'],
    ['qiwi.gg', 'spyderrock.com', 'qiwi.lol'],
    ['buzzheavier.com', 'bzzhr.co'],
    ['1drv.ms', 'live.com', 'sharepoint.com', 'onedrive.com'],
    ['dropbox.com', 'dropboxusercontent.com'],
    ['box.com', 'boxcloud.com'],
    [
      'bunkr.si', 'bunkr.sk', 'bunkr.cr', 'bunkr.la', 'bunkr.ph', 'bunkr.black',
      'bunkr.red', 'bunkr.ru', 'bunkr.ac', 'bunkr.cat', 'bunkr.fi', 'bunkr.is',
      'bunkr.pk', 'bunkr.ps', 'bunkr.ws', 'bunkrr.su', 'bunkr-albums.io'
    ],
    ['cyberdrop.me', 'cyberdrop.cr', 'cyberdrop.cc', 'cyberdrop.to']
  ];
  const GATE_BASE_SELECTORS = [
    'iframe[src*="challenges.cloudflare.com"]',
    'iframe[src*="turnstile"]',
    'iframe[src*="hcaptcha"]',
    'iframe[src*="recaptcha"]',
    'iframe[src*="arkoselabs"]',
    'iframe[src*="funcaptcha"]',
    'iframe[src*="geetest"]',
    'iframe[src*="friendlycaptcha"]',
    '.cf-turnstile',
    '#turnstile-wrapper',
    '.h-captcha',
    '.g-recaptcha',
    '.frc-captcha',
    'altcha-widget',
    '#cf-challenge-running',
    '#challenge-running',
    '#challenge-stage',
    '.captcha_code'
  ];
  const GATE_SEL = GATE_BASE_SELECTORS.concat([
    'input[name="cf-turnstile-response"]',
    '[id^="cf-chl-widget-"]'
  ]).join(',');
  const DIRECT_BIN_EXT_RE = /\.(?:zip|rar|7z|tar|gz|tgz|xz|txz|bz2|zst|iso|dmg|exe|msi|deb|rpm|apk|appimage|bin|pkg|mp4|mkv|webm|avi|mov|mp3|flac|wav|m4a|pdf|epub|\d{3}|r\d{2})$/i;

  // Embedded CAPTCHA widgets whose hidden response field proves the user already solved them.
  // Full-page interstitials (#challenge-*, "just a moment") and image/text captchas NEVER count as verified,
  // and unknown widget vendors (Arkose/FunCaptcha/GeeTest) stay gated. We only READ the token; never solve/click.
  const GATE_INTERSTITIAL_SEL = '#cf-challenge-running, #challenge-running, #challenge-stage, .captcha_code';
  const GATE_WIDGET_KINDS = [
    {
      kind: 'turnstile',
      sel: 'iframe[src*="challenges.cloudflare.com"], iframe[src*="turnstile"], .cf-turnstile, #turnstile-wrapper, input[name="cf-turnstile-response"], [id^="cf-chl-widget-"]',
      field: 'input[name="cf-turnstile-response"]'
    },
    {
      kind: 'recaptcha',
      sel: 'iframe[src*="recaptcha"], .g-recaptcha, textarea[name="g-recaptcha-response"], input[name="g-recaptcha-response"]',
      field: 'textarea[name="g-recaptcha-response"], input[name="g-recaptcha-response"]'
    },
    { kind: 'hcaptcha', sel: 'iframe[src*="hcaptcha"], .h-captcha, textarea[name="h-captcha-response"], input[name="h-captcha-response"]', field: 'textarea[name="h-captcha-response"], input[name="h-captcha-response"]' },
    { kind: 'friendlycaptcha', sel: 'iframe[src*="friendlycaptcha"], .frc-captcha, input[name="frc-captcha-solution"]', field: 'input[name="frc-captcha-solution"]' },
    { kind: 'altcha', sel: 'altcha-widget, input[name="altcha"]', field: 'input[name="altcha"]' }
  ];
  const GATE_WIDGET_FIELD_NAME_RE = /^(?:cf-turnstile-response|g-recaptcha-response|h-captcha-response|frc-captcha-solution|altcha)$/i;
  const FRC_STATUS_MARKER_RE = /^\.?(?:UNSTARTED|UNFINISHED|FETCHING|SOLVING|EXPIRED|ERROR|RESET|HEADLESS_ERROR)\b/i;

  const _gateMatches = _safeMatches;

  const _gateQuery = (root, sel) => {
    const out = [];
    try {
      const list = _safeQsa(root, sel) || [];
      for (let i = 0; i < list.length; i++) _safeAppend(out, list[i]);
    } catch (_) {}
    return out;
  };

  const isGateFieldSolved = (field, kind) => {
    if (!field) return false;
    let val = '';
    try {
      const rawVal = field.value || _safeGetAttrRaw(field, 'value') ||
        (_safeTagName(field) === 'TEXTAREA' ? _safeTextContent(field) : '');
      val = _safeTrim(rawVal || '');
    } catch (_) {
      val = '';
    }
    if (kind === 'friendlycaptcha') return val.length > 0 && !_safeRegexTest(FRC_STATUS_MARKER_RE, val);
    if (kind === 'altcha') return val.length > 0;
    return val.length >= 20;
  };

  // Per-widget/form-scoped verification: the response field inside the widget, else in the same form,
  // else in a nearby container (up to 4 ancestors), else the single document-level field of that vendor.
  const isGateWidgetVerified = (el, deepQuery) => {
    if (!el) return false;
    if (_gateMatches(el, GATE_INTERSTITIAL_SEL)) return false;
    let spec = null;
    for (let i = 0; i < GATE_WIDGET_KINDS.length; i++) {
      if (_gateMatches(el, GATE_WIDGET_KINDS[i].sel)) {
        spec = GATE_WIDGET_KINDS[i];
        break;
      }
    }
    if (!spec) return false;
    let field = null;
    if (_gateMatches(el, spec.field)) {
      field = el;
    }
    if (!field) {
      const inner = _gateQuery(el, spec.field);
      if (inner.length > 0) field = inner[0];
    }
    if (!field) {
      let form = null;
      try {
        const tag = _safeTagName(el);
        form = ((tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'BUTTON' || tag === 'SELECT' || tag === 'FIELDSET' || tag === 'OBJECT') && el.form && _safeTagName(el.form) === 'FORM')
          ? el.form
          : _safeClosest(el, 'form');
      } catch (_) { form = null; }
      const inForm = form ? _gateQuery(form, spec.field) : [];
      if (inForm.length === 1) field = inForm[0];
      else if (inForm.length > 1) return false;
    }
    if (!field) {
      let cur = _safeParentElement(el);
      for (let depth = 0; cur && depth < 4 && !field; depth++) {
        const near = _gateQuery(cur, spec.field);
        if (near.length === 1) field = near[0];
        else if (near.length > 1) return false;
        cur = _safeParentElement(cur);
      }
    }
    if (!field) {
      let all = [];
      try {
        all = typeof deepQuery === 'function' ? (deepQuery(spec.field, 8) || []) : _gateQuery(document, spec.field);
      } catch (_) {
        all = [];
      }
      if (all.length > 1) {
        // Ignore hidden login-modal widgets when checking document-level fallback fields.
        const vis = [];
        for (let i = 0; i < all.length; i++) {
          const f = all[i];
          if (isNotDisplayHidden((f && _safeParentElement(f)) || f)) _safeAppend(vis, f);
        }
        if (vis.length > 0) all = vis;
      }
      if (all.length === 1) field = all[0];
    }
    return isGateFieldSolved(field, spec.kind);
  };

  const _DISPLAY_HIDDEN_STYLE_RE = /display\s*:\s*none|visibility\s*:\s*hidden/;

  const isNotDisplayHidden = (el) => {
    if (!el || _safeHasAttr(el, 'hidden')) return false;
    const visited = _nativeSet ? new _nativeSet() : null;
    let cur = el;
    let guard = 0;
    while (cur && _safeIsElement(cur)) {
      if (guard >= 256) return false;
      if (visited) {
        if (_safeSetHas(visited, cur)) return false;
        _safeSetAdd(visited, cur);
      }
      guard++;
      if (_safeHasAttr(cur, 'hidden')) return false;
      const inlineStyle = _safeLower(_safeGetAttrRaw(cur, 'style') || '');
      if (_safeRegexTest(_DISPLAY_HIDDEN_STYLE_RE, inlineStyle)) return false;
      try {
        const oDoc = _safeOwnerDoc(cur);
        const view = _safeDefaultView(oDoc) || window;
        const st = view && view.getComputedStyle ? view.getComputedStyle(cur) : null;
        if (st && (st.display === 'none' || st.visibility === 'hidden')) {
          return false;
        }
      } catch (_) {}
      cur = _safeComposedParent(cur);
    }
    return true;
  };

  const _SKIP_TEXT_TAGS = { __proto__: null, SCRIPT: 1, STYLE: 1, NOSCRIPT: 1, TEMPLATE: 1 };

  const getVisibleBodyText = (maxChars = 12000) => {
    const body = _safeDocBody(document);
    if (!body) return '';
    const bodyInner = _safeInnerText(body);
    if (_safeTrim(bodyInner).length > 0) {
      return _safeSlice(bodyInner, 0, maxChars);
    }
    const out = [];
    let totalLen = 0;
    const walk = (node, depth) => {
      if (!node || totalLen >= maxChars || depth > 40) return;
      if (_safeNodeType(node) === 3) {
        const nv = _safeNodeValue(node);
        if (_safeTrim(nv)) {
          _safeAppend(out, nv);
          totalLen += nv.length;
        }
        return;
      }
      if (_safeIsElement(node)) {
        const tag = _safeTagName(node);
        if (tag && _SKIP_TEXT_TAGS[tag]) return;
        if (!isNotDisplayHidden(node)) return;
        let hasOwnMockText = false;
        if (typeof node._textContent === 'string' && node._textContent) {
          _safeAppend(out, node._textContent);
          totalLen += node._textContent.length;
          hasOwnMockText = true;
        }
        const ch = _safeChildNodes(node);
        if (ch.length === 0 && !hasOwnMockText) {
          const tv = _safeTextContent(node);
          if (_safeTrim(tv)) {
            _safeAppend(out, tv);
            totalLen += tv.length;
          }
          return;
        }
        for (let i = 0; i < ch.length && totalLen < maxChars; i++) walk(ch[i], depth + 1);
      }
    };
    walk(body, 0);
    let joined = '';
    for (let i = 0; i < out.length; i++) {
      joined += (i > 0 ? ' ' : '') + out[i];
    }
    return _safeSlice(joined, 0, maxChars);
  };

  const _AD_DGA_HOST_RE = /(?:^|\.)(?=[a-z0-9]*[a-z])(?=[a-z0-9]*\d)(?:(?=[a-z0-9]{12,}\.)|(?=(?:[a-z0-9]*\d){2}))[a-z0-9]{8,}\.(?:shop|click|top|buzz)$/i;
  const _HEX_INT_RE = /^0x[0-9a-f]+$/i;
  const _OCT_INT_RE = /^0[0-7]+$/;
  const _DEC_INT_RE = /^\d+$/;
  const _IPV6_GROUP_RE = /^[0-9a-f]{1,4}$/i;
  const _IPV4_DOTTED_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
  const _URL_SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:/;
  const _BASE_URL_RE = /^([a-zA-Z][a-zA-Z0-9+.-]*:)\/\/([^/?#]+)(\/[^?#]*)?/;
  const _FULL_URL_RE = /^([a-zA-Z][a-zA-Z0-9+.-]*:)\/\/([^/?#]+)(\/[^?#]*)?(\?[^#]*)?(#.*)?$/;

  const _normDomainHost = (host) => {
    const s = _safeLower(_safeTrim(host || ''));
    if (!s) return '';
    let hasAltDot = false;
    for (let i = 0; i < s.length; i++) {
      const c = _safeCharCodeAt(s, i);
      if (c === 0x3002 || c === 0xff0e || c === 0xff61) {
        hasAltDot = true;
        break;
      }
    }
    let out = s;
    if (hasAltDot) {
      out = '';
      for (let i = 0; i < s.length; i++) {
        const c = _safeCharCodeAt(s, i);
        out += (c === 0x3002 || c === 0xff0e || c === 0xff61) ? '.' : _safeSlice(s, i, i + 1);
      }
    }
    let end = out.length;
    while (end > 0 && _safeCharCodeAt(out, end - 1) === 46) {
      end--;
    }
    return end === out.length ? out : _safeSlice(out, 0, end);
  };

  const matchesDomainList = (host, list) => {
    const h = _normDomainHost(host);
    if (!h) return false;
    for (let i = 0; i < list.length; i++) {
      const d = list[i];
      if (h === d || _safeEndsWith(h, '.' + d)) return true;
    }
    return false;
  };

  const isAdHost = (host) => {
    const h = _normDomainHost(host);
    if (!h) return false;
    if (matchesDomainList(h, AD_DOMAINS)) return true;
    return _safeRegexTest(_AD_DGA_HOST_RE, h);
  };

  const _isInternalIpv4Octets = (a, b, c, d) => {
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a === 192 && b === 0 && c === 2) return true;
    if (a === 198 && b === 51 && c === 100) return true;
    if (a === 203 && b === 0 && c === 113) return true;
    if (a >= 224) return true;
    return false;
  };

  const _parseIpv4Shorthand = (raw) => {
    const parts = _safeSplitStr(raw, '.');
    if (parts.length < 1 || parts.length > 4) return null;
    const nums = [];
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i];
      if (!p) return null;
      let v;
      if (_safeRegexTest(_HEX_INT_RE, p)) v = _nativeParseInt(_safeSlice(p, 2), 16);
      else if (_safeRegexTest(_OCT_INT_RE, p)) v = _nativeParseInt(p, 8);
      else if (_safeRegexTest(_DEC_INT_RE, p)) v = _nativeParseInt(p, 10);
      else return null;
      if (!_nativeIsFinite(v) || v < 0) return null;
      _safeAppend(nums, v);
    }
    let ip32 = 0;
    if (nums.length === 1) {
      if (nums[0] > 0xffffffff) return null;
      ip32 = nums[0];
    } else if (nums.length === 2) {
      if (nums[0] > 255 || nums[1] > 0xffffff) return null;
      ip32 = (nums[0] * 16777216) + nums[1];
    } else if (nums.length === 3) {
      if (nums[0] > 255 || nums[1] > 255 || nums[2] > 0xffff) return null;
      ip32 = (nums[0] * 16777216) + (nums[1] * 65536) + nums[2];
    } else {
      if (nums[0] > 255 || nums[1] > 255 || nums[2] > 255 || nums[3] > 255) return null;
      ip32 = (nums[0] * 16777216) + (nums[1] * 65536) + (nums[2] * 256) + nums[3];
    }
    return [(ip32 >>> 24) & 255, (ip32 >>> 16) & 255, (ip32 >>> 8) & 255, ip32 & 255];
  };

  const _parseIpv6Groups = (raw) => {
    const pctIdx = _safeIndexOf(raw, '%');
    let s = pctIdx !== -1 ? _safeSlice(raw, 0, pctIdx) : raw;
    if (!s || !_safeIncludes(s, ':')) return null;
    const lastColon = _safeLastIndexOf(s, ':');
    const tail = _safeSlice(s, lastColon + 1);
    if (_safeIncludes(tail, '.')) {
      const v4 = _parseIpv4Shorthand(tail);
      if (!v4) return null;
      s = _safeSlice(s, 0, lastColon + 1)
        + _safeNumToString((v4[0] << 8) | v4[1], 16)
        + ':'
        + _safeNumToString((v4[2] << 8) | v4[3], 16);
    }
    const halves = _safeSplitStr(s, '::');
    if (halves.length > 2) return null;
    const left = halves[0] ? _safeSplitStr(halves[0], ':') : [];
    const right = halves.length === 2 && halves[1] ? _safeSplitStr(halves[1], ':') : [];
    const missing = 8 - (left.length + right.length);
    if (halves.length === 1 ? missing !== 0 : missing < 0) return null;
    const groups = [];
    const pushHex = (arr) => {
      for (let i = 0; i < arr.length; i++) {
        if (!_safeRegexTest(_IPV6_GROUP_RE, arr[i])) return false;
        _safeAppend(groups, _nativeParseInt(arr[i], 16));
      }
      return true;
    };
    if (!pushHex(left)) return null;
    for (let i = 0; i < missing; i++) _safeAppend(groups, 0);
    if (!pushHex(right)) return null;
    return groups.length === 8 ? groups : null;
  };

  const isInternalHost = (host) => {
    let rawH = _safeLower(_safeTrim(host || ''));
    if (rawH.length > 0 && _safeCharCodeAt(rawH, 0) === 91) {
      rawH = _safeSlice(rawH, 1);
    }
    if (rawH.length > 0 && _safeCharCodeAt(rawH, rawH.length - 1) === 93) {
      rawH = _safeSlice(rawH, 0, rawH.length - 1);
    }
    const h = _normDomainHost(rawH);
    if (!h) return false;
    if (
      h === 'localhost' ||
      _safeEndsWith(h, '.localhost') ||
      h === 'localhost.localdomain' ||
      h === 'localhost4' ||
      _safeEndsWith(h, '.localhost4') ||
      h === 'localhost4.localdomain4' ||
      h === 'localhost6' ||
      _safeEndsWith(h, '.localhost6') ||
      h === 'localhost6.localdomain6' ||
      h === 'ip6-localhost' ||
      _safeEndsWith(h, '.ip6-localhost') ||
      h === 'ip6-loopback' ||
      _safeEndsWith(h, '.ip6-loopback') ||
      h === 'metadata.google.internal' ||
      h === 'metadata.goog' ||
      _safeEndsWith(h, '.metadata.goog') ||
      h === 'metadata' ||
      _safeEndsWith(h, '.internal') ||
      _safeEndsWith(h, '.local')
    ) {
      return true;
    }
    const v4 = _parseIpv4Shorthand(h);
    if (v4) return _isInternalIpv4Octets(v4[0], v4[1], v4[2], v4[3]);
    const g = _parseIpv6Groups(h);
    if (g) {
      // Deprecated IPv4-compatible IPv6 (::/96, includes ::, ::1, [::127.0.0.1])
      if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) return true;
      // RFC 2765 SIIT IPv4-translated (::ffff:0:0:0/96)
      if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0xffff && g[5] === 0) return true;
      // IPv4-mapped IPv6 (::ffff:0:0/96)
      if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff) {
        return _isInternalIpv4Octets((g[6] >> 8) & 255, g[6] & 255, (g[7] >> 8) & 255, g[7] & 255);
      }
      if ((g[0] & 0xfe00) === 0xfc00) return true;
      if ((g[0] & 0xffc0) === 0xfe80) return true;
      if ((g[0] & 0xffc0) === 0xfec0) return true;
      if ((g[0] & 0xff00) === 0xff00) return true;
      if (g[0] === 0x2002) return true;
      if (g[0] === 0x2001 && g[1] === 0x0000) return true;
      if (g[0] === 0x2001 && g[1] === 0x0002 && g[2] === 0x0000) return true;
      if (g[0] === 0x2001 && (g[1] & 0xfff0) === 0x0010) return true;
      if (g[0] === 0x2001 && (g[1] & 0xfff0) === 0x0020) return true;
      if (g[0] === 0x2001 && g[1] === 0x0db8) return true;
      if (g[0] === 0x3fff && (g[1] & 0xf000) === 0x0000) return true;
      if (g[0] === 0x0064 && g[1] === 0xff9b) return true;
      if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return true;
    }
    return false;
  };

  const SHARED_HOSTING_SUFFIXES = [
    'blob.core.windows.net',
    's3.amazonaws.com',
    'github.io', 'gitlab.io', 'pages.dev', 'workers.dev',
    'vercel.app', 'netlify.app', 'onrender.com', 'herokuapp.com',
    'appspot.com', 'azurewebsites.net', 'firebaseapp.com', 'web.app',
    'cloudfront.net', 'amazonaws.com', 'r2.dev', 'blogspot.com',
    'fly.dev', 'railway.app', 'glitch.me', 'surge.sh', 'neocities.org',
    'eu.org', 'us.to', 'uk.to'
  ];

  const SHARED_HOSTING_SET = new Set(SHARED_HOSTING_SUFFIXES);

  const MULTI_LABEL_TLDS = SHARED_HOSTING_SUFFIXES.concat([
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk',
    'com.au', 'net.au', 'org.au',
    'co.jp', 'ne.jp', 'or.jp',
    'co.kr', 'or.kr',
    'com.br', 'net.br', 'org.br',
    'com.cn', 'net.cn', 'org.cn',
    'com.tw', 'com.hk', 'com.sg', 'com.my',
    'co.nz', 'co.za', 'co.in',
    'com.mx', 'com.ar', 'com.tr', 'com.ua', 'com.pl'
  ]);

  const regDomain = (host) => {
    const h = _normDomainHost(host);
    if (!h || _safeRegexTest(_IPV4_DOTTED_RE, h)) return h;
    const rawParts = _safeSplitStr(h, '.');
    const parts = [];
    for (let i = 0; i < rawParts.length; i++) {
      if (rawParts[i]) _safeAppend(parts, rawParts[i]);
    }
    if (parts.length <= 2) return h;
    let bestSuf = '';
    for (let i = 0; i < MULTI_LABEL_TLDS.length; i++) {
      const suf = MULTI_LABEL_TLDS[i];
      if ((h === suf || _safeEndsWith(h, '.' + suf)) && suf.length > bestSuf.length) {
        bestSuf = suf;
      }
    }
    if (bestSuf) {
      if (h === bestSuf) return h;
      const prefix = _safeSlice(h, 0, h.length - bestSuf.length - 1);
      const pParts = _safeSplitStr(prefix, '.');
      const label = pParts.length > 0 ? pParts[pParts.length - 1] : '';
      if (label) return label + '.' + bestSuf;
    }
    return parts[parts.length - 2] + '.' + parts[parts.length - 1];
  };

  const GENERIC_SLD_NAMES = new Set([
    'files', 'file', 'cloud', 'drive', 'download', 'downloads', 'media',
    'video', 'share', 'data', 'cdn', 'link', 'links', 'site', 'page',
    'host', 'server', 'storage', 'upload', 'uploads', 'free', 'direct',
    'example', 'localhost', 'test', 'app', 'web', 'content', 'static'
  ]);

  const AD_SLD_FALLBACK_TLDS = new Set([
    'shop', 'click', 'top', 'buzz', 'xyz', 'icu', 'cfd', 'sbs', 'cyou',
    'pw', 'rest', 'fun', 'monster', 'bar', 'quest', 'autos', 'bond',
    'hair', 'beauty', 'skin', 'makeup', 'boats', 'homes'
  ]);

  const PINNED_SINGLE_TLD_HOSTS = new Set([
    '1fichier.com',
    'mediafire.com',
    'pixeldrain.com',
    'gofile.io',
    'workupload.com',
    'krakenfiles.com',
    'filebin.net',
    'catbox.moe',
    'swisstransfer.com',
    'fileq.net',
    'usersdrive.com',
    'datanodes.to',
    'qiwi.gg'
  ]);

  const sameFamily = (a, b) => {
    const ra = regDomain(a);
    const rb = regDomain(b);
    if (!ra || !rb) return false;
    if (ra === rb) return true;
    let anyAliasMatch = false;
    for (let i = 0; i < ALIAS_GROUPS.length; i++) {
      const g = ALIAS_GROUPS[i];
      let hasA = false;
      let hasB = false;
      for (let j = 0; j < g.length; j++) {
        if (g[j] === ra) hasA = true;
        if (g[j] === rb) hasB = true;
      }
      if (hasA && hasB) return true;
      if (hasA || hasB) anyAliasMatch = true;
    }
    // Domains with curated alias groups or pinned single-TLD filehosts must not cross-match unrelated TLDs
    if (anyAliasMatch || _safeSetHas(PINNED_SINGLE_TLD_HOSTS, ra) || _safeSetHas(PINNED_SINGLE_TLD_HOSTS, rb)) {
      return false;
    }
    const dotA = _safeIndexOf(ra, '.');
    const dotB = _safeIndexOf(rb, '.');
    const sldA = dotA > 0 ? _safeSlice(ra, 0, dotA) : '';
    const sldB = dotB > 0 ? _safeSlice(rb, 0, dotB) : '';
    const tldA = dotA > 0 ? _safeSlice(ra, dotA + 1) : '';
    const tldB = dotB > 0 ? _safeSlice(rb, dotB + 1) : '';
    if (
      sldA &&
      sldA === sldB &&
      sldA.length >= 4 &&
      !_safeIncludes(tldA, '.') &&
      !_safeIncludes(tldB, '.') &&
      !_safeSetHas(SHARED_HOSTING_SET, ra) &&
      !_safeSetHas(SHARED_HOSTING_SET, rb) &&
      !_safeSetHas(SHARED_HOSTING_SET, tldA) &&
      !_safeSetHas(SHARED_HOSTING_SET, tldB) &&
      !_safeSetHas(GENERIC_SLD_NAMES, sldA) &&
      !_safeSetHas(AD_SLD_FALLBACK_TLDS, tldA) &&
      !_safeSetHas(AD_SLD_FALLBACK_TLDS, tldB) &&
      !isAdHost(a) &&
      !isAdHost(b)
    ) {
      return true;
    }
    return false;
  };

  const resolveUrl = (raw, base) => {
    const s = _safeTrim(raw || '');
    if (NativeURL) {
      const u = base === undefined ? new NativeURL(s) : new NativeURL(s, _safeStr(base));
      return {
        __proto__: null,
        protocol: _readNativeUrlProp(u, 'protocol'),
        hostname: _readNativeUrlProp(u, 'hostname'),
        port: _readNativeUrlProp(u, 'port'),
        origin: _readNativeUrlProp(u, 'origin'),
        pathname: _readNativeUrlProp(u, 'pathname'),
        search: _readNativeUrlProp(u, 'search'),
        hash: _readNativeUrlProp(u, 'hash'),
        href: _readNativeUrlProp(u, 'href')
      };
    }
    let full = s;
    if (!_safeRegexTest(_URL_SCHEME_RE, s)) {
      const bm = _safeRegexExec(_BASE_URL_RE, _safeStr(base || ''));
      if (!bm) throw new _nativeError('Invalid base URL');
      if (_safeStartsWith(s, '//')) full = bm[1] + s;
      else if (_safeStartsWith(s, '/')) full = bm[1] + '//' + bm[2] + s;
      else {
        const bp = bm[3] || '/';
        const slash = _safeLastIndexOf(bp, '/');
        const dir = slash >= 0 ? _safeSlice(bp, 0, slash + 1) : '/';
        full = bm[1] + '//' + bm[2] + dir + s;
      }
    }
    const m = _safeRegexExec(_FULL_URL_RE, full);
    if (!m) throw new _nativeError('Invalid URL');
    const authHost = m[2];
    const atIdx = _safeLastIndexOf(authHost, '@');
    const hostPort = atIdx >= 0 ? _safeSlice(authHost, atIdx + 1) : authHost;
    let hostname = hostPort;
    if (_safeStartsWith(hostPort, '[')) {
      const closeBracket = _safeIndexOf(hostPort, ']');
      hostname = closeBracket >= 0 ? _safeSlice(hostPort, 0, closeBracket + 1) : hostPort;
    } else {
      const colonIdx = _safeIndexOf(hostPort, ':');
      hostname = colonIdx >= 0 ? _safeSlice(hostPort, 0, colonIdx) : hostPort;
    }
    const pathname = m[3] || '/';
    const search = m[4] || '';
    const hash = m[5] || '';
    const proto = _safeLower(m[1]);
    return { __proto__: null, protocol: proto, hostname: _safeLower(hostname), port: '', origin: proto + '//' + _safeLower(hostPort), pathname, search, hash, href: full };
  };
