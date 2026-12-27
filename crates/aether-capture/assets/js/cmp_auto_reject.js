/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 N3K0CH1
 * Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.
 */

(() => {
  /* __AETHER_CAP_PRELUDE__ */
  const _CMP_URL_ATTRS = [
    'href', 'xlink:href', 'hx-get', 'hx-post', 'hx-put', 'hx-patch', 'hx-delete',
    'formaction', 'data-href', 'data-url', 'data-download-url', 'data-file-url', 'data-link'
  ];
  const _CMP_INLINE_ATTRS = [
    'onclick', 'onauxclick', 'onmousedown', 'onmouseup', 'onpointerdown', 'onpointerup',
    'onchange', 'oninput', 'onfocus', 'onfocusin',
    'onmouseover', 'onmouseenter', 'onpointerover', 'onpointerenter', 'onmousemove', 'onpointermove',
    'oninvalid', 'ontoggle', 'onbeforetoggle', 'oncommand', 'onclose',
    'onsubmit', 'onformdata', 'onreset'
  ];
  const _CMP_UNSAFE_JS_RE = /(?:https?|ftp|file|data|blob|vbscript):|(?:^|[^\w$])(?:eval|Function|atob|fromCharCode|fromCodePoint)\s*(?:\)|\??\.\s*(?:call|apply|bind))?\s*\(|(?:^|[^\w$.])open\s*(?:\)|\??\.\s*(?:call|apply|bind))?\s*\(|(?:window|self|top|parent|globalThis)\s*\??\.\s*open\s*(?:\??\.\s*(?:call|apply|bind))?\s*\(|\[\s*['"`](?:eval|Function|atob|fromCharCode|fromCodePoint|open)['"`]\s*\]|['"`]\s*(?:javascript:|\/\/)/i;

  const _captureProtoGetter = (ctor, prop) => {
    try {
      if (typeof ctor === 'function' && ctor.prototype) {
        const desc = _nativeGetOwnPropertyDescriptor(ctor.prototype, prop);
        if (desc && typeof desc.get === 'function') return desc.get;
      }
    } catch (_) {}
    return null;
  };
  const _captureProtoMethod = (ctor, prop) => {
    try {
      if (typeof ctor === 'function' && ctor.prototype && typeof ctor.prototype[prop] === 'function') {
        return ctor.prototype[prop];
      }
    } catch (_) {}
    return null;
  };

  const _nativeNodeCtor = typeof Node === 'function' ? Node : null;
  const _nativeElementCtor = typeof Element === 'function' ? Element : null;
  const _nativeHtmlElCtor = typeof HTMLElement === 'function' ? HTMLElement : null;
  const _nativeShadowRootCtor = typeof ShadowRoot === 'function' ? ShadowRoot : null;
  const _nativeDocCtor = typeof Document === 'function' ? Document : null;
  const _nativeFragCtor = typeof DocumentFragment === 'function' ? DocumentFragment : null;
  const _nativeHtmlCollCtor = typeof HTMLCollection === 'function' ? HTMLCollection : null;
  const _nativeNodeListCtor = typeof NodeList === 'function' ? NodeList : null;
  const _nativeFormCtor = typeof HTMLFormElement === 'function' ? HTMLFormElement : null;
  const _nativeLabelCtor = typeof HTMLLabelElement === 'function' ? HTMLLabelElement : null;
  const _nativeCssDeclCtor = typeof CSSStyleDeclaration === 'function' ? CSSStyleDeclaration : null;

  const _nativeArrayIsArray = (typeof Array === 'function' && typeof Array.isArray === 'function')
    ? Array.isArray
    : null;
  const _nativeGetComputedStyle = (typeof window !== 'undefined' && window && typeof window.getComputedStyle === 'function')
    ? window.getComputedStyle
    : null;

  // Node.prototype intrinsics
  const _nativeNodeParentElementGet = _captureProtoGetter(_nativeNodeCtor, 'parentElement');
  const _nativeNodeParentNodeGet = _captureProtoGetter(_nativeNodeCtor, 'parentNode');
  const _nativeNodeTypeGet = _captureProtoGetter(_nativeNodeCtor, 'nodeType');
  const _nativeNodeOwnerDocGet = _captureProtoGetter(_nativeNodeCtor, 'ownerDocument');
  const _nativeNodeBaseUriGet = _captureProtoGetter(_nativeNodeCtor, 'baseURI');
  const _nativeNodeGetRootNode = _captureProtoMethod(_nativeNodeCtor, 'getRootNode');
  const _nativeNodeTextContentGet = _captureProtoGetter(_nativeNodeCtor, 'textContent');

  // ShadowRoot.prototype intrinsics
  const _nativeShadowHostGet = _captureProtoGetter(_nativeShadowRootCtor, 'host');

  // Element.prototype & HTMLElement.prototype intrinsics
  const _nativeElTagNameGet = _captureProtoGetter(_nativeElementCtor, 'tagName');
  const _nativeElIdGet = _captureProtoGetter(_nativeElementCtor, 'id');
  const _nativeElClosest = _captureProtoMethod(_nativeElementCtor, 'closest');
  const _nativeElHasAttr = _captureProtoMethod(_nativeElementCtor, 'hasAttribute');
  const _nativeElGetAttr = _captureProtoMethod(_nativeElementCtor, 'getAttribute');
  const _nativeElQs = _captureProtoMethod(_nativeElementCtor, 'querySelector');
  const _nativeElQsa = _captureProtoMethod(_nativeElementCtor, 'querySelectorAll');
  const _nativeHtmlElInnerTextGet = _captureProtoGetter(_nativeHtmlElCtor, 'innerText');
  const _nativeHtmlElClick = _captureProtoMethod(_nativeHtmlElCtor, 'click');

  // Document.prototype & DocumentFragment.prototype intrinsics
  const _nativeDocQs = _captureProtoMethod(_nativeDocCtor, 'querySelector');
  const _nativeDocQsa = _captureProtoMethod(_nativeDocCtor, 'querySelectorAll');
  const _nativeDocGetById = _captureProtoMethod(_nativeDocCtor, 'getElementById');
  const _nativeDocDefaultViewGet = _captureProtoGetter(_nativeDocCtor, 'defaultView');
  const _nativeFragQs = _captureProtoMethod(_nativeFragCtor, 'querySelector') || _captureProtoMethod(_nativeShadowRootCtor, 'querySelector');
  const _nativeFragQsa = _captureProtoMethod(_nativeFragCtor, 'querySelectorAll') || _captureProtoMethod(_nativeShadowRootCtor, 'querySelectorAll');
  const _nativeFragGetById = _captureProtoMethod(_nativeFragCtor, 'getElementById') || _captureProtoMethod(_nativeShadowRootCtor, 'getElementById');

  // HTMLCollection.prototype & NodeList.prototype intrinsics
  const _nativeHtmlCollLenGet = _captureProtoGetter(_nativeHtmlCollCtor, 'length');
  const _nativeNodeListLenGet = _captureProtoGetter(_nativeNodeListCtor, 'length');

  // Form / control / label / CSS intrinsics
  const _nativeFormElementsGet = _captureProtoGetter(_nativeFormCtor, 'elements');
  const _nativeLabelControlGet = _captureProtoGetter(_nativeLabelCtor, 'control');
  const _nativeFormPropGetters = {
    __proto__: null,
    BUTTON: _captureProtoGetter(typeof HTMLButtonElement === 'function' ? HTMLButtonElement : null, 'form'),
    INPUT: _captureProtoGetter(typeof HTMLInputElement === 'function' ? HTMLInputElement : null, 'form'),
    SELECT: _captureProtoGetter(typeof HTMLSelectElement === 'function' ? HTMLSelectElement : null, 'form'),
    TEXTAREA: _captureProtoGetter(typeof HTMLTextAreaElement === 'function' ? HTMLTextAreaElement : null, 'form'),
    FIELDSET: _captureProtoGetter(typeof HTMLFieldSetElement === 'function' ? HTMLFieldSetElement : null, 'form'),
    OBJECT: _captureProtoGetter(typeof HTMLObjectElement === 'function' ? HTMLObjectElement : null, 'form')
  };
  const _nativeDisabledPropGetters = {
    __proto__: null,
    BUTTON: _captureProtoGetter(typeof HTMLButtonElement === 'function' ? HTMLButtonElement : null, 'disabled'),
    INPUT: _captureProtoGetter(typeof HTMLInputElement === 'function' ? HTMLInputElement : null, 'disabled'),
    SELECT: _captureProtoGetter(typeof HTMLSelectElement === 'function' ? HTMLSelectElement : null, 'disabled'),
    TEXTAREA: _captureProtoGetter(typeof HTMLTextAreaElement === 'function' ? HTMLTextAreaElement : null, 'disabled'),
    FIELDSET: _captureProtoGetter(typeof HTMLFieldSetElement === 'function' ? HTMLFieldSetElement : null, 'disabled')
  };
  const _nativeCssGetPropVal = _captureProtoMethod(_nativeCssDeclCtor, 'getPropertyValue');

  const _cmpListLen = (list) => {
    if (!list) throw new _nativeError('untrusted_collection');
    if (_nativeHtmlCollLenGet) {
      try {
        const n = _safeCall(_nativeHtmlCollLenGet, list, []);
        if (typeof n === 'number') return n;
      } catch (_) {}
    }
    if (_nativeNodeListLenGet) {
      try {
        const n = _safeCall(_nativeNodeListLenGet, list, []);
        if (typeof n === 'number') return n;
      } catch (_) {}
    }
    if (_nativeArrayIsArray && _nativeArrayIsArray(list)) {
      return list.length;
    }
    throw new _nativeError('untrusted_collection');
  };

  const _cmpNodeType = (node) => {
    if (!node) return 0;
    if (_nativeNodeTypeGet) return _safeCall(_nativeNodeTypeGet, node, []);
    return node.nodeType || 0;
  };
  const _cmpIsElement = (node) => !!(node && (_cmpNodeType(node) === 1 || (!_nativeNodeTypeGet && node._isElement)));
  const _cmpTagName = (node) => {
    if (!_cmpIsElement(node)) return '';
    const raw = _nativeElTagNameGet ? _safeCall(_nativeElTagNameGet, node, []) : node.tagName;
    return _safeUpper(raw || '');
  };
  const _cmpParentElement = (node) => {
    if (!node) return null;
    return _nativeNodeParentElementGet
      ? _safeCall(_nativeNodeParentElementGet, node, [])
      : (node.parentElement || null);
  };
  const _cmpParentNode = (node) => {
    if (!node) return null;
    return _nativeNodeParentNodeGet
      ? _safeCall(_nativeNodeParentNodeGet, node, [])
      : (node.parentNode || null);
  };
  const _cmpOwnerDoc = (node) => {
    if (!node) return null;
    return _nativeNodeOwnerDocGet
      ? _safeCall(_nativeNodeOwnerDocGet, node, [])
      : (node.ownerDocument || null);
  };
  const _cmpRootNode = (node) => {
    if (!node) return null;
    if (_nativeNodeGetRootNode) return _safeCall(_nativeNodeGetRootNode, node, []);
    if (typeof node.getRootNode === 'function') return node.getRootNode();
    return null;
  };
  const _cmpShadowHost = (rn) => {
    if (!rn || _cmpNodeType(rn) !== 11) return null;
    if (_nativeShadowHostGet) {
      try {
        return _safeCall(_nativeShadowHostGet, rn, []) || null;
      } catch (_) {
        // Plain DocumentFragment (not a ShadowRoot) has nodeType 11 without host.
        return null;
      }
    }
    return rn.host || null;
  };
  const _cmpAssignedSlot = (node) => {
    if (!_cmpIsElement(node)) return null;
    if (_nativeAssignedSlotGet) {
      const slot = _safeCall(_nativeAssignedSlotGet, node, []);
      return (slot && slot !== node) ? slot : null;
    }
    return _safeAssignedSlot(node);
  };
  const _cmpGetAttrRaw = (node, name) => {
    if (!_cmpIsElement(node)) return null;
    if (_nativeElGetAttr) {
      const val = _safeCall(_nativeElGetAttr, node, [name]);
      return val === null || val === undefined ? null : _safeStr(val);
    }
    if (typeof node.getAttribute === 'function') {
      const val = node.getAttribute(name);
      return val === null || val === undefined ? null : _safeStr(val);
    }
    return null;
  };
  const _cmpGetAttr = (node, name) => {
    const raw = _cmpGetAttrRaw(node, name);
    return raw === null ? '' : _safeTrim(raw);
  };
  const _cmpHasAttr = (node, name) => {
    if (!_cmpIsElement(node)) return false;
    if (_cmpGetAttrRaw(node, name) !== null) return true;
    if (_nativeElHasAttr) return !!(_safeCall(_nativeElHasAttr, node, [name]));
    if (!_nativeElGetAttr && typeof node.hasAttribute === 'function') return !!(node.hasAttribute(name));
    return false;
  };
  const _cmpClosest = (el, sel) => {
    if (!_cmpIsElement(el)) return null;
    if (_nativeElClosest) return _safeCall(_nativeElClosest, el, [sel]) || null;
    if (typeof el.closest === 'function') return el.closest(sel) || null;
    return null;
  };
  const _cmpClosestForm = (el) => {
    const viaClosest = _cmpClosest(el, 'form');
    if (viaClosest) return viaClosest;
    const visited = _nativeSet ? new _nativeSet() : null;
    if (visited) _safeSetAdd(visited, el);
    let cur = _cmpParentElement(el);
    for (let guard = 0; cur && guard < 256; guard++) {
      if (visited) {
        if (_safeSetHas(visited, cur)) throw new _nativeError('parent_cycle');
        _safeSetAdd(visited, cur);
      }
      if (_cmpTagName(cur) === 'FORM') return cur;
      cur = _cmpParentElement(cur);
    }
    if (cur) throw new _nativeError('parent_depth_overflow');
    return null;
  };
  const _cmpQs = (root, sel) => {
    if (!root) return null;
    const nt = _cmpNodeType(root);
    if ((nt === 9 || root === document) && _nativeDocQs) return _safeCall(_nativeDocQs, root, [sel]) || null;
    if (nt === 11 && _nativeFragQs) return _safeCall(_nativeFragQs, root, [sel]) || null;
    if (nt === 1 && _nativeElQs) return _safeCall(_nativeElQs, root, [sel]) || null;
    if (typeof root.querySelector === 'function') return root.querySelector(sel) || null;
    return null;
  };
  const _cmpQsa = (root, sel) => {
    if (!root) return [];
    const nt = _cmpNodeType(root);
    if ((nt === 9 || root === document) && _nativeDocQsa) return _safeCall(_nativeDocQsa, root, [sel]);
    if (nt === 11 && _nativeFragQsa) return _safeCall(_nativeFragQsa, root, [sel]);
    if (nt === 1 && _nativeElQsa) return _safeCall(_nativeElQsa, root, [sel]);
    if (typeof root.querySelectorAll === 'function') return root.querySelectorAll(sel);
    return [];
  };
  const _cmpGetById = (root, id) => {
    if (!root || !id) return null;
    const nt = _cmpNodeType(root);
    if ((nt === 9 || root === document) && _nativeDocGetById) {
      return _safeCall(_nativeDocGetById, root, [id]) || null;
    }
    if (nt === 11 && _nativeFragGetById) {
      return _safeCall(_nativeFragGetById, root, [id]) || null;
    }
    if (!_nativeDocGetById && !_nativeFragGetById && typeof root.getElementById === 'function') {
      return root.getElementById(id) || null;
    }
    const candidates = _cmpQsa(root, '[id]');
    const len = _cmpListLen(candidates);
    for (let i = 0; i < len; i++) {
      const n = candidates[i];
      if (n && _cmpGetAttrRaw(n, 'id') === id) return n;
    }
    return null;
  };
  const _cmpComposedParent = (node) => {
    if (!node) return null;
    const slot = _cmpAssignedSlot(node);
    if (slot && slot !== node) return slot;
    const pe = _cmpParentElement(node);
    if (pe && pe !== node) return pe;
    const pn = _cmpParentNode(node);
    if (pn && pn !== node && _cmpIsElement(pn)) return pn;
    const rn = _cmpRootNode(node);
    const host = _cmpShadowHost(rn);
    if (host && host !== node) return host;
    return null;
  };
  const _cmpIsNotDisplayHidden = (el) => {
    if (!el || _cmpHasAttr(el, 'hidden')) return false;
    const visited = _nativeSet ? new _nativeSet() : null;
    let cur = el;
    let guard = 0;
    while (cur && _cmpIsElement(cur)) {
      if (guard >= 256) return false;
      if (visited) {
        if (_safeSetHas(visited, cur)) return false;
        _safeSetAdd(visited, cur);
      }
      guard++;
      if (_cmpHasAttr(cur, 'hidden')) return false;
      const inlineStyle = _safeLower(_cmpGetAttr(cur, 'style'));
      if (_safeRegexTest(_DISPLAY_HIDDEN_STYLE_RE, inlineStyle)) return false;
      let st = null;
      const oDoc = _cmpOwnerDoc(cur);
      const view = (oDoc && (_nativeDocDefaultViewGet ? _safeCall(_nativeDocDefaultViewGet, oDoc, []) : oDoc.defaultView)) || window;
      if (_nativeGetComputedStyle) {
        st = _safeCall(_nativeGetComputedStyle, view, [cur]);
      } else if (view && typeof view.getComputedStyle === 'function') {
        st = view.getComputedStyle(cur);
      }
      if (st) {
        const disp = _nativeCssGetPropVal ? _safeCall(_nativeCssGetPropVal, st, ['display']) : st.display;
        const vis = _nativeCssGetPropVal ? _safeCall(_nativeCssGetPropVal, st, ['visibility']) : st.visibility;
        if (disp === 'none' || vis === 'hidden') return false;
      }
      cur = _cmpComposedParent(cur);
    }
    return true;
  };
  const _cmpIsDisabled = (el) => {
    if (!el) return true;
    if (_cmpHasAttr(el, 'disabled') || _cmpGetAttr(el, 'aria-disabled') === 'true') return true;
    const tag = _cmpTagName(el);
    const dGet = _nativeDisabledPropGetters[tag];
    if (dGet) return !!(_safeCall(dGet, el, []));
    if (!_nativeElementCtor && el.disabled) return true;
    if (tag === 'BUTTON' || tag === 'INPUT' || tag === 'SELECT' || tag === 'TEXTAREA' || tag === 'FIELDSET') {
      return !!(el.disabled);
    }
    return false;
  };
  const _cmpResolveBaseUrl = (node) => {
    const fallback = _safeLocationHref();
    const readBase = (target) => {
      if (!target) return '';
      const v = _nativeNodeBaseUriGet ? _safeCall(_nativeNodeBaseUriGet, target, []) : target.baseURI;
      return _safeTrim(v || '');
    };
    const cands = [readBase(node), readBase(_cmpOwnerDoc(node)), readBase(document), fallback];
    for (let i = 0; i < cands.length; i++) {
      const c = cands[i];
      if (c && !_safeStartsWith(_safeLower(c), 'about:')) return c;
    }
    return fallback;
  };
  const _cmpIsSafeUrl = (raw, baseUrl, allowNonNav) => {
    const val = _safeTrim(raw || '');
    const low = _safeLower(val);
    if (allowNonNav && _safeStartsWith(low, 'javascript:')) {
      const parsedJs = _parseJavascriptUrlBodies(val);
      if (!parsedJs || !parsedJs.ok) return false;
      for (let i = 0; i < parsedJs.bodies.length; i++) {
        if (_safeRegexTest(_CMP_UNSAFE_JS_RE, parsedJs.bodies[i])) return false;
      }
      return true;
    }
    try {
      const effBase = baseUrl || _cmpResolveBaseUrl(null);
      const u = resolveUrl(val, effBase);
      if (allowNonNav && _safeStartsWith(val, '#')) {
        const curHref = _safeLocationHref();
        if (curHref) {
          const locU = resolveUrl(curHref, curHref);
          const uNoHash = _stripUrlHash(u.href);
          const locNoHash = _stripUrlHash(locU.href);
          if (uNoHash && uNoHash === locNoHash) return true;
        }
      }
      const pageHost = _safeLocationHostname();
      const scheme = _safeLower(u.protocol || '');
      if (scheme !== 'http:' && scheme !== 'https:') return false;
      const th = _safeLower(u.hostname || '');
      if (!th || isAdHost(th)) return false;
      if (isInternalHost(th) && !isInternalHost(pageHost)) return false;
      return !pageHost || sameFamily(th, pageHost);
    } catch (_) {
      return false;
    }
  };
  const _cmpNativeFormProp = (el) => {
    const tag = _cmpTagName(el);
    const getter = _nativeFormPropGetters[tag];
    if (getter) {
      return _safeCall(getter, el, []) || null;
    }
    if (tag === 'BUTTON' || tag === 'INPUT' || tag === 'SELECT' || tag === 'TEXTAREA' || tag === 'FIELDSET' || tag === 'OBJECT') {
      return el.form || null;
    }
    return null;
  };
  // Fails CLOSED by letting any prototype/DOM exception propagate to callers.
  const _cmpGetOwnerForm = (el) => {
    if (!el) return null;
    const directForm = _cmpNativeFormProp(el);
    if (directForm) return directForm;
    const tag = _cmpTagName(el);
    if (tag === 'BUTTON' || tag === 'INPUT' || tag === 'SELECT' || tag === 'TEXTAREA' || tag === 'FIELDSET' || tag === 'OBJECT') {
      const rawFormId = _cmpGetAttrRaw(el, 'form');
      const formId = rawFormId === null ? '' : _safeTrim(rawFormId);
      if (rawFormId !== null && (rawFormId.length > 0 || formId.length > 0)) {
        const root = _cmpRootNode(el) || _cmpOwnerDoc(el) || document;
        const oDoc = _cmpOwnerDoc(el) || document;
        const tryFindForm = (targetRoot, id) => {
          if (!targetRoot || !id) return null;
          const found = _cmpGetById(targetRoot, id);
          return (found && _cmpTagName(found) === 'FORM') ? found : null;
        };
        const ids = (rawFormId && formId && rawFormId !== formId) ? [rawFormId, formId] : [rawFormId || formId];
        for (let i = 0; i < ids.length; i++) {
          const id = ids[i];
          const byRoot = tryFindForm(root, id);
          if (byRoot) return byRoot;
          if (oDoc && oDoc !== root) {
            const byDoc = tryFindForm(oDoc, id);
            if (byDoc) return byDoc;
          }
          if (document && document !== oDoc && document !== root) {
            const byTop = tryFindForm(document, id);
            if (byTop) return byTop;
          }
        }
      }
    }
    return _cmpClosestForm(el);
  };
  // Fails CLOSED by letting any prototype/DOM exception propagate to callers.
  const _cmpGetLabelControl = (labelEl) => {
    if (!labelEl) return null;
    if (_nativeLabelControlGet) {
      const ctrl = _safeCall(_nativeLabelControlGet, labelEl, []);
      if (ctrl) return ctrl;
    } else if (labelEl.control) {
      return labelEl.control;
    }
    const forId = _cmpGetAttr(labelEl, 'for');
    if (forId) {
      const root = _cmpRootNode(labelEl);
      if (root) {
        const byRoot = _cmpGetById(root, forId);
        if (byRoot) return byRoot;
      }
      const oDoc = _cmpOwnerDoc(labelEl) || document;
      if (oDoc && oDoc !== root) {
        const byDoc = _cmpGetById(oDoc, forId);
        if (byDoc) return byDoc;
      }
    }
    return _cmpQs(labelEl, 'input, button, select, textarea');
  };
  const _cmpHasPopoverOrCommand = (node) => (
    _cmpGetAttrRaw(node, 'popovertarget') !== null || _cmpGetAttrRaw(node, 'commandfor') !== null
  );
  const _cmpCheckFormControlsOnInvalid = (formEl) => {
    try {
      const seen = _nativeSet ? new _nativeSet() : null;
      const inspectCtrl = (ctrl) => {
        if (!ctrl || ctrl === formEl) return true;
        if (seen) {
          if (_safeSetHas(seen, ctrl)) return true;
          _safeSetAdd(seen, ctrl);
        }
        const handler = _cmpGetAttr(ctrl, 'oninvalid');
        if (handler && _safeRegexTest(_CMP_UNSAFE_JS_RE, handler)) return false;
        return true;
      };

      const elems = _nativeFormElementsGet
        ? _safeCall(_nativeFormElementsGet, formEl, [])
        : formEl.elements;
      if (elems != null) {
        const elemsLen = _cmpListLen(elems);
        for (let i = 0; i < elemsLen; i++) {
          if (!inspectCtrl(elems[i])) return false;
        }
      }

      const desc = _cmpQsa(formEl, '[oninvalid]');
      const descLen = _cmpListLen(desc);
      for (let i = 0; i < descLen; i++) {
        if (!inspectCtrl(desc[i])) return false;
      }

      const rawFormId = _cmpGetAttrRaw(formEl, 'id');
      const formId = rawFormId !== null
        ? rawFormId
        : (_nativeElIdGet ? _safeStr(_safeCall(_nativeElIdGet, formEl, []) || '') : (typeof formEl.id === 'string' ? formEl.id : ''));
      if (formId) {
        const formIdTrim = _safeTrim(formId);
        const rawRoot = _cmpRootNode(formEl);
        const rawNt = rawRoot ? _cmpNodeType(rawRoot) : 0;
        const oDoc = _cmpOwnerDoc(formEl);
        const oDocNt = oDoc ? _cmpNodeType(oDoc) : 0;
        const searchRoot = (rawRoot && rawRoot !== formEl && (rawNt === 9 || rawNt === 11 || typeof rawRoot.querySelectorAll === 'function'))
          ? rawRoot
          : ((oDoc && (oDocNt === 9 || typeof oDoc.querySelectorAll === 'function')) ? oDoc : document);
        if (searchRoot) {
          const ext = _cmpQsa(searchRoot, '[form][oninvalid]');
          const extLen = _cmpListLen(ext);
          for (let i = 0; i < extLen; i++) {
            const ctrl = ext[i];
            const ctrlForm = _cmpGetAttrRaw(ctrl, 'form');
            if (ctrlForm !== null && (ctrlForm === formId || (formIdTrim && _safeTrim(ctrlForm) === formIdTrim))) {
              if (!inspectCtrl(ctrl)) return false;
            }
          }
        }
      }
      return true;
    } catch (_) {
      return false;
    }
  };
  const _cmpCheckFormAncestorDialogsSafe = (formEl) => {
    try {
      const visited = _nativeSet ? new _nativeSet() : null;
      if (visited) _safeSetAdd(visited, formEl);
      const formBubbleAttrs = ['onsubmit', 'onformdata', 'onreset'];
      const dialogAttrs = ['onclose', 'ontoggle', 'onbeforetoggle', 'oncommand'];
      let anc = _cmpComposedParent(formEl);
      for (let guard = 0; anc && guard < 256; guard++) {
        if (visited) {
          if (_safeSetHas(visited, anc)) return false;
          _safeSetAdd(visited, anc);
        }
        for (let i = 0; i < formBubbleAttrs.length; i++) {
          const handler = _cmpGetAttr(anc, formBubbleAttrs[i]);
          if (handler && _safeRegexTest(_CMP_UNSAFE_JS_RE, handler)) return false;
        }
        if (_cmpTagName(anc) === 'DIALOG') {
          for (let i = 0; i < dialogAttrs.length; i++) {
            const handler = _cmpGetAttr(anc, dialogAttrs[i]);
            if (handler && _safeRegexTest(_CMP_UNSAFE_JS_RE, handler)) return false;
          }
        }
        anc = _cmpComposedParent(anc);
      }
      if (anc) return false;
      return true;
    } catch (_) {
      return false;
    }
  };
  const _cmpIsPingAttrSafe = (node, baseUrl) => {
    const rawPing = _cmpGetAttrRaw(node, 'ping');
    if (rawPing === null) return true;
    const tokens = _safeSplitAsciiWs(rawPing);
    for (let i = 0; i < tokens.length; i++) {
      if (!_cmpIsSafeUrl(tokens[i], baseUrl, false)) return false;
    }
    return true;
  };
  const _cmpCheckDetailsNameGroupSafe = (detailsEl) => {
    try {
      const groupName = _cmpGetAttrRaw(detailsEl, 'name');
      if (groupName === null || groupName === '') return true;
      const rawRoot = _cmpRootNode(detailsEl);
      const rawNt = rawRoot ? _cmpNodeType(rawRoot) : 0;
      const oDoc = _cmpOwnerDoc(detailsEl);
      const oDocNt = oDoc ? _cmpNodeType(oDoc) : 0;
      const searchRoot = (rawRoot && rawRoot !== detailsEl && (rawNt === 9 || rawNt === 11 || typeof rawRoot.querySelectorAll === 'function'))
        ? rawRoot
        : ((oDoc && (oDocNt === 9 || typeof oDoc.querySelectorAll === 'function')) ? oDoc : document);
      if (!searchRoot) return false;
      const peers = _cmpQsa(searchRoot, 'details[name]');
      const len = _cmpListLen(peers);
      for (let i = 0; i < len; i++) {
        const peer = peers[i];
        if (!peer) continue;
        const peerName = _cmpGetAttrRaw(peer, 'name');
        if (peerName !== groupName) continue;
        const onToggle = _cmpGetAttr(peer, 'ontoggle');
        if (onToggle && _safeRegexTest(_CMP_UNSAFE_JS_RE, onToggle)) return false;
        const onBeforeToggle = _cmpGetAttr(peer, 'onbeforetoggle');
        if (onBeforeToggle && _safeRegexTest(_CMP_UNSAFE_JS_RE, onBeforeToggle)) return false;
      }
      return true;
    } catch (_) {
      return false;
    }
  };
  const _cmpNodeAttrsSafe = (node, isForm) => {
    try {
      const baseUrl = _cmpResolveBaseUrl(node);
      const tag = _cmpTagName(node);
      if (_cmpHasPopoverOrCommand(node)) return false;
      if (isForm) {
        const rawAction = _cmpGetAttrRaw(node, 'action');
        if (rawAction !== null && rawAction.length > 0) {
          if (!_cmpIsSafeUrl(rawAction, baseUrl, false)) return false;
        }
        if (!_cmpCheckFormControlsOnInvalid(node)) return false;
        if (!_cmpCheckFormAncestorDialogsSafe(node)) return false;
      } else {
        if ((tag === 'BUTTON' || tag === 'INPUT') && _safeLower(_cmpGetAttr(node, 'type')) === 'reset') {
          return false;
        }
        if (tag === 'DETAILS' && !_cmpCheckDetailsNameGroupSafe(node)) return false;
      }
      if (!_cmpIsPingAttrSafe(node, baseUrl)) return false;
      const pingDesc = _cmpQsa(node, '[ping]');
      const pingDescLen = _cmpListLen(pingDesc);
      for (let i = 0; i < pingDescLen; i++) {
        const pn = pingDesc[i];
        if (pn && !_cmpIsPingAttrSafe(pn, _cmpResolveBaseUrl(pn))) return false;
      }
      for (let i = 0; i < _CMP_URL_ATTRS.length; i++) {
        const attr = _CMP_URL_ATTRS[i];
        const rawAttr = _cmpGetAttrRaw(node, attr);
        if (rawAttr === null) continue;
        const val = _safeTrim(rawAttr);
        const isPresentNav = (attr === 'href' || attr === 'xlink:href');
        const isWhitespaceFormAction = (attr === 'formaction' && rawAttr.length > 0);
        if (!val && !isPresentNav && !isWhitespaceFormAction) continue;
        const allowNonNav = (!isForm && attr === 'href' && tag === 'A' && val.length > 0);
        if (!_cmpIsSafeUrl(val, baseUrl, allowNonNav)) return false;
      }
      for (let i = 0; i < _CMP_INLINE_ATTRS.length; i++) {
        const handler = _cmpGetAttr(node, _CMP_INLINE_ATTRS[i]);
        if (handler && _safeRegexTest(_CMP_UNSAFE_JS_RE, handler)) return false;
      }
      if (!isForm) {
        const ownerForm = _cmpGetOwnerForm(node);
        if (ownerForm && !_cmpNodeAttrsSafe(ownerForm, true)) return false;
      }
      return true;
    } catch (_) {
      return false;
    }
  };
  const _cmpIsSafeRejectClick = (el) => {
    try {
      if (!el || !_cmpIsNotDisplayHidden(el)) return false;
      if (_cmpIsDisabled(el)) return false;
      if (_cmpTagName(el) === 'LABEL') return false;
      if (!_cmpNodeAttrsSafe(el, false)) return false;
      const visited = _nativeSet ? new _nativeSet() : null;
      if (visited) _safeSetAdd(visited, el);
      let anc = _cmpComposedParent(el);
      for (let guard = 0; anc && guard < 256; guard++) {
        if (visited) {
          if (_safeSetHas(visited, anc)) return false;
          _safeSetAdd(visited, anc);
        }
        const tag = _cmpTagName(anc);
        if (tag === 'FORM') {
          if (!_cmpNodeAttrsSafe(anc, true)) return false;
        } else if (tag === 'LABEL') {
          const forId = _cmpGetAttr(anc, 'for');
          const ctrl = _cmpGetLabelControl(anc);
          if ((ctrl && ctrl !== el) || (forId && (!ctrl || ctrl !== el))) return false;
          if (!_cmpNodeAttrsSafe(anc, false)) return false;
        } else {
          if (tag === 'DETAILS' && !_cmpCheckDetailsNameGroupSafe(anc)) return false;
          const role = _safeLower(_cmpGetAttr(anc, 'role'));
          let hasInteractiveAttr = (
            tag === 'A' || tag === 'BUTTON' || role === 'button' || role === 'link' ||
            _cmpHasPopoverOrCommand(anc) || _cmpHasAttr(anc, 'ping')
          );
          if (!hasInteractiveAttr) {
            for (let i = 0; i < _CMP_URL_ATTRS.length && !hasInteractiveAttr; i++) {
              const attr = _CMP_URL_ATTRS[i];
              const rawAttr = _cmpGetAttrRaw(anc, attr);
              if (rawAttr === null) continue;
              if (_safeTrim(rawAttr) || attr === 'href' || attr === 'xlink:href' || (attr === 'formaction' && rawAttr.length > 0)) {
                hasInteractiveAttr = true;
              }
            }
            for (let i = 0; i < _CMP_INLINE_ATTRS.length && !hasInteractiveAttr; i++) {
              if (_cmpGetAttr(anc, _CMP_INLINE_ATTRS[i])) hasInteractiveAttr = true;
            }
          }
          if (hasInteractiveAttr && !_cmpNodeAttrsSafe(anc, false)) return false;
        }
        anc = _cmpComposedParent(anc);
      }
      if (anc) return false;
      return true;
    } catch (_) {
      return false;
    }
  };
  const _cmpReadText = (el) => {
    try {
      const inner = _nativeHtmlElInnerTextGet
        ? _safeCall(_nativeHtmlElInnerTextGet, el, [])
        : el.innerText;
      if (inner) return _safeStr(inner);
    } catch (_) {}
    try {
      const tc = _nativeNodeTextContentGet
        ? _safeCall(_nativeNodeTextContentGet, el, [])
        : el.textContent;
      if (tc) return _safeStr(tc);
    } catch (_) {}
    return '';
  };
  const hasHumanGate = () => {
    try {
      if (_cmpQs(document, GATE_SEL)) {
        const gates = _cmpQsa(document, GATE_SEL);
        const len = _cmpListLen(gates);
        for (let i = 0; i < len; i++) {
          const g = gates[i];
          if (!g) continue;
          const checkNode = (_cmpTagName(g) === 'INPUT' && _safeLower(_cmpGetAttr(g, 'type')) === 'hidden')
            ? (_cmpParentElement(g) || g)
            : g;
          if (_cmpIsNotDisplayHidden(checkNode)) return true;
        }
      }
      return false;
    } catch (_) {
      return true;
    }
  };
  const clickReject = () => {
    if (hasHumanGate()) return true;
    let els;
    let len;
    try {
      els = _cmpQsa(document, 'button, a, [role="button"]');
      len = _cmpListLen(els);
    } catch (_) {
      return false;
    }
    for (let i = 0; i < len; i++) {
      const el = els[i];
      const txt = _safeLower(_safeTrim(_cmpReadText(el)));
      if (txt === 'do not consent' || txt === 'reject all' || txt === 'decline all') {
        if (!_cmpIsSafeRejectClick(el)) continue;
        try {
          if (_nativeHtmlElClick) {
            _safeCall(_nativeHtmlElClick, el, []);
          } else {
            el.click();
          }
          return true;
        } catch (_) {}
      }
    }
    return false;
  };
  if (!clickReject()) {
    setTimeout(clickReject, 400);
    setTimeout(clickReject, 1200);
  }
})();
