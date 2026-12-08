# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Ordered HTML `<script>` and `<link rel="stylesheet">` bundle readers for modular `aether_dl/ui/` tests."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UI_DIR = ROOT / "aether_dl" / "ui"
INDEX_HTML_PATH = UI_DIR / "index.html"

_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_SCRIPT_SRC_RE = re.compile(r'<script\b[^>]*\bsrc=["\']([^"\']+)["\']', re.IGNORECASE)
_LINK_TAG_RE = re.compile(r"<link\b[^>]*>", re.IGNORECASE)
_REL_STYLESHEET_RE = re.compile(r'\brel=["\']stylesheet["\']', re.IGNORECASE)
_HREF_ATTR_RE = re.compile(r'\bhref=["\']([^"\']+)["\']', re.IGNORECASE)


def _uncommented_index_html() -> str:
    return _HTML_COMMENT_RE.sub("", INDEX_HTML_PATH.read_text(encoding="utf-8"))


def list_ordered_ui_scripts() -> list[Path]:
    """Return all `<script src="...">` files declared in `aether_dl/ui/index.html` in exact load order."""
    html_txt = _uncommented_index_html()
    paths: list[Path] = []
    for rel in _SCRIPT_SRC_RE.findall(html_txt):
        p = (UI_DIR / rel).resolve()
        assert p.is_file(), f"Missing UI script referenced by index.html: {rel}"
        paths.append(p)
    return paths


def list_ordered_ui_stylesheets() -> list[Path]:
    """Return all `<link rel="stylesheet" href="...">` files declared in `aether_dl/ui/index.html` in exact load order."""
    html_txt = _uncommented_index_html()
    paths: list[Path] = []
    for tag in _LINK_TAG_RE.findall(html_txt):
        if not _REL_STYLESHEET_RE.search(tag):
            continue
        m_href = _HREF_ATTR_RE.search(tag)
        if not m_href:
            continue
        rel = m_href.group(1)
        p = (UI_DIR / rel).resolve()
        assert p.is_file(), f"Missing UI stylesheet referenced by index.html: {rel}"
        paths.append(p)
    return paths


def read_ui_i18n_js() -> str:
    """Return the ordered concatenation of all i18n locale & runtime scripts declared in `index.html`."""
    scripts = [
        p
        for p in list_ordered_ui_scripts()
        if p.name == "i18n.js" or p.parent.name == "i18n"
    ]
    return "\n;\n".join(p.read_text(encoding="utf-8") for p in scripts)


def read_ui_app_js() -> str:
    """Return the ordered concatenation of all frontend controller scripts (`js/*.js` + `app.js`) declared in `index.html`."""
    scripts = [
        p
        for p in list_ordered_ui_scripts()
        if p.name == "app.js" or p.parent.name == "js"
    ]
    return "\n;\n".join(p.read_text(encoding="utf-8") for p in scripts)


def read_ui_styles_css() -> str:
    """Return the ordered concatenation of all frontend CSS stylesheets (`css/*.css` + `styles.css`) declared in `index.html`."""
    return "\n".join(p.read_text(encoding="utf-8") for p in list_ordered_ui_stylesheets())


def load_ui_i18n_translations_dict() -> dict[str, dict[str, str]]:
    """Parse and merge all 12 locale dictionaries from `aether_dl/ui/i18n/*.js` in pure Python (cross-platform)."""
    import json

    decoder = json.JSONDecoder()
    merged: dict[str, dict[str, str]] = {}
    prefix = "  Object.assign(store, "
    for p in list_ordered_ui_scripts():
        if p.parent.name != "i18n":
            continue
        raw = p.read_text(encoding="utf-8")
        start = raw.index(prefix) + len(prefix)
        chunk, _ = decoder.raw_decode(raw, start)
        merged.update(chunk)
    return merged


def parse_css_theme_tokens() -> dict[str, dict[str, str]]:
    """Parse real `:root`, `html[data-theme="dark"]`, and `html[data-theme="light"]` tokens from `tokens_shell.css`."""
    tokens_css = (UI_DIR / "css" / "tokens_shell.css").read_text(encoding="utf-8")
    clean = re.sub(r"/\*.*?\*/", "", tokens_css, flags=re.DOTALL)

    def _extract_block(selector_regex: str) -> dict[str, str]:
        m = re.search(selector_regex + r"\s*\{([^}]*)\}", clean)
        assert m is not None, f"Missing CSS theme block matching {selector_regex}"
        out: dict[str, str] = {}
        for prop, val in re.findall(r"(--[a-zA-Z0-9_-]+)\s*:\s*([^;]+);", m.group(1)):
            out[prop.strip()] = val.strip()
        return out

    root_vars = _extract_block(r":root")
    dark_vars = {**root_vars, **_extract_block(r'html\[data-theme="dark"\]')}
    light_vars = {**root_vars, **_extract_block(r'html\[data-theme="light"\]')}
    return {"root": root_vars, "dark": dark_vars, "light": light_vars}
