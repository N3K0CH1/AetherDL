# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""JavaScriptCore 6.0 regression tests for v1.6.x 12-language i18n, Command Palette, Settings categories, and Proxy UI."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path
from typing import Any

try:
    import gi

    gi.require_version("JavaScriptCore", "6.0")
    from gi.repository import JavaScriptCore as JSC  # noqa: E402
except Exception:  # pragma: no cover - Windows / non-JSC environments
    gi = None  # type: ignore[assignment]
    JSC = None  # type: ignore[assignment]

from tests.test_frontend_jsc import (  # noqa: E402
    APP_JS_PATH,
    INDEX_HTML_PATH,
    STYLES_CSS_PATH,
    _JSC_DOM_HARNESS,
    _parse_index_html_tree,
)

ROOT = Path(__file__).resolve().parent.parent
I18N_JS_PATH = ROOT / "aether_dl" / "ui" / "i18n.js"

EXPECTED_12_LANGS = ("en", "de", "es", "fr", "pt", "it", "ru", "pl", "tr", "ja", "zh", "ko")


@unittest.skipIf(JSC is None, "JavaScriptCore 6.0 unavailable")
class I18nAndUxJscTests(unittest.TestCase):
    def _boot_with_i18n(
        self,
        init_payload: dict[str, Any] | None = None,
        nav_languages: list[str] | None = None,
    ) -> JSC.Context:
        ctx = JSC.Context()

        def _eval(code: str, label: str = "test") -> Any:
            val = ctx.evaluate(code, -1)
            exc = ctx.get_exception()
            if exc is not None:
                self.fail(f"JS exception in {label}: {exc.to_string()} (line {exc.get_line_number()})")
            return val

        _eval(_JSC_DOM_HARNESS, "dom_harness")
        langs = nav_languages or ["en-US", "en"]
        _eval(
            f"globalThis.navigator.language = {json.dumps(langs[0])}; "
            f"globalThis.navigator.languages = {json.dumps(langs)};",
            "navigator_langs",
        )
        tree_json = json.dumps(_parse_index_html_tree())
        _eval(f"globalThis.__HYDRATE_HTML__({tree_json});", "hydrate_html")
        default_init: dict[str, Any] = {
            "app": {"name": "AetherDL", "version": "1.7.1", "developer": "N3K0CH1", "tagline": ""},
            "settings": {
                "language": "auto",
                "theme": "dark",
                "download_dir": "/tmp",
                "auto_extract": True,
                "proxy_mode": "off",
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
        if init_payload:
            for k, v in init_payload.items():
                if k == "settings" and isinstance(v, dict):
                    default_init["settings"].update(v)
                else:
                    default_init[k] = v
        _eval(f"globalThis.__IPC_MOCK_RESPONSES__.init = {json.dumps(default_init)};", "mock_init")
        _eval(I18N_JS_PATH.read_text(encoding="utf-8"), "i18n.js")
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

    def test_all_12_languages_parse_with_100_percent_key_and_placeholder_parity(self) -> None:
        """Verify all 12 languages in i18n.js parse cleanly in JSC 6.0 with 100% key and {placeholder} parity."""
        i18n_head = I18N_JS_PATH.read_text(encoding="utf-8")[:300]
        self.assertIn("SPDX-License-Identifier: GPL-3.0-or-later", i18n_head)
        self.assertIn("Copyright (C) 2026 N3K0CH1", i18n_head)

        ctx = JSC.Context()
        ctx.evaluate("globalThis.navigator = { language: 'de-AT', languages: ['de-AT', 'en-US'] };", -1)
        ctx.evaluate(I18N_JS_PATH.read_text(encoding="utf-8"), -1)
        self.assertIsNone(ctx.get_exception())

        snap = self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.AetherI18n;
              const codes = api.SUPPORTED_LANGUAGES.map((l) => l.code);
              const autoDetectedDe = api.getEffectiveLanguage();
              globalThis.navigator.languages = ["zh-Hans-CN"];
              globalThis.navigator.language = "zh-Hans-CN";
              const autoDetectedZh = api.getEffectiveLanguage();
              globalThis.navigator.languages = ["sv-SE"];
              globalThis.navigator.language = "sv-SE";
              const autoFallbackEn = api.getEffectiveLanguage();
              return {
                codes,
                translations: api.TRANSLATIONS,
                autoDetectedDe,
                autoDetectedZh,
                autoFallbackEn,
                hasApiMethods: [
                  typeof api.setLanguage,
                  typeof api.getLanguage,
                  typeof api.getEffectiveLanguage,
                  typeof api.t,
                  typeof api.applyDomTranslations,
                ],
              };
            })()""",
        )
        self.assertEqual(tuple(snap["codes"]), EXPECTED_12_LANGS)
        self.assertEqual(snap["autoDetectedDe"], "de")
        self.assertEqual(snap["autoDetectedZh"], "zh")
        self.assertEqual(snap["autoFallbackEn"], "en")
        self.assertEqual(snap["hasApiMethods"], ["function"] * 5)

        translations: dict[str, dict[str, str]] = snap["translations"]
        en_dict = translations["en"]
        self.assertGreaterEqual(len(en_dict), 200)
        en_keys = set(en_dict.keys())
        placeholder_re = re.compile(r"\{([a-zA-Z0-9_]+)\}")

        for code in EXPECTED_12_LANGS:
            self.assertIn(code, translations)
            lang_dict = translations[code]
            self.assertEqual(set(lang_dict.keys()), en_keys, f"Missing/extra keys in {code}")
            for key, en_val in en_dict.items():
                val = lang_dict[key]
                self.assertTrue(isinstance(val, str) and val.strip(), f"Empty string for {code}.{key}")
                self.assertEqual(
                    set(placeholder_re.findall(val)),
                    set(placeholder_re.findall(en_val)),
                    f"Placeholder mismatch in {code}.{key}: {val!r} vs {en_val!r}",
                )

        # Every data-i18n* attribute in index.html and dynamic t("...") call in app.js must exist in en_keys
        html_keys = set(
            re.findall(r'data-i18n(?:-(?:placeholder|title|aria))?="([^"]+)"', INDEX_HTML_PATH.read_text("utf-8"))
        )
        js_keys = set(re.findall(r'\bt\(\s*"([a-z0-9_.]+)"', APP_JS_PATH.read_text("utf-8")))
        self.assertEqual(html_keys - en_keys, set())
        self.assertEqual(js_keys - en_keys, set())

    def test_live_language_switching_translates_dom_cards_and_persists_setting(self) -> None:
        """Switching #set-language en -> de -> ja -> es updates live UI, cards, route chips, and IPC without reload."""
        ctx = self._boot_with_i18n(
            init_payload={
                "settings": {"language": "en", "proxy_mode": "auto_rotate"},
                "queued_count": 1,
                "proxies": [
                    {"id": "p1", "label": "Frankfurt WG", "scheme": "socks5h", "host": "10.64.0.1", "port": 1080, "enabled": True, "last_ip": "185.213.155.12", "last_latency_ms": 24}
                ],
                "downloads": [
                    {
                        "id": "dl1",
                        "filename": "ubuntu-26.04.iso",
                        "package_name": "Linux ISOs",
                        "save_dir": "/tmp",
                        "url": "https://releases.example/ubuntu.iso",
                        "status": "queued",
                        "total_bytes": 4_000_000_000,
                        "downloaded_bytes": 0,
                        "category": "software",
                        "engine": "http",
                        "route_id": "p1",
                        "route_label": "Frankfurt WG",
                    }
                ],
            }
        )
        res = self._eval_json(
            ctx,
            """(() => {
              const langSel = document.querySelector("#set-language");
              const switchAndSample = (code) => {
                globalThis.__IPC_CALLS__.length = 0;
                langSel.value = code;
                langSel.dispatchEvent(new Event("change", { bubbles: true }));
                const upd = globalThis.__IPC_CALLS__.find((c) => c.action === "update_settings");
                return {
                  htmlLang: document.documentElement.getAttribute("lang"),
                  ipcLang: upd ? upd.payload.language : null,
                  navHistory: document.querySelector('[data-view="history"] .nav-label').textContent,
                  omnibarPh: document.querySelector("#omnibar-input").getAttribute("placeholder"),
                  statusChip: document.querySelector('.dl-card[data-id="dl1"] [data-role="status-chip"]').textContent,
                  routeChip: document.querySelector('.dl-card[data-id="dl1"] [data-role="route-chip-wrap"]').textContent,
                  telemetryProxy: document.querySelector("#telemetry-proxy-btn").textContent,
                };
              };
              const en = switchAndSample("en");
              // Toggling theme without changing language must NOT clobber #top-active-text ("1 queued") back to "Idle"
              document.querySelector("#btn-top-theme").click();
              const topActiveAfterThemeToggle = document.querySelector("#top-active-text").textContent;
              return {
                en,
                topActiveAfterThemeToggle,
                de: switchAndSample("de"),
                ja: switchAndSample("ja"),
                es: switchAndSample("es"),
              };
            })()""",
        )
        self.assertEqual(res["en"]["htmlLang"], "en")
        self.assertEqual(res["en"]["statusChip"], "Queued #1")
        self.assertIn("Via: Frankfurt WG", res["en"]["routeChip"])
        self.assertEqual(res["topActiveAfterThemeToggle"], "1 queued")

        self.assertEqual(res["de"]["htmlLang"], "de")
        self.assertEqual(res["de"]["ipcLang"], "de")
        self.assertEqual(res["de"]["navHistory"], "Abgeschlossen")
        self.assertEqual(res["de"]["statusChip"], "Wartend #1")
        self.assertIn("Über: Frankfurt WG", res["de"]["routeChip"])
        self.assertIn("bereit", res["de"]["telemetryProxy"])

        self.assertEqual(res["ja"]["htmlLang"], "ja")
        self.assertEqual(res["ja"]["navHistory"], "完了済み")
        self.assertEqual(res["ja"]["statusChip"], "待機 #1")
        self.assertIn("経由: Frankfurt WG", res["ja"]["routeChip"])

        self.assertEqual(res["es"]["htmlLang"], "es")
        self.assertEqual(res["es"]["navHistory"], "Completadas")
        self.assertEqual(res["es"]["statusChip"], "En cola #1")
        self.assertIn("Vía: Frankfurt WG", res["es"]["routeChip"])

    def test_command_palette_ctrl_k_filter_execute_and_escape_stack(self) -> None:
        """Verify Ctrl+K opens Command Palette, fuzzy-filters & executes commands, and respects Escape focus stack."""
        ctx = self._boot_with_i18n(init_payload={"settings": {"language": "en"}})
        res = self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              // Seed an inspected download so Inspector is open underneath
              const dl = {
                id: "dl_k", filename: "test.zip", save_dir: "/tmp", url: "https://ex/test.zip",
                status: "downloading", total_bytes: 2000, downloaded_bytes: 500, speed_bps: 100, eta_seconds: 15,
                category: "archive", engine: "http",
              };
              api.handleBackendEvent("downloads_updated", { downloads: [dl], active_count: 1, total_speed_bps: 100 });
              api.state.inspectedId = "dl_k";
              api.renderInspector(true);

              const omni = document.querySelector("#omnibar-input");
              omni.focus();

              // Press Ctrl+K -> opens Command Palette
              document.dispatchEvent(new Event("keydown", { key: "k", ctrlKey: true, bubbles: true, cancelable: true }));
              const openedByCtrlK = !document.querySelector("#cmd-palette-backdrop").classList.contains("hidden");
              const inputFocused = document.activeElement === document.querySelector("#cmd-palette-input");

              // Press Escape -> closes ONLY Command Palette, restores focus to omnibar, keeps Inspector open!
              document.dispatchEvent(new Event("keydown", { key: "Escape", bubbles: true, cancelable: true }));
              const closedByEsc = document.querySelector("#cmd-palette-backdrop").classList.contains("hidden");
              const focusRestoredToOmni = document.activeElement === omni;
              const inspectorStillOpen = api.state.inspectedId === "dl_k";

              // Open via sidebar spotlight trigger pill, filter for "deutsch", and press Enter!
              document.querySelector("#btn-sidebar-cmd-palette").click();
              const palIn = document.querySelector("#cmd-palette-input");
              palIn.value = "deutsch";
              palIn.dispatchEvent(new Event("input", { bubbles: true }));
              const topMatchId = api.state.cmdPaletteFiltered[0] ? api.state.cmdPaletteFiltered[0].id : "";
              palIn.dispatchEvent(new Event("keydown", { key: "Enter", bubbles: true, cancelable: true }));
              const langAfterEnter = api.state.settings.language;
              const closedAfterEnter = document.querySelector("#cmd-palette-backdrop").classList.contains("hidden");

              return {
                openedByCtrlK,
                inputFocused,
                closedByEsc,
                focusRestoredToOmni,
                inspectorStillOpen,
                topMatchId,
                langAfterEnter,
                closedAfterEnter,
              };
            })()""",
        )
        self.assertTrue(res["openedByCtrlK"])
        self.assertTrue(res["inputFocused"])
        self.assertTrue(res["closedByEsc"])
        self.assertTrue(res["focusRestoredToOmni"])
        self.assertTrue(res["inspectorStillOpen"])
        self.assertEqual(res["topMatchId"], "lang-de")
        self.assertEqual(res["langAfterEnter"], "de")
        self.assertTrue(res["closedAfterEnter"])

    def test_settings_category_filter_pills_and_masonry_rebalance(self) -> None:
        """Verify #settings-cat-bar filters .settings-card[data-settings-cat] and re-runs masonry cleanly."""
        ctx = self._boot_with_i18n()
        res = self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              api.switchView("settings");
              const countVisibleFor = (cat) => {
                const pill = document.querySelector(`#settings-cat-bar [data-settings-cat="${cat}"]`);
                pill.click();
                const visible = Array.from(document.querySelectorAll("#view-settings .settings-card:not(.hidden-group)"));
                return {
                  activeGroup: api.state.settingsGroup,
                  count: visible.length,
                  cats: visible.map((c) => c.dataset.settingsCat),
                };
              };
              const allRes = countVisibleFor("all");
              const uiRes = countVisibleFor("interface");
              const dlRes = countVisibleFor("downloads");
              const netRes = countVisibleFor("network");
              const medRes = countVisibleFor("media");
              const intRes = countVisibleFor("integrations");
              return { allRes, uiRes, dlRes, netRes, medRes, intRes };
            })()""",
        )
        self.assertEqual(res["allRes"]["count"], 10)
        self.assertEqual(res["uiRes"]["cats"], ["interface"])
        self.assertEqual(res["dlRes"]["cats"], ["downloads"] * 3)
        self.assertEqual(res["netRes"]["cats"], ["network"] * 2)
        self.assertEqual(res["medRes"]["cats"], ["media"] * 2)
        self.assertEqual(res["intRes"]["cats"], ["integrations"] * 2)

    def test_proxies_crud_ipc_secret_redaction_route_chips_and_quota_pills(self) -> None:
        """Verify Proxy settings CRUD/test IPC, secret redaction, live route_label chips, and Host Quota route pills."""
        ctx = self._boot_with_i18n()
        hidden_initially = self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              const hiddenInitially = document.querySelector("#telemetry-proxy-btn").classList.contains("hidden");

              // Mock backend responses for proxy actions (including an unredacted error string to test UI redaction!)
              globalThis.__IPC_MOCK_RESPONSES__.proxy_add_preset = () => ({
                proxies: [
                  { id: "tor1", label: "Local Tor 9050", scheme: "socks5h", host: "127.0.0.1", port: 9050, enabled: true, tor_isolate: true, last_ip: "185.220.101.4", last_latency_ms: 88 },
                ],
                proxy_summary: { mode: api.state.settings.proxy_mode, total_proxies: 1, enabled_proxies: 1, healthy_proxies: 1 },
              });
              globalThis.__IPC_MOCK_RESPONSES__.proxy_add = () => ({
                proxies: [
                  { id: "tor1", label: "Local Tor 9050", scheme: "socks5h", host: "127.0.0.1", port: 9050, enabled: true, tor_isolate: true, last_ip: "185.220.101.4", last_latency_ms: 88 },
                  { id: "bad1", label: "http://alice:TOPSECRET_PW@P@ss#42@198.51.100.9:8080", scheme: "http", host: "198.51.100.9", port: 8080, enabled: true, last_error: "407 Auth failed for http://alice:TOPSECRET_PW@P@ss#42@198.51.100.9:8080 and 198.51.100.9:8080:alice:FOURTUPLE_SECRET" },
                  { id: "q1", label: "Quarantined Node", scheme: "socks5h", host: "10.64.0.9", port: 1080, enabled: true, quarantined: true, quarantine_remaining: 120, healthy: false },
                ],
              });

              globalThis.__IPC_CALLS__.length = 0;
              document.querySelector('[data-proxy-preset="tor_local"]').click();
              const bulkIn = document.querySelector("#proxy-bulk-input");
              bulkIn.value = "http://alice:TOPSECRET_PW@198.51.100.9:8080";
              document.querySelector("#btn-proxy-add").click();

              const modeSel = document.querySelector("#set-proxy-mode");
              modeSel.value = "auto_rotate";
              modeSel.dispatchEvent(new Event("change", { bubbles: true }));
              return hiddenInitially;
            })()""",
        )
        self.assertTrue(hidden_initially)

        # Second evaluate after JSC drained Promise microtasks from proxy_add_preset + proxy_add
        step2 = self._eval_json(
            ctx,
            """(() => {
              const proxyListHtml = document.querySelector("#proxy-list").innerHTML;
              const leakedSecretInProxyList = proxyListHtml.includes("TOPSECRET_PW")
                || proxyListHtml.includes("P@ss#42")
                || proxyListHtml.includes("FOURTUPLE_SECRET");
              const telemetryVisibleAfterAdd = !document.querySelector("#telemetry-proxy-btn").classList.contains("hidden");
              const telemetryText = document.querySelector("#telemetry-proxy-btn").textContent;

              // Clicking #telemetry-proxy-btn opens Settings -> network
              document.querySelector("#telemetry-proxy-btn").click();
              const openedNetworkSettings = globalThis.__AETHER_HOOK__.state.activeView === "settings"
                && globalThis.__AETHER_HOOK__.state.settingsGroup === "network";

              // Test individual proxy test, toggle, test all, reconnect_test, and 2-click clear
              document.querySelector('[data-proxy-test="tor1"]').click();
              const chk = document.querySelector('[data-proxy-toggle="bad1"]');
              chk.checked = false;
              chk.dispatchEvent(new Event("change", { bubbles: true }));
              document.querySelector("#btn-proxy-test-all").click();
              document.querySelector("#btn-reconnect-test").click();

              const clearBtn = document.querySelector("#btn-proxy-clear");
              clearBtn.click();
              const clearFiredOnFirstClick = globalThis.__IPC_CALLS__.some((c) => c.action === "proxy_clear");
              clearBtn.click();
              const clearFiredOnSecondClick = globalThis.__IPC_CALLS__.some((c) => c.action === "proxy_clear");

              return {
                leakedSecretInProxyList,
                telemetryVisibleAfterAdd,
                telemetryText,
                openedNetworkSettings,
                clearFiredOnFirstClick,
                clearFiredOnSecondClick,
              };
            })()""",
        )

        # Third evaluate after reconnect_test Promise microtask drained + route/quota checks
        res = self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              const actionsSent = globalThis.__IPC_CALLS__.map((c) => c.action);

              // Verify route_label chips on Downloads (direct vs proxied + in-place rotation patch!), Grabber, and Inspector
              api.applyProxyPayload({
                proxies: [
                  { id: "p_nl", label: "Mullvad NL", scheme: "socks5h", host: "10.64.0.1", port: 1080, enabled: true, last_ip: "193.32.248.66", last_latency_ms: 19 },
                  { id: "p_se", label: "Mullvad SE", scheme: "socks5h", host: "10.64.0.2", port: 1080, enabled: true, last_ip: "193.138.218.71", last_latency_ms: 26 },
                ],
              });
              const dlItem = {
                id: "d_rot", filename: "part1.rar", package_name: "Archive", save_dir: "/tmp",
                url: "https://1fichier.com/?abc", status: "downloading", total_bytes: 10000, downloaded_bytes: 2000,
                speed_bps: 5000, eta_seconds: 2, category: "archive", engine: "http",
                route_id: "direct", route_label: "",
              };
              api.handleBackendEvent("downloads_updated", { downloads: [dlItem], active_count: 1, total_speed_bps: 5000 });
              const directRouteChip = document.querySelector('.dl-card[data-id="d_rot"] [data-role="route-chip-wrap"]').textContent;

              // Rotate in-place to Mullvad NL!
              dlItem.route_id = "p_nl";
              dlItem.route_label = "Mullvad NL";
              api.state.inspectedId = "d_rot";
              api.handleBackendEvent("downloads_updated", { downloads: [dlItem], active_count: 1, total_speed_bps: 5000 });
              api.renderInspector(true);
              const rotatedCardChip = document.querySelector('.dl-card[data-id="d_rot"] [data-role="route-chip-wrap"]').textContent;
              const inspectorRouteText = document.querySelector("#insp-route-val").textContent;

              // Grabber route chip
              api.handleBackendEvent("grabber_updated", {
                grabbed: [{
                  id: "g_rot", filename: "part2.rar", package_name: "Archive", url: "https://1fichier.com/?def",
                  status: "ready", selected: true, engine: "http", category: "archive", formats: [],
                  route_id: "p_se", route_label: "Mullvad SE",
                }],
                analyzing_count: 0,
              });
              const grabberHtml = document.querySelector("#grabber-list").innerHTML;

              // Host Quotas: Global Cap badge & per-route cooldown pills
              const nowSec = Date.now() / 1000;
              api.state.quotas = {
                hosts: [
                  {
                    host: "gdrive", label: "Google Drive", used_bytes: 500_000, soft_limit_bytes: 10_000_000,
                    window_seconds: 86400, reset_at: 0, quota_scope: "global", note: "Per-file Google cap",
                  },
                  {
                    host: "1fichier", label: "1Fichier", used_bytes: 2_000_000_000, soft_limit_bytes: 5_000_000_000,
                    window_seconds: 3600, reset_at: nowSec + 2520, quota_scope: "ip",
                    route_cooldowns: [{ route_id: "direct", reset_at: nowSec + 2520 }],
                  },
                ],
              };
              api.state.renderedQuotaKeys = [];
              api.renderQuotasView();
              const quotasHtml = document.querySelector("#quotas-list").innerHTML;

              return {
                actionsSent,
                directRouteChip,
                rotatedCardChip,
                inspectorRouteText,
                grabberHasVia: grabberHtml.includes("Via: Mullvad SE"),
                quotasHasGlobalCap: quotasHtml.includes("Global Cap"),
                quotasHasDirectCool: quotasHtml.includes("Direct:") && quotasHtml.includes("2 proxies ready"),
              };
            })()""",
        )
        self.assertFalse(step2["leakedSecretInProxyList"], "Proxy credentials must NEVER appear in rendered HTML")
        self.assertTrue(step2["telemetryVisibleAfterAdd"])
        self.assertIn("Proxy: Auto (1 ready)", step2["telemetryText"])
        self.assertTrue(step2["openedNetworkSettings"])
        self.assertFalse(step2["clearFiredOnFirstClick"])
        self.assertTrue(step2["clearFiredOnSecondClick"])
        for expected_act in ("proxy_add_preset", "proxy_add", "proxy_test", "proxy_update", "proxy_clear", "reconnect_test"):
            self.assertIn(expected_act, res["actionsSent"])
        self.assertEqual(res["directRouteChip"], "")
        self.assertEqual(res["rotatedCardChip"], "Via: Mullvad NL")
        self.assertEqual(res["inspectorRouteText"], "Via: Mullvad NL")
        self.assertTrue(res["grabberHasVia"])
        self.assertTrue(res["quotasHasGlobalCap"])
        self.assertTrue(res["quotasHasDirectCool"])

    def test_wcag_aa_contrast_and_reduced_motion_rules(self) -> None:
        """Verify styles.css reduced-motion coverage and WCAG AA contrast tokens for Dark Obsidian & Light Pearl."""
        css = STYLES_CSS_PATH.read_text(encoding="utf-8")
        self.assertIn(".cmd-palette-card,", css)
        self.assertIn(".proxy-health-dot.testing,", css)
        self.assertIn("--cta-gradient: linear-gradient(135deg, #0369a1, #4338ca);", css)
        self.assertIn('[data-role="route-chip-wrap"]:empty,', css)
        self.assertIn("color: #9f1239;", css)
        self.assertIn("color: #075985;", css)
        self.assertIn("color: #7dd3fc;", css)
        self.assertIn("html[data-theme=\"light\"] .nav-badge.accent", css)
        self.assertIn("line-height: 1.35;", css)
        self.assertIn(".setting-row > div:first-child", css)
        self.assertIn(".setting-row.column > .custom-select-trigger", css)
        self.assertIn("color: #a5b4fc;", css)
        self.assertIn("color: #3730a3;", css)
        self.assertIn(".proxy-meta-line {", css)
        self.assertIn(".chip.clickable:focus-visible,", css)
        self.assertIn(".archive-pw-rm:focus-visible,", css)
        self.assertIn(".toast-close:focus-visible", css)
        self.assertNotIn("opacity: 0.48;", css)
        self.assertNotIn("opacity: 0.66;", css)
        self.assertIn("min-width: 210px;", css)
        self.assertIn("flex: 1 1 220px;", css)
        self.assertNotIn("width: 148px;", css)
        tail_rm = css[css.rfind("@media (prefers-reduced-motion: reduce)") :]
        for sel in (
            ".sidebar-cmd-trigger,",
            ".cmd-esc-btn,",
            ".cmd-item,",
            ".proxy-row,",
            ".glass-details-summary,",
            ".glass-details-summary::after",
        ):
            self.assertIn(sel, tail_rm)

    def test_verifier_pass1_edge_cases(self) -> None:
        """Regression coverage for all 6 verifier findings (#17)."""
        ctx = self._boot_with_i18n(
            init_payload={
                "settings": {"language": "en", "proxy_mode": "auto_rotate"},
                "proxies": [
                    {"id": "p1", "label": "Disabled Static", "scheme": "socks5h", "host": "10.0.0.1", "port": 1080, "enabled": False},
                    {"id": "p2", "label": "Disabled Static 2", "scheme": "socks5h", "host": "10.0.0.2", "port": 1080, "enabled": False},
                ],
            }
        )

        # 1. testAllProxies returning [] when all disabled + partial proxy_add array & {added:[...]}
        self._eval_json(
            ctx,
            """(() => {
              globalThis.__IPC_MOCK_RESPONSES__.proxy_test = () => [];
              document.querySelector("#btn-proxy-test-all").click();
              return true;
            })()""",
        )
        after_empty_test = self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              const countAfterEmptyTest = api.state.proxies.length;
              globalThis.__IPC_MOCK_RESPONSES__.proxy_add = () => [
                { id: "tor_rot", label: "Tor Rotating", scheme: "socks5h", host: "127.0.0.1", port: 9050, enabled: true, tor_isolate: true, rotating: true, healthy: true }
              ];
              document.querySelector("#proxy-bulk-input").value = "socks5h://127.0.0.1:9050";
              document.querySelector("#btn-proxy-add").click();
              return countAfterEmptyTest;
            })()""",
        )
        self.assertEqual(after_empty_test, 2)

        step_upsert = self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              api.applyProxyPayload({
                added: [{ id: "p_static_ok", label: "Static WG", scheme: "socks5h", host: "10.64.0.5", port: 1080, enabled: true, healthy: true }]
              });
              // 3. Quota routes: tor_rot#deadbeef cooldown must NOT subtract rotating proxy, and p1/deleted cooldowns must NOT double-subtract!
              const nowSec = Date.now() / 1000;
              api.state.quotas = {
                hosts: [{
                  host: "mega", label: "MEGA", used_bytes: 1024, soft_limit_bytes: 4096, window_seconds: 21600,
                  reset_at: nowSec + 600, quota_scope: "ip",
                  route_cooldowns: [
                    { route_id: "direct", reset_at: nowSec + 600 },
                    { route_id: "tor_rot#deadbeef", reset_at: nowSec + 600 },
                    { route_id: "p1", reset_at: nowSec + 600 },
                    { route_id: "deleted_old_proxy", reset_at: nowSec + 600 },
                  ],
                }],
              };
              api.state.renderedQuotaKeys = [];
              api.renderQuotasView();
              const quotasText = document.querySelector("#quotas-list").innerHTML;
              return { proxyIds: api.state.proxies.map((p) => p.id), quotasText };
            })()""",
        )
        self.assertEqual(step_upsert["proxyIds"], ["p1", "p2", "tor_rot", "p_static_ok"])
        self.assertIn("2 proxies ready", step_upsert["quotasText"])

        # 2, 5, 6: Command Palette focus + scrollIntoView, credential redaction variants, and Deutsch Inspector/About/Omnibar/Grabber strings
        pass1_checks = self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              const omni = document.querySelector("#omnibar-input");
              omni.focus();

              // Open Command Palette, test scrollIntoView on End key, execute non-focus command (toggle theme) -> focus back on omni!
              let scrolledCount = 0;
              const listEl = document.querySelector("#cmd-palette-list");
              const elemProto = Object.getPrototypeOf(listEl);
              const prevScrollIntoView = elemProto.scrollIntoView;
              elemProto.scrollIntoView = function () { scrolledCount++; };
              try {
                api.openCommandPalette();
                const palIn = document.querySelector("#cmd-palette-input");
                palIn.dispatchEvent(new Event("keydown", { key: "End", bubbles: true, cancelable: true }));
                palIn.value = "dark / light";
                palIn.dispatchEvent(new Event("input", { bubbles: true }));
                palIn.dispatchEvent(new Event("keydown", { key: "Enter", bubbles: true, cancelable: true }));
              } finally {
                elemProto.scrollIntoView = prevScrollIntoView;
              }
              const focusAfterThemeCmd = document.activeElement === omni;

              // Open Command Palette from omni -> open Keyboard Shortcuts modal -> press Escape -> focus back on omni!
              omni.focus();
              api.openCommandPalette();
              const palIn2 = document.querySelector("#cmd-palette-input");
              palIn2.value = "keyboard shortcuts";
              palIn2.dispatchEvent(new Event("input", { bubbles: true }));
              palIn2.dispatchEvent(new Event("keydown", { key: "Enter", bubbles: true, cancelable: true }));
              const modalOpened = !document.querySelector("#modal-backdrop").classList.contains("hidden");
              document.dispatchEvent(new Event("keydown", { key: "Escape", bubbles: true, cancelable: true }));
              const focusAfterModalEsc = document.activeElement === omni;

              // 5. Proxy credential redaction in toast, grabber error, percent-encoded, localhost 4-tuple, IPv6 4-tuple
              api.handleBackendEvent("toast", {
                title: "Err socks5h%3A%2F%2Falice%3APENC_SECRET%4010.0.0.1%3A1080",
                message: "Failed via localhost:8080:bob:LOCAL_SECRET and [::1]:8080:carol:IPV6_SECRET",
                type: "error",
              });
              const toastHtml = document.querySelector("#toast-stack").innerHTML;

              api.handleBackendEvent("grabber_updated", {
                grabbed: [
                  { id: "ge1", url: "https://ex/1", package_name: "PkgA", status: "error", category: "archive", error: "Proxy localhost:8080:bob:LOCAL_SECRET failed" },
                  { id: "gr1", filename: "a.zip", url: "https://ex/2", package_name: "MultiPkg", status: "ready", selected: true, category: "archive", engine: "http", formats: [] },
                  { id: "gr2", filename: "b.zip", url: "https://ex/3", package_name: "MultiPkg", status: "ready", selected: true, category: "archive", engine: "http", formats: [] },
                ],
                analyzing_count: 0,
              });

              // 6. Switch to Deutsch and verify Inspector, Grabber pkg_files, Omnibar lines_count, and About modal!
              omni.value = "https://ex/1\\nhttps://ex/2\\nhttps://ex/3";
              omni.dispatchEvent(new Event("input", { bubbles: true }));
              const langSel = document.querySelector("#set-language");
              langSel.value = "de";
              langSel.dispatchEvent(new Event("change", { bubbles: true }));

              api.handleBackendEvent("downloads_updated", {
                downloads: [{
                  id: "dl_insp_de", filename: "test_de.7z", package_name: "Pkg", save_dir: "/tmp", url: "https://mega.nz/file/x",
                  status: "downloading", total_bytes: 10000, downloaded_bytes: 5000, speed_bps: 1000, eta_seconds: 5,
                  category: "archive", engine: "mega", quality_label: "Direct",
                  error: "Warn [::1]:8080:carol:IPV6_SECRET",
                  chunks: [
                    { id: 0, start: 0, end: 4999, current: 2500 },
                    { id: 1, start: 5000, end: 9999, current: 7500 },
                  ],
                }],
                active_count: 1,
                total_speed_bps: 1000,
              });
              api.state.inspectedId = "dl_insp_de";
              api.renderInspector(true);
              const inspHtml = document.querySelector("#inspector-body").innerHTML;
              const grabHtmlDe = document.querySelector("#grabber-list").innerHTML;
              const omniLinesDe = document.querySelector("#omnibar-line-count").textContent;

              document.querySelector('.menu-action[data-cmd="open-updater"]').click();
              const updaterTitleDe = document.querySelector("#modal-title").textContent;
              document.querySelector('.menu-action[data-cmd="open-about"]').click();
              const aboutTitleDe = document.querySelector("#modal-title").textContent;
              const aboutBodyDe = document.querySelector("#modal-content").innerHTML;

              return {
                scrolledCount,
                focusAfterThemeCmd,
                modalOpened,
                focusAfterModalEsc,
                leakedSecrets: [toastHtml, grabHtmlDe, inspHtml].some(
                  (h) => h.includes("PENC_SECRET") || h.includes("LOCAL_SECRET") || h.includes("IPV6_SECRET")
                ),
                inspStatusDe: document.querySelector("#insp-status-val").textContent,
                inspHasChunksDe: inspHtml.includes("Parallele Chunk-Verbindungen (2)"),
                inspHasErrDe: inspHtml.includes("Fehlerdetails"),
                grabHasDateien: grabHtmlDe.includes("2 Dateien"),
                omniLinesDe,
                updaterTitleDe,
                aboutTitleDe,
                aboutHasAuthorDe: aboutBodyDe.includes("Ursprünglicher Autor") && aboutBodyDe.includes("assets/icons/128.png"),
              };
            })()""",
        )
        self.assertGreater(pass1_checks["scrolledCount"], 0)
        self.assertTrue(pass1_checks["focusAfterThemeCmd"])
        self.assertTrue(pass1_checks["modalOpened"])
        self.assertTrue(pass1_checks["focusAfterModalEsc"])
        self.assertFalse(pass1_checks["leakedSecrets"])
        self.assertIn("LÄDT HERUNTER", pass1_checks["inspStatusDe"])
        self.assertTrue(pass1_checks["inspHasChunksDe"])
        self.assertTrue(pass1_checks["inspHasErrDe"])
        self.assertTrue(pass1_checks["grabHasDateien"])
        self.assertEqual(pass1_checks["omniLinesDe"], "3 Zeilen")
        self.assertEqual(pass1_checks["updaterTitleDe"], "Paket- & Engine-Updater")
        self.assertEqual(pass1_checks["aboutTitleDe"], "Über AetherDL")
        self.assertTrue(pass1_checks["aboutHasAuthorDe"])

    def test_qc_frontend_pass1_regressions(self) -> None:
        """Regression coverage for all 4 groups in @qc-frontend-pkg Pass-1 audit (#33)."""
        ctx = self._boot_with_i18n(
            init_payload={
                "settings": {"language": "en", "proxy_mode": "auto_rotate", "debrid_provider": "realdebrid", "debrid_api_key": "rd_key"},
                "proxies": [
                    {"id": "p_de", "label": "Mullvad DE", "scheme": "socks5h", "host": "10.64.0.1", "port": 1080, "enabled": True, "healthy": True}
                ],
                "engines": [
                    {"name": "Multi-Chunk HTTP", "version": "0.28.1", "available": True, "role": "Segmented accelerator"}
                ],
                "torrent_engines": {
                    "active_engine": "libtorrent",
                    "best_engine": "libtorrent",
                    "engines": [
                        {"id": "libtorrent", "name": "libtorrent-rasterbar", "short_name": "libtorrent", "version": "2.0.11", "available": True, "recommended": True},
                        {"id": "qbittorrent", "name": "qBittorrent WebUI", "short_name": "qBittorrent", "version": "", "available": False, "recommended": False},
                    ],
                },
                "capture_browsers": {
                    "active_browser": "chromium",
                    "best_browser": "chromium",
                    "browsers": [
                        {"id": "chromium", "name": "Chromium Stealth", "short_name": "Chromium", "available": True, "recommended": True}
                    ],
                },
            }
        )

        # Group 1 & Group 3: Ctrl+K overlay collisions, focus restoration across popovers/modals, search ranking, and telemetry-proxy-btn focus
        grp1_3 = self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;
              const omni = document.querySelector("#omnibar-input");
              const modalBd = document.querySelector("#modal-backdrop");
              const palIn = document.querySelector("#cmd-palette-input");

              // 1a. Ctrl+K while #modal-backdrop is open closes modal (no stuck backdrop after selecting command)
              omni.focus();
              document.querySelector('.menu-action[data-cmd="open-shortcuts"]').click();
              const modalWasOpen = !modalBd.classList.contains("hidden");
              document.dispatchEvent(new KeyboardEvent("keydown", { key: "k", ctrlKey: true, bubbles: true, cancelable: true }));
              const modalClosedByCtrlK = modalBd.classList.contains("hidden");
              palIn.value = "settings";
              palIn.dispatchEvent(new Event("input", { bubbles: true }));
              palIn.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }));
              const modalStillClosedAfterCmd = modalBd.classList.contains("hidden");

              // 1b. Ctrl+K while modal is open preserves original modal opener on Escape
              const sideCmdBtn = document.querySelector("#btn-sidebar-cmd-palette");
              sideCmdBtn.focus();
              document.querySelector('.menu-action[data-cmd="open-shortcuts"]').click();
              api.openCommandPalette();
              document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }));
              const modalOpenerRestored = document.activeElement === sideCmdBtn;

              // 1c. Ctrl+K over #telemetry-popover restores focus to #telemetry-speed-btn (not hidden #cmd-palette-input)
              const speedBtn = document.querySelector("#telemetry-speed-btn");
              speedBtn.click();
              api.openCommandPalette();
              document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }));
              const telemetryAnchorRestored = document.activeElement === speedBtn && document.activeElement !== palIn;

              // 1d. Ctrl+K over #glass-select-portal restores focus to .custom-select-trigger
              const langTrigger = document.querySelector("#set-language")._customTrigger;
              langTrigger.click();
              api.openCommandPalette();
              document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }));
              const selectTriggerRestored = document.activeElement === langTrigger && document.activeElement !== palIn;

              // 1e. Ctrl+K over open topbar menu restores focus to .menu-trigger (and detached/hidden opener blurs palIn)
              const firstMenuRoot = document.querySelector(".menu-root");
              const firstMenuTrigger = firstMenuRoot.querySelector(".menu-trigger");
              const firstMenuAction = firstMenuRoot.querySelector(".menu-action");
              firstMenuRoot.classList.add("open");
              firstMenuAction.focus();
              api.openCommandPalette();
              document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }));
              const menuTriggerRestored = document.activeElement === firstMenuTrigger;

              const detachedEl = document.createElement("button");
              detachedEl.offsetParent = null;
              detachedEl.focus();
              api.openCommandPalette();
              document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }));
              const detachedNeverTrapsInPalette = document.activeElement !== palIn && document.activeElement === omni;

              // 1f. Searching "proxy" matches view-proxies; searching "shortcuts" in Deutsch ranks cmd-shortcuts #1 above lang-pt!
              api.openCommandPalette();
              palIn.value = "proxy";
              palIn.dispatchEvent(new Event("input", { bubbles: true }));
              const proxySearchIdsEn = api.state.cmdPaletteFiltered.map((x) => x.id);
              api.closeCommandPalette(false);

              const langSel = document.querySelector("#set-language");
              langSel.value = "de";
              langSel.dispatchEvent(new Event("change", { bubbles: true }));
              api.openCommandPalette();
              palIn.value = "shortcuts";
              palIn.dispatchEvent(new Event("input", { bubbles: true }));
              const shortcutsTopIdDe = api.state.cmdPaletteFiltered.length ? api.state.cmdPaletteFiltered[0].id : null;
              palIn.value = "proxy";
              palIn.dispatchEvent(new Event("input", { bubbles: true }));
              const proxySearchIdsDe = api.state.cmdPaletteFiltered.map((x) => x.id);
              api.closeCommandPalette(false);

              // Group 3: #telemetry-proxy-btn focuses visible .custom-select-trigger, NOT hidden <select>
              const teleProxyBtn = document.querySelector("#telemetry-proxy-btn");
              teleProxyBtn.click();
              const proxyModeTrigger = document.querySelector("#set-proxy-mode")._customTrigger;
              const focusedProxyTrigger =
                document.activeElement === proxyModeTrigger &&
                proxyModeTrigger.classList.contains("custom-select-trigger");

              return {
                modalWasOpen,
                modalClosedByCtrlK,
                modalStillClosedAfterCmd,
                modalOpenerRestored,
                telemetryAnchorRestored,
                selectTriggerRestored,
                menuTriggerRestored,
                detachedNeverTrapsInPalette,
                proxySearchIdsEn,
                shortcutsTopIdDe,
                proxySearchIdsDe,
                focusedProxyTrigger,
              };
            })()""",
        )
        self.assertTrue(grp1_3["modalWasOpen"])
        self.assertTrue(grp1_3["modalClosedByCtrlK"])
        self.assertTrue(grp1_3["modalStillClosedAfterCmd"])
        self.assertTrue(grp1_3["modalOpenerRestored"])
        self.assertTrue(grp1_3["telemetryAnchorRestored"])
        self.assertTrue(grp1_3["selectTriggerRestored"])
        self.assertTrue(grp1_3["menuTriggerRestored"])
        self.assertTrue(grp1_3["detachedNeverTrapsInPalette"])
        self.assertIn("view-proxies", grp1_3["proxySearchIdsEn"])
        self.assertIn("view-proxies", grp1_3["proxySearchIdsDe"])
        self.assertEqual(grp1_3["shortcutsTopIdDe"], "cmd-shortcuts")
        self.assertTrue(grp1_3["focusedProxyTrigger"])

        # Group 2a: Capture modal rejection keeps modal open & preserves user's typed URL
        self._eval_json(
            ctx,
            """(() => {
              const origPost = window.webkit.messageHandlers.aether.postMessage;
              globalThis.__ORIG_POST__ = origPost;
              window.webkit.messageHandlers.aether.postMessage = function (raw) {
                const msg = JSON.parse(raw);
                globalThis.__IPC_CALLS__.push(msg);
                if (msg.action === "capture_open_url") {
                  window.AetherBridge.onResponse(
                    msg.reqId,
                    false,
                    null,
                    "NoHealthyProxyError: Failed via socks5h://user:CAP_SECRET_99@10.0.0.1:1080"
                  );
                  return;
                }
                return origPost.call(this, raw);
              };
              document.querySelector('.menu-action[data-cmd="open-capture-prompt"]').click();
              const inp = document.querySelector("#capture-url-input");
              inp.value = "https://rapidgator.net/file/preserve_me";
              document.querySelector("#btn-cap-open").click();
              return true;
            })()""",
        )
        cap_err_state = self._eval_json(
            ctx,
            """(() => {
              window.webkit.messageHandlers.aether.postMessage = globalThis.__ORIG_POST__;
              const modalOpen = !document.querySelector("#modal-backdrop").classList.contains("hidden");
              const urlPreserved = document.querySelector("#capture-url-input").value;
              const openBtnReenabled = !document.querySelector("#btn-cap-open").disabled;
              const capTitleDe = document.querySelector("#modal-title").textContent;
              const toastHtml = document.querySelector("#toast-stack").innerHTML;
              globalThis.__AETHER_HOOK__.closeModal();
              return { modalOpen, urlPreserved, openBtnReenabled, capTitleDe, leaked: toastHtml.includes("CAP_SECRET_99") };
            })()""",
        )
        self.assertTrue(cap_err_state["modalOpen"])
        self.assertEqual(cap_err_state["urlPreserved"], "https://rapidgator.net/file/preserve_me")
        self.assertTrue(cap_err_state["openBtnReenabled"])
        self.assertEqual(cap_err_state["capTitleDe"], "Browser-Bestätigung & Link-Erfassung")
        self.assertFalse(cap_err_state["leaked"])

        # Group 2b: All modals, LinkGrabber context menu & Fast Mirror, patchDownloadCard fetching_meta, Inspector, Quotas, Settings in de & ja
        grp2 = self._eval_json(
            ctx,
            """(() => {
              const api = globalThis.__AETHER_HOOK__;

              // 1. Shortcuts modal: all 17 rows localized in Deutsch
              document.querySelector('.menu-action[data-cmd="open-shortcuts"]').click();
              const shortcutsHtmlDe = document.querySelector("#modal-content").innerHTML;
              const shortcutRowsCount = document.querySelectorAll("#modal-content .shortcut-row").length;

              // 2. Batch Generator modal in Deutsch
              document.querySelector('.menu-action[data-cmd="open-batch-gen"]').click();
              const batchTitleDe = document.querySelector("#modal-title").textContent;
              const batchPreviewDe = document.querySelector("#batch-preview").textContent;
              const batchGrabBtnDe = document.querySelector("#btn-batch-grab").textContent;
              api.closeModal();

              // 3. Archive Password modal in Deutsch
              api.state.settings.archive_passwords = [];
              api.handleBackendEvent("downloads_updated", {
                downloads: [
                  {
                    id: "dl_enc", filename: "secret.7z", package_name: "Archives", save_dir: "/tmp", url: "https://ex/s.7z",
                    status: "downloading", total_bytes: 0, downloaded_bytes: 0, speed_bps: 512, eta_seconds: 0,
                    category: "archive", engine: "torrent", archive_encrypted: true,
                    container: "mkv", codec: "h264", bitrate_kbps: 4500, peers: 8, seeders: 3,
                  },
                  {
                    id: "dl_done_sha", filename: "done.iso", package_name: "ISOs", save_dir: "/tmp", url: "https://ex/done.iso",
                    status: "completed", total_bytes: 2048, downloaded_bytes: 2048, speed_bps: 0, eta_seconds: 0,
                    category: "software", engine: "http", sha256: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
                  },
                ],
                active_count: 1,
                total_speed_bps: 512,
              });
              api.handleBackendEvent("archive_password_detected", { id: "dl_enc", filename: "secret.7z", status: "downloading" });
              const archModalTitleDe = document.querySelector("#modal-title").textContent;
              const archModalBodyDe = document.querySelector("#modal-content").innerHTML;

              // 4. patchDownloadCard must preserve localized fetching_meta ("Metadaten werden geladen…") when total_bytes === 0
              const cardEl = document.querySelector('.dl-card[data-id="dl_enc"]');
              api.state.downloads[0].peers = 12;
              api.patchDownloadCard(cardEl, api.state.downloads[0]);
              const sizeAfterPatchDe = cardEl.querySelector('[data-role="meta-row"]').innerHTML;

              // 5. Inspector SHA-256, Encryption, BitTorrent Swarm & Media Stream Profile in Deutsch
              api.state.inspectedId = "dl_enc";
              api.renderInspector(true);
              const inspEncDe = document.querySelector("#inspector-body").innerHTML;
              api.state.inspectedId = "dl_done_sha";
              api.renderInspector(true);
              const inspHtmlDe = inspEncDe + "\\n" + document.querySelector("#inspector-body").innerHTML;

              // 6. Updater & Legal Doc modals in Deutsch
              api.state.updaterData = {
                packages: [{ name: "yt-dlp", role: "Streaming", current_version: "2026.1", latest_version: "2026.2", update_available: true, status: "update_available" }],
                environment: { externally_managed: true, in_venv: false },
              };
              api.state.updaterRestartBanner = true;
              api.renderUpdaterModal();
              const updaterBodyDe = document.querySelector("#modal-content").innerHTML;

              document.querySelector('.menu-action[data-cmd="open-about"]').click();
              document.querySelector("#btn-about-notice").click();
              const legalNoticeTitleDe = document.querySelector("#modal-title").textContent;
              const legalBackBtnDe = document.querySelector("#btn-legal-back").textContent;
              api.closeModal();

              // 7. LinkGrabber Fast Mirror, Debrid, Error card, batch format options & right-click context menu in Deutsch
              api.handleBackendEvent("grabber_updated", {
                grabbed: [
                  { id: "gf1", filename: "fast.iso", package_name: "ISOs", url: "https://ex/fast.iso", status: "ready", selected: true, category: "software", engine: "http", speed_tier: "fast", is_debrid: true, formats: [] },
                  { id: "ge2", filename: "", package_name: "Broken", url: "https://ex/err", status: "error", selected: false, category: "other", error: "" },
                ],
                analyzing_count: 0,
              });
              const grabHtmlDe = document.querySelector("#grabber-list").innerHTML;
              const batchFmtBestDe = document.querySelector('#grabber-batch-format option[value="best"]').textContent;
              const grabRow = document.querySelector('.grab-card[data-grab-id="gf1"]');
              grabRow.dispatchEvent(new MouseEvent("contextmenu", { bubbles: true, cancelable: true, clientX: 50, clientY: 50 }));
              const grabCtxDe = document.querySelector("#context-menu").innerHTML;

              // 8. Host Quotas empty state & [data-route-direct-reset] live countdown attribute
              const nowSec = Date.now() / 1000;
              api.state.quotas = {
                hosts: [{
                  host: "1fichier", label: "1Fichier", used_bytes: 1024, soft_limit_bytes: 0, window_seconds: 3600,
                  reset_at: nowSec + 900, quota_scope: "ip",
                  route_cooldowns: [{ route_id: "direct", reset_at: nowSec + 900 }],
                }],
              };
              api.state.renderedQuotaKeys = [];
              api.renderQuotasView();
              const hasDirectResetAttr = !!document.querySelector("#quotas-list [data-route-direct-reset]");
              const qSearch = document.querySelector("#search-quotas");
              qSearch.value = "nonexistent_host_xyz";
              qSearch.dispatchEvent(new Event("input", { bubbles: true }));
              const quotasEmptyDe = document.querySelector("#quotas-list").innerHTML;

              // 9. Settings dynamic labels & Japanese switch
              const debridToggleBtn = document.querySelector("#btn-toggle-debrid-key");
              debridToggleBtn.click();
              const debridHideDe = debridToggleBtn.textContent;
              debridToggleBtn.click();
              const debridShowDe = debridToggleBtn.textContent;

              const langSel = document.querySelector("#set-language");
              langSel.value = "ja";
              langSel.dispatchEvent(new Event("change", { bubbles: true }));
              const grabHtmlJa = document.querySelector("#grabber-list").innerHTML;
              const torrentBadgeJa = document.querySelector("#torrent-engine-badge").textContent;
              const proxyModeSel = document.querySelector("#set-proxy-mode");
              const proxyModeParentIsCol = proxyModeSel.parentElement.classList.contains("column");
              const proxyModeTriggerTitleJa = proxyModeSel._customTrigger.title;

              langSel.value = "ru";
              langSel.dispatchEvent(new Event("change", { bubbles: true }));
              const ruCatSoft = document.querySelector('.cat-filter-btn[data-cat-filter="software"] .cat-label').textContent;
              const ruCatDoc = document.querySelector('.cat-filter-btn[data-cat-filter="document"] .cat-label').textContent;
              const ruCatImg = document.querySelector('.cat-filter-btn[data-cat-filter="image"] .cat-label').textContent;

              return {
                shortcutRowsCount,
                shortcutsHasEnglishLeftover:
                  shortcutsHtmlDe.includes("Quit AetherDL") ||
                  shortcutsHtmlDe.includes("Focus Omnibar") ||
                  shortcutsHtmlDe.includes("Open Settings"),
                shortcutsHasQuitDe: shortcutsHtmlDe.includes("AetherDL beenden"),
                batchTitleDe,
                batchPreviewDe,
                batchGrabBtnDe,
                archModalTitleDe,
                archModalHasSaveDe: archModalBodyDe.includes("Passwortliste"),
                sizeAfterPatchDe,
                inspHtmlDe,
                updaterBodyDe,
                legalNoticeTitleDe,
                legalBackBtnDe,
                grabHtmlDe,
                batchFmtBestDe,
                grabCtxDe,
                hasDirectResetAttr,
                quotasEmptyDe,
                debridHideDe,
                debridShowDe,
                grabHtmlJa,
                torrentBadgeJa,
                proxyModeParentIsCol,
                proxyModeTriggerTitleJa,
                ruCatSoft,
                ruCatDoc,
                ruCatImg,
              };
            })()""",
        )
        self.assertEqual(grp2["shortcutRowsCount"], 17)
        self.assertFalse(grp2["shortcutsHasEnglishLeftover"])
        self.assertTrue(grp2["shortcutsHasQuitDe"])
        self.assertEqual(grp2["batchTitleDe"], "Serienlink-Generator")
        self.assertIn("[01-10]", grp2["batchPreviewDe"])
        self.assertIn("LinkGrabber", grp2["batchGrabBtnDe"])
        self.assertEqual(grp2["archModalTitleDe"], "Passwortgeschütztes Archiv")
        self.assertTrue(grp2["archModalHasSaveDe"])
        self.assertIn("Lade Metadaten…", grp2["sizeAfterPatchDe"])
        self.assertNotIn("Fetching metadata", grp2["sizeAfterPatchDe"])
        self.assertIn("SHA-256-Prüfsumme", grp2["inspHtmlDe"])
        self.assertIn("Archiv-Verschlüsselung", grp2["inspHtmlDe"])
        self.assertIn("BitTorrent-Schwarm", grp2["inspHtmlDe"])
        self.assertIn("Medienstrom-Profil", grp2["inspHtmlDe"])
        self.assertIn("Alle aktualisieren (1)", grp2["updaterBodyDe"])
        self.assertIn("AetherDL jetzt neu starten", grp2["updaterBodyDe"])
        self.assertIn("GPL-3.0 §7", grp2["legalNoticeTitleDe"])
        self.assertIn("←", grp2["legalBackBtnDe"])
        self.assertIn("Schneller Mirror", grp2["grabHtmlDe"])
        self.assertIn("Analysefehler", grp2["grabHtmlDe"])
        self.assertNotIn("Best Available", grp2["batchFmtBestDe"])
        self.assertIn("URL kopieren", grp2["grabCtxDe"])
        self.assertTrue(grp2["hasDirectResetAttr"])
        self.assertIn("Filter zurücksetzen", grp2["quotasEmptyDe"])
        self.assertEqual(grp2["debridHideDe"], "Verbergen")
        self.assertEqual(grp2["debridShowDe"], "Zeigen")
        self.assertIn("高速ミラー", grp2["grabHtmlJa"])
        self.assertNotIn("Unavailable", grp2["torrentBadgeJa"])
        self.assertTrue(grp2["proxyModeParentIsCol"])
        self.assertTrue(bool(grp2["proxyModeTriggerTitleJa"]))
        self.assertEqual(grp2["ruCatSoft"], "Софт")
        self.assertEqual(grp2["ruCatDoc"], "Док.")
        self.assertEqual(grp2["ruCatImg"], "Фото")


if __name__ == "__main__":
    unittest.main()
