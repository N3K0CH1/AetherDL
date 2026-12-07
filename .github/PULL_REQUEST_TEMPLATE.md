## Summary

<!-- What does this PR change or fix, and why? Link related issues, e.g. "Fixes #123". -->

## Type of change

- [ ] 🐞 Bug fix
- [ ] ✨ New feature / UX improvement
- [ ] 🗂️ Hoster / resolver / capture flow fix
- [ ] 🌍 Localization (new strings or translations)
- [ ] 📦 Packaging / installer / CI
- [ ] 📖 Documentation only

## Screenshots (UI changes)

<!-- Before/after screenshots in BOTH themes, if this changes the UI. Crop out personal paths and URLs. -->

| Dark Obsidian | Light Pearl |
| :---: | :---: |
| | |

## Verification checklist

**Syntax & tests** (the same gates as [CI](https://github.com/N3K0CH1/AetherDL/actions/workflows/ci.yml)):

- [ ] `.venv/bin/python -W error -m compileall -q aether_dl tests` passes
- [ ] `bash -n run.sh install-desktop.sh scripts/build-release.sh` passes
- [ ] **JavaScriptCore 6.0** syntax check passes for `aether_dl/ui/i18n.js` **and** `aether_dl/ui/app.js` (snippet in [CONTRIBUTING.md](https://github.com/N3K0CH1/AetherDL/blob/main/CONTRIBUTING.md))
- [ ] Full **331-test** suite passes with **no warnings**: `.venv/bin/python -W default -m unittest discover -s tests -v`
- [ ] Added or updated regression tests under `tests/` for the changed behavior

**UI, i18n & accessibility** (if applicable):

- [ ] Checked in **Dark Obsidian** and **Light Pearl** themes (contrast ≥ 4.5:1, no clipped labels at `960×640`)
- [ ] New user-facing strings added to `i18n.js` for **all 12 languages**, with the same `{placeholder}`s in each

**Security & privacy:**

- [ ] No secrets in code, tests, fixtures, screenshots or logs (proxy credentials, Debrid API keys, cookies, passkeys, archive passwords, personal paths)
- [ ] New logging, error messages and UI payloads redact credentials (`redact_proxy_secrets()` / existing `_redact_*` helpers)
- [ ] `Always Use Proxy Pool` mode still never falls back to a direct connection, and loopback RPC still ignores environment proxies (`trust_env=False`)

## License agreement

- [ ] I agree that my contribution is licensed under the **GNU General Public License v3.0 or later** together with the **Additional Terms under Section 5(d) and Section 7(b)/(c)** described in [LICENSE](https://github.com/N3K0CH1/AetherDL/blob/main/LICENSE) and [NOTICE](https://github.com/N3K0CH1/AetherDL/blob/main/NOTICE), and I have the right to submit it.
