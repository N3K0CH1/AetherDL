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

**Syntax, lint & tests** (the same gates as [CI](https://github.com/N3K0CH1/AetherDL/actions/workflows/ci.yml)):

- [ ] `bash -n run.sh install-desktop.sh scripts/build-release.sh` passes
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes with **0 warnings**
- [ ] `AETHER_DISABLE_STARTUP_PROXY_SCAN=1 cargo test --workspace` passes
- [ ] Added or updated regression tests for the changed behavior

**UI, i18n & accessibility** (if applicable):

- [ ] Checked in **Dark Obsidian** and **Light Pearl** themes (contrast ≥ 4.5:1, no clipped labels at `860×640`)
- [ ] New user-facing strings added to all 12 `crates/aether-i18n/locales/*.json` files with matching `{placeholder}`s

**Security & privacy:**

- [ ] No secrets in code, tests, fixtures, screenshots or logs (proxy credentials, Debrid API keys, cookies, passkeys, archive passwords, personal paths)
- [ ] New logging, error messages and UI payloads redact credentials (`redact_proxy_secrets()` / `redact_url_credentials()`)
- [ ] `Always Use Proxy Pool` mode never falls back to a direct connection, and loopback RPC bypasses ambient proxies

## License agreement

- [ ] I agree that my contribution is licensed under the **GNU General Public License v3.0 or later** together with the **Additional Terms under Section 5(d) and Section 7(b)/(c)** described in [LICENSE](LICENSE) and [NOTICE](NOTICE), and I have the right to submit it.
