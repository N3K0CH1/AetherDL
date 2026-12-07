# Contributing to AetherDL

Thank you for your interest in improving **AetherDL**!

## Local Development Setup

1. Install the system GTK 4 + WebKitGTK 6.0 bindings for your distro (see [README.md](README.md#desktop-environments--requirements)).
2. Create a virtual environment that can see system PyGObject (`gi`) bindings and install Python dependencies:

```bash
python3 -m venv --system-site-packages .venv
.venv/bin/pip install -r requirements.txt
```

3. Launch the app from source:

```bash
./run.sh
```

## Running Tests & Verification

Before opening a pull request, please verify:

```bash
# 1. Bytecode compile check
.venv/bin/python -m compileall -q aether_dl tests

# 2. Shell script syntax check
bash -n run.sh install-desktop.sh scripts/build-release.sh

# 3. Full automated test suite
.venv/bin/python -m unittest discover -s tests -v
```

If you modified `aether_dl/ui/app.js`, also validate JavaScript syntax with WebKit's JavaScriptCore (or `node --check aether_dl/ui/app.js`):

```bash
.venv/bin/python -c '
import gi
gi.require_version("JavaScriptCore", "6.0")
from gi.repository import JavaScriptCore as JSC
src = open("aether_dl/ui/app.js", encoding="utf-8").read()
res, ex = JSC.Context().check_syntax(src, len(src.encode()), JSC.CheckSyntaxMode.SCRIPT, "app.js", 1)
assert int(res) == 0 and ex is None, (res, ex)
print("JavaScriptCore syntax OK")
'
```

## Guidelines

- Keep changes focused, clean, and covered by regression tests in `tests/test_core.py`.
- Avoid blocking the GTK main thread in `app_window.py` or `bridge.py`.
- Test both **Dark Obsidian** and **Light Pearl** themes when changing UI styles in `aether_dl/ui/styles.css`.
- Never commit API keys, cookies, or personal download histories.

## Licensing

AetherDL is licensed under the **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)**, with Additional Terms under **Section 5(d) & Section 7(b)/(c)** detailed in [NOTICE](NOTICE). By submitting a pull request or other contribution to this repository, you agree that your contribution is licensed under GNU GPL v3.0 or later (consistent with [LICENSE](LICENSE) and [NOTICE](NOTICE)).
