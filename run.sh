#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.
set -euo pipefail

SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(dirname "$SCRIPT_PATH")"
export PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}"

if [[ -x "$SCRIPT_DIR/.venv/bin/python" ]] && "$SCRIPT_DIR/.venv/bin/python" -c "import sys, gi, httpx" >/dev/null 2>&1; then
  export PATH="$SCRIPT_DIR/.venv/bin:$PATH"
  PY="$SCRIPT_DIR/.venv/bin/python"
else
  if [[ -e "$SCRIPT_DIR/.venv/bin/python" || -L "$SCRIPT_DIR/.venv/bin/python" ]]; then
    echo "Warning: AetherDL's virtualenv Python is broken or out of date (distro Python may have upgraded). Re-run install.sh to rebuild .venv; falling back to system Python." >&2
  fi
  if command -v python3 >/dev/null 2>&1 && python3 -c "import sys, gi, httpx" >/dev/null 2>&1; then
    PY="python3"
  elif [[ -x "/usr/bin/python3" ]] && /usr/bin/python3 -c "import sys, gi, httpx" >/dev/null 2>&1; then
    PY="/usr/bin/python3"
  elif command -v python3 >/dev/null 2>&1 && python3 -c "import gi" >/dev/null 2>&1; then
    PY="python3"
  elif [[ -x "/usr/bin/python3" ]] && /usr/bin/python3 -c "import gi" >/dev/null 2>&1; then
    PY="/usr/bin/python3"
  else
    PY="python3"
  fi
fi
exec "$PY" -m aether_dl.main "$@"
