#!/usr/bin/env bash
set -euo pipefail

SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(dirname "$SCRIPT_PATH")"
export PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}"

if [[ -x "$SCRIPT_DIR/.venv/bin/python" ]] && "$SCRIPT_DIR/.venv/bin/python" -c "import sys" >/dev/null 2>&1; then
  PY="$SCRIPT_DIR/.venv/bin/python"
else
  if [[ -L "$SCRIPT_DIR/.venv/bin/python" ]]; then
    echo "Warning: AetherDL's virtualenv Python symlink is broken (distro Python may have upgraded). Re-run install.sh to rebuild .venv; falling back to system python3." >&2
  fi
  PY="python3"
fi
exec "$PY" -m aether_dl.main "$@"
