#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.
set -euo pipefail

SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || realpath "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(dirname "$SCRIPT_PATH")"

if [[ -x "$SCRIPT_DIR/aether-dl" ]]; then
  exec "$SCRIPT_DIR/aether-dl" "$@"
elif [[ -x "$SCRIPT_DIR/target/release/aether-dl" ]]; then
  exec "$SCRIPT_DIR/target/release/aether-dl" "$@"
elif [[ -x "$SCRIPT_DIR/target/debug/aether-dl" ]]; then
  exec "$SCRIPT_DIR/target/debug/aether-dl" "$@"
else
  exec cargo run --manifest-path "$SCRIPT_DIR/Cargo.toml" --release -p aether-app -- "$@"
fi
