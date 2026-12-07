#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_ID="dev.n3k0ch1.AetherDL"
ICON_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/scalable/apps"
ICON_ROOT="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor"
APP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"

mkdir -p "$ICON_DIR" "$APP_DIR"

cp "$SCRIPT_DIR/assets/aether-dl.svg" "$ICON_DIR/${APP_ID}.svg"
cp "$SCRIPT_DIR/assets/aether-dl.svg" "$ICON_DIR/aether-dl.svg"
SRCASSETS="$SCRIPT_DIR/assets"
for s in 16 32 48 64 96 128 256 512; do
  mkdir -p "$ICON_ROOT/${s}x${s}/apps"
  cp "$SRCASSETS/icons/${s}.png" "$ICON_ROOT/${s}x${s}/apps/${APP_ID}.png"
done
rm -f "$ICON_ROOT/icon-theme.cache"
command -v gtk4-update-icon-cache >/dev/null 2>&1 && gtk4-update-icon-cache -f -t "$ICON_ROOT" >/dev/null 2>&1 || true
command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -f -t "$ICON_ROOT" >/dev/null 2>&1 || true

# Remove legacy duplicate desktop entry if present
rm -f "$APP_DIR/aether-dl.desktop"

escape_desktop_exec() {
  # FreeDesktop Desktop Entry Spec requires two-pass escaping for quoted Exec args:
  # GLib.KeyFile unescapes \\ -> \ first, then Exec unescapes \", \$, \`, \\ inside quotes.
  local s="$1"
  local bs='\'
  local dq='"'
  local dl='$'
  local bt='`'
  s="${s//"$bs"/"$bs$bs$bs$bs"}"
  s="${s//"$dq"/"$bs$bs$dq"}"
  s="${s//"$dl"/"$bs$bs$dl"}"
  s="${s//"$bt"/"$bs$bs$bt"}"
  s="${s//%/%%}"
  printf '%s' "$s"
}
EXEC_PATH_ESC="$(escape_desktop_exec "$SCRIPT_DIR/run.sh")"

cat > "$APP_DIR/${APP_ID}.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=AetherDL
GenericName=Download Manager
Comment=Universal Linux Download Manager
Exec="$EXEC_PATH_ESC" %U
Icon=$APP_ID
Terminal=false
Categories=Network;FileTransfer;GTK;
MimeType=application/x-bittorrent;x-scheme-handler/magnet;
Keywords=download;downloader;yt-dlp;youtube;torrent;jdownloader;
X-GNOME-UsesNotifications=true
StartupNotify=true
StartupWMClass=$APP_ID
EOF

chmod +x "$SCRIPT_DIR/run.sh"
chmod 644 "$APP_DIR/${APP_ID}.desktop"
command -v desktop-file-validate >/dev/null 2>&1 && desktop-file-validate "$APP_DIR/${APP_ID}.desktop" || true
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$APP_DIR" >/dev/null 2>&1 || true

echo "Installed AetherDL desktop entry to $APP_DIR/${APP_ID}.desktop"
if command -v kbuildsycoca6 >/dev/null 2>&1; then
  kbuildsycoca6 >/dev/null 2>&1 || true
elif command -v kbuildsycoca5 >/dev/null 2>&1; then
  kbuildsycoca5 >/dev/null 2>&1 || true
fi
