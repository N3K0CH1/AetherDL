#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_ID="dev.n3k0ch1.AetherDL"
ICON_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/scalable/apps"
ICON_ROOT="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor"
APP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"

mkdir -p "$ICON_DIR" "$APP_DIR"

cp "$SCRIPT_DIR/assets/aether-dl.svg" "$ICON_DIR/${APP_ID}.svg"
cp "$SCRIPT_DIR/assets/aether-dl.svg" "$ICON_DIR/aether-dl.svg"

# Remove legacy duplicate desktop entry if present
rm -f "$APP_DIR/aether-dl.desktop"

cat > "$APP_DIR/${APP_ID}.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=AetherDL
GenericName=Download Manager
Comment=Universal Linux Download Manager
Exec=$SCRIPT_DIR/run.sh %U
Icon=$APP_ID
Terminal=false
Categories=Network;FileTransfer;
StartupNotify=true
StartupWMClass=$APP_ID
EOF

chmod +x "$SCRIPT_DIR/run.sh" "$APP_DIR/${APP_ID}.desktop"
command -v desktop-file-validate >/dev/null 2>&1 && desktop-file-validate "$APP_DIR/${APP_ID}.desktop" || true
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$APP_DIR" >/dev/null 2>&1 || true
command -v gtk4-update-icon-cache >/dev/null 2>&1 && gtk4-update-icon-cache -f -t "$ICON_ROOT" >/dev/null 2>&1 || true
command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -f -t "$ICON_ROOT" >/dev/null 2>&1 || true

echo "Installed AetherDL desktop entry to $APP_DIR/${APP_ID}.desktop"
