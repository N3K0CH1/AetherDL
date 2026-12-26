#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

APP_VERSION="$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$ROOT_DIR/Cargo.toml" | head -n 1)"
if [[ -z "$APP_VERSION" ]]; then
  echo "ERROR: Could not read workspace version from Cargo.toml" >&2
  exit 1
fi

SKIP_BUILD=0
for arg in "$@"; do
  case "$arg" in
    --skip-build) SKIP_BUILD=1 ;;
    *)
      echo "Unknown option: $arg" >&2
      echo "Usage: $0 [--skip-build]" >&2
      exit 1
      ;;
  esac
done

BIN_PATH="$ROOT_DIR/target/release/aether-dl"
if [[ "$SKIP_BUILD" -eq 0 ]]; then
  echo "==> Building AetherDL v${APP_VERSION} (Rust + Slint release binary)..."
  (cd "$ROOT_DIR" && cargo build --locked --release -p aether-app)
fi

if [[ ! -x "$BIN_PATH" ]]; then
  echo "ERROR: Built release binary not found at $BIN_PATH" >&2
  exit 1
fi

echo "==> Smoke-testing built binary..."
VER_OUT="$("$BIN_PATH" --version)"
echo "    $VER_OUT"
if [[ "$VER_OUT" != *"$APP_VERSION"* ]]; then
  echo "ERROR: Built binary --version output '$VER_OUT' did not contain $APP_VERSION" >&2
  exit 1
fi

PKG_NAME="AetherDL-${APP_VERSION}-linux"
DIST_DIR="$ROOT_DIR/dist"
STAGE_ROOT="$(mktemp -d)"
STAGE_DIR="$STAGE_ROOT/$PKG_NAME"

cleanup() {
  rm -rf "$STAGE_ROOT"
}
trap cleanup EXIT

mkdir -p "$DIST_DIR" "$STAGE_DIR"

cp "$BIN_PATH" "$STAGE_DIR/aether-dl"
chmod +x "$STAGE_DIR/aether-dl"
cp -R "$ROOT_DIR/assets" "$STAGE_DIR/"
# Fonts are compiled directly into the native binary; keep only SIL OFL 1.1 license files
rm -f "$STAGE_DIR/assets/fonts/"*.ttf
cp "$ROOT_DIR/README.md" "$STAGE_DIR/"
[[ -f "$ROOT_DIR/LICENSE" ]] && cp "$ROOT_DIR/LICENSE" "$STAGE_DIR/"
[[ -f "$ROOT_DIR/NOTICE" ]] && cp "$ROOT_DIR/NOTICE" "$STAGE_DIR/"

cat > "$STAGE_DIR/run.sh" <<'RUN_EOF'
#!/usr/bin/env bash
set -euo pipefail
SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || realpath "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(dirname "$SCRIPT_PATH")"
exec "$SCRIPT_DIR/aether-dl" "$@"
RUN_EOF
chmod +x "$STAGE_DIR/run.sh"

cat > "$STAGE_DIR/install.sh" <<'INSTALL_EOF'
#!/usr/bin/env bash
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_HOME="${XDG_DATA_HOME:-$HOME/.local/share}/aether-dl"
APP_ID="dev.n3k0ch1.AetherDL"
APP_DIR="$APP_HOME/app"
BIN_DIR="$HOME/.local/bin"
ICON_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/scalable/apps"
ICON_ROOT="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor"
DESKTOP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"

CHECK_ONLY=0
DO_UNINSTALL=0

for arg in "$@"; do
  case "$arg" in
    --check) CHECK_ONLY=1 ;;
    --skip-pip) ;; # kept for backwards compatibility
    --uninstall) DO_UNINSTALL=1 ;;
    *)
      echo "Unknown option: $arg" >&2
      echo "Usage: $0 [--check] [--uninstall]" >&2
      exit 1
      ;;
  esac
done

uninstall_app() {
  rm -rf "$APP_DIR"
  rm -f "$BIN_DIR/aether-dl"
  rm -f "$ICON_DIR/${APP_ID}.svg" "$ICON_DIR/aether-dl.svg" "$ICON_ROOT"/*/apps/${APP_ID}.png
  rm -f "$ICON_ROOT/icon-theme.cache"
  command -v gtk4-update-icon-cache >/dev/null 2>&1 && gtk4-update-icon-cache -f -t "$ICON_ROOT" >/dev/null 2>&1 || true
  command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -f -t "$ICON_ROOT" >/dev/null 2>&1 || true
  rm -f "$DESKTOP_DIR/${APP_ID}.desktop" "$DESKTOP_DIR/aether-dl.desktop"
  rm -f "$APP_HOME/uninstall.sh"
  command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$DESKTOP_DIR" >/dev/null 2>&1 || true
  if command -v kbuildsycoca6 >/dev/null 2>&1; then
    kbuildsycoca6 >/dev/null 2>&1 || true
  elif command -v kbuildsycoca5 >/dev/null 2>&1; then
    kbuildsycoca5 >/dev/null 2>&1 || true
  fi
  echo "AetherDL uninstalled. Your downloads and database in $APP_HOME/aether.db were preserved."
}

if [[ "$DO_UNINSTALL" -eq 1 ]]; then
  uninstall_app
  exit 0
fi

echo "==> Checking optional companion tools for AetherDL (native Rust + Slint binary)..."
for opt_bin in yt-dlp ffmpeg deno 7z unrar aria2c; do
  if command -v "$opt_bin" >/dev/null 2>&1; then
    echo "  [OK] $opt_bin found"
  else
    echo "  [Optional] $opt_bin not found"
  fi
done

if [[ "$CHECK_ONLY" -eq 1 ]]; then
  echo "==> Check passed."
  exit 0
fi

echo "==> Installing AetherDL to $APP_DIR..."
mkdir -p "$APP_HOME" "$BIN_DIR" "$ICON_DIR" "$DESKTOP_DIR"
APP_NEW="$APP_HOME/app.new.$$"
APP_OLD="$APP_HOME/app.old.$$"
cleanup_stage() {
  if [[ ! -d "$APP_DIR" && -d "$APP_OLD" ]]; then
    mv "$APP_OLD" "$APP_DIR" 2>/dev/null || true
  fi
  rm -rf "$APP_NEW"
}
trap cleanup_stage EXIT
rm -rf "$APP_NEW" "$APP_OLD"
mkdir -p "$APP_NEW"

cp "$SRC_DIR/aether-dl" "$SRC_DIR/run.sh" "$SRC_DIR/README.md" "$APP_NEW/"
cp -R "$SRC_DIR/assets" "$APP_NEW/"
[[ -f "$SRC_DIR/LICENSE" ]] && cp "$SRC_DIR/LICENSE" "$APP_NEW/"
[[ -f "$SRC_DIR/NOTICE" ]] && cp "$SRC_DIR/NOTICE" "$APP_NEW/"
chmod +x "$APP_NEW/aether-dl" "$APP_NEW/run.sh"

if [[ -d "$APP_DIR" ]]; then
  mv "$APP_DIR" "$APP_OLD"
fi
if ! mv "$APP_NEW" "$APP_DIR"; then
  if [[ -d "$APP_OLD" ]]; then
    mv "$APP_OLD" "$APP_DIR" || true
  fi
  echo "ERROR: Failed to move new installation into $APP_DIR; previous version restored." >&2
  exit 1
fi
rm -rf "$APP_OLD"

ln -sf "$APP_DIR/aether-dl" "$BIN_DIR/aether-dl"
cp "$APP_DIR/assets/aether-dl.svg" "$ICON_DIR/${APP_ID}.svg"
cp "$APP_DIR/assets/aether-dl.svg" "$ICON_DIR/aether-dl.svg"
for s in 16 32 48 64 96 128 256 512; do
  mkdir -p "$ICON_ROOT/${s}x${s}/apps"
  cp "$APP_DIR/assets/icons/${s}.png" "$ICON_ROOT/${s}x${s}/apps/${APP_ID}.png"
done
rm -f "$ICON_ROOT/icon-theme.cache"
command -v gtk4-update-icon-cache >/dev/null 2>&1 && gtk4-update-icon-cache -f -t "$ICON_ROOT" >/dev/null 2>&1 || true
command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -f -t "$ICON_ROOT" >/dev/null 2>&1 || true
rm -f "$DESKTOP_DIR/aether-dl.desktop"

escape_desktop_exec() {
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
EXEC_APP_ESC="$(escape_desktop_exec "$APP_DIR/aether-dl")"

cat > "$DESKTOP_DIR/${APP_ID}.desktop" <<DESKTOP_EOF
[Desktop Entry]
Type=Application
Name=AetherDL
GenericName=Download Manager
Comment=Universal Download Manager
Exec="$EXEC_APP_ESC" -- %U
Icon=$APP_ID
Terminal=false
Categories=Network;FileTransfer;
MimeType=application/x-bittorrent;x-scheme-handler/magnet;
Keywords=download;downloader;yt-dlp;youtube;torrent;jdownloader;
X-GNOME-UsesNotifications=true
StartupNotify=true
StartupWMClass=$APP_ID
DESKTOP_EOF
chmod 644 "$DESKTOP_DIR/${APP_ID}.desktop"

cat > "$APP_HOME/uninstall.sh" <<'UNINSTALL_EOF'
#!/usr/bin/env bash
set -euo pipefail
APP_HOME="${XDG_DATA_HOME:-$HOME/.local/share}/aether-dl"
APP_ID="dev.n3k0ch1.AetherDL"
APP_DIR="$APP_HOME/app"
BIN_DIR="$HOME/.local/bin"
ICON_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/scalable/apps"
ICON_ROOT="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor"
DESKTOP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
rm -rf "$APP_DIR"
rm -f "$BIN_DIR/aether-dl"
rm -f "$ICON_DIR/${APP_ID}.svg" "$ICON_DIR/aether-dl.svg" "$ICON_ROOT"/*/apps/${APP_ID}.png
rm -f "$ICON_ROOT/icon-theme.cache"
command -v gtk4-update-icon-cache >/dev/null 2>&1 && gtk4-update-icon-cache -f -t "$ICON_ROOT" >/dev/null 2>&1 || true
command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -f -t "$ICON_ROOT" >/dev/null 2>&1 || true
rm -f "$DESKTOP_DIR/${APP_ID}.desktop" "$DESKTOP_DIR/aether-dl.desktop"
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$DESKTOP_DIR" >/dev/null 2>&1 || true
if command -v kbuildsycoca6 >/dev/null 2>&1; then
  kbuildsycoca6 >/dev/null 2>&1 || true
elif command -v kbuildsycoca5 >/dev/null 2>&1; then
  kbuildsycoca5 >/dev/null 2>&1 || true
fi
rm -f "$APP_HOME/uninstall.sh"
echo "AetherDL removed cleanly."
UNINSTALL_EOF
chmod +x "$APP_HOME/uninstall.sh"

command -v desktop-file-validate >/dev/null 2>&1 && desktop-file-validate "$DESKTOP_DIR/${APP_ID}.desktop" || true
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$DESKTOP_DIR" >/dev/null 2>&1 || true
if command -v kbuildsycoca6 >/dev/null 2>&1; then
  kbuildsycoca6 >/dev/null 2>&1 || true
elif command -v kbuildsycoca5 >/dev/null 2>&1; then
  kbuildsycoca5 >/dev/null 2>&1 || true
fi

INSTALLED_VER="$("$APP_DIR/aether-dl" --version 2>/dev/null || echo "AetherDL")"
echo ""
echo "${INSTALLED_VER} installed successfully!"
echo "  Launch from your App Menu: AetherDL"
echo "  Or run from terminal:      $BIN_DIR/aether-dl"
echo "  Uninstall anytime:         $APP_HOME/uninstall.sh"
INSTALL_EOF
chmod +x "$STAGE_DIR/install.sh"

cat > "$STAGE_DIR/uninstall.sh" <<'UNINST_WRAP'
#!/usr/bin/env bash
exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/install.sh" --uninstall
UNINST_WRAP
chmod +x "$STAGE_DIR/uninstall.sh"

TAR_PATH="$DIST_DIR/${PKG_NAME}.tar.gz"
if tar --owner=0 --group=0 -C "$STAGE_ROOT" -czf "$TAR_PATH" "$PKG_NAME" 2>/dev/null; then
  :
else
  tar -C "$STAGE_ROOT" -czf "$TAR_PATH" "$PKG_NAME"
fi

RUN_PATH="$DIST_DIR/${PKG_NAME}-installer.run"
cat > "$RUN_PATH" <<'HEADER_EOF'
#!/usr/bin/env bash
set -euo pipefail

PAYLOAD_LINE=$(LC_ALL=C awk '/^__ARCHIVE_BELOW__$/ {print NR + 1; exit 0;}' "$0")
if [[ -z "${PAYLOAD_LINE:-}" ]]; then
  echo "ERROR: Corrupted installer archive (payload marker missing)." >&2
  exit 1
fi
TMP_EXTRACT="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_EXTRACT"
}
trap cleanup EXIT

(set +o pipefail; tail -n +"$PAYLOAD_LINE" "$0" | tar -xz -C "$TMP_EXTRACT")
PKG_SUBDIR="$(set +o pipefail; find "$TMP_EXTRACT" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
if [[ -z "${PKG_SUBDIR:-}" || ! -f "$PKG_SUBDIR/install.sh" ]]; then
  echo "ERROR: Extracted installer payload is incomplete." >&2
  exit 1
fi
bash "$PKG_SUBDIR/install.sh" "$@"
exit 0
__ARCHIVE_BELOW__
HEADER_EOF
cat "$TAR_PATH" >> "$RUN_PATH"
chmod +x "$RUN_PATH"

SUMS_PATH="$DIST_DIR/SHA256SUMS-linux.txt"
(cd "$DIST_DIR" && sha256sum "$(basename "$RUN_PATH")" "$(basename "$TAR_PATH")" > "$(basename "$SUMS_PATH")")

ls -lh "$TAR_PATH" "$RUN_PATH" "$SUMS_PATH"
