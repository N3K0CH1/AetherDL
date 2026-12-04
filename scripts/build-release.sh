#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
APP_VERSION="1.0.0"
PKG_NAME="AetherDL-${APP_VERSION}-linux"
DIST_DIR="$ROOT_DIR/dist"
STAGE_ROOT="$(mktemp -d)"
STAGE_DIR="$STAGE_ROOT/$PKG_NAME"

cleanup() {
  rm -rf "$STAGE_ROOT"
}
trap cleanup EXIT

mkdir -p "$DIST_DIR" "$STAGE_DIR"

# Copy application source & assets (clean, no .venv/tests/__pycache__)
cp -R "$ROOT_DIR/aether_dl" "$STAGE_DIR/"
cp -R "$ROOT_DIR/assets" "$STAGE_DIR/"
cp "$ROOT_DIR/requirements.txt" "$STAGE_DIR/"
cp "$ROOT_DIR/run.sh" "$STAGE_DIR/"
cp "$ROOT_DIR/README.md" "$STAGE_DIR/"
find "$STAGE_DIR" -type d -name "__pycache__" -exec rm -rf {} +
find "$STAGE_DIR" -type f -name "*.pyc" -delete

# Standalone install.sh inside tarball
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

SKIP_PIP=0
CHECK_ONLY=0
DO_UNINSTALL=0

for arg in "$@"; do
  case "$arg" in
    --skip-pip) SKIP_PIP=1 ;;
    --check) CHECK_ONLY=1 ;;
    --uninstall) DO_UNINSTALL=1 ;;
    *)
      echo "Unknown option: $arg" >&2
      echo "Usage: $0 [--check] [--skip-pip] [--uninstall]" >&2
      exit 1
      ;;
  esac
done

uninstall_app() {
  rm -rf "$APP_DIR"
  rm -f "$BIN_DIR/aether-dl"
  rm -f "$ICON_DIR/${APP_ID}.svg" "$ICON_DIR/aether-dl.svg" "$ICON_ROOT"/*/apps/${APP_ID}.png
  rm -f "$DESKTOP_DIR/${APP_ID}.desktop" "$DESKTOP_DIR/aether-dl.desktop"
  command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$DESKTOP_DIR" >/dev/null 2>&1 || true
  echo "AetherDL uninstalled. Your downloads and database in $APP_HOME/aether.db were preserved."
}

if [[ "$DO_UNINSTALL" -eq 1 ]]; then
  uninstall_app
  exit 0
fi

echo "==> Checking Linux runtime dependencies for AetherDL..."
if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 is required." >&2
  exit 1
fi

MISSING_GI=0
python3 - <<'PYCHECK' || MISSING_GI=1
import sys
import gi
for mod, ver in [("Gtk", "4.0"), ("Gdk", "4.0"), ("WebKit", "6.0"), ("Notify", "0.7")]:
    try:
        gi.require_version(mod, ver)
        __import__(f"gi.repository.{mod}", fromlist=[mod])
    except Exception as exc:
        print(f"Missing GI binding {mod}-{ver}: {exc}", file=sys.stderr)
        sys.exit(1)
PYCHECK

if [[ "$MISSING_GI" -ne 0 ]]; then
  echo ""
  echo "Missing GTK4 / WebKitGTK 6.0 Python bindings."
  echo "Install them with your distro package manager:"
  echo "  Fedora / Bazzite:  sudo dnf install python3-gobject gtk4 webkitgtk6.0 libnotify"
  echo "  Ubuntu / Debian:   sudo apt install python3-gi gir1.2-gtk-4.0 gir1.2-webkit-6.0 gir1.2-notify-0.7"
  echo "  Arch Linux:        sudo pacman -S python-gobject gtk4 webkitgtk-6.0 libnotify"
  echo "  openSUSE:          sudo zypper install python3-gobject gtk4 libwebkitgtk-6_0-4 libnotify4"
  exit 1
fi

for opt_bin in ffmpeg 7z unrar unzip; do
  if command -v "$opt_bin" >/dev/null 2>&1; then
    echo "  [OK] $opt_bin found"
  else
    echo "  [Optional] $opt_bin not found (some media muxing or archive formats may be limited)"
  fi
done

if [[ "$CHECK_ONLY" -eq 1 ]]; then
  echo "==> Dependency check passed."
  exit 0
fi

echo "==> Installing AetherDL to $APP_DIR..."
mkdir -p "$APP_HOME" "$BIN_DIR" "$ICON_DIR" "$DESKTOP_DIR"
rm -rf "$APP_DIR"
mkdir -p "$APP_DIR"
cp -R "$SRC_DIR/aether_dl" "$SRC_DIR/assets" "$SRC_DIR/requirements.txt" "$SRC_DIR/run.sh" "$SRC_DIR/README.md" "$APP_DIR/"
chmod +x "$APP_DIR/run.sh"

echo "==> Setting up Python virtual environment..."
python3 -m venv --system-site-packages "$APP_DIR/.venv"

if [[ "$SKIP_PIP" -eq 0 ]]; then
  echo "==> Installing Python packages (yt-dlp, httpx, beautifulsoup4, lxml)..."
  PKGS=("yt-dlp")
  "$APP_DIR/.venv/bin/python" -c "import httpx" 2>/dev/null || PKGS+=("httpx")
  "$APP_DIR/.venv/bin/python" -c "import bs4" 2>/dev/null || PKGS+=("beautifulsoup4")
  "$APP_DIR/.venv/bin/python" -c "import lxml" 2>/dev/null || PKGS+=("lxml")
  "$APP_DIR/.venv/bin/pip" install --upgrade "${PKGS[@]}"
fi

ln -sf "$APP_DIR/run.sh" "$BIN_DIR/aether-dl"
cp "$APP_DIR/assets/aether-dl.svg" "$ICON_DIR/${APP_ID}.svg"
cp "$APP_DIR/assets/aether-dl.svg" "$ICON_DIR/aether-dl.svg"
SRCASSETS="$APP_DIR/assets"
for s in 16 32 48 64 96 128 256 512; do
  mkdir -p "$ICON_ROOT/${s}x${s}/apps"
  cp "$SRCASSETS/icons/${s}.png" "$ICON_ROOT/${s}x${s}/apps/${APP_ID}.png"
done
rm -f "$ICON_ROOT/icon-theme.cache"
rm -f "$DESKTOP_DIR/aether-dl.desktop"

cat > "$DESKTOP_DIR/${APP_ID}.desktop" <<DESKTOP_EOF
[Desktop Entry]
Type=Application
Name=AetherDL
GenericName=Download Manager
Comment=Universal Linux Download Manager
Exec=$APP_DIR/run.sh %U
Icon=$APP_ID
Terminal=false
Categories=Network;FileTransfer;GTK;
Keywords=download;downloader;yt-dlp;youtube;torrent;jdownloader;
X-GNOME-UsesNotifications=true
StartupNotify=true
StartupWMClass=$APP_ID
DESKTOP_EOF
chmod +x "$DESKTOP_DIR/${APP_ID}.desktop"

cat > "$APP_HOME/uninstall.sh" <<UNINSTALL_EOF
#!/usr/bin/env bash
set -euo pipefail
rm -rf "$APP_DIR"
rm -f "$BIN_DIR/aether-dl"
rm -f "$ICON_DIR/${APP_ID}.svg" "$ICON_DIR/aether-dl.svg" "$ICON_ROOT"/*/apps/${APP_ID}.png
rm -f "$DESKTOP_DIR/${APP_ID}.desktop" "$DESKTOP_DIR/aether-dl.desktop"
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$DESKTOP_DIR" >/dev/null 2>&1 || true
echo "AetherDL removed cleanly."
UNINSTALL_EOF
chmod +x "$APP_HOME/uninstall.sh"

if command -v desktop-file-validate >/dev/null 2>&1; then
  desktop-file-validate "$DESKTOP_DIR/${APP_ID}.desktop"
fi
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$DESKTOP_DIR" >/dev/null 2>&1 || true

command -v kbuildsycoca6 >/dev/null 2>&1 && kbuildsycoca6 >/dev/null 2>&1 || true

echo ""
echo "AetherDL Version 1.0.0 installed successfully!"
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
tar -C "$STAGE_ROOT" -czf "$TAR_PATH" "$PKG_NAME"

# Build self-extracting .run installer
RUN_PATH="$DIST_DIR/${PKG_NAME}-installer.run"
cat > "$RUN_PATH" <<'HEADER_EOF'
#!/usr/bin/env bash
set -euo pipefail

PAYLOAD_LINE=$(awk '/^__ARCHIVE_BELOW__$/ {print NR + 1; exit 0;}' "$0")
TMP_EXTRACT="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_EXTRACT"
}
trap cleanup EXIT

tail -n +"$PAYLOAD_LINE" "$0" | tar -xz -C "$TMP_EXTRACT"
PKG_SUBDIR="$(find "$TMP_EXTRACT" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
exec "$PKG_SUBDIR/install.sh" "$@"
__ARCHIVE_BELOW__
HEADER_EOF
cat "$TAR_PATH" >> "$RUN_PATH"
chmod +x "$RUN_PATH"

ls -lh "$TAR_PATH" "$RUN_PATH"
