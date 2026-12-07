#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
APP_VERSION="$(sed -n 's/^APP_VERSION[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$ROOT_DIR/aether_dl/__init__.py" | head -n 1)"
if [[ -z "$APP_VERSION" ]]; then
  echo "ERROR: Could not read APP_VERSION from aether_dl/__init__.py" >&2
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

# Copy application source & assets (clean, no .venv/tests/__pycache__)
cp -R "$ROOT_DIR/aether_dl" "$STAGE_DIR/"
cp -R "$ROOT_DIR/assets" "$STAGE_DIR/"
cp "$ROOT_DIR/requirements.txt" "$STAGE_DIR/"
cp "$ROOT_DIR/run.sh" "$STAGE_DIR/"
cp "$ROOT_DIR/README.md" "$STAGE_DIR/"
[[ -f "$ROOT_DIR/LICENSE" ]] && cp "$ROOT_DIR/LICENSE" "$STAGE_DIR/"
[[ -f "$ROOT_DIR/NOTICE" ]] && cp "$ROOT_DIR/NOTICE" "$STAGE_DIR/"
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

echo "==> Checking Linux runtime dependencies for AetherDL..."

# --- Detect distro family for tailored install hints ---
DISTRO_ID=""; DISTRO_LIKE=""
if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  DISTRO_ID="$(. /etc/os-release; echo "${ID:-}")"
  DISTRO_LIKE="$(. /etc/os-release; echo "${ID_LIKE:-}")"
fi
distro_family() {
  local all=" $DISTRO_ID $DISTRO_LIKE "
  case "$all" in
    *" debian "*|*" ubuntu "*) echo debian ;;
    *" fedora "*|*" rhel "*|*" centos "*) echo fedora ;;
    *" arch "*|*" manjaro "*|*" endeavouros "*) echo arch ;;
    *" suse "*|*" opensuse "*) echo suse ;;
    *" alpine "*) echo alpine ;;
    *" void "*) echo void ;;
    *" gentoo "*) echo gentoo ;;
    *" nixos "*) echo nixos ;;
    *) echo unknown ;;
  esac
}
print_install_hint() {
  echo ""
  case "$(distro_family)" in
    debian) echo "  sudo apt install python3 python3-venv python3-pip python3-gi gir1.2-gtk-4.0 gir1.2-webkit-6.0 gir1.2-notify-0.7 ffmpeg" ;;
    fedora) echo "  sudo dnf install python3 python3-pip python3-gobject gtk4 webkitgtk6.0 libnotify ffmpeg-free" ;;
    arch)   echo "  sudo pacman -S python python-pip python-gobject gtk4 webkitgtk-6.0 libnotify ffmpeg" ;;
    suse)   echo "  sudo zypper install python3 python3-pip python3-gobject python3-gobject-Gdk typelib-1_0-Gtk-4_0 typelib-1_0-WebKit-6_0 typelib-1_0-Notify-0_7 ffmpeg" ;;
    alpine) echo "  sudo apk add python3 py3-pip py3-gobject3 gtk4.0 webkit2gtk-6.0 libnotify ffmpeg" ;;
    void)   echo "  sudo xbps-install python3 python3-pip python3-gobject gtk4 webkit2gtk6 libnotify ffmpeg" ;;
    nixos)  echo "  Use a nix shell with: python3 python3Packages.pygobject3 gtk4 webkitgtk_6_0 libnotify gobject-introspection" ;;
    *)      echo "  Install: Python 3.9+, PyGObject, GTK 4, WebKitGTK 6.0 (typelibs), libnotify (optional), ffmpeg (optional)" ;;
  esac
  echo ""
}

PYTHON_BIN=""
PYTHON_FALLBACK=""
for cand in python3 /usr/bin/python3 python3.15 python3.14 python3.13 python3.12 python3.11 python3.10 python3.9 python; do
  cand_path=""
  if [[ "$cand" == /* ]]; then
    [[ -x "$cand" ]] && cand_path="$cand"
  else
    cand_path="$(command -v "$cand" 2>/dev/null || true)"
  fi
  if [[ -n "$cand_path" ]] && "$cand_path" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' 2>/dev/null; then
    [[ -z "$PYTHON_FALLBACK" ]] && PYTHON_FALLBACK="$cand_path"
    if "$cand_path" -c 'import gi; gi.require_version("Gtk","4.0"); gi.require_version("WebKit","6.0"); from gi.repository import Gtk, WebKit' 2>/dev/null; then
      PYTHON_BIN="$cand_path"
      break
    fi
  fi
done
[[ -z "$PYTHON_BIN" ]] && PYTHON_BIN="$PYTHON_FALLBACK"
if [[ -z "$PYTHON_BIN" ]]; then
  echo "ERROR: Python 3.9 or newer is required." >&2
  print_install_hint >&2
  exit 1
fi
echo "  [OK] Python: $("$PYTHON_BIN" --version 2>&1)"

MISSING_GI=0
"$PYTHON_BIN" - <<'PYCHECK' || MISSING_GI=1
import sys
try:
    import gi
except ImportError:
    print("Missing PyGObject (python3-gi / python3-gobject).", file=sys.stderr)
    sys.exit(1)
for mod, ver in [("Gtk", "4.0"), ("Gdk", "4.0"), ("WebKit", "6.0")]:
    try:
        gi.require_version(mod, ver)
        __import__(f"gi.repository.{mod}", fromlist=[mod])
    except Exception as exc:
        print(f"Missing GI binding {mod}-{ver}: {exc}", file=sys.stderr)
        sys.exit(1)
try:
    gi.require_version("Notify", "0.7")
    from gi.repository import Notify  # noqa: F401
except Exception:
    print("  [Optional] libnotify typelib not found (falling back to built-in notifications).")
PYCHECK

if [[ "$MISSING_GI" -ne 0 ]]; then
  echo ""
  echo "Missing GTK4 / WebKitGTK 6.0 Python bindings."
  echo "Install them with your distro package manager, e.g.:"
  print_install_hint
  exit 1
fi

if ! "$PYTHON_BIN" -c "import venv, ensurepip" 2>/dev/null; then
  echo "ERROR: Python's venv/ensurepip module is missing." >&2
  print_install_hint >&2
  exit 1
fi

if command -v ffmpeg >/dev/null 2>&1; then
  echo "  [OK] ffmpeg found"
else
  echo "  [Optional] ffmpeg not found (HD video merging and MP3/FLAC conversion need it)"
fi
if command -v 7z >/dev/null 2>&1 || command -v 7zz >/dev/null 2>&1 || command -v 7za >/dev/null 2>&1; then
  echo "  [OK] 7-Zip found"
else
  echo "  [Optional] 7-Zip not found (.7z/.rar auto-extract limited)"
fi
for opt_bin in unrar unzip aria2c qbittorrent-nox transmission-daemon rtorrent; do
  if command -v "$opt_bin" >/dev/null 2>&1 \
    || [[ -x "/home/linuxbrew/.linuxbrew/bin/$opt_bin" ]] \
    || [[ -x "$HOME/.nix-profile/bin/$opt_bin" ]] \
    || [[ -x "/run/current-system/sw/bin/$opt_bin" ]] \
    || [[ -x "$HOME/.local/bin/$opt_bin" ]] \
    || [[ -x "/snap/bin/$opt_bin" ]]; then
    echo "  [OK] $opt_bin found"
  else
    echo "  [Optional] $opt_bin not found"
  fi
done
if "$PYTHON_BIN" -c '
import glob, os, sys
try:
    import libtorrent
    sys.exit(0)
except ImportError:
    pass
v = f"{sys.version_info.major}.{sys.version_info.minor}"
abi = f"cpython-{sys.version_info.major}{sys.version_info.minor}"
prefixes = [os.environ.get("HOMEBREW_PREFIX", ""), "/home/linuxbrew/.linuxbrew", os.path.expanduser("~/.linuxbrew"), "/usr", "/usr/local", os.path.expanduser("~/.nix-profile"), "/run/current-system/sw"]
for p in prefixes:
    if not p:
        continue
    cand_dirs = [
        f"{p}/lib/python{v}/site-packages",
        f"{p}/lib64/python{v}/site-packages",
        f"{p}/lib/python{v}/dist-packages",
        f"{p}/lib/python3/dist-packages",
        f"{p}/opt/libtorrent-rasterbar/lib/python{v}/site-packages",
        *glob.glob(f"{p}/lib/*-linux-gnu/python{v}/site-packages"),
        *glob.glob(f"{p}/lib/*-linux-gnu/python{v}/dist-packages"),
        *glob.glob(f"{p}/Cellar/libtorrent-rasterbar/*/lib/python{v}/site-packages"),
    ]
    for sp in cand_dirs:
        if not os.path.isdir(sp):
            continue
        has_pkg = os.path.isfile(f"{sp}/libtorrent/__init__.py")
        has_so = any(abi in os.path.basename(f) or ".abi3.so" in os.path.basename(f) or os.path.basename(f) == "libtorrent.so" for f in glob.glob(f"{sp}/libtorrent*.so"))
        if has_pkg or has_so:
            sys.path.append(sp)
            try:
                import libtorrent
                sys.exit(0)
            except Exception:
                pass
sys.exit(1)
' 2>/dev/null; then
  echo "  [OK] libtorrent found"
else
  echo "  [Optional] libtorrent not found in system python (pip wheel attempted in venv on install)"
fi

if [[ "$CHECK_ONLY" -eq 1 ]]; then
  echo "==> Dependency check passed."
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
cp -R "$SRC_DIR/aether_dl" "$SRC_DIR/assets" "$SRC_DIR/requirements.txt" "$SRC_DIR/run.sh" "$SRC_DIR/README.md" "$APP_NEW/"
[[ -f "$SRC_DIR/LICENSE" ]] && cp "$SRC_DIR/LICENSE" "$APP_NEW/"
[[ -f "$SRC_DIR/NOTICE" ]] && cp "$SRC_DIR/NOTICE" "$APP_NEW/"
chmod +x "$APP_NEW/run.sh"

echo "==> Setting up Python virtual environment..."
"$PYTHON_BIN" -m venv --system-site-packages "$APP_NEW/.venv"

if [[ "$SKIP_PIP" -eq 0 ]]; then
  echo "==> Installing Python packages from requirements.txt..."
  PIP_FLAGS=("--upgrade" "--prefer-binary" "--no-input" "--disable-pip-version-check")
  REQ_CORE="$APP_NEW/.requirements-core.txt"
  grep -Ev '^[[:space:]]*(deno([[:space:]]|[<>=!~;]|$))' "$APP_NEW/requirements.txt" > "$REQ_CORE" || cp "$APP_NEW/requirements.txt" "$REQ_CORE"
  if ! "$APP_NEW/.venv/bin/pip" install "${PIP_FLAGS[@]}" -r "$REQ_CORE"; then
    rm -f "$REQ_CORE"
    echo "ERROR: pip could not install required packages (check your internet connection and retry). Existing installation was preserved." >&2
    exit 1
  fi
  rm -f "$REQ_CORE"
  # Optional binary wheels (best-effort so musl/Alpine/ARM installs still succeed)
  "$APP_NEW/.venv/bin/pip" install "${PIP_FLAGS[@]}" --only-binary=:all: deno >/dev/null 2>&1 || echo "  [Optional] deno wheel unavailable for this platform (install deno/node for YouTube JS challenges)"
  if ! "$APP_NEW/.venv/bin/python" -c "import libtorrent" 2>/dev/null; then
    "$APP_NEW/.venv/bin/pip" install "${PIP_FLAGS[@]}" --only-binary=:all: libtorrent >/dev/null 2>&1 || true
  fi
fi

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
# Rebuild venv symlinks and rewrite entry-point shebangs from APP_NEW -> APP_DIR
"$PYTHON_BIN" -m venv --system-site-packages "$APP_DIR/.venv"
"$PYTHON_BIN" - "$APP_NEW" "$APP_DIR" <<'REWRITE_SHEBANGS'
import os, sys
old_root, new_root = sys.argv[1].encode("utf-8"), sys.argv[2].encode("utf-8")
bin_dir = os.path.join(sys.argv[2], ".venv", "bin")
if os.path.isdir(bin_dir):
    for name in os.listdir(bin_dir):
        p = os.path.join(bin_dir, name)
        if not os.path.isfile(p) or os.path.islink(p):
            continue
        try:
            with open(p, "rb") as rf:
                if rf.read(2) != b"#!":
                    continue
                data = b"#!" + rf.read()
            if old_root not in data:
                continue
            lines = data.splitlines(keepends=True)
            changed = False
            if lines and old_root in lines[0]:
                lines[0] = lines[0].replace(old_root, new_root)
                changed = True
            # Handle pip/distlib two-line POSIX sh wrappers used when paths have spaces or exceed 127 bytes:
            #   #!/bin/sh
            #   '''exec' '/path/with spaces/.venv/bin/python' "$0" "$@"
            if len(lines) >= 2 and lines[0].startswith(b"#!/bin/sh") and b"exec" in lines[1] and old_root in lines[1]:
                lines[1] = lines[1].replace(old_root, new_root)
                changed = True
            if changed:
                with open(p, "wb") as wf:
                    wf.write(b"".join(lines))
        except OSError:
            pass
REWRITE_SHEBANGS

ln -sf "$APP_DIR/run.sh" "$BIN_DIR/aether-dl"
cp "$APP_DIR/assets/aether-dl.svg" "$ICON_DIR/${APP_ID}.svg"
cp "$APP_DIR/assets/aether-dl.svg" "$ICON_DIR/aether-dl.svg"
SRCASSETS="$APP_DIR/assets"
for s in 16 32 48 64 96 128 256 512; do
  mkdir -p "$ICON_ROOT/${s}x${s}/apps"
  cp "$SRCASSETS/icons/${s}.png" "$ICON_ROOT/${s}x${s}/apps/${APP_ID}.png"
done
rm -f "$ICON_ROOT/icon-theme.cache"
command -v gtk4-update-icon-cache >/dev/null 2>&1 && gtk4-update-icon-cache -f -t "$ICON_ROOT" >/dev/null 2>&1 || true
command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -f -t "$ICON_ROOT" >/dev/null 2>&1 || true
rm -f "$DESKTOP_DIR/aether-dl.desktop"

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
EXEC_APP_ESC="$(escape_desktop_exec "$APP_DIR/run.sh")"

cat > "$DESKTOP_DIR/${APP_ID}.desktop" <<DESKTOP_EOF
[Desktop Entry]
Type=Application
Name=AetherDL
GenericName=Download Manager
Comment=Universal Linux Download Manager
Exec="$EXEC_APP_ESC" %U
Icon=$APP_ID
Terminal=false
Categories=Network;FileTransfer;GTK;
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

if command -v desktop-file-validate >/dev/null 2>&1; then
  desktop-file-validate "$DESKTOP_DIR/${APP_ID}.desktop" || true
fi
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$DESKTOP_DIR" >/dev/null 2>&1 || true
if command -v kbuildsycoca6 >/dev/null 2>&1; then
  kbuildsycoca6 >/dev/null 2>&1 || true
elif command -v kbuildsycoca5 >/dev/null 2>&1; then
  kbuildsycoca5 >/dev/null 2>&1 || true
fi

INSTALLED_VER="$(sed -n 's/^APP_VERSION[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$APP_DIR/aether_dl/__init__.py" | head -n 1)"
echo ""
echo "AetherDL Version ${INSTALLED_VER:-unknown} installed successfully!"
case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *) echo "  Note: add $BIN_DIR to your PATH to run 'aether-dl' from a terminal." ;;
esac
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

# Build self-extracting .run installer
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

# Avoid pipefail SIGPIPE when tar finishes reading before tail closes
(set +o pipefail; tail -n +"$PAYLOAD_LINE" "$0" | tar -xz -C "$TMP_EXTRACT")
PKG_SUBDIR="$(set +o pipefail; find "$TMP_EXTRACT" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
if [[ -z "${PKG_SUBDIR:-}" || ! -f "$PKG_SUBDIR/install.sh" ]]; then
  echo "ERROR: Extracted installer payload is incomplete." >&2
  exit 1
fi
# Invoke through bash so installs still work when $TMPDIR (/tmp) is mounted noexec
bash "$PKG_SUBDIR/install.sh" "$@"
exit 0
__ARCHIVE_BELOW__
HEADER_EOF
cat "$TAR_PATH" >> "$RUN_PATH"
chmod +x "$RUN_PATH"

SUMS_PATH="$DIST_DIR/AetherDL-${APP_VERSION}-SHA256SUMS.txt"
(cd "$DIST_DIR" && sha256sum "$(basename "$RUN_PATH")" "$(basename "$TAR_PATH")" > "$(basename "$SUMS_PATH")")

ls -lh "$TAR_PATH" "$RUN_PATH" "$SUMS_PATH"
