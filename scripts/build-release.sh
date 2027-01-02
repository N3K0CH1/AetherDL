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
NO_RESTART=0
FORCE_RESTART=0

for arg in "$@"; do
  case "$arg" in
    --check) CHECK_ONLY=1 ;;
    --skip-pip) ;; # kept for backwards compatibility
    --uninstall) DO_UNINSTALL=1 ;;
    --restart) FORCE_RESTART=1 ;;
    --no-restart) NO_RESTART=1 ;;
    *)
      echo "Unknown option: $arg" >&2
      echo "Usage: $0 [--check] [--uninstall] [--restart] [--no-restart]" >&2
      exit 1
      ;;
  esac
done

# Locate running AetherDL processes launched from this installation ($APP_HOME/app or a prior
# atomic swap $APP_HOME/app.old.*). Strictly verifies UID ownership and /proc/<pid>/exe so
# unrelated processes or local dev builds are never signaled.
find_running_installed_pids() {
  local app_home_real app_dir_real uid_now pid exe_raw exe_clean inst_pid pdir
  local -a candidates=()
  local -A seen=()
  app_home_real="$(readlink -f "$APP_HOME" 2>/dev/null || printf '%s' "$APP_HOME")"
  app_dir_real="$(readlink -f "$APP_DIR" 2>/dev/null || printf '%s' "${app_home_real}/app")"
  uid_now="$(id -u)"

  if [[ -f "$APP_HOME/instance.json" ]]; then
    inst_pid="$(sed -n 's/.*"pid"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$APP_HOME/instance.json" | head -n 1 || true)"
    [[ -n "$inst_pid" ]] && candidates+=("$inst_pid")
  fi
  if command -v pgrep >/dev/null 2>&1; then
    while IFS= read -r pid; do
      [[ -n "$pid" ]] && candidates+=("$pid")
    done < <(pgrep -u "$uid_now" -x aether-dl 2>/dev/null || true)
  else
    for pdir in /proc/[0-9]*; do
      [[ -O "$pdir" ]] || continue
      candidates+=("${pdir#/proc/}")
    done
  fi

  for pid in "${candidates[@]}"; do
    [[ "$pid" =~ ^[0-9]+$ ]] || continue
    [[ "$pid" == "$$" || "$pid" == "$PPID" ]] && continue
    [[ -n "${seen[$pid]:-}" ]] && continue
    seen[$pid]=1
    [[ -d "/proc/$pid" && -O "/proc/$pid" ]] || continue
    kill -0 "$pid" 2>/dev/null || continue
    exe_raw="$(readlink "/proc/$pid/exe" 2>/dev/null || true)"
    exe_clean="${exe_raw% (deleted)}"
    case "$exe_clean" in
      "$APP_DIR/aether-dl"|"$app_dir_real/aether-dl"|"${app_home_real}/app/aether-dl"|"$APP_HOME/app.old."*"/aether-dl"|"$app_home_real/app.old."*"/aether-dl")
        printf '%s\n' "$pid"
        ;;
    esac
  done
}

is_installed_aether_pid() {
  local pid="$1"
  [[ -n "$pid" && "$pid" =~ ^[0-9]+$ && "$pid" != "$$" ]] || return 1
  [[ -d "/proc/$pid" && -O "/proc/$pid" ]] || return 1
  local app_home_real app_dir_real exe_path exe_clean
  app_home_real="$(readlink -f "$APP_HOME" 2>/dev/null || printf '%s' "$APP_HOME")"
  app_dir_real="$(readlink -f "$APP_DIR" 2>/dev/null || printf '%s' "$APP_DIR")"
  exe_path="$(readlink "/proc/$pid/exe" 2>/dev/null || true)"
  [[ -n "$exe_path" ]] || return 1
  exe_clean="${exe_path% (deleted)}"
  case "$exe_clean" in
    "$APP_DIR/aether-dl"|"$app_dir_real/aether-dl"|"${app_home_real}/app/aether-dl"|"$APP_HOME/app.old."*"/aether-dl"|"$app_home_real/app.old."*"/aether-dl")
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

stop_running_installed_pids() {
  local -a pids=("$@")
  local pid still_alive i
  [[ "${#pids[@]}" -eq 0 ]] && return 0

  echo "==> Stopping running AetherDL instance (${pids[*]})..."
  for pid in "${pids[@]}"; do
    if is_installed_aether_pid "$pid"; then
      kill -TERM "$pid" 2>/dev/null || true
    fi
  done

  # Wait up to 10s for graceful shutdown (SQLite flush, worker teardown, lock release)
  for ((i = 0; i < 50; i++)); do
    still_alive=0
    for pid in "${pids[@]}"; do
      if is_installed_aether_pid "$pid" && kill -0 "$pid" 2>/dev/null; then
        still_alive=1
        break
      fi
    done
    [[ "$still_alive" -eq 0 ]] && break
    sleep 0.2
  done

  # Escalate to SIGKILL only after re-verifying UID + /proc/<pid>/exe identity
  still_alive=0
  for pid in "${pids[@]}"; do
    if is_installed_aether_pid "$pid" && kill -0 "$pid" 2>/dev/null; then
      still_alive=1
      kill -KILL "$pid" 2>/dev/null || true
    fi
  done
  if [[ "$still_alive" -eq 1 ]]; then
    for ((i = 0; i < 10; i++)); do
      still_alive=0
      for pid in "${pids[@]}"; do
        if is_installed_aether_pid "$pid" && kill -0 "$pid" 2>/dev/null; then
          still_alive=1
          break
        fi
      done
      [[ "$still_alive" -eq 0 ]] && break
      sleep 0.2
    done
  fi

  # Remove any stale instance.json only if no live installed AetherDL owns that PID
  if [[ -f "$APP_HOME/instance.json" ]]; then
    local inst_pid
    inst_pid="$(sed -n 's/.*"pid"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$APP_HOME/instance.json" | head -n 1 || true)"
    if [[ -n "$inst_pid" ]] && ! is_installed_aether_pid "$inst_pid"; then
      if ! kill -0 "$inst_pid" 2>/dev/null || [[ ! -O "/proc/$inst_pid" ]]; then
        rm -f "$APP_HOME/instance.json"
      fi
    fi
  fi
}

uninstall_app() {
  local -a running_pids=()
  mapfile -t running_pids < <(find_running_installed_pids)
  if [[ "${#running_pids[@]}" -gt 0 ]]; then
    stop_running_installed_pids "${running_pids[@]}"
  fi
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

RUNNING_PIDS=()
mapfile -t RUNNING_PIDS < <(find_running_installed_pids)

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
APP_HOME_REAL="$(readlink -f "$APP_HOME" 2>/dev/null || printf '%s' "$APP_HOME")"
APP_DIR_REAL="$(readlink -f "$APP_DIR" 2>/dev/null || printf '%s' "${APP_HOME_REAL}/app")"
UID_NOW="$(id -u)"
UNINST_CANDIDATES=()
if [[ -f "$APP_HOME/instance.json" ]]; then
  INST_PID="$(sed -n 's/.*"pid"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$APP_HOME/instance.json" | head -n 1 || true)"
  [[ -n "$INST_PID" ]] && UNINST_CANDIDATES+=("$INST_PID")
fi
if command -v pgrep >/dev/null 2>&1; then
  while IFS= read -r pid; do
    [[ -n "$pid" ]] && UNINST_CANDIDATES+=("$pid")
  done < <(pgrep -u "$UID_NOW" -x aether-dl 2>/dev/null || true)
else
  for pdir in /proc/[0-9]*; do
    [[ -O "$pdir" ]] || continue
    UNINST_CANDIDATES+=("${pdir#/proc/}")
  done
fi
declare -A UNINST_SEEN=()
for pid in "${UNINST_CANDIDATES[@]}"; do
  [[ "$pid" =~ ^[0-9]+$ ]] || continue
  [[ -n "${UNINST_SEEN[$pid]:-}" ]] && continue
  UNINST_SEEN[$pid]=1
  [[ -d "/proc/$pid" && -O "/proc/$pid" ]] || continue
  kill -0 "$pid" 2>/dev/null || continue
  exe_clean="$(readlink "/proc/$pid/exe" 2>/dev/null || true)"
  exe_clean="${exe_clean% (deleted)}"
  case "$exe_clean" in
    "$APP_DIR/aether-dl"|"$APP_DIR_REAL/aether-dl"|"${APP_HOME_REAL}/app/aether-dl"|"$APP_HOME/app.old."*"/aether-dl"|"$APP_HOME_REAL/app.old."*"/aether-dl")
      kill -TERM "$pid" 2>/dev/null || true
      for _ in $(seq 1 50); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.2
      done
      kill -0 "$pid" 2>/dev/null && kill -KILL "$pid" 2>/dev/null || true
      ;;
  esac
done
if [[ -f "$APP_HOME/instance.json" ]]; then
  inst_alive=0
  if command -v flock >/dev/null 2>&1 && [[ -f "$APP_HOME/instance.lock" ]]; then
    if ! flock -n "$APP_HOME/instance.lock" true 2>/dev/null; then
      inst_alive=1
    fi
  else
    inst_pid="$(sed -n 's/.*"pid"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$APP_HOME/instance.json" | head -n 1 || true)"
    if [[ -n "$inst_pid" && -d "/proc/$inst_pid" && -O "/proc/$inst_pid" ]] && kill -0 "$inst_pid" 2>/dev/null; then
      inst_exe="$(readlink "/proc/$inst_pid/exe" 2>/dev/null || true)"
      inst_exe="${inst_exe% (deleted)}"
      case "$inst_exe" in
        */aether-dl) inst_alive=1 ;;
      esac
    fi
  fi
  if [[ "$inst_alive" -eq 0 ]]; then
    rm -f "$APP_HOME/instance.json"
  fi
fi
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

RESTARTED_MSG=""
if [[ "${#RUNNING_PIDS[@]}" -gt 0 ]]; then
  stop_running_installed_pids "${RUNNING_PIDS[@]}"
elif [[ "$FORCE_RESTART" -eq 1 ]]; then
  # When self-updating from a portable or local build outside $APP_DIR, the exiting process
  # may still hold $APP_HOME/instance.lock during graceful teardown. Wait up to 10s so the
  # newly installed binary acquires SingleInstanceGuard cleanly instead of timing out.
  for _ in $(seq 1 50); do
    if command -v flock >/dev/null 2>&1 && [[ -f "$APP_HOME/instance.lock" ]]; then
      if flock -n "$APP_HOME/instance.lock" true 2>/dev/null; then
        break
      fi
    elif [[ -f "$APP_HOME/instance.json" ]]; then
      inst_pid="$(sed -n 's/.*"pid"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$APP_HOME/instance.json" | head -n 1 || true)"
      if [[ -z "$inst_pid" || ! -d "/proc/$inst_pid" || ! -O "/proc/$inst_pid" ]] || ! kill -0 "$inst_pid" 2>/dev/null; then
        break
      fi
      inst_exe="$(readlink "/proc/$inst_pid/exe" 2>/dev/null || true)"
      inst_exe="${inst_exe% (deleted)}"
      case "$inst_exe" in
        */aether-dl) ;;
        *) break ;;
      esac
    else
      break
    fi
    sleep 0.2
  done
fi
if [[ ("${#RUNNING_PIDS[@]}" -gt 0 || "$FORCE_RESTART" -eq 1) ]]; then
  if [[ "$NO_RESTART" -eq 0 && ( -n "${DISPLAY:-}" || -n "${WAYLAND_DISPLAY:-}" ) ]]; then
    echo "==> Relaunching ${INSTALLED_VER}..."
    if command -v setsid >/dev/null 2>&1; then
      (cd "$HOME" && setsid "$APP_DIR/aether-dl" </dev/null >/dev/null 2>&1 &)
    else
      (cd "$HOME" && nohup "$APP_DIR/aether-dl" </dev/null >/dev/null 2>&1 &)
    fi
    if [[ "${#RUNNING_PIDS[@]}" -gt 0 ]]; then
      RESTARTED_MSG="  Restarted running instance cleanly into ${INSTALLED_VER}."
    else
      RESTARTED_MSG="  Launched ${INSTALLED_VER} cleanly after upgrade."
    fi
  elif [[ "$NO_RESTART" -eq 1 && "${#RUNNING_PIDS[@]}" -gt 0 ]]; then
    RESTARTED_MSG="  Stopped previous running instance (--no-restart set; relaunch manually)."
  elif [[ "${#RUNNING_PIDS[@]}" -gt 0 ]]; then
    RESTARTED_MSG="  Stopped previous running instance (no GUI display session detected; relaunch from your desktop)."
  fi
fi

echo ""
echo "${INSTALLED_VER} installed successfully!"
[[ -n "$RESTARTED_MSG" ]] && echo "$RESTARTED_MSG"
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
