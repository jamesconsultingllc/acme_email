#!/usr/bin/env bash
# Starts ACME Email S/MIME on macOS and Linux.
#
# macOS: double-click launch-gui.command in Finder. Linux: run "bash launch-gui.sh"
# once from a terminal. Either way it then adds "ACME Email S-MIME" to
# Applications (macOS) or the applications menu (Linux), which you can pin to the
# Dock or your favourites and use from then on.
#
# The first time, it asks where to keep certificates and private keys and
# remembers the answer; "--choose-folder" asks again. It sets up a private Python
# environment and installs this checkout into it (again only when the
# dependencies change). The interface then runs in the background, with an icon
# in the menu bar or system tray to open or stop it, and opens in your browser
# already signed in. If it is already running, the launcher just opens it again.
# "--uninstall" stops it and removes the menu entry, settings and Python
# environment; your certificates and this checkout are kept.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
title='ACME Email S/MIME'
if [ "$(uname -s)" = Darwin ]; then
  mac=1
  support="$HOME/Library/Application Support/acme-email"
  # Apps started from the Dock get a minimal PATH; add the usual Python locations.
  export PATH="/opt/homebrew/bin:/usr/local/bin:/Library/Frameworks/Python.framework/Versions/Current/bin:$PATH"
else
  mac=
  support="${XDG_DATA_HOME:-$HOME/.local/share}/acme-email"
fi
support_path="$support"
# Beside the settings folder, not in it, so that uninstalling never deletes a lock
# another launcher is waiting for.
lock_file="$support.lock"
set_paths() {
  support="$(cd "$support_path" 2>/dev/null && pwd -P)" || support="$support_path"
  venv="$support/venv"
  stamp="$venv/acme-email-install.txt"
  setting="$support/storage-dir"
  running="$support/running-url"
  install_log="$support/install.log"
}
set_paths
mac_app="$HOME/Applications/ACME Email S-MIME.app"
url_re='^http://127\.0\.0\.1:([0-9]+)/signin/[A-Za-z0-9_-]+$'

has() { command -v "$1" >/dev/null 2>&1; }
graphical() { [ -n "$mac" ] || [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; }

# Messages go to the terminal, or to a notification or dialog when the launcher
# was started from the Dock or the applications menu.
tell() {
  if [ -t 1 ]; then
    printf '%s\n' "$1"
  elif [ -n "$mac" ]; then
    osascript -e 'on run argv' -e 'display notification (item 1 of argv) with title "ACME Email S/MIME"' \
      -e 'end run' "$1" >/dev/null 2>&1 || true
  elif has notify-send; then
    notify-send "$title" "$1" >/dev/null 2>&1 || true
  fi
}

fail() {
  if [ -t 1 ]; then
    printf '\n%s\n' "$1" >&2
    if [ -t 0 ]; then read -r -p 'Press Return to close.' _ || true; fi
  elif [ -n "$mac" ]; then
    osascript -e 'on run argv' -e 'display alert "ACME Email S/MIME" message (item 1 of argv) as critical' \
      -e 'end run' "$1" >/dev/null 2>&1 || true
  elif graphical && has zenity; then
    zenity --error --no-markup --title="$title" --text="$1" >/dev/null 2>&1 || true
  elif graphical && has kdialog; then
    kdialog --title "$title" --error "$1" >/dev/null 2>&1 || true
  elif has notify-send; then
    notify-send -u critical "$title" "$1" >/dev/null 2>&1 || true
  fi
  exit 1
}

fail_with_log() {
  if [ -t 1 ] && [ -f "$2" ]; then
    printf '\nLast lines of %s:\n' "$2" >&2
    tail -n 20 "$2" | sed -E 's#/signin/[A-Za-z0-9_-]+#/signin/...#' >&2
  fi
  fail "$1"
}

python_ok() {
  "$1" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1
}

find_python() {
  # The first Python 3.10+ that can create virtual environments; Debian and
  # Ubuntu leave that out of the system Python unless python3-venv is installed.
  local candidate path
  for candidate in python3.14 python3.13 python3.12 python3.11 python3.10 python3; do
    has "$candidate" || continue
    path="$(command -v "$candidate")"
    if python_ok "$path" && "$path" -c 'import ensurepip, venv' >/dev/null 2>&1; then
      printf '%s\n' "$path"
      return 0
    fi
  done
  return 1
}

install_mac_app() {
  local app="$mac_app" exe launcher tmp size
  exe="$app/Contents/MacOS/acme-email"
  launcher="#!/bin/bash
exec /bin/bash $(printf '%q' "$repo/launch-gui.sh") \"\$@\""
  mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
  if [ "$(cat "$exe" 2>/dev/null)" != "$launcher" ]; then
    printf '%s\n' "$launcher" > "$exe"
    chmod 755 "$exe"
  fi
  if [ ! -f "$app/Contents/Info.plist" ]; then
    cat > "$app/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>ACME Email S-MIME</string>
  <key>CFBundleDisplayName</key><string>ACME Email S/MIME</string>
  <key>CFBundleIdentifier</key><string>local.acme-email.launcher</string>
  <key>CFBundleExecutable</key><string>acme-email</string>
  <key>CFBundleIconFile</key><string>icon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>LSUIElement</key><true/>
</dict>
</plist>
EOF
  fi
  if [ ! -f "$app/Contents/Resources/icon.icns" ]; then
    tmp="$(mktemp -d)"
    mkdir "$tmp/icon.iconset"
    for size in 16 32 128 256 512; do
      sips -z "$size" "$size" "$repo/certbot_castle/gui/static/icon.png" \
        --out "$tmp/icon.iconset/icon_${size}x${size}.png" >/dev/null
      if [ "$size" -lt 512 ]; then
        sips -z $((size * 2)) $((size * 2)) "$repo/certbot_castle/gui/static/icon.png" \
          --out "$tmp/icon.iconset/icon_${size}x${size}@2x.png" >/dev/null
      fi
    done
    iconutil -c icns "$tmp/icon.iconset" -o "$app/Contents/Resources/icon.icns"
    rm -rf "$tmp"
    touch "$app"
  fi
}

install_menu_entry() {
  local apps="${XDG_DATA_HOME:-$HOME/.local/share}/applications" entry
  case "$repo" in
    *[\"\`\$\\%]*)
      tell 'The program folder name contains special characters, so no menu entry was added.'
      return 0 ;;
  esac
  entry="[Desktop Entry]
Type=Application
Name=ACME Email S/MIME
Comment=Request, renew and revoke S/MIME email certificates
Exec=bash \"$repo/launch-gui.sh\"
Icon=$repo/certbot_castle/gui/static/icon.png
Terminal=false
Categories=Network;Email;
StartupNotify=false"
  mkdir -p "$apps"
  if [ "$(cat "$apps/acme-email-smime.desktop" 2>/dev/null)" != "$entry" ]; then
    printf '%s\n' "$entry" > "$apps/acme-email-smime.desktop"
  fi
}

# The link of the interface that is running; fails when there is none. The
# interface's own helper checks that the server holding the link really is
# ACME Email, without sending it the secret.
running_url() {
  local url
  [ -x "$venv/bin/python" ] || return 1
  url="$("$venv/bin/python" -m certbot_castle.gui.instance check "$running" 2>/dev/null)" || return 1
  [[ $url =~ $url_re ]] || return 1
  printf '%s' "$url"
}

# Takes an exclusive lock on file descriptor $1 without waiting; fails when another
# process holds it. The lock lasts until every copy of the descriptor is closed.
try_lock_fd() {
  if has flock; then
    flock -n "$1"
  elif has perl; then
    perl -MFcntl=:flock -e 'open(my $f, ">&=", $ARGV[0]) or exit 2; flock($f, LOCK_EX | LOCK_NB) or exit 1' "$1"
  elif has python3; then
    python3 -c 'import fcntl, sys; fcntl.flock(int(sys.argv[1]), fcntl.LOCK_EX | fcntl.LOCK_NB)' "$1" 2>/dev/null
  else
    return 2
  fi
}

# One launcher at a time, so two cannot install or start the interface at once. The
# lock belongs to descriptor 9, so it ends with this launcher even if it crashes;
# long-running children are started with 9>&- so they do not keep it.
take_lock() {
  mkdir -p "$(dirname "$lock_file")"
  exec 9>>"$lock_file"
  for _ in $(seq 600); do
    if try_lock_fd 9; then return 0; fi
    sleep 0.2
  done
  fail 'Another ACME Email launcher is still busy. Try again in a moment.'
}

# Whether no interface runs: a running one locks this file for as long as it runs.
# Works even when the Python environment is broken.
interface_stopped() {
  local free=1
  [ -e "$running.lock" ] || return 0
  exec 8>>"$running.lock"
  if try_lock_fd 8; then free=0; fi
  exec 8>&-
  return "$free"
}

confirm() {
  local answer
  if [ -t 0 ] && [ -t 1 ]; then
    printf '%s\n' "$1"
    read -r -p 'Remove it? [y/N] ' answer || return 1
    case "$answer" in [yY]*) return 0 ;; *) return 1 ;; esac
  elif [ -n "$mac" ]; then
    osascript -e 'on run argv' \
      -e 'display dialog (item 1 of argv) buttons {"Cancel", "Remove"} default button "Cancel" cancel button "Cancel" with title "ACME Email S/MIME"' \
      -e 'end run' "$1" >/dev/null 2>&1
  elif graphical && has zenity; then
    zenity --question --no-markup --title="$title" --text="$1" >/dev/null 2>&1
  elif graphical && has kdialog; then
    kdialog --title "$title" --yesno "$1" >/dev/null 2>&1
  else
    fail 'Run "bash launch-gui.sh --uninstall" from a terminal to confirm.'
  fi
}

# Removes only the files install_mac_app wrote, so nothing else kept in the bundle is lost.
remove_mac_app() {
  [ -d "$mac_app" ] || return 0
  rm -f "$mac_app/Contents/MacOS/acme-email" "$mac_app/Contents/Info.plist" \
    "$mac_app/Contents/Resources/icon.icns" "$mac_app/Contents/.DS_Store" "$mac_app/.DS_Store"
  rmdir "$mac_app/Contents/MacOS" "$mac_app/Contents/Resources" "$mac_app/Contents" "$mac_app" 2>/dev/null ||
    tell "$mac_app also holds other files, so it was kept."
}

uninstall() {
  local folder='' kept code=0 entry real_folder key
  # Deleting through the link would delete another folder and all it holds.
  [ ! -L "$support_path" ] ||
    fail "$support_path is a link to another folder. Nothing was removed; delete the link yourself."
  [ ! -f "$setting" ] || folder="$(cat "$setting")"
  kept="Your certificates and private keys${folder:+ in $folder} are kept, and so is the program folder $repo."
  if [ -n "$mac" ]; then
    entry="$mac_app"
  else
    entry="${XDG_DATA_HOME:-$HOME/.local/share}/applications/acme-email-smime.desktop"
  fi
  if ! confirm "Remove ACME Email from this computer? This stops it if it is running, and removes $entry and its settings and private Python environment in $support. $kept"; then
    tell 'Nothing was removed.'
    return 0
  fi
  # Never delete certificates or the program, wherever links make them appear to be.
  # rm and find do not follow links inside the folder.
  case "$repo/" in
    "$support/"*) fail "The program folder $repo is inside $support, so nothing was removed." ;;
  esac
  real_folder="$( [ -n "$folder" ] && cd "$folder" 2>/dev/null && pwd -P)" || real_folder=''
  case "$real_folder/" in
    "$support/"*) fail "Your certificate folder $folder is inside $support, so nothing was removed. Move your certificates under Certificate folder in ACME Email first." ;;
  esac
  key="$([ ! -d "$support" ] || find "$support" -path "$venv" -prune -o -type f \( -name '*key*.pem' -o -name '*.pfx' \
    -o -name '*.p12' -o -name '*.key' \) -print 2>/dev/null | head -n 1 || true)"
  [ -z "$key" ] || fail "$support holds private keys, such as $key, so nothing was removed. Move them out first."
  if [ -x "$venv/bin/python" ]; then
    "$venv/bin/python" -m certbot_castle.gui.instance stop "$running" >/dev/null 2>&1 || code=$?
  else
    code=1
  fi
  [ "$code" != 2 ] ||
    fail 'A certificate request, renewal or revocation is still running in ACME Email. Wait for it to finish, then try again.'
  # Without a working helper, the interface's lock still shows whether it runs.
  if [ "$code" != 0 ] && ! interface_stopped; then
    fail 'ACME Email did not stop. Stop it from its icon or the Stop button in the page, then try again.'
  fi
  if [ -n "$mac" ]; then
    remove_mac_app
  else
    rm -f "$entry"
  fi
  rm -rf "$support"
  tell "ACME Email was removed. $kept To remove the program too, delete that folder."
}

open_url() {
  if [ -n "$mac" ]; then
    open "$1" 9>&-
  elif has xdg-open; then
    (xdg-open "$1" >/dev/null 2>&1 9>&- &)
  else
    printf 'Open this link in your browser: %s\n' "$1"
  fi
}

folder_problem() {
  case "$1/" in
    "$repo/"*) echo 'Choose a folder outside the program folder, so private keys can never be committed by accident.' ;;
    "$support/"*) echo "Choose a folder outside $support; the launcher keeps its own files there." ;;
  esac
}

choose_folder() {
  local prompt='Choose the folder for your S/MIME certificates and private keys. Keep it private and backed up.'
  local answer
  [ -z "$1" ] || prompt="$1 $prompt"
  if [ -n "$mac" ]; then
    osascript -e 'on run argv' \
      -e 'POSIX path of (choose folder with prompt (item 1 of argv) default location (path to home folder))' \
      -e 'end run' "$prompt" 2>/dev/null || true
  elif graphical && has zenity; then
    zenity --file-selection --directory --title="$prompt" --filename="$HOME/" 2>/dev/null || true
  elif graphical && has kdialog; then
    kdialog --title "$prompt" --getexistingdirectory "$HOME" 2>/dev/null || true
  elif [ -t 0 ]; then
    printf '%s\nFolder (created if needed) [%s]: ' "$prompt" "$HOME/acme-email" >&2
    read -r answer || true
    answer="${answer:-$HOME/acme-email}"
    # shellcheck disable=SC2088  # matches the ~ the user typed
    case "$answer" in
      '~') answer="$HOME" ;;
      '~/'*) answer="$HOME/${answer#'~/'}" ;;
    esac
    mkdir -p -- "$answer" && printf '%s\n' "$answer"
  fi
}

# Sets $dir to the certificate folder: the remembered one, or a newly chosen one.
storage_folder() {
  local problem=''
  dir=''
  if [ "$choose" = 0 ] && [ -f "$setting" ]; then
    dir="$(cat "$setting")"
    if [ -n "$dir" ] && [ ! -d "$dir" ]; then
      problem="The certificate folder $dir no longer exists."
      dir=''
    elif [ -n "$dir" ]; then
      # Compared where it really is, so a link cannot hide which folder it is.
      dir="$(cd "$dir" 2>/dev/null && pwd -P)" || dir=''
      problem="$(folder_problem "$dir")"
      [ -z "$problem" ] || dir=''
    fi
  fi
  while [ -z "$dir" ]; do
    dir="$(choose_folder "$problem")"
    [ -n "$dir" ] || fail 'No folder was chosen, so ACME Email was not started.'
    dir="$(cd "$dir" 2>/dev/null && pwd -P)" || fail 'The chosen folder could not be opened.'
    problem="$(folder_problem "$dir")"
    [ -z "$problem" ] || dir=''
  done
  printf '%s\n' "$dir" > "$setting"
}

install_environment() {
  local python want have
  if [ -d "$venv" ] && ! python_ok "$venv/bin/python"; then
    tell 'The private Python environment is missing or broken; recreating it.'
    rm -rf "$venv"
  fi
  if [ ! -d "$venv" ]; then
    python="$(find_python)" || fail 'Python 3.10 or newer is required. Install it from https://www.python.org/downloads/ or your package manager (on Debian or Ubuntu also install python3-venv), then start the launcher again.'
    tell "Creating a private Python environment in $venv"
    if ! "$python" -m venv "$venv" >"$install_log" 2>&1; then
      rm -rf "$venv"
      fail_with_log 'Could not create the Python environment.' "$install_log"
    fi
  fi
  want="$("$venv/bin/python" -c 'import hashlib, sys; print(",".join(hashlib.sha256(open(p, "rb").read()).hexdigest() for p in sys.argv[1:]))' \
    "$repo/pyproject.toml" "$repo/setup.py")|$repo|tray"
  have="$(cat "$stamp" 2>/dev/null || true)"
  if [ "$have" != "$want" ]; then
    tell 'Installing ACME Email and its dependencies. The first time this can take a few minutes.'
    "$venv/bin/python" -m pip install --disable-pip-version-check -e "${repo}[tray]" >"$install_log" 2>&1 ||
      fail_with_log "Installing ACME Email failed. The details are in $install_log." "$install_log"
    printf '%s' "$want" > "$stamp"
  fi
}

choose=0
remove=0
for arg in "$@"; do
  case "$arg" in
    --choose-folder) choose=1 ;;
    --uninstall) remove=1 ;;
    *) fail "Unknown option $arg. The options are --choose-folder and --uninstall." ;;
  esac
done

take_lock
if [ "$remove" = 1 ]; then
  uninstall
  exit 0
fi
mkdir -p "$support_path"
set_paths

if [ -n "$mac" ]; then
  install_mac_app || tell 'Could not add ACME Email to your Applications folder.'
else
  install_menu_entry || tell 'Could not add ACME Email to the applications menu.'
fi

if url="$(running_url)"; then
  [ "$choose" = 0 ] ||
    fail 'ACME Email is running. Stop it from its icon or the Stop button in the page first, then choose the folder again. You can also change the folder in ACME Email itself, under Certificate folder.'
  open_url "$url"
  exit 0
fi

storage_folder
install_environment

log="$dir/logs/gui.log"
mkdir -p "$dir/logs"
cd "$repo"
# nohup keeps it running after the terminal window closes.
nohup "$venv/bin/python" "$repo/gui.py" -c "$dir" -w "$dir/work" -l "$dir/logs" --tray --no-open \
  --url-file "$running" --folder-setting "$setting" --log-file "$log" </dev/null >/dev/null 2>&1 9>&- &
pid=$!

# A link left by an interface that crashed is ignored, because it does not answer.
url=''
for _ in $(seq 300); do
  url="$(running_url)" && break
  url=''
  kill -0 "$pid" 2>/dev/null || break
  sleep 0.3
done
[ -n "$url" ] || fail_with_log 'ACME Email did not start. Its log file shows why.' "$log"
open_url "$url"
tell 'ACME Email is running. Use its icon in the menu bar or system tray, or the Stop button in the page, to stop it.'
