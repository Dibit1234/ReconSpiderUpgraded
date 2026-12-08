#!/usr/bin/env bash
# Install ReconSpiderUpgraded as a command you can run from any terminal
# (Linux, macOS, Kali, WSL). No root needed.
#
#   ./setup.sh               install / update
#   ./setup.sh --uninstall   remove the command and its environment
#   ./setup.sh --no-images   skip Pillow (image EXIF fallback)
#
# Creates a private virtual environment in ~/.local/share/reconspiderupgraded,
# installs the requirements and this project in editable mode (a `git pull`
# here updates the command), and links `ReconSpiderUpgraded` and `reconspider`
# into ~/.local/bin.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOME_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/reconspiderupgraded"
VENV="$HOME_DIR/venv"
BIN="$HOME/.local/bin"
CMDS=(ReconSpiderUpgraded reconspider)
IMAGES=1

step() { printf '\033[36m==> %s\033[0m\n' "$*"; }
ok()   { printf '\033[32m    %s\033[0m\n' "$*"; }
warn() { printf '\033[33m    %s\033[0m\n' "$*"; }
die()  { printf '\033[31m%s\033[0m\n' "$*" >&2; exit 1; }

for arg in "$@"; do
  case "$arg" in
    --uninstall)
      step "Removing ReconSpiderUpgraded"
      for c in "${CMDS[@]}"; do
        # only remove our own links, never an unrelated file of the same name
        if [ -L "$BIN/$c" ] && [[ "$(readlink "$BIN/$c")" == "$VENV/"* ]]; then rm -f "$BIN/$c"; fi
      done
      rm -rf "$HOME_DIR"
      ok "Removed. Your project folder and scan results were not touched."
      exit 0 ;;
    --no-images) IMAGES=0 ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
    *) die "unknown option: $arg (try --help)" ;;
  esac
done

step "Looking for Python 3.9 or newer"
PY=""
for c in python3 python; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null; then
    PY="$(command -v "$c")"; break
  fi
done
[ -n "$PY" ] || die "Python 3.9+ not found. Install it (e.g. sudo apt install python3 python3-venv) and run this again."
ok "$PY ($("$PY" --version 2>&1))"

step "Creating environment in $VENV"
mkdir -p "$HOME_DIR"
if [ ! -x "$VENV/bin/python" ]; then
  if ! "$PY" -m venv "$VENV" 2>/tmp/rsu-venv.err; then
    rm -rf "$VENV"
    cat /tmp/rsu-venv.err >&2
    die "Could not create a virtual environment. On Debian/Ubuntu/Kali: sudo apt install python3-venv"
  fi
else
  ok "already there, updating it"
fi

step "Installing requirements (this can take a minute the first time)"
"$VENV/bin/python" -m pip install --quiet --disable-pip-version-check --upgrade pip setuptools wheel
if [ "$IMAGES" = 1 ]; then TARGET="$REPO[images]"; else TARGET="$REPO"; fi
"$VENV/bin/python" -m pip install --quiet --disable-pip-version-check --editable "$TARGET" \
  || die "Installing failed (see pip output above)."
ok "scrapy, pypdf, xlrd$([ "$IMAGES" = 1 ] && echo ', pillow') and ReconSpiderUpgraded installed"

step "Adding the ReconSpiderUpgraded command"
mkdir -p "$BIN"
for c in "${CMDS[@]}"; do
  [ -x "$VENV/bin/$c" ] || die "launcher $VENV/bin/$c was not created"
  ln -sf "$VENV/bin/$c" "$BIN/$c"
done
ok "linked into $BIN"

case ":$PATH:" in
  *":$BIN:"*) ok "$BIN is on your PATH" ;;
  *)
    line='export PATH="$HOME/.local/bin:$PATH"'
    rcs=()
    [ -f "$HOME/.bashrc" ] && rcs+=("$HOME/.bashrc")
    [ -f "$HOME/.zshrc" ] && rcs+=("$HOME/.zshrc")   # Kali and macOS default to zsh
    [ ${#rcs[@]} -eq 0 ] && rcs+=("$HOME/.profile")
    for rc in "${rcs[@]}"; do
      if ! grep -qsF "$line" "$rc"; then
        printf '\n# added by ReconSpiderUpgraded setup\n%s\n' "$line" >> "$rc"
        ok "added $BIN to PATH in $rc"
      fi
    done
    export PATH="$BIN:$PATH" ;;
esac

step "Checking"
"$BIN/ReconSpiderUpgraded" --version || die "the installed command did not run"

if command -v exiftool >/dev/null 2>&1; then
  ok "exiftool found (used by --files-images)"
else
  warn "Optional: install ExifTool for richer image metadata (sudo apt install libimage-exiftool-perl / brew install exiftool)"
fi

echo
printf '\033[32mDone.\033[0m Open a new terminal (or run: export PATH="$HOME/.local/bin:$PATH") and try:\n'
echo "    ReconSpiderUpgraded              (shows example scans)"
echo "    ReconSpiderUpgraded example.com"
echo
echo "To update later: git pull in this folder (no reinstall needed)."
echo "To remove:       ./setup.sh --uninstall"
