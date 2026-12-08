#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
HERE="$(pwd)"

fail() { echo "[install] ERROR: $*" >&2; exit 1; }

if [ "$(uname -s)" = "Darwin" ]; then
  HINT_PY="brew install python"
  HINT_NODE="brew install node"
  HINT_ADB="brew install --cask android-platform-tools"
else
  HINT_PY="sudo apt install python3 python3-venv python3-pip"
  HINT_NODE="sudo apt install nodejs npm"
  HINT_ADB="sudo apt install adb"
fi

if [ "$(id -u)" = "0" ] && [ -n "${SUDO_USER:-}" ] && [ -n "$(find "$HOME" -maxdepth 0 ! -user 0 2>/dev/null)" ]; then
  fail "do not run install.sh with sudo. Run it as your normal user:  ./install.sh
       If a previous sudo run left root-owned files, first run:
           sudo chown -R $SUDO_USER \"$HERE\""
fi

NOT_MINE="$(find . ! -user "$(id -u)" -print 2>/dev/null | head -n 1 || true)"
if [ -n "$NOT_MINE" ]; then
  fail "files in this folder belong to another user (for example $NOT_MINE),
       usually because the repo was cloned or installed with sudo. Fix it once with:
           sudo chown -R $(id -un) \"$HERE\"
       then run ./install.sh again (without sudo)."
fi

PY="${PYTHON:-python3}"
command -v "$PY" >/dev/null 2>&1 || fail "python3 not found. Install it: $HINT_PY"

"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' \
  || fail "Python 3.10+ required (found $("$PY" -V 2>&1)). Install a newer one: $HINT_PY  (or choose one: PYTHON=/path/to/python3.12 ./install.sh)"

if [ ! -x .venv/bin/python ]; then
  echo "[install] creating virtualenv in .venv"
  if ! "$PY" -m venv .venv; then
    rm -rf .venv
    fail "could not create a virtualenv. Install: $HINT_PY   then run ./install.sh again"
  fi
fi

VPY=.venv/bin/python
echo "[install] upgrading pip"
"$VPY" -m pip install --quiet --upgrade pip setuptools wheel

echo "[install] installing le-sournois and its dependencies (this can take a few minutes)"
"$VPY" -m pip install --quiet -e ".[dev]"

if command -v npm >/dev/null 2>&1; then
  echo "[install] installing the Frida agent dependencies"
  (cd agent && npm install --no-fund --no-audit --silent)
else
  echo "[install] WARNING: npm not found; the mobile agent cannot be built."
  echo "          Install: $HINT_NODE   then run ./install.sh again"
fi

command -v adb >/dev/null 2>&1 \
  || echo "[install] WARNING: adb not found. Install: $HINT_ADB"

.venv/bin/le-sournois --version >/dev/null || fail "installation finished but le-sournois does not run."

BIN_DIR="$HOME/.local/bin"
mkdir -p "$BIN_DIR"
ln -sf "$HERE/.venv/bin/le-sournois" "$BIN_DIR/le-sournois"
echo "[install] linked $BIN_DIR/le-sournois -> $HERE/.venv/bin/le-sournois"

NEW_TERMINAL=""
case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *)
    case "$(basename "${SHELL:-}")" in
      zsh)  RC="$HOME/.zshrc" ;;
      bash) if [ "$(uname -s)" = "Darwin" ]; then RC="$HOME/.bash_profile"; else RC="$HOME/.bashrc"; fi ;;
      *)    RC="$HOME/.profile" ;;
    esac
    LINE='export PATH="$HOME/.local/bin:$PATH"'
    if ! grep -qsF "$LINE" "$RC"; then
      printf '\n%s\n' "$LINE" >> "$RC"
      echo "[install] added $BIN_DIR to PATH in $RC"
    fi
    NEW_TERMINAL="yes"
    ;;
esac

echo
echo "[install] done: $(.venv/bin/le-sournois --version)"
echo
if [ -n "$NEW_TERMINAL" ]; then
  echo "  Open a new terminal (or run:  export PATH=\"\$HOME/.local/bin:\$PATH\"), then:"
else
  echo "  Run from any folder, no activation needed:"
fi
echo "      le-sournois devices"
