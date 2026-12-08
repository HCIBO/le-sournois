#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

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
"$VPY" -m pip install -e ".[dev]"

if command -v npm >/dev/null 2>&1; then
  echo "[install] installing the Frida agent dependencies"
  (cd agent && npm install --no-fund --no-audit)
else
  echo "[install] WARNING: npm not found; the mobile agent cannot be built."
  echo "          Install: $HINT_NODE   then run ./install.sh again"
fi

command -v adb >/dev/null 2>&1 \
  || echo "[install] WARNING: adb not found. Install: $HINT_ADB"

.venv/bin/le-sournois --version >/dev/null || fail "installation finished but le-sournois does not run."

echo
echo "[install] done: $(.venv/bin/le-sournois --version)"
echo
echo "  Activate the environment in every new terminal:"
echo "      source .venv/bin/activate"
echo "  then run:"
echo "      le-sournois devices"
echo
echo "  Without activating, you can also use:  ./sournois.sh devices"
