#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
HERE="$(pwd)"
ME="$(id -un)"

say()  { echo "[install] $*"; }
warn() { echo "[install] WARNING: $*" >&2; }
fail() { echo "[install] ERROR: $*" >&2; exit 1; }

NATIVE="cryptography,bcrypt,argon2-cffi-bindings,brotli,pylsqpack,mitmproxy-rs,mitmproxy-linux,mitmproxy-macos,pyyaml,cffi,markupsafe,greenlet,aioquic,frida,playwright,tornado,zstandard,backports-zstd"
PIP_FLAGS=(--prefer-binary --only-binary "$NATIVE" --config-settings editable_mode=compat)

if [ "$(uname -s)" = "Darwin" ]; then
  OS=mac
  HINT_PY="brew install python@3.13"
  HINT_NODE="brew install node"
  HINT_ADB="brew install --cask android-platform-tools"
else
  OS=linux
  HINT_PY="sudo apt install python3 python3-venv python3-pip"
  HINT_NODE="sudo apt install nodejs npm"
  HINT_ADB="sudo apt install adb"
fi

if [ "$(id -u)" = "0" ] && [ -n "${SUDO_USER:-}" ] && [ -n "$(find "$HOME" -maxdepth 0 ! -user 0 2>/dev/null)" ]; then
  fail "do not run install.sh with sudo. Run it as your normal user:  ./install.sh
       If a previous sudo run left root-owned files, first run:
           sudo chown -R $SUDO_USER \"$HERE\""
fi

FIX=()
BAD=""
while IFS= read -r f; do
  [ -w "$f" ] || { BAD="$f"; break; }
done < <(find . -maxdepth 2 ! -path './.git/*' 2>/dev/null)
[ -z "$BAD" ] || FIX+=("$HERE")

for d in "$HOME/.cache" "$HOME/.local"; do
  if [ -e "$d" ] && [ ! -w "$d" ]; then FIX+=("$d"); fi
done
for d in "$HOME/.cache/pip" "$HOME/.cache/le-sournois" "$HOME/.npm" "$HOME/.local/bin" \
         "$HOME/.le-sournois" "$HOME/Library/Caches/pip" "$HOME/Library/Caches/puccinialin" \
         "$HOME/Library/Caches/ms-playwright" "$HOME/.cache/ms-playwright"; do
  if [ -e "$d" ]; then
    BAD="$(find "$d" ! -user "$(id -u)" -print 2>/dev/null | head -n 1 || true)"
    if [ -n "$BAD" ] || [ ! -w "$d" ]; then FIX+=("$d"); fi
  fi
done

if [ "${#FIX[@]}" -gt 0 ]; then
  CMD="sudo chown -R $ME"
  for d in "${FIX[@]}"; do CMD="$CMD \"$d\""; done
  {
    echo "[install] ERROR: some files are owned by another user (usually left over from running"
    echo "       git clone or install.sh with sudo):"
    for d in "${FIX[@]}"; do echo "         $d"; done
    echo "       Fix them all at once with:"
    echo
    echo "           $CMD"
    echo
    echo "       then run ./install.sh again (without sudo)."
  } >&2
  exit 1
fi

py_ok() {
  "$1" - <<'PY' >/dev/null 2>&1
import sys, venv, ensurepip
sys.exit(0 if sys.version_info >= (3, 12) else 1)
PY
}

PY=""
if [ -n "${PYTHON:-}" ]; then
  command -v "$PYTHON" >/dev/null 2>&1 || fail "PYTHON=$PYTHON not found."
  py_ok "$PYTHON" || fail "PYTHON=$PYTHON must be Python 3.12+ with the venv module."
  PY="$PYTHON"
else
  for c in python3.13 python3.12 python3.14 python3 python3.15; do
    if command -v "$c" >/dev/null 2>&1 && py_ok "$c"; then PY="$c"; break; fi
  done
fi
if [ -z "$PY" ]; then
  FOUND="$(python3 -V 2>&1 || echo none)"
  fail "Python 3.12+ with the venv module is required (python3: $FOUND).
       Install it:  $HINT_PY
       then run ./install.sh again (or choose one: PYTHON=/path/to/python3.13 ./install.sh)"
fi
say "using $("$PY" -V 2>&1) ($(command -v "$PY"))"

command -v node >/dev/null 2>&1 && command -v npm >/dev/null 2>&1 \
  || fail "Node.js and npm are required to build the Frida agent. Install: $HINT_NODE"
NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)"
[ "$NODE_MAJOR" -ge 18 ] 2>/dev/null \
  || fail "Node.js 18+ is required (found $(node -v 2>/dev/null || echo none)). Install: $HINT_NODE"

if [ -e .venv ]; then
  if ! py_ok .venv/bin/python; then
    say "existing .venv is broken or too old; recreating it"
    rm -rf .venv
  fi
fi
if [ ! -e .venv ]; then
  say "creating virtualenv in .venv"
  if ! "$PY" -m venv .venv; then
    rm -rf .venv
    fail "could not create a virtualenv (see the error above).
       If it mentions ensurepip or python3-venv, install: $HINT_PY
       If it says Permission denied, make sure you own this folder:  sudo chown -R $ME \"$HERE\"
       Then run ./install.sh again."
  fi
fi

VPY="$HERE/.venv/bin/python"
say "upgrading pip"
"$VPY" -m pip install --quiet --upgrade pip setuptools wheel \
  || fail "could not upgrade pip. Check your network connection, then run ./install.sh again."

say "installing le-sournois and its dependencies (prebuilt packages only; this can take a few minutes)"
if ! "$VPY" -m pip install --quiet "${PIP_FLAGS[@]}" -e ".[dev]"; then
  fail "dependency installation failed (see the pip output above).
       Check your network connection and run ./install.sh again. If it keeps failing,
       try another Python:  PYTHON=python3.13 ./install.sh"
fi

say "installing the Frida agent dependencies"
(cd agent && npm install --no-fund --no-audit --silent) \
  || fail "npm install failed in agent/ (see above). If it mentions EACCES, run:
           sudo chown -R $ME \"$HOME/.npm\"
       then ./install.sh again."

say "building the Frida agent"
"$VPY" -c "from sournois.acquire.mobile import build_agent; build_agent(force=True)" \
  || fail "the Frida agent did not build (see above). Run ./install.sh again; if it persists,
       delete agent/node_modules and retry."

command -v adb >/dev/null 2>&1 || warn "adb not found; Android devices will not be listed. Install: $HINT_ADB"

"$HERE/.venv/bin/le-sournois" --version >/dev/null || fail "installation finished but le-sournois does not run."

BIN_DIR="$HOME/.local/bin"
mkdir -p "$BIN_DIR"
ln -sf "$HERE/.venv/bin/le-sournois" "$BIN_DIR/le-sournois"
say "linked $BIN_DIR/le-sournois -> $HERE/.venv/bin/le-sournois"

NEW_TERMINAL=""
case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *)
    NEW_TERMINAL="yes"
    SH="$(basename "${SHELL:-sh}")"
    if [ "$SH" = "fish" ]; then
      warn "fish shell: run once:  fish_add_path $BIN_DIR"
    else
      case "$SH" in
        zsh)  RC="$HOME/.zshrc" ;;
        bash) if [ "$OS" = "mac" ]; then RC="$HOME/.bash_profile"; else RC="$HOME/.bashrc"; fi ;;
        *)    RC="$HOME/.profile" ;;
      esac
      LINE='export PATH="$HOME/.local/bin:$PATH"'
      if grep -qsF "$LINE" "$RC"; then
        :
      elif { [ -e "$RC" ] && [ -w "$RC" ]; } || { [ ! -e "$RC" ] && [ -w "$HOME" ]; }; then
        printf '\n%s\n' "$LINE" >> "$RC"
        say "added $BIN_DIR to PATH in $RC"
      else
        warn "cannot write $RC. Add this line to it yourself:  $LINE"
      fi
    fi
    ;;
esac

OTHER="$(command -v le-sournois 2>/dev/null || true)"
if [ -n "$OTHER" ] && [ "$OTHER" != "$BIN_DIR/le-sournois" ] && [ "$OTHER" != "$HERE/.venv/bin/le-sournois" ]; then
  warn "another le-sournois is earlier on your PATH: $OTHER
       Remove it, or run $BIN_DIR/le-sournois directly."
fi

echo
say "done: $("$HERE/.venv/bin/le-sournois" --version)"
echo
if [ -n "$NEW_TERMINAL" ]; then
  echo "  Open a new terminal (or run:  export PATH=\"\$HOME/.local/bin:\$PATH\"), then:"
else
  echo "  Run from any folder, no activation needed:"
fi
echo "      le-sournois devices"
