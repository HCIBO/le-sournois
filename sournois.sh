#!/usr/bin/env bash
SRC="$0"
while [ -L "$SRC" ]; do L="$(readlink "$SRC")"; case "$L" in /*) SRC="$L";; *) SRC="$(dirname "$SRC")/$L";; esac; done
DIR="$(cd "$(dirname "$SRC")" && pwd)"
PY="$DIR/.venv/bin/python"; [ -x "$PY" ] || PY="python3"
PYTHONPATH="$DIR${PYTHONPATH:+:$PYTHONPATH}" exec "$PY" -m sournois "$@"
