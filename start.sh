#!/usr/bin/env bash
# X OSINT PRO - launcher. Installs itself on first run, then opens the console.
#   bash start.sh            interactive console
#   bash start.sh --help     command line usage
set -eu

SOURCE="${BASH_SOURCE[0]}"
while [ -L "$SOURCE" ]; do  # allow start.sh to be symlinked from a bin directory
  DIR="$(cd -P -- "$(dirname -- "$SOURCE")" && pwd)"
  SOURCE="$(readlink "$SOURCE")"
  case "$SOURCE" in /*) ;; *) SOURCE="$DIR/$SOURCE" ;; esac
done
ROOT="$(cd -P -- "$(dirname -- "$SOURCE")" && pwd)"
VENV="$ROOT/.venv"

venv_python() {
  if [ -x "$VENV/bin/python" ]; then echo "$VENV/bin/python"
  elif [ -x "$VENV/Scripts/python.exe" ]; then echo "$VENV/Scripts/python.exe"
  fi
}

PY="$(venv_python)"
if [ -z "$PY" ] || [ ! -f "$VENV/.xosint-requirements" ] ||
   [ "$(cksum < "$ROOT/requirements.txt")" != "$(cat "$VENV/.xosint-requirements")" ]; then
  echo "X OSINT PRO: preparing the environment (first launch or updated dependencies) ..." >&2
  bash "$ROOT/install.sh" >&2
  PY="$(venv_python)"
fi

# The working directory is left alone so relative file paths given by the operator keep working.
export PYTHONPATH="$ROOT${PYTHONPATH:+:$PYTHONPATH}"
case "$PY" in *.exe) export PYTHONPATH="$ROOT" PYTHONUTF8=1 ;; esac
exec "$PY" -m xosint "$@"
