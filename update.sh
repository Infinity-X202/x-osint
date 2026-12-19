#!/usr/bin/env bash
# X OSINT PRO - updater. Pulls the latest code when this folder is a git checkout,
# then refreshes the dependencies. Settings, API keys and history are not touched.
set -eu

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

if [ -d .git ] && command -v git >/dev/null 2>&1; then
  if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
    echo "Local changes to tracked files were found, so the code was not updated." >&2
    echo "Commit or discard them (git status) and run update.sh again." >&2
    exit 1
  fi
  before="$(git rev-parse HEAD)"
  echo "Fetching the latest version ..."
  if ! git pull --ff-only; then
    echo "The code could not be updated automatically (no network, or the branch has diverged)." >&2
    exit 1
  fi
  after="$(git rev-parse HEAD)"
  if [ "$before" = "$after" ]; then echo "The code is already up to date."; else echo "Updated ${before:0:7} -> ${after:0:7}."; fi
else
  echo "This folder is not a git checkout: replace the files with a newer release to update the code."
fi

PY=""
if [ -x .venv/bin/python ]; then PY=.venv/bin/python; elif [ -x .venv/Scripts/python.exe ]; then PY=.venv/Scripts/python.exe; fi
if [ -z "$PY" ]; then
  exec bash "$ROOT/install.sh"
fi
echo "Refreshing dependencies ..."
"$PY" -m pip install --quiet --disable-pip-version-check --upgrade -r requirements.txt
cksum < requirements.txt > .venv/.xosint-requirements
PYTHONPATH="$ROOT" "$PY" -m xosint --version
echo "Update complete. The database is migrated automatically on the next start."
