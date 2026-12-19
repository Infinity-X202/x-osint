#!/usr/bin/env bash
set -eu
cd -- "$(dirname -- "$0")"
if ! command -v python3 >/dev/null; then
  echo 'Install Python: sudo apt install python3 python3-venv'; exit 1
fi
if [ ! -x .venv/bin/python ]; then
  python3 -m venv .venv || { echo 'Install venv: sudo apt install python3-venv'; exit 1; }
fi
if ! .venv/bin/python -c 'import rich, requests, dns.resolver, phonenumbers' >/dev/null 2>&1; then
  echo 'X OSINT: installing dependencies (first launch requires internet)...'
  .venv/bin/python -m pip install -r requirements.txt
fi
exec .venv/bin/python x_osint.py "$@"
