#!/usr/bin/env bash
# X OSINT PRO - installer. Everything goes into ./.venv inside this folder. Never needs root.
#
#   bash install.sh              core dependencies
#   bash install.sh --optional   also YARA, image metadata and OS keyring support
#   bash install.sh --global     also add an `x-osint` command to ~/.local/bin
set -eu

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VENV="$ROOT/.venv"
OPTIONAL=0
GLOBAL=0
for arg in "$@"; do
  case "$arg" in
    --optional) OPTIONAL=1 ;;
    --global) GLOBAL=1 ;;
    -h|--help) sed -n '2,7p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "install.sh: unknown option: $arg" >&2; exit 2 ;;
  esac
done

if [ "$(id -u 2>/dev/null || echo 1000)" = "0" ]; then
  echo "Note: running as root is not needed. X OSINT PRO installs and runs as a normal user." >&2
fi

PYTHON=""
for candidate in python3 python; do
  if command -v "$candidate" >/dev/null 2>&1 &&
     "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1; then
    PYTHON="$candidate"
    break
  fi
done
if [ -z "$PYTHON" ]; then
  echo "Python 3.11 or newer was not found." >&2
  echo "On Kali/Debian install it with:  sudo apt install python3 python3-venv" >&2
  exit 1
fi

venv_python() {
  if [ -x "$VENV/bin/python" ]; then echo "$VENV/bin/python"
  elif [ -x "$VENV/Scripts/python.exe" ]; then echo "$VENV/Scripts/python.exe"
  fi
}

if [ -z "$(venv_python)" ]; then
  echo "Creating the private Python environment in .venv ..."
  if ! "$PYTHON" -m venv "$VENV"; then
    rm -rf "$VENV"
    echo "Could not create a virtual environment." >&2
    echo "On Kali/Debian install the missing piece with:  sudo apt install python3-venv" >&2
    exit 1
  fi
fi
PY="$(venv_python)"
if [ -z "$PY" ]; then
  echo "The environment in .venv is broken. Delete the .venv folder and run install.sh again." >&2
  exit 1
fi

echo "Installing dependencies (needs internet the first time) ..."
"$PY" -m pip install --quiet --disable-pip-version-check --upgrade pip >/dev/null 2>&1 || true
if ! "$PY" -m pip install --quiet --disable-pip-version-check -r "$ROOT/requirements.txt"; then
  echo "Dependency installation failed. Check your internet connection and run install.sh again." >&2
  exit 1
fi
cksum < "$ROOT/requirements.txt" > "$VENV/.xosint-requirements"

if [ "$OPTIONAL" = "1" ]; then
  # Optional packages are installed one by one: one that has no build for this system must not block the rest.
  while IFS= read -r line; do
    package="${line%%#*}"
    package="$(printf '%s' "$package" | tr -d '[:space:]')"
    [ -z "$package" ] && continue
    if "$PY" -m pip install --quiet --disable-pip-version-check "$package" >/dev/null 2>&1; then
      echo "  optional: $package installed"
    else
      echo "  optional: $package is not available for this system (skipped; the related feature reports 'unavailable')"
    fi
  done < "$ROOT/requirements-optional.txt"
fi

if [ "$GLOBAL" = "1" ]; then
  BIN="${XOSINT_BIN_DIR:-$HOME/.local/bin}"
  mkdir -p "$BIN"
  LAUNCHER="$BIN/x-osint"
  if [ -e "$LAUNCHER" ] && ! grep -q 'x-osint-pro launcher' "$LAUNCHER" 2>/dev/null; then
    echo "Not overwriting $LAUNCHER: it was not created by X OSINT PRO." >&2
    exit 1
  fi
  {
    echo '#!/usr/bin/env bash'
    echo '# x-osint-pro launcher (created by install.sh; removed by uninstall.sh)'
    printf 'exec bash %q "$@"\n' "$ROOT/start.sh"
  } > "$LAUNCHER"
  chmod 755 "$LAUNCHER"
  echo "Command installed: $LAUNCHER"
  case ":$PATH:" in
    *":$BIN:"*) ;;
    *) echo "Add it to your PATH to use it from anywhere:  export PATH=\"$BIN:\$PATH\"" ;;
  esac
fi

if ! PYTHONPATH="$ROOT" "$PY" -m xosint --version; then
  echo "Installation finished but the program did not start. Run:  bash start.sh doctor" >&2
  exit 1
fi
echo "Ready. Start with:  bash start.sh"
