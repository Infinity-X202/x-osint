#!/usr/bin/env bash
# X OSINT PRO - uninstaller.
#   bash uninstall.sh                remove the environment and the x-osint command; keep your data
#   bash uninstall.sh --purge-data   also delete settings, stored API keys, history, logs and reports
#   add --yes to skip the confirmation question
set -eu

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PURGE=0
YES=0
for arg in "$@"; do
  case "$arg" in
    --purge-data) PURGE=1 ;;
    --yes|-y) YES=1 ;;
    -h|--help) sed -n '2,5p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "uninstall.sh: unknown option: $arg" >&2; exit 2 ;;
  esac
done

if [ -n "${XOSINT_HOME:-}" ]; then
  DATA_DIRS=("$XOSINT_HOME")
else
  DATA_DIRS=("${XDG_CONFIG_HOME:-$HOME/.config}/x-osint-pro" "${XDG_DATA_HOME:-$HOME/.local/share}/x-osint-pro")
fi

if [ "$PURGE" = "1" ] && [ "$YES" != "1" ]; then
  echo "This permanently deletes your settings, stored API keys, investigation history, logs and reports in:"
  printf '  %s\n' "${DATA_DIRS[@]}"
  printf 'Continue? [y/N] '
  read -r answer || answer=""
  case "$answer" in y|Y|yes|YES) ;; *) echo "Nothing was removed."; exit 0 ;; esac
fi

if [ -d "$ROOT/.venv" ]; then
  rm -rf "$ROOT/.venv"
  echo "Removed: $ROOT/.venv"
fi

LAUNCHER="${XOSINT_BIN_DIR:-$HOME/.local/bin}/x-osint"
if [ -f "$LAUNCHER" ]; then
  if grep -q 'x-osint-pro launcher' "$LAUNCHER" 2>/dev/null; then
    rm -f "$LAUNCHER"
    echo "Removed: $LAUNCHER"
  else
    echo "Left in place (not created by X OSINT PRO): $LAUNCHER"
  fi
fi

if [ "$PURGE" = "1" ]; then
  for dir in "${DATA_DIRS[@]}"; do
    case "$dir" in
      ""|"/"|"$HOME"|"$HOME/") echo "Refusing to delete $dir" >&2; continue ;;
    esac
    if [ -d "$dir" ]; then
      rm -rf "$dir"
      echo "Removed: $dir"
    fi
  done
  echo "API keys kept in the operating system keyring (if you chose that backend) must be removed there."
else
  echo "Your settings, keys, history and reports were kept in:"
  printf '  %s\n' "${DATA_DIRS[@]}"
fi
echo "X OSINT PRO is uninstalled. Delete this folder to remove the program files: $ROOT"
