#!/usr/bin/env bash
# DARK HTTP SECURITY HEADERS SCANNER v4.0.4 — safe uninstaller
# Removes only the project virtual environment by default.
# Your reports and .env are kept unless --purge is given explicitly.
set -eu
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"
PURGE=0
case "${1:-}" in
    "") ;;
    --purge) PURGE=1 ;;
    --help|-h)
        echo "Usage: bash uninstall.sh [--purge]"
        echo "  default   Remove .venv only; keep reports and .env"
        echo "  --purge   Also remove reports/ and .env"
        exit 0 ;;
    *) echo "[!] Unknown option: $1" >&2; exit 2 ;;
esac
if [ -d ".venv" ]; then
    rm -rf ".venv"
    echo "[+] Removed virtual environment (.venv)"
else
    echo "[*] No virtual environment found."
fi
if [ "$PURGE" = "1" ]; then
    rm -rf "reports"
    rm -f ".env"
    echo "[+] Purged reports/ and .env as requested."
else
    echo "[*] Kept reports/ and .env (use --purge to remove them)."
fi
echo "[+] Uninstall complete. Project files were not deleted."
