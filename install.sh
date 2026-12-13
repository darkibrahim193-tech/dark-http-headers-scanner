#!/usr/bin/env bash
# DARK HTTP SECURITY HEADERS SCANNER v4.0.4 — installer
# Developer: DARK IBRAHIM
#
# Works without root on Kali Linux, Kali NetHunter Rootless,
# Termux, Debian/Ubuntu and Arch Linux (x86_64 and ARM64/aarch64).
# Dependencies go into a project-local virtual environment (.venv);
# system Python is never modified and no sudo is used.
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

usage() {
    echo "Usage: bash install.sh [--check]"
    echo "  --check   Print environment diagnostics and exit"
    echo "  --help    Show this help"
}

MODE="install"
case "${1:-}" in
    "") ;;
    --check) MODE="check" ;;
    --help|-h) usage; exit 0 ;;
    *) echo "[!] Unknown option: $1" >&2; usage >&2; exit 2 ;;
esac

echo "==============================================="
echo " DARK HTTP SECURITY HEADERS SCANNER v4.0.4"
echo " Developer: DARK IBRAHIM"
echo "==============================================="

ARCH="$(uname -m 2>/dev/null || echo unknown)"
OS_NAME="unknown"
if [ -n "${TERMUX_VERSION:-}" ] || [ "${PREFIX:-}" = "/data/data/com.termux/files/usr" ]; then
    OS_NAME="Termux (Android)"
elif [ -r /etc/os-release ]; then
    OS_ID="$(grep -E '^ID=' /etc/os-release | head -1 | cut -d= -f2 | tr -d '"')"
    case "$OS_ID" in
        kali) OS_NAME="Kali Linux (incl. NetHunter Rootless)" ;;
        debian) OS_NAME="Debian" ;;
        ubuntu) OS_NAME="Ubuntu" ;;
        arch) OS_NAME="Arch Linux" ;;
        *) OS_NAME="Linux ($OS_ID)" ;;
    esac
elif [ "$(uname -s 2>/dev/null)" = "Darwin" ]; then
    OS_NAME="macOS"
fi
echo "[*] Environment : $OS_NAME"
echo "[*] Architecture: $ARCH"
case "$ARCH" in
    x86_64|amd64|aarch64|arm64) ;;
    *) echo "[!] Warning: untested architecture '$ARCH'." ;;
esac

if ! command -v python3 >/dev/null 2>&1; then
    echo "[!] python3 not found. Install Python 3.10+ first:" >&2
    echo "    Kali NetHunter Rootless: apt update && apt install -y python3 python3-pip python3-venv" >&2
    echo "    Kali/Debian/Ubuntu     : sudo apt install python3 python3-pip python3-venv" >&2
    echo "    Arch                   : sudo pacman -S python python-pip" >&2
    echo "    Termux                 : pkg install python" >&2
    exit 1
fi
PY_VERSION="$(python3 -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])')"
echo "[*] Python      : $PY_VERSION ($(command -v python3))"
if ! python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)'; then
    echo "[!] Python 3.10 or newer is required (found $PY_VERSION)." >&2
    exit 1
fi

if [ "$MODE" = "check" ]; then
    if [ -x ".venv/bin/python" ]; then
        echo "[*] Virtual env : present (.venv)"
    else
        echo "[*] Virtual env : not created yet"
    fi
    echo "[+] Environment check complete. Nothing was changed."
    exit 0
fi

if [ -x ".venv/bin/python" ]; then
    echo "[*] Reusing existing virtual environment (.venv)"
else
    echo "[*] Creating virtual environment (.venv)..."
    if ! python3 -m venv .venv; then
        echo "[!] Could not create the virtual environment." >&2
        echo "    Kali/Debian/Ubuntu: sudo apt install python3-venv" >&2
        echo "    Kali NetHunter    : apt install -y python3-venv" >&2
        echo "    Termux            : pkg install python (venv is included)" >&2
        exit 1
    fi
fi
VENV_PY="$SCRIPT_DIR/.venv/bin/python"

echo "[*] Installing runtime dependencies into .venv..."
"$VENV_PY" -m pip install --disable-pip-version-check \
    -r "$SCRIPT_DIR/requirements.txt"

if [ -f ".env" ]; then
    echo "[*] Existing .env kept unchanged."
elif [ -f ".env.example" ]; then
    cp ".env.example" ".env"
    chmod 600 ".env" 2>/dev/null || true
    echo "[*] Created .env from .env.example (edit SECRET_KEY before"
    echo "    any public deployment)."
fi
mkdir -p reports

echo ""
echo "[+] Installation complete! (v4.0.4)"
echo ""
echo "Start the web dashboard:"
echo "    .venv/bin/python main.py --serve"
echo "    -> open http://127.0.0.1:5000 in your browser"
echo ""
echo "Or scan from the terminal:"
echo "    .venv/bin/python main.py https://example.com"
echo "    .venv/bin/python main.py https://example.com --json"
echo ""
echo "Uninstall (keeps your reports and .env):"
echo "    bash uninstall.sh"
