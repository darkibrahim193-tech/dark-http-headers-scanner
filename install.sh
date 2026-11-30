#!/usr/bin/env bash
# DARK HTTP SECURITY HEADERS SCANNER v4.0.4 — installer
# Works on Kali Linux, Kali NetHunter (rootless), Termux, Arch Linux,
# Ubuntu/Debian and macOS. No root required.
set -e

echo "==============================================="
echo " DARK HTTP SECURITY HEADERS SCANNER v4.0.4"
echo " Developer: DARK IBRAHIM"
echo "==============================================="

# --- Python check ---------------------------------------------------
if ! command -v python3 >/dev/null 2>&1; then
    echo "[!] python3 not found. Install Python 3.10+ first:"
    echo "    Kali/Debian/Ubuntu : sudo apt install python3 python3-pip python3-venv"
    echo "    Arch               : sudo pacman -S python python-pip"
    echo "    Termux             : pkg install python"
    exit 1
fi

# --- Virtual environment (keeps system Python clean) ----------------
if [ ! -d ".venv" ]; then
    echo "[*] Creating virtual environment..."
    python3 -m venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate

echo "[*] Installing dependencies..."
pip install --upgrade pip
pip install -r requirements.txt

echo ""
echo "[+] Installation complete!"
echo ""
echo "Start the web dashboard:"
echo "    source .venv/bin/activate"
echo "    python main.py --serve"
echo "    -> open http://localhost:5000 in your browser"
echo ""
echo "Or scan from the terminal:"
echo "    python main.py https://example.com"
echo "    python main.py https://example.com --json"
echo "    python main.py https://example.com --pdf"
