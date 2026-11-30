<div align="center">

<img src="logo.jpg" alt="DARK IBRAHIM Logo" width="400">

# DARK HTTP SECURITY HEADERS SCANNER v4.0.4

**Free Online HTTP Security Headers Scanner — Web Dashboard + CLI**

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Version](https://img.shields.io/badge/version-4.0.4-red)
![Role](https://img.shields.io/badge/role-Cyber%20Security%20Expert-orange)
[![GitHub](https://img.shields.io/badge/GitHub-darkibrahim193--tech-black?logo=github)](https://github.com/darkibrahim193-tech)
[![Facebook](https://img.shields.io/badge/Facebook-DARK%20IBRAHIM-blue?logo=facebook)](https://www.facebook.com/profile.php?id=61580661413217)
[![Telegram](https://img.shields.io/badge/Telegram-@Hunter_1B4H14-blue?logo=telegram)](https://t.me/Hunter_1B4H14)

```
Developer : DARK IBRAHIM
Title     : Bug Bounty Hunter & Cyber Security Expert
GitHub    : https://github.com/darkibrahim193-tech
Facebook  : https://www.facebook.com/profile.php?id=61580661413217
Telegram  : https://t.me/Hunter_1B4H14
```

</div>

## What is this?

**DARK HTTP SECURITY HEADERS SCANNER** is a complete, production-oriented web application. Anyone can open the website, enter a URL, click **Scan**, and instantly see:

- a **security score (0–100)** with a grade (A+ → F),
- which of the **9 key security headers** are present, missing or misconfigured,
- **findings by severity** with plain-language explanations,
- a **remediation guide** with copy-paste header values,
- downloadable reports in **HTML, JSON, TXT and PDF**.

It is a real working scanner — **no fake results, no demo data**. It performs a live HTTP request and analyses the real response headers.

A command-line interface is included for terminal users, but the **web dashboard is the main product**.

## Headers analysed

| # | Header | What it protects against |
|---|--------|--------------------------|
| 1 | Content-Security-Policy | XSS, code injection |
| 2 | Strict-Transport-Security | SSL stripping / HTTPS downgrade |
| 3 | X-Frame-Options | Clickjacking |
| 4 | X-Content-Type-Options | MIME sniffing |
| 5 | Referrer-Policy | Referrer data leaks |
| 6 | Permissions-Policy | Camera / mic / geolocation abuse |
| 7 | Cross-Origin-Opener-Policy | Cross-origin window attacks |
| 8 | Cross-Origin-Resource-Policy | Cross-site resource leaks |
| 9 | Cross-Origin-Embedder-Policy | Cross-origin isolation |

## Scoring

Weighted, context-aware scoring (0–100):

| Grade | Score | Meaning |
|-------|-------|---------|
| A+ | 95–100 | Excellent |
| A | 90–94 | Very Good |
| B | 80–89 | Good |
| C | 70–79 | Moderate |
| D | 50–69 | Weak |
| F | 0–49 | Critical |

Context-aware rules: HSTS is only scored on HTTPS sites (it cannot apply on plain HTTP — instead the missing-HTTPS finding costs points). COOP / CORP / COEP carry smaller weights because they are not universally mandatory for every plain website. Every deduction is explained in the results. **A good score does not guarantee a site is fully secure** — it only measures header configuration.

## Features

- Mobile-first responsive dark cyber dashboard (black + cyan/blue/green)
- URL validation, HTTP + HTTPS, TLS verification ON by default
- Redirect analysis (max 5 hops, every hop validated)
- Server information detection (Server / X-Powered-By disclosure)
- Security score, findings, remediation guide
- Reports: HTML, JSON, TXT, PDF
- SSRF protection: blocks localhost, loopback, private/reserved IPs, cloud metadata endpoints (169.254.169.254), DNS rebinding protection (all resolved IPs validated)
- Rate limiting (10 scans/minute per IP), request timeout (10s), 1 MB response cap
- No database needed — no SQLite, no accounts, no tracking

## Requirements

- Python 3.10+ (3.12 tested)
- pip
- Works on x86_64 and ARM64 / aarch64 (Termux, Raspberry Pi, Apple Silicon)
- No root required

## Installation

### Kali Linux / Debian / Ubuntu

```bash
sudo apt update && sudo apt install -y python3 python3-pip python3-venv git
git clone https://github.com/darkibrahim193-tech/dark-http-headers-scanner.git
cd dark-http-headers-scanner
bash install.sh
```

### Kali NetHunter (Rootless)

```bash
pkg install python git -y
git clone https://github.com/darkibrahim193-tech/dark-http-headers-scanner.git
cd dark-http-headers-scanner
bash install.sh
```

### Termux (Android)

```bash
pkg update && pkg install python git -y
git clone https://github.com/darkibrahim193-tech/dark-http-headers-scanner.git
cd dark-http-headers-scanner
bash install.sh
```

### Arch Linux

```bash
sudo pacman -S python python-pip git
git clone https://github.com/darkibrahim193-tech/dark-http-headers-scanner.git
cd dark-http-headers-scanner
bash install.sh
```

### Manual install (any system)

```bash
git clone https://github.com/darkibrahim193-tech/dark-http-headers-scanner.git
cd dark-http-headers-scanner
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

### Web dashboard (main product)

```bash
source .venv/bin/activate
python main.py --serve
```

Open **http://localhost:5000** in your browser. Enter a URL, click **Scan Website**, and the dashboard shows the score, header table, findings, remediation steps and report download buttons.

Custom host/port:

```bash
python main.py --serve --host 127.0.0.1 --port 8080
```

### CLI

```bash
python main.py --help
python main.py https://example.com
python main.py https://example.com --json
python main.py https://example.com --html
python main.py https://example.com --txt
python main.py https://example.com --pdf
```

Reports are saved in the current folder (`headers-report.html`, `headers-report.txt`, `headers-report.pdf`).

## API documentation

### `POST /api/scan`

```bash
curl -X POST http://localhost:5000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com"}'
```

Response (JSON): `target_url`, `final_url`, `scan_time`, `status_code`, `is_https`, `redirects`, `server`, `headers` (per-header status/value/issues/recommendation), `score`, `grade`, `grade_label`, `deductions`, `findings`.

Errors: `400` bad/blocked URL, `429` rate limit (10 scans/min/IP), `502` scan failed (site unreachable / TLS error).

### `GET /report/<format>?url=...`

`format` is `html`, `json`, `txt` or `pdf`. Downloads the report directly:

```bash
curl "http://localhost:5000/report/pdf?url=https://example.com" -o report.pdf
```

### `GET /health`

Returns `{"status": "ok", "tool": "dark-http-headers-scanner", "version": "4.0.4"}`.

## Web deployment

**GitHub Pages cannot run this app** — it needs a Python host for the backend. Deploy the backend anywhere Python runs:

### Docker (recommended)

```bash
docker compose up -d --build
# open http://localhost:5000
```

Or plain Docker:

```bash
docker build -t headers-scanner .
docker run -p 5000:5000 headers-scanner
```

### Render / Railway / any PaaS

- Build command: `pip install -r requirements.txt`
- Start command: `gunicorn --bind 0.0.0.0:$PORT wsgi:app`
- Set `SECRET_KEY` to a long random value in the service's environment variables.

### VPS (systemd + gunicorn)

```bash
pip install -r requirements.txt
gunicorn --bind 0.0.0.0:5000 --workers 2 --timeout 60 wsgi:app
```

Put Nginx/Caddy in front for HTTPS. Never expose the Flask dev server directly to the internet.

## Project structure

```
DARK-HTTP-HEADERS-SCANNER/
├── app/
│   ├── __init__.py            # Flask app factory
│   ├── routes.py              # Web routes, API, rate limiting, reports
│   ├── scanner/
│   │   ├── __init__.py
│   │   ├── validator.py       # URL validation, SSRF + DNS rebinding protection
│   │   ├── headers.py         # Header definitions & weights
│   │   ├── analyzer.py        # Per-header config analysis
│   │   ├── scoring.py         # Weighted scoring engine + grades
│   │   └── scanner.py         # HTTP fetch, redirect handling, orchestration
│   ├── reports/
│   │   ├── html_report.py
│   │   ├── json_report.py
│   │   ├── txt_report.py
│   │   └── pdf_report.py
│   ├── templates/index.html   # Dashboard
│   └── static/css/style.css   # Dark cyber theme (responsive)
│   └── static/js/app.js       # Scan UI, progress, results rendering
├── tests/                     # pytest suite
├── config.py
├── main.py                    # CLI + web server entry point
├── wsgi.py                    # Production WSGI entry point
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
├── .env.example
├── install.sh
├── LICENSE
└── README.md
```

## Security limitations

- **Passive analysis only.** The scanner only reads HTTP response headers. It never brute-forces, exploits, crawls, or intrudes.
- **SSRF protection is layered but not magic.** Hostnames are resolved and every resolved IP is checked; every redirect hop is re-validated. A site whose DNS changes between validation and request (TOCTOU) is still a theoretical risk — the 10s timeout and 5-hop limit bound the exposure.
- **TLS verification is ON by default** and cannot be disabled from the web UI.
- **Rate limiting is in-memory** (10 scans/min/IP). For heavy public traffic, put a reverse proxy / WAF in front.
- **A good score ≠ a secure site.** Headers are one layer. Vulnerabilities in the application code itself are out of scope for this tool.
- **Only scan sites you own or have permission to test.** Scanning other people's sites without permission may violate their terms or local law.

## Troubleshooting

| Problem | Fix |
|---------|-----|
| `ModuleNotFoundError: flask` | Activate the venv: `source .venv/bin/activate`, then `pip install -r requirements.txt` |
| `python3 -m venv` fails on Debian/Ubuntu | `sudo apt install python3-venv` |
| Scan fails with "Could not resolve hostname" | Check the URL spelling and your internet/DNS |
| "Rate limit exceeded" | Wait 60 seconds — max 10 scans per minute per IP |
| "Blocked IP address" for a public site | The hostname resolved to a private/reserved IP — the scanner refuses by design |
| Port 5000 already in use | `python main.py --serve --port 8080` |
| PDF report fails | Make sure `reportlab` installed: `pip install reportlab==4.2.5` |

## Testing

```bash
source .venv/bin/activate
python -m pytest tests/ -v
```

The suite covers every header, missing/invalid values, CSP & HSTS analysis, scoring & grades, invalid URLs, redirects, SSRF protection, private-IP blocking, DNS rebinding protection, rate limiting, all 4 report formats, and API endpoints. Tests run against controlled local test servers — no internet needed for most tests.

## License

MIT License — Copyright (c) 2024 DARK IBRAHIM. See [LICENSE](LICENSE).

---

<div align="center">

**DARK IBRAHIM** — Bug Bounty Hunter & Cyber Security Expert
GitHub: https://github.com/darkibrahim193-tech · Facebook: https://www.facebook.com/profile.php?id=61580661413217 · Telegram: @Hunter_1B4H14

*For education and authorized security testing only.*

</div>
