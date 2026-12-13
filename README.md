<div align="center">

<img src="logo.jpg" alt="DARK IBRAHIM Logo" width="400">

# DARK HTTP SECURITY HEADERS SCANNER v4.0.4

**Free Online HTTP Security Headers Scanner — Web Dashboard + CLI**

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Version](https://img.shields.io/badge/version-4.0.4-red)
![Role](https://img.shields.io/badge/role-Cyber%20Security%20Expert-orange)
[![GitHub](https://img.shields.io/badge/GitHub-darkibrahim193--tech-black?logo=github)](https://github.com/darkibrahim193-tech)
[![Telegram](https://img.shields.io/badge/Telegram-@Hunter_1B4H14-blue?logo=telegram)](https://t.me/Hunter_1B4H14)

```
Developer : DARK IBRAHIM
Title     : Bug Bounty Hunter & Cyber Security Expert
GitHub    : https://github.com/darkibrahim193-tech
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

Context-aware rules: HSTS is scored on HTTPS sites, and a missing HTTPS setup is reported as its own finding. COOP / CORP / COEP carry smaller weights in the total score. Every deduction is explained in the results, with a clear remediation step for each header.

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

NetHunter is a Kali environment, so it uses `apt` (not Termux
`pkg`). No root, Docker or KeX desktop is required:

```bash
apt update && apt install -y python3 python3-pip python3-venv git
git clone https://github.com/darkibrahim193-tech/dark-http-headers-scanner.git
cd dark-http-headers-scanner
bash install.sh
.venv/bin/python main.py --serve
```

Then open `http://127.0.0.1:5000` in your phone browser, or use the
CLI directly: `.venv/bin/python main.py https://example.com`.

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

The installer is repeatable: running `bash install.sh` again reuses
`.venv` and never overwrites an existing `.env`. Use
`bash install.sh --check` for environment diagnostics. On
Kali/Debian the virtual environment also avoids PEP 668
"externally-managed-environment" errors — never use
`--break-system-packages` for this tool. Development/test
dependencies live in `requirements-dev.txt`.

### Uninstall

```bash
bash uninstall.sh          # removes .venv, keeps reports and .env
bash uninstall.sh --purge  # also removes reports/ and .env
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
python main.py --version
python main.py https://example.com
python main.py --url https://example.com
python main.py https://example.com --json
python main.py https://example.com --format json
python main.py https://example.com --format html --output report.html
python main.py https://example.com --format pdf --output reports/report.pdf
python main.py https://example.com --html
python main.py https://example.com --txt
python main.py https://example.com --pdf
python main.py https://example.com --timeout 20 --quiet
python main.py --serve --host 127.0.0.1 --port 5000
```

Arguments: positional URL or `--url`, `--format json|html|txt|pdf`,
`--output PATH` (parent folders are created; existing files are
never overwritten unless `--force` is given), `--timeout` seconds
(max 120), `--quiet`, `--verbose` (diagnostics on stderr),
`--no-color` (the `NO_COLOR` environment variable is also honoured),
legacy `--json/--html/--txt/--pdf` flags, and `--serve`/`--web` with
`--host`/`--port`. The server binds `127.0.0.1` by default; pass
`--host 0.0.0.0` explicitly to expose it on your local network.

JSON on stdout is pure JSON — no banner, colour or progress — so it
pipes cleanly:

```bash
python main.py https://example.com --json | python -c "import json,sys; print(json.load(sys.stdin)['score'])"
```

Without `--output`, `--format` reports use a safe hostname-based
filename in the current folder (for example
`dark-headers-report-example.com.html`); the legacy `--html/--txt/
--pdf` flags keep their historical names (`headers-report.html`
etc.). Report files are written atomically.

Exit codes: `0` success, `1` unexpected runtime error, `2` invalid
arguments, `3` URL validation/target rejection, `4` network, DNS,
TLS or scan failure, `5` report generation or output failure.

## API documentation

### `POST /api/scan`

```bash
curl -X POST http://localhost:5000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com"}'
```

Optional `timeout` (seconds, 1–120, default 10) may be included in
the JSON body. Request bodies are capped at 1 MiB (`413` beyond).

Response (JSON): `success`, `request_id`, plus `target_url`,
`final_url`, `scan_time`, `status_code`, `is_https`, `redirects`,
`server`, `headers` (per-header status/value/issues/recommendation),
`score`, `grade`, `grade_label`, `deductions`, `findings`, `tls`,
`score_explanation`, `warnings`.

Errors are JSON: `{"success": false, "error": "...",
"error_code": "...", "request_id": "..."}` with stable codes such as
`missing_url`, `invalid_url`, `invalid_json`, `invalid_timeout`,
`rate_limited`, `payload_too_large`. Status codes: `400` validation,
`404` unknown route, `405` wrong method, `413` body too large, `415`
unsupported Content-Type, `429` rate limit (with `Retry-After`),
`502` scan failed (site unreachable / TLS error), `500` internal.

### Rate limiting

Sliding window per client IP: `GET /` 30/min, `POST /api/scan`
10/min, scan-backed `GET /report/<format>` 10/min, report rendering
`POST /report/<format>` 10/min, `GET /health` unrestricted. Invalid
requests are rejected before the limiter, so they do not consume
scan capacity. Limits are configurable with
`RATE_LIMIT_SCANS_PER_MIN` / `RATE_LIMIT_PAGES_PER_MIN`.

Counters are process-local and thread-safe. With multiple Gunicorn
workers each worker counts separately, so the effective limit is
approximately limit × workers; a shared backend such as Redis would
be required for global limits and is intentionally optional, never
mandatory.

### Trusted proxies

Proxy headers are ignored by default, so clients cannot spoof
`X-Forwarded-For` to bypass rate limits. Only when running behind a
known reverse proxy, set `TRUSTED_PROXY_HOPS` to the exact number of
trusted proxy hops (for example `TRUSTED_PROXY_HOPS=1` behind one
Nginx/Cloudflare hop) so the real client IP is used.

### `GET /report/<format>?url=...`

`format` is `html`, `json`, `txt` or `pdf`. Downloads the report directly:

```bash
curl "http://localhost:5000/report/pdf?url=https://example.com" -o report.pdf
```

Every format is generated from the same scan result and contains the
target and final URL, scan metadata, security score and grade,
executive and risk summary, per-header analysis, TLS/HTTPS analysis
(negotiated version, cipher suite, certificate details), redirect
chain, findings with remediation, score deductions, and warnings.
HTML is standalone and print-friendly with no external assets; PDF is
A4 with page numbers; TXT is plain text for terminals and phones;
JSON preserves every scan field and adds `report_metadata`.

### `POST /report/<format>`

Send an existing scan result to render a report from it without a new
network scan — this is what the dashboard download buttons use:

```bash
curl -X POST http://localhost:5000/report/pdf \
  -H "Content-Type: application/json" \
  -d '{"result": { ...scan result from /api/scan... }}' -o report.pdf
```

Download filenames are derived safely from the target hostname, e.g.
`dark-headers-report-example.com.pdf`.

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

## Configuration

Precedence: **CLI arguments > environment variables > defaults**.
Invalid values stop startup with a clear error. See `.env.example`
for a ready-to-copy list, and run `python main.py --show-config` to
inspect the effective configuration with secrets redacted.

| Variable | Default | Validation |
|---|---|---|
| `SECRET_KEY` | dev placeholder | non-empty; set a long random value in production |
| `HOST` | `127.0.0.1` | valid IP or hostname |
| `PORT` | `5000` | 1–65535 |
| `DEBUG` | `false` | boolean |
| `SCAN_TIMEOUT` | `10` | seconds, >0 and ≤120 |
| `DNS_TIMEOUT` | `5` | seconds, >0 and ≤30 |
| `MAX_REDIRECTS` | `5` | 0–10 |
| `MAX_REQUEST_SIZE` | `1048576` | bytes, 1 KiB–10 MiB |
| `RATE_LIMIT_HOME` | `30` | per minute per IP |
| `RATE_LIMIT_SCAN` | `10` | per minute per IP |
| `RATE_LIMIT_REPORT` | scan limit | per minute per IP |
| `TRUSTED_PROXY_HOPS` | `0` | 0–5; only behind a known proxy |
| `LOG_LEVEL` | `INFO` | DEBUG/INFO/WARNING/ERROR/CRITICAL |
| `REPORT_DIRECTORY` | current folder | no `..` components |
| `TLS_ANALYSIS_ENABLED` | `true` | boolean; certificate verification always stays on |

Legacy names `RATE_LIMIT_SCANS_PER_MIN`, `RATE_LIMIT_PAGES_PER_MIN`
and `TRUSTED_PROXIES` are still accepted. No configuration option
can disable SSRF protection or TLS certificate verification.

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

## Security design

- **Passive header analysis.** The scanner reads HTTP response headers and reports the configuration it finds.
- **Layered SSRF protection.** Hostnames are resolved, every resolved IP is checked, and every redirect hop is re-validated before the request continues.
- **TLS verification ON by default** for every HTTPS scan.
- **Built-in rate limiting** at 10 scans per minute per IP, with a 10-second timeout and a 5-hop redirect limit.

## Authorized use

For education and authorized security testing only. Scan websites you own or have permission to test.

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
GitHub: https://github.com/darkibrahim193-tech · Telegram: @Hunter_1B4H14

*For education and authorized security testing only.*

</div>
