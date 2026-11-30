#!/usr/bin/env python3
"""DARK HTTP SECURITY HEADERS SCANNER v4.0.4 — DARK IBRAHIM.

Web-first tool: run `python main.py --serve` to start the dashboard,
or scan a URL directly from the terminal.

Usage:
    python main.py --serve [--host 0.0.0.0] [--port 5000]
    python main.py https://example.com
    python main.py https://example.com --json
    python main.py https://example.com --html
    python main.py https://example.com --txt
    python main.py https://example.com --pdf
"""
import argparse
import sys

from app.reports import (generate_html_report, generate_json_report,
                         generate_pdf_report, generate_txt_report)
from app.scanner import ScanError, scan_url

VERSION = "4.0.4"
DEVELOPER = "DARK IBRAHIM"
TITLE = "Bug Bounty Hunter & Cyber Security Expert"
GITHUB = "https://github.com/darkibrahim193-tech"
FACEBOOK = "https://www.facebook.com/profile.php?id=61580661413217"
TELEGRAM = "https://t.me/Hunter_1B4H14"

BANNER = r"""
██████╗  █████╗ ██████╗ ██╗  ██╗    ██╗██████╗ ██████╗  █████╗ ██╗  ██╗██╗███╗   ███╗
██╔══██╗██╔══██╗██╔══██╗██║ ██╔╝    ██║██╔══██╗██╔══██╗██╔══██╗██║  ██║██║████╗ ████║
██║  ██║███████║██████╔╝█████╔╝     ██║██████╔╝██████╔╝███████║███████║██║██╔████╔██║
██║  ██║██╔══██║██╔══██╗██╔═██╗     ██║██╔══██╗██╔══██╗██╔══██║██╔══██║██║██║╚██╔╝██║
██████╔╝██║  ██║██║  ██║██║  ██╗    ██║██████╔╝██║  ██║██║  ██║██║  ██║██║██║ ╚═╝ ██║
╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝    ╚═╝╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝╚═╝     ╚═╝

    DARK HTTP SECURITY HEADERS SCANNER  v4.0.4
    Developer : DARK IBRAHIM
    Title     : Bug Bounty Hunter & Cyber Security Expert
    GitHub    : https://github.com/darkibrahim193-tech
    Facebook  : https://www.facebook.com/profile.php?id=61580661413217
    Telegram  : https://t.me/Hunter_1B4H14
"""


def print_banner():
    print(BANNER)


def print_result(result):
    print(f"\nTarget      : {result['target_url']}")
    print(f"Final URL   : {result['final_url']}")
    print(f"HTTP status : {result['status_code']}")
    print(f"HTTPS       : {'Yes' if result['is_https'] else 'No'}")
    print(f"Redirects   : {result['redirect_count']}")
    if result.get("server"):
        print(f"Server      : {result['server']}")
    print(f"\nSecurity score: {result['score']}/100  (Grade {result['grade']} — {result['grade_label']})")
    print("\n--- Header Analysis ---")
    for name, r in result["headers"].items():
        print(f"[{r['status'].upper():7}] {name}: {r['value'] or '(not present)'}")
        for issue in r["issues"]:
            print(f"          ! {issue}")
    print("\n--- Findings ---")
    if not result["findings"]:
        print("No findings — all checked headers look good.")
    for f in result["findings"]:
        print(f"[{f['severity'].upper():8}] {f['title']}")
        print(f"           {f['details']}")
        print(f"           Fix: {f['recommendation']}")
    print("\n--- Score Deductions ---")
    for d in result["deductions"]:
        print(f"  -{d['points_lost']} pts  {d['header']}: {d['reason']}")
    print("\nNote: passive header scan only — a good score does not guarantee a site is fully secure.")


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="dark-http-headers-scanner",
        description="DARK HTTP SECURITY HEADERS SCANNER v4.0.4 by DARK IBRAHIM — "
                    "scan a website's HTTP security headers and get a security score.",
        epilog="Developer: DARK IBRAHIM (Bug Bounty Hunter & Cyber Security Expert) | "
               "GitHub: https://github.com/darkibrahim193-tech | "
               "Facebook: https://www.facebook.com/profile.php?id=61580661413217 | "
               "Telegram: @Hunter_1B4H14",
    )
    parser.add_argument("url", nargs="?", help="Website URL to scan, e.g. https://example.com")
    parser.add_argument("--serve", "--web", action="store_true",
                        help="Start the web dashboard server (default host 0.0.0.0, port 5000)")
    parser.add_argument("--host", default="0.0.0.0", help="Web server host (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=5000, help="Web server port (default: 5000)")
    parser.add_argument("--json", action="store_true", help="Print the full result as JSON")
    parser.add_argument("--html", action="store_true", help="Save an HTML report (headers-report.html)")
    parser.add_argument("--txt", action="store_true", help="Save a TXT report (headers-report.txt)")
    parser.add_argument("--pdf", action="store_true", help="Save a PDF report (headers-report.pdf)")
    parser.add_argument("--timeout", type=int, default=10, help="Request timeout in seconds (default: 10)")
    args = parser.parse_args(argv)

    if args.serve or args.url is None:
        if args.url is not None and args.serve:
            print("Starting web server (URL argument ignored in --serve mode).")
        print_banner()
        from app import create_app
        app = create_app()
        print(f"[*] Dashboard running at http://{args.host}:{args.port}")
        print("[*] Press Ctrl+C to stop.")
        app.run(host=args.host, port=args.port, debug=False)
        return 0

    print_banner()
    try:
        result = scan_url(args.url, timeout=args.timeout)
    except ScanError as exc:
        print(f"\n[!] Scan failed: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(generate_json_report(result))
        return 0
    if args.html:
        with open("headers-report.html", "w", encoding="utf-8") as f:
            f.write(generate_html_report(result))
        print("[+] HTML report saved: headers-report.html")
    if args.txt:
        with open("headers-report.txt", "w", encoding="utf-8") as f:
            f.write(generate_txt_report(result))
        print("[+] TXT report saved: headers-report.txt")
    if args.pdf:
        with open("headers-report.pdf", "wb") as f:
            f.write(generate_pdf_report(result))
        print("[+] PDF report saved: headers-report.pdf")
    if not (args.html or args.txt or args.pdf):
        print_result(result)
    else:
        print(f"Score: {result['score']}/100 (Grade {result['grade']} — {result['grade_label']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
