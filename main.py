#!/usr/bin/env python3
"""DARK HTTP SECURITY HEADERS SCANNER v4.0.4 — DARK IBRAHIM.

Usage:
    python main.py --serve [--host 127.0.0.1] [--port 5000]
    python main.py https://example.com
    python main.py --url https://example.com --format json
    python main.py https://example.com --format html --output report.html

Exit codes: 0 success, 1 unexpected error, 2 invalid arguments,
3 URL validation/target rejection, 4 network/DNS/TLS/scan failure,
5 report generation or output writing failure.

JSON written to stdout is pure JSON — no banner, colour or progress.
Diagnostics go to stderr.
"""
import argparse
import ipaddress
import math
import os
import re
import sys
import tempfile

from app.reports import (generate_html_report, generate_json_report,
                         generate_pdf_report, generate_txt_report)
from app.reports.common import safe_filename
from app.config import ConfigError, load_settings
from app.scanner import ScanError, scan_url

VERSION = "4.0.4"
DEVELOPER = "DARK IBRAHIM"
TITLE = "Cyber Security Expert & Bug Hunter"
GITHUB = "https://github.com/darkibrahim193-tech"
TELEGRAM = "https://t.me/Hunter_1B4H14"

EXIT_OK = 0
EXIT_RUNTIME = 1
EXIT_USAGE = 2
EXIT_URL = 3
EXIT_SCAN = 4
EXIT_REPORT = 5

BANNER = r"""
██████╗  █████╗ ██████╗ ██╗  ██╗    ██╗██████╗ ██████╗  █████╗ ██╗  ██╗██╗███╗   ███╗
██╔══██╗██╔══██╗██╔══██╗██║ ██╔╝    ██║██╔══██╗██╔══██╗██╔══██╗██║  ██║██║████╗ ████║
██║  ██║███████║██████╔╝█████╔╝     ██║██████╔╝██████╔╝███████║███████║██║██╔████╔██║
██║  ██║██╔══██║██╔══██╗██╔═██╗     ██║██╔══██╗██╔══██╗██╔══██║██║  ██║██║██║╚██╔╝██║
██████╔╝██║  ██║██║  ██║██║  ██╗    ██║██████╔╝██║  ██║██║  ██║██║  ██║██║██║ ╚═╝ ██║
╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝    ╚═╝╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝╚═╝     ╚═╝

    DARK HTTP SECURITY HEADERS SCANNER  v4.0.4
    Developer : DARK IBRAHIM
    Title     : Cyber Security Expert & Bug Hunter
    GitHub    : https://github.com/darkibrahim193-tech
    Telegram  : https://t.me/Hunter_1B4H14
"""

_GENERATORS = {
    "json": generate_json_report,
    "html": generate_html_report,
    "txt": generate_txt_report,
    "pdf": generate_pdf_report,
}
_LEGACY_FILENAMES = {
    "html": "headers-report.html",
    "txt": "headers-report.txt",
    "pdf": "headers-report.pdf",
    "json": "headers-report.json",
}


class _Colors:
    def __init__(self, enabled):
        self.enabled = enabled

    def wrap(self, text, code):
        if not self.enabled:
            return text
        return f"\033[{code}m{text}\033[0m"

    def good(self, text):
        return self.wrap(text, "92")

    def warn(self, text):
        return self.wrap(text, "93")

    def bad(self, text):
        return self.wrap(text, "91")

    def accent(self, text):
        return self.wrap(text, "96")


def _use_color(args, stream=None):
    stream = stream or sys.stdout
    if getattr(args, "no_color", False):
        return False
    if "NO_COLOR" in os.environ:
        return False
    return bool(getattr(stream, "isatty", lambda: False)())


def print_banner(stream=None):
    print(BANNER, file=stream or sys.stdout)


def print_result(result, colors=None):
    colors = colors or _Colors(False)
    print(f"\nTarget      : {result['target_url']}")
    print(f"Final URL   : {result['final_url']}")
    print(f"HTTP status : {result['status_code']}")
    print(f"HTTPS       : {'Yes' if result['is_https'] else 'No'}")
    print(f"Redirects   : {result['redirect_count']}")
    if result.get("server"):
        print(f"Server      : {result['server']}")
    tls = result.get("tls") or {}
    if tls.get("available"):
        cert = tls.get("certificate") or {}
        print(f"TLS         : {tls.get('negotiated_version') or 'unknown'}"
              f" | cert expires in {cert.get('days_remaining')} day(s)"
              f" | issuer: {cert.get('issuer') or 'unknown'}")
    elif tls:
        print("TLS         : not used for the final page")
    score_line = (f"Security score: {result['score']}/100  "
                  f"(Grade {result['grade']} — {result['grade_label']})")
    paint = colors.good if result["score"] >= 80 else \
        colors.warn if result["score"] >= 50 else colors.bad
    print("\n" + paint(score_line))
    print("\n--- Header Analysis ---")
    for name, r in result["headers"].items():
        status = r["status"].upper()
        paint = {"GOOD": colors.good, "WARNING": colors.warn}.get(
            status, colors.bad)
        print(f"[{paint(f'{status:7}')}] {name}: "
              f"{r['value'] or '(not present)'}")
        for issue in r["issues"]:
            print(f"          ! {issue}")
    print("\n--- Findings ---")
    if not result["findings"]:
        print("No findings — all checked headers look good.")
    for f in result["findings"]:
        print(f"[{f['severity'].upper():8}] {f['title']}")
        print(f"           {f['details']}")
        print(f"           Fix: {f['recommendation']}")
    tls_findings = tls.get("findings") or []
    if tls_findings:
        print("\n--- TLS Findings ---")
        for f in tls_findings:
            print(f"[{str(f.get('severity', 'info')).upper():8}] "
                  f"{f.get('title')}")
    print("\n--- Score Deductions ---")
    if not result["deductions"]:
        print("No deductions.")
    for d in result["deductions"]:
        print(f"  -{d['points_lost']} pts  {d['header']}: {d['reason']}")
    print("\nNote: passive header scan only — a good score does not "
          "guarantee a site is fully secure.")


def _timeout_type(value):
    try:
        timeout = float(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(
            "timeout must be a number of seconds")
    if math.isnan(timeout) or math.isinf(timeout) \
            or timeout <= 0 or timeout > 120:
        raise argparse.ArgumentTypeError(
            "timeout must be between 0 and 120 seconds")
    return timeout


def _port_type(value):
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError("port must be an integer")
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(
            "port must be between 1 and 65535")
    return port


def _valid_host(host):
    if not host or len(host) > 253 or any(c.isspace() for c in host):
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(re.fullmatch(
            r"[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?"
            r"(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*", host))


def build_parser():
    parser = argparse.ArgumentParser(
        prog="dark-http-headers-scanner",
        description="DARK HTTP SECURITY HEADERS SCANNER v4.0.4 by "
                    "DARK IBRAHIM — scan a website's HTTP security "
                    "headers and TLS, and get a security score.",
        epilog="Developer: DARK IBRAHIM (Cyber Security Expert & "
               "Bug Hunter) | GitHub: "
               "https://github.com/darkibrahim193-tech | "
               "Telegram: @Hunter_1B4H14. Exit codes: 0 ok, "
               "1 runtime, 2 usage, 3 URL rejected, 4 scan failure, "
               "5 report/output failure.",
    )
    parser.add_argument("url", nargs="?",
                        help="Website URL to scan, e.g. https://example.com")
    parser.add_argument("--url", dest="url_option", default=None,
                        help="Website URL to scan (alternative to positional)")
    parser.add_argument("--version", action="version",
                        version=f"DARK HTTP SECURITY HEADERS SCANNER "
                                f"v{VERSION} by {DEVELOPER}")
    parser.add_argument("--serve", "--web", action="store_true",
                        help="Start the web dashboard server")
    parser.add_argument("--host", default=None,
                        help="Web server host (default: HOST env or "
                             "127.0.0.1; use 0.0.0.0 explicitly "
                             "for LAN access)")
    parser.add_argument("--port", type=_port_type, default=None,
                        help="Web server port (default: PORT env "
                             "or 5000)")
    parser.add_argument("--show-config", action="store_true",
                        help="Print effective configuration "
                             "(secrets redacted) and exit")
    parser.add_argument("--format", dest="format", default=None,
                        choices=("json", "html", "txt", "pdf"),
                        help="Report format")
    parser.add_argument("--output", "-o", default=None,
                        help="Output file path for the report")
    parser.add_argument("--force", action="store_true",
                        help="Overwrite the output file if it exists")
    parser.add_argument("--json", action="store_true",
                        help="Print the full result as JSON to stdout "
                             "(pure JSON, no banner)")
    parser.add_argument("--html", action="store_true",
                        help="Save an HTML report")
    parser.add_argument("--txt", action="store_true",
                        help="Save a TXT report")
    parser.add_argument("--pdf", action="store_true",
                        help="Save a PDF report")
    parser.add_argument("--timeout", type=_timeout_type, default=None,
                        help="Total scan timeout in seconds, "
                             "max 120 (default: SCAN_TIMEOUT env "
                             "or 10)")
    parser.add_argument("--quiet", "-q", action="store_true",
                        help="Suppress banner and decorative output")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Show diagnostic details on stderr")
    parser.add_argument("--no-color", action="store_true",
                        help="Disable ANSI colour (also honours "
                             "the NO_COLOR environment variable)")
    return parser


def _atomic_write(path, data):
    """Write bytes atomically: temp file in same dir + os.replace."""
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=directory,
                                    prefix=".dark-report-",
                                    suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _selected_formats(args, parser):
    flag_formats = [fmt for fmt in ("json", "html", "txt", "pdf")
                    if getattr(args, fmt)]
    if args.format and flag_formats and args.format not in flag_formats:
        parser.error(
            f"--format {args.format} conflicts with "
            f"--{flag_formats[0]}")
    formats = list(flag_formats)
    if args.format and args.format not in formats:
        formats.append(args.format)
    return formats


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        settings = load_settings()
    except ConfigError as exc:
        print(f"[!] Configuration error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    # CLI arguments override environment, which overrides defaults.
    if args.host is None:
        args.host = settings.host
    if args.port is None:
        args.port = settings.port
    if args.timeout is None:
        args.timeout = settings.scan_timeout
    if args.show_config:
        import json as _json
        print(_json.dumps(settings.redacted(), indent=2))
        return EXIT_OK

    if args.quiet and args.verbose:
        parser.error("--quiet and --verbose cannot be combined")
    if args.url and args.url_option and args.url != args.url_option:
        parser.error("positional URL and --url disagree")
    url = args.url_option or args.url
    formats = _selected_formats(args, parser)

    if args.serve:
        if url or formats or args.output:
            parser.error(
                "--serve cannot be combined with a URL or report "
                "options")
        if not _valid_host(args.host):
            parser.error(f"invalid host: {args.host}")
        if not args.quiet:
            print_banner()
        from app import create_app
        app = create_app()
        if not args.quiet:
            print(f"[*] Dashboard running at "
                  f"http://{args.host}:{args.port}")
            if args.host == "0.0.0.0":
                print("[*] Bound to 0.0.0.0 — reachable from your "
                      "local network.")
            print("[*] Press Ctrl+C to stop.")
        app.run(host=args.host, port=args.port, debug=False)
        return EXIT_OK

    if url is None:
        # Historical behaviour: no arguments starts the dashboard.
        args.serve = True
        return main(["--serve", "--host", args.host,
                     "--port", str(args.port)]
                    + (["--quiet"] if args.quiet else []))
    if not url.strip():
        parser.error("URL must not be empty")
    url = url.strip()

    if args.output and not formats:
        extension = os.path.splitext(args.output)[1].lstrip(".").lower()
        if extension in _GENERATORS:
            formats = [extension]
        else:
            parser.error(
                "--output needs --format (or a .json/.html/.txt/"
                ".pdf extension)")
    if args.output and len(formats) > 1:
        parser.error(
            "--output can only be used with a single report format")

    json_to_stdout = formats == ["json"] and not args.output
    colors = _Colors(_use_color(args) and not json_to_stdout)
    if not args.quiet and not json_to_stdout:
        print_banner()
    if args.verbose:
        print(f"[*] Scanning {url} (timeout {args.timeout}s)",
              file=sys.stderr)
    try:
        result = scan_url(
            url, timeout=args.timeout,
            dns_timeout=settings.dns_timeout,
            max_redirects=settings.max_redirects,
            tls_analysis=settings.tls_analysis_enabled)
    except ScanError as exc:
        print(f"[!] Scan failed: {exc}", file=sys.stderr)
        code = getattr(exc, "code", "")
        if code in ("invalid_url", "blocked_destination",
                    "unsupported_protocol", "invalid_timeout"):
            return EXIT_URL
        return EXIT_SCAN
    except Exception:
        print("[!] Scan failed due to an unexpected error.",
              file=sys.stderr)
        return EXIT_RUNTIME

    if args.verbose:
        print(f"[*] Scan finished: HTTP {result.get('status_code')}, "
              f"score {result.get('score')}/100, "
              f"{result.get('elapsed_ms')} ms", file=sys.stderr)

    if json_to_stdout:
        # stdout carries ONLY the JSON document.
        try:
            sys.stdout.write(generate_json_report(result) + "\n")
        except Exception:
            print("[!] Report generation failed.", file=sys.stderr)
            return EXIT_REPORT
        return EXIT_OK

    if not formats:
        if not args.quiet:
            print_result(result, colors)
        else:
            print(f"{result['score']}/100 Grade {result['grade']}")
        return EXIT_OK

    for fmt in formats:
        if args.output:
            path = args.output
        elif fmt in ("html", "txt", "pdf") and getattr(args, fmt) \
                and not args.format:
            path = _LEGACY_FILENAMES[fmt]  # historical default name
        else:
            path = safe_filename(result, fmt)
        if not args.output and settings.report_directory:
            path = os.path.join(settings.report_directory,
                                os.path.basename(path))
        if os.path.isdir(path):
            print(f"[!] Output path is a directory: {path}",
                  file=sys.stderr)
            return EXIT_REPORT
        if os.path.exists(path) and not args.force:
            print(f"[!] Output file already exists: {path} "
                  "(use --force to overwrite)", file=sys.stderr)
            return EXIT_REPORT
        try:
            content = _GENERATORS[fmt](result)
            data = content if isinstance(content, bytes) \
                else content.encode("utf-8")
            _atomic_write(path, data)
        except Exception:
            print(f"[!] Could not write {fmt.upper()} report: {path}",
                  file=sys.stderr)
            return EXIT_REPORT
        if not args.quiet:
            print(f"[+] {fmt.upper()} report saved: {path}")
    if not args.quiet:
        print(f"Score: {result['score']}/100 "
              f"(Grade {result['grade']} — {result['grade_label']})")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
