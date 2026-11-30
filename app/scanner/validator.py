"""URL validation + SSRF / DNS-rebinding protection.

DARK HTTP SECURITY HEADERS SCANNER v4.0.4 — DARK IBRAHIM
Passive header analysis only. Every URL (including every redirect hop)
is resolved and checked BEFORE any request is made, and re-checked
after DNS resolution so a rebinding attack cannot slip a private IP in.
"""

import ipaddress
import socket
from urllib.parse import urlparse

MAX_URL_LENGTH = 2048
ALLOWED_SCHEMES = {"http", "https"}

# Cloud metadata / link-local ranges are covered by the generic
# private/reserved checks below, but listed explicitly for clarity.
BLOCKED_HOSTS = {
    "metadata.google.internal",
    "metadata.google",
    "instance-data",
}


def _ip_is_blocked(ip_str):
    """True if an IP must never be contacted by a public scanner."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True  # unparseable -> treat as unsafe
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def resolve_and_validate(hostname):
    """Resolve a hostname and ensure EVERY resolved address is public.

    Returns (ok: bool, error: str | None, ips: list[str]).
    """
    if not hostname:
        return False, "Empty hostname.", []
    if hostname.lower() in BLOCKED_HOSTS:
        return False, f"Blocked host: {hostname}", []
    # Literal IP in the URL itself
    try:
        ip = ipaddress.ip_address(hostname)
        if _ip_is_blocked(str(ip)):
            return False, f"Blocked IP address: {hostname} (private/loopback/reserved)", []
        return True, None, [str(ip)]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return False, f"Could not resolve hostname: {hostname}", []
    ips = sorted({info[4][0] for info in infos})
    if not ips:
        return False, f"Could not resolve hostname: {hostname}", []
    for ip in ips:
        if _ip_is_blocked(ip):
            return False, (
                f"Hostname {hostname} resolves to blocked address {ip} "
                "(private/loopback/reserved — possible SSRF / DNS rebinding)"
            ), []
    return True, None, ips


def validate_url(raw_url):
    """Validate a user-supplied URL for safe scanning.

    Returns (ok: bool, error: str | None, normalized_url: str | None).
    """
    if raw_url is None:
        return False, "URL is required.", None
    url = str(raw_url).strip()
    if not url:
        return False, "URL is required.", None
    if len(url) > MAX_URL_LENGTH:
        return False, f"URL is too long (max {MAX_URL_LENGTH} characters).", None
    # Reject control characters / whitespace tricks
    if any(ord(c) < 32 or ord(c) == 127 for c in url):
        return False, "URL contains invalid characters.", None
    if "://" not in url:
        url = "https://" + url
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        return False, f"Only http:// and https:// URLs are allowed (got '{scheme}').", None
    hostname = parsed.hostname
    if not hostname:
        return False, "URL has no hostname.", None
    if "@" in parsed.netloc and parsed.username:
        # userinfo in URL (e.g. http://evil.com@internal/) — reject
        return False, "URLs with embedded credentials are not allowed.", None
    try:
        port = parsed.port
    except ValueError:
        return False, "Invalid port in URL.", None
    if port is not None and not (1 <= port <= 65535):
        return False, "Invalid port in URL.", None
    ok, err, _ips = resolve_and_validate(hostname)
    if not ok:
        return False, err, None
    # Normalise: lowercase scheme+host, drop fragment
    normalized = parsed._replace(
        scheme=scheme, netloc=parsed.netloc.lower(), fragment=""
    ).geturl()
    return True, None, normalized
