"""URL validation + SSRF / DNS-rebinding protection.

DARK HTTP SECURITY HEADERS SCANNER v4.0.4 — DARK IBRAHIM
Passive header analysis only.

Destination-address policy (Phase 01 hardening)
-----------------------------------------------
A destination is allowed ONLY if every address it resolves to is a
globally routable unicast address. An address is rejected when ANY of
these is true:

  * it is not globally routable (``ip.is_global`` is False) — this is
    the primary rule and covers loopback, RFC1918 private, CGNAT
    100.64.0.0/10, documentation/benchmarking ranges, ULA, and other
    special-purpose ranges without relying on ``is_private`` alone;
  * it is private, loopback, link-local, multicast, reserved, or
    unspecified (defence in depth, explicit for clarity);
  * it falls in an explicitly blocked network (CGNAT, cloud metadata);
  * it is an IPv4-mapped / 6to4 / Teredo IPv6 address whose embedded
    IPv4 address would be rejected;
  * it is a known cloud metadata address, by IP or by hostname.

Validation and connection are one trust decision: ``validate_url_detailed``
returns the validated IP list, and the scanner connects ONLY to one of
those addresses (see scanner.py). The hostname is never re-resolved at
connect time, so a DNS answer that changes between validation and
connection (rebinding / TOCTOU) cannot redirect the connection.
"""

import concurrent.futures
import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import urlparse

MAX_URL_LENGTH = 2048
ALLOWED_SCHEMES = {"http", "https"}
DNS_TIMEOUT_SECONDS = 5.0
DEFAULT_PORTS = {"http": 80, "https": 443}

# Cloud metadata / link-local ranges are covered by the generic policy
# below, but listed explicitly for clarity and defence in depth.
BLOCKED_HOSTS = {
    "metadata.google.internal",
    "metadata.google",
    "instance-data",
    "instance-data-compute",
}

BLOCKED_NETWORKS = [
    ipaddress.ip_network("100.64.0.0/10"),      # CGNAT shared address space
    ipaddress.ip_network("169.254.0.0/16"),     # link-local / cloud metadata
    ipaddress.ip_network("fe80::/10"),          # IPv6 link-local
    ipaddress.ip_network("fc00::/7"),           # IPv6 unique-local
]

BLOCKED_ADDRESSES = {
    "169.254.169.254",   # AWS / GCP / Azure / OpenStack metadata
    "169.254.170.2",     # AWS ECS task metadata
    "fd00:ec2::254",     # AWS IPv6 metadata
    "100.100.100.200",   # Alibaba Cloud metadata (also inside CGNAT)
}

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):(.*)$", re.DOTALL)


@dataclass(frozen=True)
class ValidatedURL:
    """A URL whose destination addresses have passed the policy above.

    ``ips`` is the complete validated address list. The scanner must
    connect to one of these addresses and must not re-resolve
    ``hostname`` at connect time.
    """

    url: str            # normalized URL (ASCII/punycode host, no fragment)
    scheme: str
    hostname: str       # ASCII (punycode) hostname or IP literal text
    port: int           # effective port (explicit or scheme default)
    explicit_port: bool
    ips: tuple          # tuple[str, ...] validated destination addresses
    is_ip_literal: bool

    @property
    def is_https(self):
        return self.scheme == "https"

    @property
    def host_header(self):
        host = f"[{self.hostname}]" if ":" in self.hostname else self.hostname
        if self.explicit_port:
            return f"{host}:{self.port}"
        return host

    @property
    def request_target(self):
        parsed = urlparse(self.url)
        target = parsed.path or "/"
        if parsed.query:
            target += "?" + parsed.query
        return target


def _embedded_ipv4(ip):
    """Return embedded IPv4 addresses of mapped/6to4/Teredo IPv6, else None."""
    if not isinstance(ip, ipaddress.IPv6Address):
        return None
    for attr in ("ipv4_mapped", "sixtofour", "teredo"):
        value = getattr(ip, attr, None)
        if value is not None:
            # teredo returns a (server, client) tuple; check both ends.
            if isinstance(value, tuple):
                return value
            return (value,)
    return None


def _ip_is_blocked(ip_str):
    """True if an IP must never be contacted by a public scanner."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True  # unparseable -> treat as unsafe
    if str(ip) in BLOCKED_ADDRESSES:
        return True
    for network in BLOCKED_NETWORKS:
        if ip.version == network.version and ip in network:
            return True
    embedded = _embedded_ipv4(ip)
    if embedded and any(_ip_is_blocked(str(v4)) for v4 in embedded):
        return True
    return (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _resolve_with_timeout(hostname, port, timeout=None):
    if timeout is None:
        timeout = DNS_TIMEOUT_SECONDS
    """getaddrinfo with a bounded wait. Raises socket.gaierror/TimeoutError.

    Note: the underlying resolver call cannot be cancelled; on timeout
    its thread is abandoned (daemon) and the result is discarded, never
    cached or used.
    """

    def _lookup():
        return socket.getaddrinfo(
            hostname, port, proto=socket.IPPROTO_TCP, type=socket.SOCK_STREAM
        )

    executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    try:
        future = executor.submit(_lookup)
        return future.result(timeout=timeout)
    except concurrent.futures.TimeoutError:
        raise TimeoutError(f"DNS resolution timed out for: {hostname}")
    finally:
        executor.shutdown(wait=False)


def resolve_and_validate(hostname, port=None, dns_timeout=None):
    """Resolve a hostname and ensure EVERY resolved address is public.

    Returns (ok: bool, error: str | None, ips: list[str]).
    """
    if not hostname:
        return False, "Empty hostname.", []
    host = hostname.strip().rstrip(".").lower()
    if not host:
        return False, "Empty hostname.", []
    if host in BLOCKED_HOSTS:
        return False, f"Blocked host: {hostname}", []
    # Literal IP in the URL itself
    try:
        ip = ipaddress.ip_address(host)
        if _ip_is_blocked(str(ip)):
            return False, f"Blocked IP address: {hostname} (private/loopback/reserved)", []
        return True, None, [str(ip)]
    except ValueError:
        pass
    try:
        infos = _resolve_with_timeout(host, port, timeout=dns_timeout)
    except TimeoutError:
        return False, f"DNS resolution timed out for: {hostname}", []
    except (socket.gaierror, UnicodeError):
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


def _looks_like_ambiguous_ipv4(hostname):
    """True for non-canonical IPv4 forms resolvers may parse differently.

    Covers single-integer (2130706433), hex (0x7f000001), short dotted
    forms (127.1), hex/octal parts (0x7f.0.0.1, 0177.0.0.1). Canonical
    dotted-quad is handled as an IP literal before this check.
    """
    host = hostname.lower()
    if re.fullmatch(r"0x[0-9a-f]+", host):
        return True
    if re.fullmatch(r"\d+", host):
        return True
    parts = host.split(".")
    if len(parts) <= 4 and all(
        re.fullmatch(r"(0x[0-9a-f]+|\d+)", p) for p in parts
    ):
        # All-numeric dotted form that is not canonical dotted-quad
        # (canonical form was already accepted as an IP literal).
        return True
    return False


def _normalize_hostname(hostname):
    """Validate a DNS hostname; return (ascii_hostname, error)."""
    host = hostname.strip()
    if host.endswith("."):
        host = host[:-1]  # single trailing root dot is unambiguous
    if not host or host.endswith(".") or ".." in host:
        return None, "URL has a malformed hostname."
    if "%" in host:
        return None, "URLs with IPv6 zone identifiers are not allowed."
    if "_" in host:
        return None, "URL has a malformed hostname."
    if _looks_like_ambiguous_ipv4(host):
        return None, "Ambiguous IP address forms are not allowed; use a standard IP address or hostname."
    labels = host.split(".")
    if len(host) > 253 or any(not label for label in labels):
        return None, "URL has a malformed hostname."
    ascii_labels = []
    for label in labels:
        try:
            ascii_label = label.encode("idna").decode("ascii").lower()
        except (UnicodeError, ValueError):
            return None, "URL has a malformed hostname."
        if not _LABEL_RE.fullmatch(ascii_label):
            return None, "URL has a malformed hostname."
        ascii_labels.append(ascii_label)
    return ".".join(ascii_labels), None


def validate_url_detailed(raw_url, dns_timeout=None):
    """Validate a user-supplied URL for safe scanning.

    Returns (ok, error, ValidatedURL | None). The returned object
    carries the validated destination IPs for connection pinning.
    """
    if raw_url is None:
        return False, "URL is required.", None
    if not isinstance(raw_url, str):
        return False, "URL must be text.", None
    url = raw_url.strip()
    if not url:
        return False, "URL is required.", None
    if len(url) > MAX_URL_LENGTH:
        return False, f"URL is too long (max {MAX_URL_LENGTH} characters).", None
    # Reject whitespace/control tricks anywhere inside the URL and
    # backslashes, which browsers and HTTP clients parse differently
    # (parser-differential / SSRF ambiguity).
    if any(ord(c) <= 32 or ord(c) == 127 for c in url):
        return False, "URL contains invalid characters.", None
    if "\\" in url:
        return False, "URLs containing backslashes are not allowed.", None

    if url.startswith("//"):
        url = "https:" + url  # scheme-relative URL
    elif "://" not in url:
        scheme_match = _SCHEME_RE.match(url)
        if scheme_match:
            maybe_scheme, rest = scheme_match.group(1), scheme_match.group(2)
            # host:port (example.com:8080/path) has a dot in the first
            # part or a numeric port; anything else is a real scheme
            # without "//" (javascript:, data:, file:...) — reject it.
            is_host_port = "." in maybe_scheme or rest[:1].isdigit()
            if not is_host_port:
                return False, (
                    f"Only http:// and https:// URLs are allowed "
                    f"(got '{maybe_scheme.lower()}')."
                ), None
        url = "https://" + url

    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        return False, f"Only http:// and https:// URLs are allowed (got '{scheme}').", None
    if "@" in parsed.netloc:
        # Any userinfo, including empty username/password
        # (http://@host, http://:pass@host), is rejected.
        return False, "URLs with embedded credentials are not allowed.", None
    hostname = parsed.hostname
    if not hostname:
        return False, "URL has no hostname.", None
    try:
        explicit_port = parsed.port
    except ValueError:
        return False, "Invalid port in URL.", None
    if explicit_port is not None and not (1 <= explicit_port <= 65535):
        return False, "Invalid port in URL.", None
    port = explicit_port if explicit_port is not None else DEFAULT_PORTS[scheme]

    # IP literal (IPv4 canonical or IPv6, brackets already stripped).
    is_ip_literal = False
    try:
        ip = ipaddress.ip_address(hostname)
        is_ip_literal = True
        ascii_host = str(ip)
    except ValueError:
        if ":" in hostname:
            return False, "URL has a malformed hostname.", None
        ascii_host, err = _normalize_hostname(hostname)
        if err:
            return False, err, None

    ok, err, ips = resolve_and_validate(ascii_host, port=port,
                                        dns_timeout=dns_timeout)
    if not ok:
        return False, err, None

    host_for_url = f"[{ascii_host}]" if ":" in ascii_host else ascii_host
    netloc = host_for_url
    if explicit_port is not None:
        netloc += f":{explicit_port}"
    normalized = parsed._replace(
        scheme=scheme, netloc=netloc, fragment=""
    ).geturl()
    return True, None, ValidatedURL(
        url=normalized,
        scheme=scheme,
        hostname=ascii_host,
        port=port,
        explicit_port=explicit_port is not None,
        ips=tuple(ips),
        is_ip_literal=is_ip_literal,
    )


def validate_url(raw_url):
    """Validate a user-supplied URL for safe scanning.

    Returns (ok: bool, error: str | None, normalized_url: str | None).
    Kept for backward compatibility; new code should use
    ``validate_url_detailed`` so the connection can pin validated IPs.
    """
    ok, err, validated = validate_url_detailed(raw_url)
    if not ok:
        return False, err, None
    return True, None, validated.url
