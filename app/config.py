"""Centralized configuration (Phase 09).

DARK HTTP SECURITY HEADERS SCANNER v4.0.4 — DARK IBRAHIM

Precedence: explicit CLI arguments > environment variables >
application defaults. Flask ``create_app(config={...})`` overrides
sit above environment values for tests/embedding.

Every setting here is wired to real behaviour. Invalid values raise
ConfigError at startup with a clear message — malformed config is
never silently accepted, and no setting can disable SSRF protection
or TLS certificate verification.
"""

import ipaddress
import math
import os
import re
from dataclasses import dataclass, field

DEFAULT_SECRET_KEY = "dark-ibrahim-dev-key-change-me"


class ConfigError(ValueError):
    """Raised for invalid configuration values."""


def _parse_bool(name, raw):
    value = str(raw).strip().lower()
    if value in ("1", "true", "yes", "on"):
        return True
    if value in ("0", "false", "no", "off"):
        return False
    raise ConfigError(
        f"{name} must be a boolean (true/false), got {raw!r}")


def _parse_int(name, raw, minimum, maximum):
    try:
        value = int(str(raw).strip(), 10)
    except (TypeError, ValueError):
        raise ConfigError(f"{name} must be an integer, got {raw!r}")
    if not minimum <= value <= maximum:
        raise ConfigError(
            f"{name} must be between {minimum} and {maximum}, "
            f"got {value}")
    return value


def _parse_float(name, raw, minimum_exclusive, maximum):
    try:
        value = float(str(raw).strip())
    except (TypeError, ValueError):
        raise ConfigError(f"{name} must be a number, got {raw!r}")
    if math.isnan(value) or math.isinf(value) \
            or value <= minimum_exclusive or value > maximum:
        raise ConfigError(
            f"{name} must be greater than {minimum_exclusive} and "
            f"at most {maximum}, got {raw!r}")
    return value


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


@dataclass
class Settings:
    secret_key: str = DEFAULT_SECRET_KEY
    host: str = "127.0.0.1"
    port: int = 5000
    debug: bool = False
    scan_timeout: float = 10.0
    dns_timeout: float = 5.0
    max_redirects: int = 5
    max_request_size: int = 1024 * 1024
    rate_limit_home: int = 30
    rate_limit_scan: int = 10
    rate_limit_report: int = 10
    trusted_proxy_hops: int = 0
    log_level: str = "INFO"
    report_directory: str = ""
    tls_analysis_enabled: bool = True
    sources: dict = field(default_factory=dict, repr=False)

    def validate(self):
        if not isinstance(self.secret_key, str) or not self.secret_key:
            raise ConfigError("SECRET_KEY must be a non-empty string")
        if not _valid_host(str(self.host)):
            raise ConfigError(f"HOST is not a valid host: {self.host!r}")
        self.port = _parse_int("PORT", self.port, 1, 65535)
        self.debug = _parse_bool("DEBUG", self.debug) \
            if not isinstance(self.debug, bool) else self.debug
        self.scan_timeout = _parse_float(
            "SCAN_TIMEOUT", self.scan_timeout, 0, 120)
        self.dns_timeout = _parse_float(
            "DNS_TIMEOUT", self.dns_timeout, 0, 30)
        self.max_redirects = _parse_int(
            "MAX_REDIRECTS", self.max_redirects, 0, 10)
        self.max_request_size = _parse_int(
            "MAX_REQUEST_SIZE", self.max_request_size, 1024,
            10 * 1024 * 1024)
        self.rate_limit_home = _parse_int(
            "RATE_LIMIT_HOME", self.rate_limit_home, 1, 100000)
        self.rate_limit_scan = _parse_int(
            "RATE_LIMIT_SCAN", self.rate_limit_scan, 1, 100000)
        self.rate_limit_report = _parse_int(
            "RATE_LIMIT_REPORT", self.rate_limit_report, 1, 100000)
        self.trusted_proxy_hops = _parse_int(
            "TRUSTED_PROXY_HOPS", self.trusted_proxy_hops, 0, 5)
        level = str(self.log_level).upper()
        if level not in ("DEBUG", "INFO", "WARNING", "ERROR",
                         "CRITICAL"):
            raise ConfigError(
                f"LOG_LEVEL is not a valid level: {self.log_level!r}")
        self.log_level = level
        if self.report_directory:
            directory = str(self.report_directory)
            if "\x00" in directory or ".." in directory.replace(
                    "\\", "/").split("/"):
                raise ConfigError(
                    "REPORT_DIRECTORY must not contain '..' or NUL")
            self.report_directory = directory
        if not isinstance(self.tls_analysis_enabled, bool):
            self.tls_analysis_enabled = _parse_bool(
                "TLS_ANALYSIS_ENABLED", self.tls_analysis_enabled)
        return self

    def redacted(self):
        """Effective configuration with secrets redacted."""
        values = {
            "SECRET_KEY": "***redacted***",
            "HOST": self.host,
            "PORT": self.port,
            "DEBUG": self.debug,
            "SCAN_TIMEOUT": self.scan_timeout,
            "DNS_TIMEOUT": self.dns_timeout,
            "MAX_REDIRECTS": self.max_redirects,
            "MAX_REQUEST_SIZE": self.max_request_size,
            "RATE_LIMIT_HOME": self.rate_limit_home,
            "RATE_LIMIT_SCAN": self.rate_limit_scan,
            "RATE_LIMIT_REPORT": self.rate_limit_report,
            "TRUSTED_PROXY_HOPS": self.trusted_proxy_hops,
            "LOG_LEVEL": self.log_level,
            "REPORT_DIRECTORY": self.report_directory or None,
            "TLS_ANALYSIS_ENABLED": self.tls_analysis_enabled,
        }
        return {
            name: {"value": value,
                   "source": self.sources.get(name, "default")}
            for name, value in values.items()
        }


# env var -> (field, parser kind, aliases)
_ENV_MAP = [
    ("SECRET_KEY", "secret_key", "str", ()),
    ("HOST", "host", "str", ()),
    ("PORT", "port", "int", ()),
    ("DEBUG", "debug", "bool", ()),
    ("SCAN_TIMEOUT", "scan_timeout", "float", ()),
    ("DNS_TIMEOUT", "dns_timeout", "float", ()),
    ("MAX_REDIRECTS", "max_redirects", "int", ()),
    ("MAX_REQUEST_SIZE", "max_request_size", "int", ()),
    ("RATE_LIMIT_HOME", "rate_limit_home", "int",
     ("RATE_LIMIT_PAGES_PER_MIN",)),
    ("RATE_LIMIT_SCAN", "rate_limit_scan", "int",
     ("RATE_LIMIT_SCANS_PER_MIN",)),
    ("RATE_LIMIT_REPORT", "rate_limit_report", "int",
     ("RATE_LIMIT_REPORT_PER_MIN",)),
    ("TRUSTED_PROXY_HOPS", "trusted_proxy_hops", "int",
     ("TRUSTED_PROXIES",)),
    ("LOG_LEVEL", "log_level", "str", ()),
    ("REPORT_DIRECTORY", "report_directory", "str", ()),
    ("TLS_ANALYSIS_ENABLED", "tls_analysis_enabled", "bool", ()),
]


def load_settings(env=None, overrides=None):
    """Load settings from environment (or a mapping), then overrides.

    ``overrides`` uses the same uppercase names and wins over env.
    """
    env = os.environ if env is None else env
    settings = Settings()
    report_limit_set = False
    for name, field_name, _kind, aliases in _ENV_MAP:
        raw = None
        source = None
        for candidate in (name,) + aliases:
            if candidate in env and env[candidate] != "":
                raw = env[candidate]
                source = f"env:{candidate}"
                break
        if raw is not None:
            setattr(settings, field_name, raw)
            settings.sources[name] = source
            if name == "RATE_LIMIT_REPORT":
                report_limit_set = True
    if overrides:
        known = {name: field_name
                 for name, field_name, _k, _a in _ENV_MAP}
        # Flask-style aliases accepted in create_app(config=...)
        known.update({
            "MAX_CONTENT_LENGTH": "max_request_size",
            "RATE_LIMIT_SCANS": "rate_limit_scan",
            "RATE_LIMIT_PAGES": "rate_limit_home",
            "RATE_LIMIT_REPORTS": "rate_limit_report",
        })
        for name, value in overrides.items():
            field_name = known.get(name)
            if field_name is not None:
                setattr(settings, field_name, value)
                settings.sources[name] = "override"
                if field_name == "rate_limit_report":
                    report_limit_set = True
    settings.validate()
    if not report_limit_set:
        # Report rendering shares the scan limit unless set apart.
        settings.rate_limit_report = settings.rate_limit_scan
    return settings
