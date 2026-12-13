"""Backward-compatible configuration entry point (Phase 09).

Real configuration lives in app.config.load_settings(); this module
keeps the historical ``Config`` class working for existing imports.
"""
from app.config import load_settings

_settings = load_settings()


class Config:
    SECRET_KEY = _settings.secret_key
    HOST = _settings.host
    PORT = _settings.port
    DEBUG = _settings.debug
    SCAN_TIMEOUT = _settings.scan_timeout
    DNS_TIMEOUT = _settings.dns_timeout
    MAX_REDIRECTS = _settings.max_redirects
    RATE_LIMIT_SCANS_PER_MIN = _settings.rate_limit_scan
    RATE_LIMIT_PAGES_PER_MIN = _settings.rate_limit_home
    TRUSTED_PROXY_HOPS = _settings.trusted_proxy_hops
    TLS_ANALYSIS_ENABLED = _settings.tls_analysis_enabled
