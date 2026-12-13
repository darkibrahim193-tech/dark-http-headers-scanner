"""Flask application factory.

DARK HTTP SECURITY HEADERS SCANNER v4.0.4 — DARK IBRAHIM

Configuration comes from app.config.load_settings(): environment
variables over defaults, explicit create_app(config=...) overrides
over environment. Proxy trust is OFF by default
(TRUSTED_PROXY_HOPS=0), so X-Forwarded-For cannot be spoofed.
DEBUG is never enabled by default.
"""
import logging

from flask import Flask
from werkzeug.middleware.proxy_fix import ProxyFix

from .config import load_settings
from .routes import bp as main_bp


def create_app(config=None):
    settings = load_settings(overrides=config)
    app = Flask(__name__, template_folder="templates",
                static_folder="static")
    app.config.from_mapping(
        SECRET_KEY=settings.secret_key,
        MAX_CONTENT_LENGTH=settings.max_request_size,
        JSON_SORT_KEYS=False,
        DEBUG=settings.debug,
        HOST=settings.host,
        PORT=settings.port,
        SCAN_TIMEOUT=settings.scan_timeout,
        DNS_TIMEOUT=settings.dns_timeout,
        MAX_REDIRECTS=settings.max_redirects,
        RATE_LIMIT_SCANS=settings.rate_limit_scan,
        RATE_LIMIT_PAGES=settings.rate_limit_home,
        RATE_LIMIT_REPORTS=settings.rate_limit_report,
        TRUSTED_PROXY_HOPS=settings.trusted_proxy_hops,
        TLS_ANALYSIS_ENABLED=settings.tls_analysis_enabled,
        SETTINGS=settings,
    )
    if config:
        # Preserve any extra Flask keys the caller supplied.
        for key, value in config.items():
            app.config.setdefault(key, value)
            if key in ("TESTING",):
                app.config[key] = value
    logging.getLogger("dark-http-headers-scanner").setLevel(
        settings.log_level)
    if settings.trusted_proxy_hops:
        hops = settings.trusted_proxy_hops
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=hops, x_proto=hops,
                                x_host=0, x_port=0)
    app.register_blueprint(main_bp)
    return app
