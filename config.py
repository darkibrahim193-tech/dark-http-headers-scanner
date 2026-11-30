"""Configuration for DARK HTTP SECURITY HEADERS SCANNER v4.0.4."""
import os


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "dark-ibrahim-dev-key-change-me")
    HOST = os.environ.get("HOST", "0.0.0.0")
    PORT = int(os.environ.get("PORT", "5000"))
    DEBUG = os.environ.get("DEBUG", "false").lower() == "true"
    SCAN_TIMEOUT = int(os.environ.get("SCAN_TIMEOUT", "10"))
    MAX_REDIRECTS = int(os.environ.get("MAX_REDIRECTS", "5"))
    RATE_LIMIT_SCANS_PER_MIN = int(os.environ.get("RATE_LIMIT_SCANS_PER_MIN", "10"))
