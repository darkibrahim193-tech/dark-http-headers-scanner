"""Gunicorn configuration — DARK HTTP SECURITY HEADERS SCANNER.

Rate limiting is process-local: with N workers the effective limit
is roughly limit x N. Keep workers modest (default 2) unless a
shared rate-limit backend is added.
"""
import os

bind = f"0.0.0.0:{os.environ.get('PORT', '5000')}"
workers = max(1, min(8, int(os.environ.get("WEB_CONCURRENCY", "2"))))
timeout = 60
graceful_timeout = 30
keepalive = 5
accesslog = "-"
errorlog = "-"
