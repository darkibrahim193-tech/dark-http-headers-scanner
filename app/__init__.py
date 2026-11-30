"""Flask application factory.

DARK HTTP SECURITY HEADERS SCANNER v4.0.4 — DARK IBRAHIM
"""
import os

from flask import Flask

from .routes import bp as main_bp


def create_app(config=None):
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY", "dark-ibrahim-dev-key-change-me"),
        MAX_CONTENT_LENGTH=64 * 1024,
        JSON_SORT_KEYS=False,
    )
    if config:
        app.config.update(config)
    app.register_blueprint(main_bp)
    return app
