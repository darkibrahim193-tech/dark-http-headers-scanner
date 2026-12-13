"""Tests: Phase 09 centralized configuration."""
import json

import pytest

import main as cli
from app import create_app
from app.config import ConfigError, load_settings
from .test_reports import sample_result


def test_defaults():
    settings = load_settings(env={})
    assert settings.host == "127.0.0.1"
    assert settings.port == 5000
    assert settings.debug is False
    assert settings.scan_timeout == 10
    assert settings.dns_timeout == 5
    assert settings.max_redirects == 5
    assert settings.rate_limit_scan == 10
    assert settings.rate_limit_home == 30
    assert settings.rate_limit_report == 10
    assert settings.trusted_proxy_hops == 0
    assert settings.tls_analysis_enabled is True


def test_env_loading_and_aliases():
    settings = load_settings(env={
        "HOST": "0.0.0.0", "PORT": "8080", "DEBUG": "true",
        "SCAN_TIMEOUT": "25", "RATE_LIMIT_SCANS_PER_MIN": "3",
        "TRUSTED_PROXIES": "1", "TLS_ANALYSIS_ENABLED": "false",
    })
    assert settings.host == "0.0.0.0"
    assert settings.port == 8080
    assert settings.debug is True
    assert settings.scan_timeout == 25
    assert settings.rate_limit_scan == 3
    assert settings.rate_limit_report == 3  # follows scan limit
    assert settings.trusted_proxy_hops == 1
    assert settings.tls_analysis_enabled is False
    assert settings.sources["PORT"] == "env:PORT"


@pytest.mark.parametrize("env", [
    {"DEBUG": "maybe"},
    {"TLS_ANALYSIS_ENABLED": "perhaps"},
    {"PORT": "abc"},
    {"PORT": "0"},
    {"PORT": "70000"},
    {"HOST": "bad host!"},
    {"SCAN_TIMEOUT": "0"},
    {"SCAN_TIMEOUT": "-5"},
    {"SCAN_TIMEOUT": "nan"},
    {"SCAN_TIMEOUT": "inf"},
    {"SCAN_TIMEOUT": "999"},
    {"DNS_TIMEOUT": "0"},
    {"MAX_REDIRECTS": "-1"},
    {"MAX_REDIRECTS": "99"},
    {"RATE_LIMIT_SCAN": "0"},
    {"TRUSTED_PROXY_HOPS": "99"},
    {"LOG_LEVEL": "LOUD"},
    {"REPORT_DIRECTORY": "../escape"},
    {"REPORT_DIRECTORY": "a/../../b"},
    {"MAX_REQUEST_SIZE": "10"},
])
def test_invalid_env_rejected(env):
    with pytest.raises(ConfigError):
        load_settings(env=env)


def test_overrides_win_over_env():
    settings = load_settings(
        env={"PORT": "8080", "SCAN_TIMEOUT": "25"},
        overrides={"PORT": 9000})
    assert settings.port == 9000
    assert settings.scan_timeout == 25
    assert settings.sources["PORT"] == "override"


def test_secret_redaction():
    settings = load_settings(env={"SECRET_KEY": "super-secret-value"})
    redacted = settings.redacted()
    assert "super-secret-value" not in json.dumps(redacted)
    assert redacted["SECRET_KEY"]["value"] == "***redacted***"
    assert redacted["PORT"]["source"] == "default"


def test_flask_integration(monkeypatch):
    monkeypatch.setenv("SCAN_TIMEOUT", "33")
    monkeypatch.setenv("RATE_LIMIT_SCAN", "7")
    app = create_app({"TESTING": True})
    assert app.config["SCAN_TIMEOUT"] == 33
    assert app.config["RATE_LIMIT_SCANS"] == 7
    assert app.config["DEBUG"] is False
    client = app.test_client()
    health = client.get("/health").get_json()
    assert "secret" not in json.dumps(health).lower()


def test_flask_invalid_env_fails_startup(monkeypatch):
    monkeypatch.setenv("PORT", "not-a-port")
    with pytest.raises(ConfigError):
        create_app({"TESTING": True})


def test_cli_env_and_override_precedence(monkeypatch, capsys):
    monkeypatch.setenv("SCAN_TIMEOUT", "42")
    monkeypatch.setenv("SECRET_KEY", "cli-secret")
    calls = []

    def fake_scan(url, timeout=10, **kwargs):
        calls.append(timeout)
        result = sample_result()
        result["target_url"] = url
        return result

    monkeypatch.setattr(cli, "scan_url", fake_scan)
    assert cli.main(["https://example.com", "--quiet"]) == 0
    assert calls[-1] == 42  # env over default
    assert cli.main(["https://example.com", "--quiet",
                     "--timeout", "7"]) == 0
    assert calls[-1] == 7  # CLI over env
    capsys.readouterr()
    assert cli.main(["--show-config"]) == 0
    out = capsys.readouterr().out
    assert "cli-secret" not in out
    assert "redacted" in out
    assert json.loads(out)["SCAN_TIMEOUT"]["value"] == 42


def test_cli_invalid_env_exit_2(monkeypatch, capsys):
    monkeypatch.setenv("SCAN_TIMEOUT", "banana")
    assert cli.main(["https://example.com", "--quiet"]) == 2
    assert "Configuration error" in capsys.readouterr().err


def test_scanner_config_integration(monkeypatch):
    """MAX_REDIRECTS / TLS settings reach the scanner via routes."""
    import app.routes as routes
    routes._limiter.clear()
    captured = {}

    def fake_scan(url, **kwargs):
        captured.update(kwargs)
        result = sample_result()
        result["target_url"] = url
        return result

    monkeypatch.setattr(routes, "scan_url", fake_scan)
    monkeypatch.setattr(routes, "validate_url",
                        lambda url: (True, None, url))
    app = create_app({"TESTING": True, "MAX_REDIRECTS": 2,
                      "TLS_ANALYSIS_ENABLED": False,
                      "DNS_TIMEOUT": 3})
    client = app.test_client()
    resp = client.post("/api/scan", json={"url": "https://example.com"})
    assert resp.status_code == 200
    assert captured["max_redirects"] == 2
    assert captured["tls_analysis"] is False
    assert captured["dns_timeout"] == 3


def test_rate_limit_config_integration(monkeypatch):
    import app.routes as routes
    routes._limiter.clear()
    monkeypatch.setattr(routes, "scan_url",
                        lambda url, **kwargs: sample_result())
    monkeypatch.setattr(routes, "validate_url",
                        lambda url: (True, None, url))
    app = create_app({"TESTING": True, "RATE_LIMIT_SCANS": 2})
    client = app.test_client()
    for _ in range(2):
        assert client.post(
            "/api/scan",
            json={"url": "https://example.com"}).status_code == 200
    assert client.post(
        "/api/scan",
        json={"url": "https://example.com"}).status_code == 429
