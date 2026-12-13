"""Tests: Phase 10 dashboard UI/UX (static + route checks)."""
import pathlib
import re

import pytest

from app import create_app

ROOT = pathlib.Path(__file__).resolve().parent.parent
TEMPLATE = (ROOT / "app/templates/index.html").read_text()
CSS = (ROOT / "app/static/css/style.css").read_text()
JS = (ROOT / "app/static/js/app.js").read_text()


@pytest.fixture()
def client():
    import app.routes as routes
    routes._limiter.clear()
    return create_app({"TESTING": True}).test_client()


def test_dashboard_route_and_sections(client):
    resp = client.get("/")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    for section in ("home", "scanner", "results", "remediation",
                    "downloads", "about"):
        assert f'id="{section}"' in html
        assert f'href="#{section}"' in html
    assert "DARK IBRAHIM" in html
    assert 'for="urlInput"' in html
    assert 'role="alert"' in html
    assert 'aria-live="polite"' in html
    # Security headers from Phase 07 still present.
    assert "default-src 'self'" in resp.headers["Content-Security-Policy"]


def test_no_simulated_progress():
    assert "progressFill" not in JS
    assert "steps" not in JS
    assert "%" not in JS.split("progressMsg")[1].split(";")[0]
    assert "indeterminate" in TEMPLATE
    assert "waiting for the server response" in JS


def test_safe_dom_rendering():
    # No innerHTML anywhere: untrusted values go through textContent.
    assert ".innerHTML" not in JS
    assert "textContent" in JS
    assert "document.createElement" in JS
    assert "eval(" not in JS


def test_no_inline_handlers_or_styles():
    assert "onclick" not in TEMPLATE
    assert "onerror" not in TEMPLATE
    assert 'style="' not in TEMPLATE


def test_duplicate_and_timeout_handling():
    assert "if (scanning) return" in JS
    assert "AbortController" in JS
    assert "REQUEST_TIMEOUT_MS" in JS
    assert "btn.disabled = true" in JS


def test_tls_and_results_rendering_hooks():
    for element_id in ("tlsPanel", "redirectList", "riskSummary",
                       "warningList", "downloadError", "scoreRing"):
        assert f'id="{element_id}"' in TEMPLATE
        assert element_id in JS
    assert "revocation (OCSP/CRL) was not checked" in JS
    assert "Not available" in JS


def test_report_download_integration():
    for fmt in ("html", "json", "txt", "pdf"):
        assert f'"{fmt}"' in JS
    assert '"/report/" + fmt' in JS
    assert "lastResult" in JS  # reuses scan result, no rescan


def test_responsive_and_accessibility_css():
    assert "@media (max-width:640px)" in CSS
    assert "@media (max-width:380px)" in CSS
    assert "overflow-x:auto" in CSS
    assert "overflow-wrap:anywhere" in CSS
    assert ":focus-visible" in CSS
    assert "prefers-reduced-motion" in CSS
    assert "min-height:48px" in CSS
    # Header table columns are never hidden on mobile.
    assert "display:none" not in CSS.split("@media (max-width:640px)")[1] \
        .split("@media")[0].replace(".hidden", "")
    # No external assets.
    assert "http://" not in CSS and "https://" not in CSS
    assert "cdn" not in TEMPLATE.lower()


def test_js_references_exist_in_template():
    referenced = set(re.findall(r'\$\("([A-Za-z]+)"\)', JS))
    missing = {name for name in referenced
               if f'id="{name}"' not in TEMPLATE}
    assert missing == set(), missing


def test_example_buttons_only_populate():
    assert "data-example" in TEMPLATE
    assert "input.value = b.dataset.example" in JS
