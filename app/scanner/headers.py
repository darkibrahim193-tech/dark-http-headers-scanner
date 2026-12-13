"""Header definitions for the 9 security headers we analyse.

DARK HTTP SECURITY HEADERS SCANNER v4.0.4 — DARK IBRAHIM
"""

# weight: share of the 100-point score. Context-aware: HSTS only counts
# when the site is served over HTTPS; COOP/COEP/CORP are weighted lower
# because they matter mainly for cross-origin-isolated / resource-heavy
# sites, not for every plain website.
HEADERS = {
    "Content-Security-Policy": {
        "weight": 25,
        "importance": "high",
        "description": "Controls which resources the browser may load. The main defence against XSS and data-injection attacks.",
        "recommended": "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
    },
    "Strict-Transport-Security": {
        "weight": 15,
        "importance": "high",
        "https_only": True,
        "description": "Forces browsers to use HTTPS only, blocking SSL-stripping / downgrade attacks.",
        "recommended": "max-age=31536000; includeSubDomains (preload is optional)",
    },
    "X-Frame-Options": {
        "weight": 10,
        "importance": "high",
        "description": "Prevents the page being embedded in frames — the classic clickjacking defence.",
        "recommended": "DENY (or SAMEORIGIN if framing by the same site is required)",
    },
    "X-Content-Type-Options": {
        "weight": 10,
        "importance": "medium",
        "description": "Stops browsers MIME-sniffing responses, which can turn innocent files into executable content.",
        "recommended": "nosniff",
    },
    "Referrer-Policy": {
        "weight": 5,
        "importance": "medium",
        "description": "Controls how much referrer information is sent when navigating away. Protects user privacy.",
        "recommended": "strict-origin-when-cross-origin (or no-referrer)",
    },
    "Permissions-Policy": {
        "weight": 10,
        "importance": "medium",
        "description": "Restricts powerful browser features (camera, microphone, geolocation, ...) the page may use.",
        "recommended": "camera=(), microphone=(), geolocation=(), payment=()",
    },
    "Cross-Origin-Opener-Policy": {
        "weight": 10,
        "importance": "medium",
        "description": "Isolates the browsing context from cross-origin openers, preventing cross-origin attacks on window.opener.",
        "recommended": "same-origin",
    },
    "Cross-Origin-Resource-Policy": {
        "weight": 5,
        "importance": "medium",
        "description": "Blocks other origins from loading this site's resources, limiting cross-site data leaks (e.g. Spectre-style).",
        "recommended": "same-origin",
    },
    "Cross-Origin-Embedder-Policy": {
        "weight": 10,
        "importance": "low",
        "description": "Requires cross-origin resources to explicitly allow loading; needed for cross-origin isolation.",
        "recommended": "require-corp",
    },
}

# Headers whose presence leaks server info (informational only, not scored)
INFO_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"]

# Additional unscored analysis (Phase 03): reported separately and
# never mixed into the nine-header score above.
ADDITIONAL_HEADERS = [
    "Set-Cookie",
    "Access-Control-Allow-Origin",
    "Access-Control-Allow-Credentials",
    "Cache-Control",
    "Content-Security-Policy-Report-Only",
]
