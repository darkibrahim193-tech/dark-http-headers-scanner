# Changelog

## v4.0.4 — Professional Upgrade (Phases 01–12)

Developer: DARK IBRAHIM

- **SSRF protection:** every DNS answer is validated, the TCP
  connection is pinned to a validated IP, redirects are
  revalidated hop by hop, and private, loopback, link-local,
  CGNAT, reserved and cloud-metadata destinations are blocked.
- **Scanner engine:** one total deadline for DNS, connect, TLS,
  headers and redirects; duplicate headers preserved; HTTPS
  downgrade detection; structured error codes.
- **Header analyzer:** structural CSP, HSTS, X-Frame-Options,
  Referrer-Policy, Permissions-Policy and COOP/CORP/COEP analysis,
  plus unscored cookie, CORS and cache observations.
- **Scoring:** established weights and grades, HSTS not applicable
  on plain HTTP, plain-HTTP score cap, reconciled deductions with
  a full explanation.
- **TLS analysis:** negotiated version and cipher, certificate
  subject, issuer, SAN, validity, expiry, signature and public
  key, from the same verified connection.
- **Reports:** HTML, JSON, TXT and PDF from one scan result, safe
  filenames, escaped untrusted values.
- **API:** validated requests, thread-safe rate limiting with
  `Retry-After`, security headers, structured JSON errors.
- **CLI:** full argparse interface, pure-JSON stdout mode, atomic
  report output, documented exit codes.
- **Configuration:** one validated settings system with CLI >
  environment > defaults precedence and `--show-config`.
- **Dashboard:** matte black and red design, truthful progress,
  TLS panel, severity-grouped findings, safe DOM rendering,
  mobile-first responsive layout.
- **Installation:** rootless installer for Kali, Kali NetHunter
  Rootless, Termux, Debian/Ubuntu and Arch, safe uninstaller,
  hardened non-root Docker deployment.
