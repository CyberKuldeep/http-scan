# Changelog

## 1.1.0 — 2026-12-17
- Fixed: vulnerable-version filename mismatch (`vulnerable_versions_http.txt` in code vs the shipped `vulnerable-versions-http.txt`) meant version matching never ran; CVE notes in the list are now parsed and shown.
- Fixed: TLS verification is on by default (was globally disabled); `--insecure` is an explicit opt-in. Title extraction is case-insensitive; worker threads are bounded and joined; CIDR size is checked before expansion.
- Removed: `/admin`-style path probing and unused `requests`/`colorama`/`tldextract` dependencies — standard library only.
- Added: security-header checks (CSP, HSTS, X-Content-Type-Options, clickjacking, Referrer-Policy), cookie-flag checks, OPTIONS method check, TLS version/certificate-expiry reporting, severity-rated findings, JSON output, `--timeout`, `--delay` rate limiting, `--workers`/`--max-hosts` caps, unit tests, `pyproject.toml`.
- Docs: rewritten README; author corrected to Kuldeep Pal.

## 1.0.0
- Initial release: banner grabbing, known-version matching, common-path checks.
