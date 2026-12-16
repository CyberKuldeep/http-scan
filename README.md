# http-scan

A small, defensive HTTP exposure checker in pure Python (standard library only). Point it at a site you own or are authorised to test and it reports — with severity ratings — missing security headers, weak cookie flags, risky advertised methods, TLS problems and known-old server banners. No path brute-forcing, no exploitation.

## Features

- Status, title, redirect and `Server` banner; known-old-version matching with CVE notes (`vulnerable-versions-http.txt`, banner match = observation, not proof)
- Security headers: Content-Security-Policy, HSTS (HTTPS), X-Content-Type-Options, clickjacking protection, Referrer-Policy
- Cookie flags: `Secure`, `HttpOnly`, `SameSite`
- Advertised methods via one `OPTIONS` request (flags TRACE/PUT/DELETE/CONNECT)
- HTTPS: TLS version, cipher, certificate expiry; verification on by default (`--insecure` is an explicit opt-in)
- Severity-rated findings (info / low / medium / high), text or JSON output
- Hostname, IP or CIDR targets with a `--max-hosts` safety cap; validated ports
- Rate limiting (`--delay`), per-request `--timeout`, bounded `--workers`
- Zero dependencies; unit tests included

## Install

Requires Python 3.9+.

```bash
git clone https://github.com/CyberKuldeep/http-scan.git
cd http-scan
python3 http-scan.py --help
```

## Usage

```bash
# Domain, default ports 80,443 (443/8443 use HTTPS)
python3 http-scan.py -d example.com

# Custom ports, JSON report to file
python3 http-scan.py -t 192.168.1.10 -p 8080,8443 --json -o report.json

# A small authorised range, gentler pacing
python3 http-scan.py -t 192.168.1.0/24 -p 80,443 --delay 0.5
```

## Example output

Real run against a local test server:

```text
http-scan 1.1.0 — 2026-12-16T19:14:45+00:00
[+] http://127.0.0.1:8080/ status=200 server=Apache/2.2.3  title=Demo App
    [INFO] Plain HTTP service: Check it redirects to HTTPS and serves no sensitive content.
    [HIGH] Known-old server version in banner: Banner matches 'Apache/2.2.3' (CVE-2011-3192 - Range DoS). Banner match only — confirm the real version and patch status.
    [MEDIUM] Missing Content-Security-Policy header: Response does not set Content-Security-Policy.
    [LOW] Missing X-Content-Type-Options header: Response does not set X-Content-Type-Options.
    [LOW] Missing Referrer-Policy header: Response does not set Referrer-Policy.
    [LOW] Missing clickjacking protection: Neither X-Frame-Options nor CSP frame-ancestors is set.
    [LOW] Server banner disclosed: Server: Apache/2.2.3
    [MEDIUM] Cookie missing security flags: Cookie 'sid' lacks: Secure, HttpOnly, SameSite.
    [MEDIUM] Potentially dangerous HTTP methods advertised: OPTIONS Allow lists: TRACE. Confirm disabled or authenticated.
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Roadmap

- HTTP→HTTPS redirect enforcement check
- Permissions-Policy and COOP/COEP header checks
- HTML report export

## Authorised use only

Use this tool only on systems you own or have explicit written permission to test. Unauthorised scanning may be illegal. The author is not responsible for misuse.

## Author

Kuldeep Pal — [github.com/CyberKuldeep](https://github.com/CyberKuldeep)

## License

MIT — see [LICENSE](LICENSE).
