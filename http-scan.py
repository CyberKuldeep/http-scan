#!/usr/bin/env python3
"""http-scan — defensive HTTP exposure checker.

For systems you own or are explicitly authorised to test: status/title/
Server banner, known-old-version matching (observation only), missing
security headers, weak cookie flags, methods advertised via one OPTIONS
request, and for HTTPS the TLS version and certificate expiry.
No path brute-forcing, no exploitation. Author: Kuldeep Pal. MIT.
Standard library only.
"""
from __future__ import annotations
import argparse, http.client, ipaddress, json, re, ssl, sys, time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

__version__ = "1.1.0"
VULN_LIST = Path(__file__).resolve().parent / "vulnerable-versions-http.txt"
SECURITY_HEADERS = {
    "content-security-policy": ("medium", "Content-Security-Policy"),
    "x-content-type-options": ("low", "X-Content-Type-Options"),
    "referrer-policy": ("low", "Referrer-Policy"),
}
DANGEROUS_METHODS = {"TRACE", "PUT", "DELETE", "CONNECT"}

def load_vulnerable_versions(path=VULN_LIST):
    entries = []
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return entries
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        sig, _, note = line.partition("#")
        if sig.strip():
            entries.append({"signature": sig.strip(), "note": note.strip()})
    return entries

def match_vulnerable(banner, entries):
    if not banner:
        return []
    return [e for e in entries if e["signature"].lower() in banner.lower()]

def parse_targets(target, max_hosts=256):
    if "/" in target:
        net = ipaddress.ip_network(target, strict=False)
        if net.num_addresses > max_hosts + 2:
            raise ValueError(f"range has {net.num_addresses} addresses, over the "
                             f"--max-hosts limit of {max_hosts}; narrow it or raise the limit deliberately")
        return [str(ip) for ip in net.hosts()]
    if not target.strip():
        raise ValueError("empty target")
    return [target.strip()]

def parse_ports(value):
    ports = []
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        port = int(part)
        if not 1 <= port <= 65535:
            raise ValueError(f"port out of range: {port}")
        if port not in ports:
            ports.append(port)
    if not ports:
        raise ValueError("no ports given")
    if len(ports) > 100:
        raise ValueError("refusing to scan more than 100 ports per host")
    return ports

def extract_title(html):
    m = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
    return re.sub(r"\s+", " ", m.group(1)).strip() if m else ""

def _finding(severity, title, detail):
    return {"severity": severity, "title": title, "detail": detail}

def analyse_headers(headers, scheme):
    """headers: lower-cased name -> value (set-cookie joined with newlines)."""
    findings = []
    for name, (severity, label) in SECURITY_HEADERS.items():
        if name not in headers:
            findings.append(_finding(severity, f"Missing {label} header",
                                     f"Response does not set {label}."))
    if "x-frame-options" not in headers and "frame-ancestors" not in headers.get("content-security-policy", ""):
        findings.append(_finding("low", "Missing clickjacking protection",
                                 "Neither X-Frame-Options nor CSP frame-ancestors is set."))
    if scheme == "https" and "strict-transport-security" not in headers:
        findings.append(_finding("medium", "Missing Strict-Transport-Security header",
                                 "HTTPS response does not set HSTS."))
    if headers.get("server"):
        findings.append(_finding("low", "Server banner disclosed",
                                 f"Server: {headers['server'][:200]}"))
    for cookie in headers.get("set-cookie", "").split("\n"):
        if not cookie.strip():
            continue
        low = cookie.lower()
        missing = [flag for flag, token in (("Secure", "secure"), ("HttpOnly", "httponly"),
                                            ("SameSite", "samesite")) if token not in low]
        if missing:
            findings.append(_finding("medium", "Cookie missing security flags",
                                     f"Cookie '{cookie.split('=',1)[0].strip()}' lacks: {', '.join(missing)}."))
    return findings

def _request(host, port, scheme, method, timeout, insecure):
    if scheme == "https":
        ctx = ssl._create_unverified_context() if insecure else ssl.create_default_context()
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request(method, "/", headers={"User-Agent": f"http-scan/{__version__}",
                                           "Accept": "text/html,*/*"})
        resp = conn.getresponse()
        body = resp.read(65536) if method == "GET" else b""
        headers = {}
        for key, value in resp.getheaders():
            key = key.lower()
            headers[key] = headers[key] + "\n" + value if key in headers else value
        tls = None
        if scheme == "https" and conn.sock is not None:
            tls = {"version": conn.sock.version(), "cipher": conn.sock.cipher()[0],
                   "verified": not insecure}
            try:
                cert = conn.sock.getpeercert()
                if cert.get("notAfter"):
                    expiry = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
                    tls["cert_expires"] = expiry.date().isoformat()
                    tls["cert_days_left"] = (expiry - datetime.utcnow()).days
            except (ValueError, ssl.SSLError):
                pass
        return resp.status, headers, body.decode("utf-8", errors="replace"), tls
    finally:
        conn.close()

def scan_host(host, ports, timeout=5.0, delay=0.1, scheme_override=None,
              insecure=False, entries=None):
    if entries is None:
        entries = load_vulnerable_versions()
    host_result = {"host": host, "ports": []}
    for port in ports:
        if delay:
            time.sleep(delay)  # rate limiting
        scheme = scheme_override or ("https" if port in (443, 8443) else "http")
        entry = {"port": port, "scheme": scheme, "url": f"{scheme}://{host}:{port}/",
                 "open": False, "findings": []}
        try:
            status, headers, body, tls = _request(host, port, scheme, "GET", timeout, insecure)
        except ssl.SSLCertVerificationError as exc:
            entry["open"] = True
            entry["findings"].append(_finding("high", "TLS certificate verification failed", str(exc)))
            host_result["ports"].append(entry)
            continue
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            entry["error"] = str(exc)
            host_result["ports"].append(entry)
            continue
        entry.update(open=True, status=status, title=extract_title(body),
                     server=headers.get("server", ""))
        if headers.get("location"):
            entry["redirect"] = headers["location"]
        if tls:
            entry["tls"] = tls
            if tls.get("version") in ("TLSv1", "TLSv1.1", "SSLv3"):
                entry["findings"].append(_finding("high", "Outdated TLS version",
                                                  f"Negotiated {tls['version']}."))
            days = tls.get("cert_days_left")
            if days is not None and days < 30:
                entry["findings"].append(_finding(
                    "high" if days < 0 else "medium", "TLS certificate expiring soon",
                    f"Certificate expires {tls.get('cert_expires')} ({days} days left)."))
        if scheme == "http":
            entry["findings"].append(_finding("info", "Plain HTTP service",
                                              "Check it redirects to HTTPS and serves no sensitive content."))
        for m in match_vulnerable(entry["server"], entries):
            entry["findings"].append(_finding(
                "high", "Known-old server version in banner",
                f"Banner matches '{m['signature']}'" + (f" ({m['note']})" if m["note"] else "")
                + ". Banner match only — confirm the real version and patch status."))
        entry["findings"].extend(analyse_headers(headers, scheme))
        try:  # one OPTIONS request; no exploitation
            if delay:
                time.sleep(delay)
            _, opt_headers, _, _ = _request(host, port, scheme, "OPTIONS", timeout, insecure)
            allow = opt_headers.get("allow", "")
            entry["allow_methods"] = allow
            risky = sorted(DANGEROUS_METHODS & {m.strip().upper() for m in allow.split(",")})
            if risky:
                entry["findings"].append(_finding(
                    "medium", "Potentially dangerous HTTP methods advertised",
                    f"OPTIONS Allow lists: {', '.join(risky)}. Confirm disabled or authenticated."))
        except (OSError, http.client.HTTPException, ssl.SSLError):
            entry["allow_methods"] = ""
        host_result["ports"].append(entry)
    return host_result

def render_text(report):
    lines = [f"http-scan {__version__} — {report['started_at']}"]
    for host in report["results"]:
        for p in host["ports"]:
            if not p["open"]:
                lines.append(f"[-] {p['url']} closed/unreachable")
                continue
            lines.append(f"[+] {p['url']} status={p.get('status')} server={p.get('server') or '-'} "
                         f"title={p.get('title') or '-'}")
            if p.get("tls"):
                lines.append(f"    TLS {p['tls'].get('version')} cert_expires={p['tls'].get('cert_expires', '-')}")
            for f in p["findings"]:
                lines.append(f"    [{f['severity'].upper()}] {f['title']}: {f['detail']}")
    return "\n".join(lines)

def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Defensive HTTP exposure checker (headers, TLS, methods, banner). "
                    "Use only on systems you own or are authorised to test.")
    parser.add_argument("-t", "--target", help="Host, IP, or CIDR range")
    parser.add_argument("-d", "--domain", help="Domain/hostname (single target)")
    parser.add_argument("-p", "--ports", default="80,443",
                        help="Comma-separated ports (default: 80,443; 443/8443 use HTTPS)")
    parser.add_argument("--scheme", choices=["http", "https"], help="Force scheme for all ports")
    parser.add_argument("--insecure", action="store_true",
                        help="Skip TLS verification (authorised testing of broken certs only)")
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--delay", type=float, default=0.1, help="Delay between requests per host (rate limiting)")
    parser.add_argument("--workers", type=int, default=5, help="Parallel hosts, 1-20")
    parser.add_argument("--max-hosts", type=int, default=256)
    parser.add_argument("--json", action="store_true", help="Print JSON instead of text")
    parser.add_argument("-o", "--output", help="Also write report to file (.json writes JSON)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Compatibility flag; output is already detailed")
    parser.add_argument("--version", action="version", version=f"http-scan {__version__}")
    args = parser.parse_args(argv)
    target = args.domain or args.target
    if not target:
        parser.error("specify --target (IP/CIDR) or --domain (hostname)")
    try:
        targets = parse_targets(target, max_hosts=args.max_hosts)
        ports = parse_ports(args.ports)
    except ValueError as exc:
        parser.error(str(exc))
    if args.timeout <= 0 or args.delay < 0:
        parser.error("--timeout must be > 0 and --delay >= 0")
    entries = load_vulnerable_versions()
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with ThreadPoolExecutor(max_workers=max(1, min(args.workers, 20))) as pool:
        results = list(pool.map(lambda h: scan_host(h, ports, args.timeout, args.delay,
                                                    args.scheme, args.insecure, entries), targets))
    report = {"tool": "http-scan", "version": __version__, "started_at": started,
              "target": target, "ports": ports, "results": results}
    text = render_text(report)
    print(json.dumps(report, indent=2) if args.json else text)
    if args.output:
        content = json.dumps(report, indent=2) if (args.json or args.output.endswith(".json")) else text
        Path(args.output).write_text(content + "\n", encoding="utf-8")
    return 0

if __name__ == "__main__":
    sys.exit(main())
