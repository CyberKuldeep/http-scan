import importlib.util, pathlib, unittest
from unittest import mock
spec = importlib.util.spec_from_file_location("http_scan", pathlib.Path(__file__).parent.parent / "http-scan.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class TestParse(unittest.TestCase):
    def test_cidr_cap_and_ports(self):
        with self.assertRaises(ValueError): mod.parse_targets("10.0.0.0/8")
        self.assertEqual(mod.parse_ports("80,443"), [80, 443])
        with self.assertRaises(ValueError): mod.parse_ports("70000")
    def test_title_case_insensitive(self):
        self.assertEqual(mod.extract_title("<TITLE> Hi  there </TITLE>"), "Hi there")
        self.assertEqual(mod.extract_title("<p>none</p>"), "")
class TestVulnFile(unittest.TestCase):
    def test_real_file_loads_and_matches(self):
        entries = mod.load_vulnerable_versions()
        self.assertGreater(len(entries), 5)
        hits = mod.match_vulnerable("Apache/2.2.3 (Unix)", entries)
        self.assertTrue(hits and "CVE" in hits[0]["note"])
class TestHeaders(unittest.TestCase):
    def test_missing_headers_and_cookie_flags(self):
        titles = [f["title"] for f in mod.analyse_headers({"server": "nginx", "set-cookie": "sid=abc; Path=/"}, "https")]
        self.assertIn("Missing Content-Security-Policy header", titles)
        self.assertIn("Missing Strict-Transport-Security header", titles)
        self.assertIn("Cookie missing security flags", titles)
    def test_good_headers_quiet(self):
        headers = {"content-security-policy": "default-src 'self'; frame-ancestors 'none'", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "strict-transport-security": "max-age=31536000"}
        self.assertEqual(mod.analyse_headers(headers, "https"), [])
class TestScanHost(unittest.TestCase):
    def test_dangerous_methods_and_vuln_banner(self):
        responses = [(200, {"server": "Apache/2.2.3"}, "<title>x</title>", None), (200, {"allow": "GET, TRACE, PUT"}, "", None)]
        with mock.patch.object(mod, "_request", side_effect=responses):
            result = mod.scan_host("127.0.0.1", [80], delay=0)
        titles = [f["title"] for f in result["ports"][0]["findings"]]
        self.assertIn("Potentially dangerous HTTP methods advertised", titles)
        self.assertIn("Known-old server version in banner", titles)
if __name__ == "__main__": unittest.main()
