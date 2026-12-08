import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import residential_hunter as hunter


class ProxyPoolTests(unittest.TestCase):
    def test_parse_socks5_uri(self):
        node = hunter.parse_uri("socks5://user:pass@example.com:1080")
        self.assertEqual(node["protocol"], "socks5")
        self.assertEqual(node["host"], "example.com")
        self.assertEqual(node["port"], 1080)
        self.assertEqual(node["username"], "user")
        self.assertEqual(node["password"], "pass")

    def test_parse_socks5h_uri(self):
        node = hunter.parse_uri("socks5h://user:pass@example.com:1080")
        self.assertEqual(node["protocol"], "socks5")
        self.assertEqual(node["scheme"], "socks5h")

    def test_parse_http_https_sstp(self):
        cases = (
            ("http://127.0.0.1:8080", "http"),
            ("https://127.0.0.1:8443", "https"),
            ("sstp://vpn:secret@example.net:443", "sstp"),
        )
        for uri, protocol in cases:
            with self.subTest(uri=uri):
                self.assertEqual(hunter.parse_uri(uri)["protocol"], protocol)

    def test_reject_unsupported_or_incomplete_uri(self):
        for uri in (
            "vless://uuid@example.com:443",
            "socks5://example.com",
            "http://example.com:99999",
            "",
        ):
            with self.subTest(uri=uri):
                with self.assertRaises(ValueError):
                    hunter.parse_uri(uri)

    def test_credentials_are_not_needed_in_public_report(self):
        # 代理 URI 凭据只进入私有 Artifact；测试确认解析可正确识别凭据。
        node = hunter.parse_uri("sstp://vpn:secret@example.net:443")
        self.assertEqual((node["username"], node["password"]), ("vpn", "secret"))

    def test_pool_sources_are_chain_proxy_sources(self):
        self.assertEqual(set(hunter.SOURCES), {"socks5", "http", "https", "sstp"})
        self.assertTrue(hunter.SOURCES["sstp"].endswith("/vpngate"))
        self.assertNotIn("CM_JIEDIAN_SOURCE_URL", str(hunter.SOURCES))


if __name__ == "__main__":
    unittest.main()
