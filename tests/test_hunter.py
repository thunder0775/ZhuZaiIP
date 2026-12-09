import sys
import unittest
from unittest import mock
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

    def test_grok_export_format(self):
        rows = [{
            "protocol": "http", "proxy_port": 8080, "country_code": "US",
            "_uri": "http://103.188.173.111:8080",
        }, {
            "protocol": "https", "proxy_port": 443, "country_code": "JP",
            "_uri": "https://137.175.22.45:443",
        }, {
            "protocol": "sstp", "proxy_port": 1674, "country_code": "JP",
            "_uri": "sstp://vpn:vpn@vpn781255925.opengw.net:1674",
        }, {
            "protocol": "socks5", "proxy_port": 4145, "country_code": "US",
            "_uri": "socks5://142.54.239.1:4145",
        }]
        lines = hunter.format_grok_lines(rows)
        self.assertEqual(lines[0], "172.64.229.19:443#hp-8080-美-Grok专用$http://103.188.173.111:8080")
        self.assertEqual(lines[1], "172.64.229.19:443#xh-443-日-Grok专用$https://137.175.22.45:443")
        self.assertEqual(lines[2], "172.64.229.19:443#SP-1674-日-Grok专用$sstp://vpn:vpn@vpn781255925.opengw.net:1674")
        self.assertEqual(lines[3], "172.64.229.19:443#S5-4145-美-Grok专用$socks5://142.54.239.1:4145")

    def test_netcoffee_nested_fields_are_normalized(self):
        payload = {
            "data": {
                "ip": "8.8.8.8",
                "asn": "AS15169",
                "isp": "Google LLC",
                "company": "Google",
                "ipType": "ISP",
                "trustScore": 96,
            }
        }
        fields = hunter._flatten_fields(payload)
        self.assertEqual(fields["asn"], "AS15169")
        self.assertEqual(fields["isp"], "Google LLC")
        self.assertEqual(fields["iptype"], "ISP")
        self.assertEqual(fields["trustscore"], 96)


    def test_netcoffee_native_residential_classification(self):
        # 官方示例结构：type=residential、registry.native=true、registry.operator。
        payload = {
            "ip": "203.0.113.10",
            "type": "residential",
            "flags": {"proxy": False, "vpn": False, "tor": False, "datacenter": False, "mobile": False},
            "registry": {
                "country": "US", "native": True, "leased": False,
                "holder": "Comcast Cable Communications, LLC",
                "operator": {"asn": "AS7922", "name": "Comcast Cable Communications, LLC", "country": "US"}
            },
            "score": 92, "sources": 3, "data_complete": True, "missing": []
        }
        with mock.patch.object(hunter, "_netcoffee_request", return_value=(payload, "")):
            hunter._cache.clear()
            result = hunter.inspect_exit("203.0.113.10")
        self.assertEqual(result["classification"], "家庭住宅IP")
        self.assertEqual(result["netcoffee_operator_type"], "ISP")
        self.assertTrue(result["netcoffee_native"])
        self.assertEqual(result["asn"], "AS7922")

    def test_netcoffee_non_native_not_residential(self):
        payload = {
            "type": "residential", "flags": {},
            "registry": {"native": False, "operator": {"asn": "AS7922", "name": "Comcast"}},
            "data_complete": True, "missing": []
        }
        with mock.patch.object(hunter, "_netcoffee_request", return_value=(payload, "")):
            hunter._cache.clear()
            result = hunter.inspect_exit("203.0.113.11")
        self.assertNotEqual(result["classification"], "家庭住宅IP")
        self.assertEqual(result["classification"], "非原生ISP")

    def test_netcoffee_datacenter_proxy_mobile_excluded(self):
        cases = (
            ("203.0.113.12", {"type": "datacenter", "flags": {"datacenter": True}, "registry": {"native": True}, "data_complete": True}, "机房/代理"),
            ("203.0.113.13", {"type": "proxy", "flags": {"proxy": True}, "registry": {"native": True}, "data_complete": True}, "机房/代理"),
            ("203.0.113.14", {"type": "mobile", "flags": {"mobile": True}, "registry": {"native": True}, "data_complete": True}, "移动运营商"),
        )
        for ip, payload, expected in cases:
            with self.subTest(ip=ip):
                with mock.patch.object(hunter, "_netcoffee_request", return_value=(payload, "")):
                    hunter._cache.clear()
                    result = hunter.inspect_exit(ip)
                self.assertEqual(result["classification"], expected)

    def test_netcoffee_incomplete_response_not_residential(self):
        payload = {
            "type": "residential", "flags": {},
            "registry": {"native": True, "operator": {"asn": "AS7922", "name": "Comcast"}},
            "data_complete": False, "missing": ["registry"]
        }
        with mock.patch.object(hunter, "_netcoffee_request", return_value=(payload, "")):
            hunter._cache.clear()
            result = hunter.inspect_exit("203.0.113.15")
        self.assertEqual(result["classification"], "数据不完整")

    def test_proxy_error_classification(self):
        self.assertEqual(hunter.classify_error("ConnectTimeoutError: timed out"), "连接超时")
        self.assertEqual(hunter.classify_error("SSLCertVerificationError: certificate verify failed"), "TLS证书验证失败")
        self.assertEqual(hunter.classify_error("Connection refused"), "连接被拒绝")

    def test_pool_sources_are_chain_proxy_sources(self):
        self.assertEqual(set(hunter.SOURCES), {"socks5", "http", "https", "sstp"})
        self.assertTrue(hunter.SOURCES["sstp"].endswith("/vpngate"))
        self.assertNotIn("CM_JIEDIAN_SOURCE_URL", str(hunter.SOURCES))


if __name__ == "__main__":
    unittest.main()
