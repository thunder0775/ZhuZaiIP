import json
import sys
import tempfile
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

    def test_parse_plain_proxy_list(self):
        self.assertEqual(
            hunter.parse_plain_proxy_list(
                "1.2.3.4:1080\nsocks5://5.6.7.8:1080\n# comment\n",
                "socks5",
            ),
            ["socks5://1.2.3.4:1080", "socks5://5.6.7.8:1080"],
        )
        self.assertEqual(
            hunter.parse_plain_proxy_list(
                "84.17.47.150:9002:The Netherlands\nhttps://1.2.3.4:443\n",
                "https",
            ),
            ["https://84.17.47.150:9002", "https://1.2.3.4:443"],
        )

    def test_sample_values_spreads_large_upstream(self):
        values = [f"socks5://10.0.0.{i}:1080" for i in range(10)]
        self.assertEqual(
            hunter.sample_values(values, 3),
            [values[0], values[3], values[6]],
        )

    def test_pool_sources_are_chain_proxy_sources(self):
        self.assertEqual(set(hunter.SOURCES), {"socks5", "sstp"})
        self.assertNotIn("http", hunter.SOURCES)
        self.assertEqual(hunter.SOURCES["sstp"], hunter.CM_SSTP_SOURCE)
        self.assertIn("proxifly", hunter.UPSTREAM_SOURCES["socks5"][0])
        self.assertNotIn("hookzof", str(hunter.UPSTREAM_SOURCES))
        self.assertNotIn("https", hunter.UPSTREAM_SOURCES)
        self.assertEqual(hunter.UPSTREAM_SOURCES["sstp"], [hunter.SSTP_FALLBACK_SOURCE])
        self.assertNotIn("CM_JIEDIAN_SOURCE_URL", str(hunter.SOURCES))

    def test_fetch_sources_combines_primary_and_upstreams(self):
        sample = """
        <table><tr><td><p><span>SSTP Hostname :<br /><b><span style='color: #006600;' >public-vpn-153.opengw.net</span></b></span></p></td></tr></table>
        """
        bodies = {
            hunter.SOURCES["socks5"]: json.dumps([{"proxy": "socks5://1.1.1.1:1080"}]),
            hunter.SOURCES["sstp"]: "sstp://vpn:vpn@cm.example:443\n",
            hunter.UPSTREAM_SOURCES["socks5"][0]: "2.2.2.2:1080\n",
            hunter.SSTP_FALLBACK_SOURCE: sample,
        }

        with mock.patch.object(hunter, "fetch", side_effect=lambda url: bodies[url]):
            nodes, stats = hunter.fetch_sources()

        by_protocol = {}
        for node in nodes:
            by_protocol.setdefault(node["protocol"], []).append(node["host"])
        self.assertEqual(by_protocol["socks5"], ["1.1.1.1", "2.2.2.2"])
        self.assertEqual(by_protocol["sstp"], ["cm.example", "public-vpn-153.opengw.net"])
        self.assertEqual(stats["source_counts"][hunter.UPSTREAM_SOURCES["socks5"][0]], 1)
        self.assertEqual(stats["source_raw_counts"][hunter.UPSTREAM_SOURCES["socks5"][0]], 1)
        self.assertEqual(stats["sstp_fallback_count"], 1)
        self.assertFalse(stats["sstp_fallback_used"])

    def test_fetch_sources_applies_upstream_limit(self):
        upstream = hunter.UPSTREAM_SOURCES["socks5"][0]
        sample = "".join(f"10.0.0.{i}:1080\n" for i in range(6))

        def fake_fetch(url):
            if url == hunter.SOURCES["socks5"]:
                return "[]"
            if url == upstream:
                return sample
            return ""

        with mock.patch.object(hunter, "UPSTREAM_LIMIT", 2), mock.patch.object(
            hunter, "fetch", side_effect=fake_fetch
        ):
            nodes, stats = hunter.fetch_sources()
        self.assertEqual(
            [node["host"] for node in nodes if node["protocol"] == "socks5"],
            ["10.0.0.0", "10.0.0.3"],
        )
        self.assertEqual(stats["source_raw_counts"][upstream], 6)
        self.assertEqual(stats["source_counts"][upstream], 2)

    def test_parse_vpngate_sstp_list(self):
        html = """
        <table>
        <tr><td><img src='../images/flags/JP.png'></td>
        <td><p><span>SSTP Hostname :<br /><b><span style='color: #006600;' >public-vpn-153.opengw.net</span></b></span></p></td></tr>
        <tr><td><img src='../images/flags/KR.png'></td>
        <td><p><span>SSTP Hostname :<br /><b><span style='color: #006600;' >vpn603234016.opengw.net:1768</span></b></span></p></td></tr>
        <tr><td>no sstp here</td></tr>
        </table>
        """
        self.assertEqual(
            hunter.parse_vpngate_sstp(html),
            [
                "sstp://vpn:vpn@public-vpn-153.opengw.net:443",
                "sstp://vpn:vpn@vpn603234016.opengw.net:1768",
            ],
        )

    def test_sstp_command_enables_certificate_diagnostics(self):
        node = hunter.parse_uri("sstp://vpn:vpn@public-vpn-153.opengw.net:443")
        command = hunter.sstp_command(node)
        self.assertIn("--log-stderr", command)
        self.assertIn("--cert-warn", command)
        self.assertIn("--tls-ext", command)
        self.assertEqual(command[-3:], ["noauth", "require-mschap-v2", "refuse-eap"])

    def test_sstp_source_falls_back_when_cm_list_is_empty(self):
        sample = """
        <table><tr><td><p><span>SSTP Hostname :<br /><b><span style='color: #006600;' >public-vpn-153.opengw.net</span></b></span></p></td></tr></table>
        """

        def fake_fetch(url):
            if url == hunter.SOURCES["sstp"]:
                return ""
            if url == hunter.SSTP_FALLBACK_SOURCE:
                return sample
            return "[]"

        with mock.patch.object(hunter, "fetch", side_effect=fake_fetch):
            nodes, stats = hunter.fetch_sources()
        sstp = [node for node in nodes if node["protocol"] == "sstp"]
        self.assertEqual([node["host"] for node in sstp], ["public-vpn-153.opengw.net"])
        self.assertTrue(stats["sstp_fallback_used"])
        self.assertEqual(stats["cm_sstp_count"], 0)

    def test_write_reports_keeps_working_sstp_outside_residential_filter(self):
        row = {
            "protocol": "sstp",
            "proxy_host": "public-vpn-153.opengw.net",
            "proxy_port": 443,
            "exit_ip": "203.0.113.99",
            "classification": "机房/代理",
            "country": "Japan",
            "country_code": "JP",
            "isp": "Example ISP",
            "org": "Example Org",
            "asn": "AS64500",
            "hosting": True,
            "proxy_flag": True,
            "error_class": "",
            "netcoffee_isp": False,
            "netcoffee_valid_response": True,
            "netcoffee_data_complete": True,
            "netcoffee_error": "",
            "_uri": "sstp://vpn:vpn@public-vpn-153.opengw.net:443",
        }
        residential_row = {
            "protocol": "http",
            "proxy_host": "198.51.100.10",
            "proxy_port": 8080,
            "exit_ip": "203.0.113.10",
            "classification": "家庭住宅IP",
            "country": "United States",
            "country_code": "US",
            "isp": "Example Cable",
            "org": "Example Cable",
            "asn": "AS64501",
            "netcoffee_isp": True,
            "netcoffee_valid_response": True,
            "netcoffee_data_complete": True,
            "_uri": "http://198.51.100.10:8080",
        }
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "exports"
            private = Path(td) / "private"
            with mock.patch.object(hunter, "OUT", out), mock.patch.object(hunter, "PRIVATE", private):
                hunter.write_reports(
                    [row, residential_row],
                    2,
                    {"sstp_fallback_used": True, "cm_sstp_count": 0, "sstp_fallback_count": 1},
                )
            private_list = (private / "SSTP可用列表.txt").read_text(encoding="utf-8-sig")
            self.assertIn(row["_uri"], private_list)
            sstp_grok = (private / "SSTP专用.txt").read_text(encoding="utf-8-sig")
            self.assertIn("#SP-443-日-Grok专用$" + row["_uri"], sstp_grok)
            residential_grok = (private / "Grok专用.txt").read_text(encoding="utf-8-sig")
            self.assertIn("#hp-8080-美-Grok专用$" + residential_row["_uri"], residential_grok)
            self.assertNotIn("#SP-", residential_grok)
            public_list = (out / "SSTP节点列表.txt").read_text(encoding="utf-8-sig")
            self.assertNotIn("vpn:vpn", public_list)
            stats = json.loads((out / "检测统计.json").read_text(encoding="utf-8"))
            self.assertEqual(stats["sstp_working"], 1)


if __name__ == "__main__":
    unittest.main()
