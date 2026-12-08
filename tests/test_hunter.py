import base64, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import residential_hunter as hunter


class HunterTests(unittest.TestCase):
    def test_decode_base64_subscription(self):
        raw = "vless://uuid@example.com:443?type=xhttp&security=tls"
        self.assertEqual(hunter.decode_subscription(base64.b64encode(raw.encode()).decode()), raw)

    def test_parse_tls_xhttp(self):
        node = hunter.parse_vless_xhttp(
            "vless://12345678-1234-1234-1234-123456789abc@edge.example:443"
            "?security=tls&sni=example.com&type=xhttp&host=example.com&path=%2Fabc&mode=auto#test")
        self.assertEqual(node["address"], "edge.example")
        self.assertEqual(node["path"], "/abc")

    def test_parse_reality_xhttp(self):
        node = hunter.parse_vless_xhttp(
            "vless://uuid@1.2.3.4:443?security=reality&type=xhttp&sni=example.com&pbk=public&sid=abcd")
        self.assertEqual(node["pbk"], "public")

    def test_ignore_non_xhttp(self):
        self.assertIsNone(hunter.parse_vless_xhttp("vless://uuid@example.com:443?security=tls&type=ws"))
        self.assertIsNone(hunter.parse_vless_xhttp("sstp://vpn:vpn@example.com:443"))

    def test_parse_sstp_proxy_uri(self):
        node = hunter.parse_sstp("sstp://vpn:secret@example.net:443#home")
        self.assertEqual(node["username"], "vpn")
        self.assertEqual(node["password"], "secret")
        self.assertEqual(node["protocol"], "sstp")

    def test_reality_requires_public_key(self):
        node = hunter.parse_vless_xhttp("vless://uuid@example.com:443?security=reality&type=xhttp")
        with self.assertRaises(ValueError):
            hunter.make_xray_config(node, 10808)


if __name__ == "__main__":
    unittest.main()
