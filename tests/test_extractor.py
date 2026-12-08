import base64, sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import extractor

def config(proto,port):
    return base64.b64encode(f"client\nproto {proto}\nremote example.test {port}\n".encode()).decode()

class ExtractorTests(unittest.TestCase):
    def test_parse_and_classify(self):
        text=("# comment\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Operator,OpenVPN_ConfigData_Base64\n"
              f"vpn12345.example,198.51.100.10,100,30,2000000,Japan,JP,2,ISP,{config('tcp-client',443)}\n"
              f"public-vpn.example,203.0.113.2,90,20,1000000,US,US,1,DC,{config('udp',1194)}\n"
              f"other.example,203.0.113.3,80,40,500000,US,US,1,ISP,{config('udp',1194)}\n")
        nodes=extractor.parse_csv(text)
        self.assertEqual(len(nodes),2)
        self.assertEqual(nodes[0]["class"],"疑似家宽")
        self.assertEqual((nodes[0]["protocol"],nodes[0]["port"]),("TCP",443))
        self.assertEqual(nodes[1]["protocol"],"UDP")
    def test_bad_header_rejected(self):
        with self.assertRaises(ValueError): extractor.parse_csv("not a VPN Gate CSV")
    def test_empty_config_safe(self):
        self.assertEqual(extractor.parse_config(""),("未知",0))

if __name__=="__main__": unittest.main()
