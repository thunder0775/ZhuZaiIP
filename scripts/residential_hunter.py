#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""逐条连接 CM-JieDian 的 VLESS/XHTTP 节点，读取真实出口并判断住宅属性。"""
from __future__ import annotations
import base64, csv, json, os, re, shutil, signal, socket, subprocess, sys, tempfile, time
import urllib.parse, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "exports"
XRAY = os.getenv("XRAY_BIN") or shutil.which("xray") or "xray"
PROBE = "https://ipwho.is/"
DC_WORDS = re.compile(r"\b(amazon|aws|google cloud|microsoft|azure|digitalocean|linode|vultr|ovh|hetzner|oracle cloud|cloudflare|hosting|datacenter|data center|colo|server)\b", re.I)


def decode_subscription(raw: str) -> str:
    text = raw.strip().lstrip("\ufeff")
    if "://" in text:
        return text
    compact = re.sub(r"\s+", "", text)
    try:
        decoded = base64.b64decode(compact + "=" * (-len(compact) % 4)).decode("utf-8-sig")
        return decoded if "://" in decoded else text
    except Exception:
        return text


def fetch_subscription(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "ZhuZaiIP/2.0"})
    with urllib.request.urlopen(req, timeout=25) as response:
        if response.status != 200:
            raise RuntimeError(f"订阅请求失败：HTTP {response.status}")
        data = response.read(5 * 1024 * 1024 + 1)
    if len(data) > 5 * 1024 * 1024:
        raise RuntimeError("订阅内容超过 5 MiB")
    return decode_subscription(data.decode("utf-8-sig", errors="replace"))


def parse_vless_xhttp(line: str) -> dict | None:
    line = line.strip()
    if not line.lower().startswith("vless://"):
        return None
    p = urllib.parse.urlsplit(line)
    q = urllib.parse.parse_qs(p.query)
    if q.get("type", [""])[0].lower() != "xhttp" or not p.hostname or not p.port or not p.username:
        return None
    security = q.get("security", ["tls"])[0].lower()
    if security not in ("tls", "reality"):
        return None
    return {
        "uri": line, "id": urllib.parse.unquote(p.username),
        "address": p.hostname, "port": p.port, "security": security,
        "sni": q.get("sni", [p.hostname])[0],
        "host": q.get("host", [q.get("sni", [p.hostname])[0]])[0],
        "path": q.get("path", ["/"])[0], "mode": q.get("mode", ["auto"])[0],
        "fp": q.get("fp", ["chrome"])[0], "pbk": q.get("pbk", [""])[0],
        "sid": q.get("sid", [""])[0], "flow": q.get("flow", [""])[0],
        "name": urllib.parse.unquote(p.fragment),
    }



def parse_sstp(line: str) -> dict | None:
    line = line.strip()
    if not line.lower().startswith("sstp://"):
        return None
    p = urllib.parse.urlsplit(line)
    if not p.hostname or not p.username or p.password is None:
        return None
    try:
        port = p.port or 443
    except ValueError:
        return None
    return {
        "uri": line, "address": p.hostname, "port": port,
        "username": urllib.parse.unquote(p.username),
        "password": urllib.parse.unquote(p.password),
        "name": urllib.parse.unquote(p.fragment), "protocol": "sstp",
    }


def make_xray_config(node: dict, socks_port: int) -> dict:
    stream = {
        "network": "xhttp", "security": node["security"],
        "xhttpSettings": {"path": node["path"], "host": node["host"], "mode": node["mode"]},
    }
    if node["security"] == "reality":
        if not node["pbk"]:
            raise ValueError("Reality 节点缺少 pbk")
        stream["realitySettings"] = {
            "serverName": node["sni"], "fingerprint": node["fp"],
            "publicKey": node["pbk"], "shortId": node["sid"],
        }
    else:
        stream["tlsSettings"] = {
            "serverName": node["sni"], "fingerprint": node["fp"], "allowInsecure": False,
        }
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": socks_port, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": False}}],
        "outbounds": [{"protocol": "vless", "settings": {"vnext": [{
            "address": node["address"], "port": node["port"],
            "users": [{"id": node["id"], "encryption": "none",
                       **({"flow": node["flow"]} if node["flow"] else {})}],
        }]}, "streamSettings": stream}],
    }


def request_through_socks(url: str, port: int, timeout: int = 18) -> dict:
    import socks
    original_socket = socket.socket
    try:
        socks.set_default_proxy(socks.SOCKS5, "127.0.0.1", port)
        socket.socket = socks.socksocket
        req = urllib.request.Request(url, headers={"User-Agent": "ZhuZaiIP/2.0"})
        with urllib.request.urlopen(req, timeout=timeout) as response:
            return json.loads(response.read(65536).decode("utf-8"))
    finally:
        socket.socket = original_socket
        socks.set_default_proxy()


def inspect_exit(ip: str) -> dict:
    # HTTPS 查询指定出口 IP；不查询 GitHub Runner 自身的出口。
    url = PROBE + urllib.parse.quote(ip, safe="")
    req = urllib.request.Request(url, headers={"User-Agent": "ZhuZaiIP/2.0"})
    with urllib.request.urlopen(req, timeout=15) as response:
        raw = json.loads(response.read(65536).decode("utf-8"))
    if raw.get("success") is not True or raw.get("ip") != ip:
        raise RuntimeError("出口 IP 属性查询失败")
    connection = raw.get("connection") or {}
    security = raw.get("security") or {}
    isp = str(connection.get("isp") or "")
    org = str(connection.get("org") or "")
    asn = str(connection.get("asn") or "")
    network_text = " ".join((isp, org, asn))
    hosting = security.get("hosting") is True
    proxy = any(security.get(k) is True for k in ("proxy", "vpn", "tor", "anonymous"))
    mobile = bool(re.search(r"\\b(mobile|cellular|4g|5g|wireless)\\b", network_text, re.I))
    if hosting or proxy or DC_WORDS.search(network_text):
        label = "机房/代理"
    elif mobile:
        label = "移动网络"
    else:
        label = "疑似住宅"  # 数据库只能作启发式判断，不能证明家庭宽带属性
    return {
        "classification": label, "country": raw.get("country", ""),
        "countryCode": raw.get("country_code", ""), "isp": isp, "org": org,
        "as": asn, "hosting": hosting, "proxy": proxy, "mobile": mobile,
    }


def check_node(node: dict, index: int) -> dict:
    port = 18080 + (index % 1000)
    with tempfile.TemporaryDirectory(prefix="zhuzaip-") as tmp:
        cfg = Path(tmp) / "config.json"
        cfg.write_text(json.dumps(make_xray_config(node, port), ensure_ascii=False), encoding="utf-8")
        proc = subprocess.Popen([XRAY, "run", "-c", str(cfg)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            deadline = time.time() + 12
            while time.time() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError("Xray 启动失败")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                        break
                except OSError:
                    time.sleep(0.25)
            else:
                raise RuntimeError("Xray SOCKS 入站未就绪")
            result = request_through_socks("https://api.ipify.org?format=json", port)
            exit_ip = str(result.get("ip", "")).strip()
            if not exit_ip:
                raise RuntimeError("未取得真实出口 IP")
            details = inspect_exit(exit_ip)
            return {
                "protocol": "vless-xhttp", "node_name": node["name"], "node_address": node["address"], "node_port": node["port"],
                "exit_ip": exit_ip, "classification": details["classification"],
                "country": details.get("country", ""), "country_code": details.get("countryCode", ""),
                "isp": details.get("isp", ""), "org": details.get("org", ""), "asn": details.get("as", ""),
                "hosting": details.get("hosting"), "proxy": details.get("proxy"), "mobile": details.get("mobile"),
                "uri": node["uri"], "error": "",
            }
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)



def check_sstp(node: dict) -> dict:
    # SSTP 在独立 PPP 接口中建立隧道，只绑定探测请求，不把 Runner 的默认路由永久改掉。
    command = [
        "sudo", "sstpc", "--log-level", "0", "--log-stderr",
        "--user", node["username"], "--password", node["password"],
        f'{node["address"]}:{node["port"]}',
        "noauth", "require-mschap-v2", "refuse-eap", "usepeerdns",
    ]
    proc = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            start_new_session=True)
    try:
        deadline = time.time() + 25
        while time.time() < deadline:
            if proc.poll() is not None:
                raise RuntimeError("SSTP/PPP 连接进程提前退出")
            link = subprocess.run(["ip", "link", "show", "ppp0"], capture_output=True, text=True)
            if link.returncode == 0:
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("SSTP 隧道未建立 PPP 接口")
        result = None
        for _ in range(3):
            probe = subprocess.run(
                ["curl", "--interface", "ppp0", "--max-time", "18", "-fsS",
                 "https://api.ipify.org?format=json"],
                capture_output=True, text=True,
            )
            if probe.returncode == 0:
                try:
                    result = json.loads(probe.stdout)
                    break
                except json.JSONDecodeError:
                    pass
            time.sleep(1)
        exit_ip = str((result or {}).get("ip", "")).strip()
        if not exit_ip:
            raise RuntimeError("SSTP 隧道未取得真实出口 IP")
        details = inspect_exit(exit_ip)
        return {
            "protocol": "sstp", "node_name": node["name"], "node_address": node["address"],
            "node_port": node["port"], "exit_ip": exit_ip,
            "classification": details["classification"], "country": details.get("country", ""),
            "country_code": details.get("countryCode", ""), "isp": details.get("isp", ""),
            "org": details.get("org", ""), "asn": details.get("as", ""),
            "hosting": details.get("hosting"), "proxy": details.get("proxy"),
            "mobile": details.get("mobile"), "uri": node["uri"], "error": "",
        }
    finally:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                proc.kill()
            proc.wait(timeout=2)



def write_reports(rows: list[dict], unsupported: int, errors: int) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    private = ROOT / "data" / "private"
    private.mkdir(parents=True, exist_ok=True)
    residential = [r for r in rows if r["classification"] == "疑似住宅"]
    (OUT / "住宅IP列表.txt").write_text(
        "# 真实出口 IP；不是自定义优选入口 IP:端口。\n" +
        "".join(f'{r["exit_ip"]}\n' for r in residential), encoding="utf-8-sig")
    # 上游代理 URI 含账号/密码或 UUID，只放入 Actions Artifact，不提交到公开仓库。
    upstreams = [r["uri"] for r in residential if r["protocol"] == "sstp"]
    (private / "住宅代理上游列表.txt").write_text(
        "# SSTP 上游 URI；包含凭据，请勿公开。可用于 CM-JieDian 支持 SSTP 的 proxyip/反代入口。\n" +
        "".join(u + "\n" for u in upstreams), encoding="utf-8-sig")
    private_nodes = [r["uri"] for r in residential]
    (private / "住宅出口节点原始链接.txt").write_text(
        "# 原始节点链接含凭据/UUID，请勿公开。\n" + "".join(u + "\n" for u in private_nodes),
        encoding="utf-8-sig")
    fields = ["protocol", "node_name", "node_address", "node_port", "exit_ip", "classification",
              "country", "country_code", "isp", "org", "asn", "hosting", "proxy", "mobile", "error"]
    with (OUT / "住宅IP检测报告.csv").open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    meta = {"source": "CM-JieDian subscription URL", "tested": len(rows),
            "suspected_residential": len(residential), "sstp_proxyip_ready": len(upstreams),
            "unsupported": unsupported, "errors": errors,
            "note": "疑似住宅是第三方 IP 数据库启发式判断，不等于住宅确证。"}
    (OUT / "检测统计.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")



def main() -> int:
    source = os.getenv("CM_JIEDIAN_SOURCE_URL", "").strip()
    if not source:
        print("[错误] 请在 GitHub Actions Secret 配置 CM_JIEDIAN_SOURCE_URL", flush=True)
        return 2
    try:
        text = fetch_subscription(source)
    except Exception as exc:
        print(f"[错误] 获取 CM-JieDian 订阅失败：{exc}", flush=True)
        return 1
    nodes, unsupported = [], 0
    for line in (x.strip() for x in text.splitlines() if x.strip()):
        node = parse_vless_xhttp(line) or parse_sstp(line)
        if node:
            if node.get("protocol") != "sstp":
                node["protocol"] = "vless-xhttp"
            nodes.append(node)
        elif "://" in line:
            unsupported += 1
    if not nodes:
        print(f"[错误] 没有可检测的 VLESS/XHTTP 或 SSTP 节点；不支持协议行：{unsupported}", flush=True)
        return 1
    rows, errors = [], 0
    for i, node in enumerate(nodes, 1):
        print(f"[检测 {i}/{len(nodes)}] {node['protocol']} {node['address']}:{node['port']}", flush=True)
        try:
            row = check_sstp(node) if node["protocol"] == "sstp" else check_node(node, i)
        except Exception as exc:
            errors += 1
            row = {"protocol": node["protocol"], "node_name": node["name"],
                   "node_address": node["address"], "node_port": node["port"], "exit_ip": "",
                   "classification": "检测失败", "country": "", "country_code": "", "isp": "",
                   "org": "", "asn": "", "hosting": "", "proxy": "", "mobile": "",
                   "uri": node["uri"], "error": str(exc)}
        rows.append(row)
        print(f"  {row['exit_ip'] or '无出口'} / {row['classification']}", flush=True)
        # ip-api 免费接口限速；串行间隔，避免触发 429。
        time.sleep(1.5)
    write_reports(rows, unsupported, errors)
    print(f"[完成] 检测 {len(nodes)}，疑似住宅 {sum(r['classification']=='疑似住宅' for r in rows)}，不支持 {unsupported}，失败 {errors}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
