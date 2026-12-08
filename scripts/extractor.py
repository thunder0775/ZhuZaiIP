#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""HomeIPHunter 节点资料提取器；只提取元数据，不连接 VPN 或生成配置。"""
from __future__ import annotations
import base64, csv, io, json, os, re, sys, time, urllib.request
from pathlib import Path

APP_NAME="HomeIPHunter-节点提取器"
VERSION="1.1.0"
ROOT=Path(__file__).resolve().parents[1]
OUTPUT_DIR=ROOT/"data"/"exports"
OFFICIAL_URLS=[("https-official","https://www.vpngate.net/api/iphone/"),("http-official","http://www.vpngate.net/api/iphone/")]
MIRROR_REPO="GeorgeXie2333/vpngate-list-mirror"
LATEST_JSON_URL=f"https://raw.githubusercontent.com/{MIRROR_REPO}/main/latest.json"
JSDELIVR_HOSTS=["cdn.jsdelivr.net","fastly.jsdelivr.net","gcore.jsdelivr.net","testingcf.jsdelivr.net","quantil.jsdelivr.net"]
TIMEOUT=12
MAX_BYTES=8*1024*1024

def log(message): print(message,flush=True)

def http_get(url):
    req=urllib.request.Request(url,headers={"User-Agent":f"Mozilla/5.0 (compatible; HomeIPHunter-Extractor/{VERSION})","Accept":"text/csv,text/plain,application/json,*/*"})
    with urllib.request.urlopen(req,timeout=TIMEOUT) as response:
        if response.status!=200: raise RuntimeError(f"HTTP 状态码：{response.status}")
        data=response.read(MAX_BYTES+1)
    if len(data)>MAX_BYTES: raise RuntimeError("响应超过 8 MiB")
    return data

def build_sources():
    sources=list(OFFICIAL_URLS); ref="latest"
    try:
        latest=json.loads(http_get(LATEST_JSON_URL).decode("utf-8-sig"))
        commit=str(latest.get("data_commit","")).strip()
        if latest.get("schema_version")==1 and re.fullmatch(r"[0-9a-f]{40}",commit):
            ref=commit; log(f"[镜像] 数据版本：{commit}")
        else: log("[镜像] 版本信息格式异常，使用 latest")
    except Exception as exc: log(f"[镜像] 版本信息获取失败：{exc}")
    for host in JSDELIVR_HOSTS:
        sources.append((f"jsdelivr-{host.split('.')[0]}",f"https://{host}/gh/{MIRROR_REPO}@{ref}/data/vpngate.csv"))
    raw_ref="main" if ref=="latest" else ref
    sources.append(("github-raw",f"https://raw.githubusercontent.com/{MIRROR_REPO}/{raw_ref}/data/vpngate.csv"))
    return sources

def norm(value): return value.strip().lstrip("#").strip().lstrip("*").strip().lower()

def parse_config(encoded):
    """只从 Base64 配置提取 proto/remote，不保存配置文本。"""
    if not encoded: return "未知",0
    try: config=base64.b64decode("".join(encoded.split()),validate=False).decode("utf-8",errors="replace")
    except Exception: return "未知",0
    remote=re.search(r"(?im)^\s*remote\s+\S+\s+(\d+)(?:\s|$)",config)
    match=re.search(r"(?im)^\s*proto\s+(\S+)",config)
    value=match.group(1).lower() if match else ""
    proto="TCP" if value.startswith("tcp") else "UDP" if value.startswith("udp") else "未知"
    return proto,int(remote.group(1)) if remote else 0

def classify_host(host):
    host=host.strip().lower()
    if host.startswith("public-vpn"): return "官方集群（排除）"
    if re.match(r"^vpn\d{5,}",host) or re.match(r"^vpnv\d+",host): return "疑似家宽"
    return "未知"

def parse_csv(text):
    lines=text.lstrip("\ufeff").splitlines()
    start=next((i for i,line in enumerate(lines) if norm(line.split(",",1)[0])=="hostname"),None)
    if start is None: raise ValueError("找不到 VPN Gate CSV 表头 HostName")
    reader=csv.reader(io.StringIO("\n".join(lines[start:])),strict=False)
    headers=next(reader,[]); indexes={norm(h):i for i,h in enumerate(headers)}
    def col(*names): return next((indexes[n.lower()] for n in names if n.lower() in indexes),None)
    cols={"host":col("hostname"),"ip":col("ip"),"score":col("score"),"ping":col("ping"),"speed":col("speed"),
          "country":col("countrylong"),"code":col("countryshort"),"sessions":col("numvpnsessions","numvpn_sessions"),
          "operator":col("operator"),"config":col("openvpn_configdata_base64")}
    if cols["host"] is None or cols["ip"] is None: raise ValueError("CSV 缺少 HostName 或 IP 字段")
    def value(row,key):
        i=cols[key]
        return row[i].strip() if i is not None and i<len(row) else ""
    def integer(raw):
        try: return int(raw)
        except (TypeError,ValueError): return 0
    nodes=[]; seen=set()
    for row in reader:
        host,ip=value(row,"host"),value(row,"ip")
        if not host or not ip or host=="*": continue
        category=classify_host(host)
        if category=="官方集群（排除）": continue
        protocol,port=parse_config(value(row,"config")); key=(ip,port,protocol)
        if key in seen: continue
        seen.add(key); speed=integer(value(row,"speed"))
        nodes.append({"ip":ip,"port":port,"country":value(row,"country"),"country_code":value(row,"code").upper(),
          "protocol":protocol,"host":host,"class":category,"score":integer(value(row,"score")),
          "ping_ms":integer(value(row,"ping")),"speed_mbps":round(speed/1000000,3),
          "sessions":integer(value(row,"sessions")),"operator":value(row,"operator")})
    nodes.sort(key=lambda n:(0 if n["class"]=="疑似家宽" else 1,0 if n["protocol"]=="TCP" else 1 if n["protocol"]=="UDP" else 2,
                             n["ping_ms"] if n["ping_ms"]>0 else 999999,-n["score"]))
    return nodes

def write_txt(path,nodes):
    lines=["# 格式：IP:端口#国家#原始协议(TCP/UDP)#分类#主机名",
           "# TCP/UDP 为 VPN Gate 原始 OpenVPN 传输方式，不是 VLESS 协议。"]
    for n in nodes:
        lines.append(f'{n["ip"]}:{n["port"]}#{n["country"] or n["country_code"] or "未知"}#{n["protocol"]}#{n["class"]}#{n["host"]}')
    path.write_text("\n".join(lines)+"\n",encoding="utf-8-sig")

def export_nodes(nodes,source):
    OUTPUT_DIR.mkdir(parents=True,exist_ok=True)
    groups={"全部节点.txt":nodes,"疑似家宽.txt":[n for n in nodes if n["class"]=="疑似家宽"],
            "TCP节点.txt":[n for n in nodes if n["protocol"]=="TCP"],"UDP节点.txt":[n for n in nodes if n["protocol"]=="UDP"]}
    for filename,group in groups.items(): write_txt(OUTPUT_DIR/filename,group)
    fields=["ip","port","country","country_code","protocol","class","host","ping_ms","speed_mbps","score","sessions","operator"]
    with (OUTPUT_DIR/"节点详情.csv").open("w",newline="",encoding="utf-8-sig") as f:
        writer=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore"); writer.writeheader(); writer.writerows(nodes)
    metadata={"tool":APP_NAME,"version":VERSION,"source":source,"exported_at_utc":time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()),
      "total":len(nodes),"suspected_residential":len(groups["疑似家宽.txt"]),"tcp":len(groups["TCP节点.txt"]),
      "udp":len(groups["UDP节点.txt"]),"note":"主机名规则仅为启发式分类；OpenVPN TCP/UDP 不能直接当作 VLESS 节点。"}
    (OUTPUT_DIR/"导出信息.json").write_text(json.dumps(metadata,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")

def run():
    log(f"{APP_NAME} v{VERSION}"); offline=os.environ.get("FVG_OFFLINE_CSV","").strip()
    if offline:
        try: text=Path(offline).read_text(encoding="utf-8-sig",errors="replace"); nodes=parse_csv(text); source=f"offline:{offline}"
        except Exception as exc: log(f"[失败] 本地 CSV：{exc}"); return 1
    else:
        nodes=[]; source=""; last_error=""
        for name,url in build_sources():
            log(f"[获取] {name}")
            try:
                parsed=parse_csv(http_get(url).decode("utf-8-sig",errors="replace"))
                if not parsed: raise ValueError("解析结果为 0 个节点")
                nodes,source=parsed,name; break
            except Exception as exc: last_error=f"{name}: {exc}"; log(f"[失败] {last_error}")
        if not nodes: log(f"[终止] 所有数据源失败：{last_error}"); return 1
    try:
        if not nodes: raise ValueError("节点数量为 0，拒绝覆盖现有导出结果")
        export_nodes(nodes,source)
    except Exception as exc: log(f"[失败] 导出：{exc}"); return 1
    log(f"[完成] 来源：{source}；总数：{len(nodes)}；疑似家宽：{sum(n['class']=='疑似家宽' for n in nodes)}")
    log(f"[输出] {OUTPUT_DIR}"); return 0

if __name__=="__main__": sys.exit(run())
