#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""读取 CM-JieDian 链式代理公开池，实测出口并筛选疑似住宅上游。"""
from __future__ import annotations
import concurrent.futures, csv, ipaddress, json, os, re, shutil, signal, subprocess, sys, threading, time, urllib.parse, urllib.request
from pathlib import Path
import requests

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/"data"/"exports"; PRIVATE=ROOT/"data"/"private"
TIMEOUT=int(os.getenv("PROXY_TIMEOUT","12")); WORKERS=max(1,min(32,int(os.getenv("PROXY_WORKERS","16"))))
MAX_NODES=max(0,int(os.getenv("MAX_NODES","0")))
SOURCES={
 "socks5":"https://raw.githubusercontent.com/EDT-Pages/Proxy-List/main/data/socks5.json",
 "http":"https://raw.githubusercontent.com/EDT-Pages/Proxy-List/main/data/http.json",
 "https":"https://raw.githubusercontent.com/EDT-Pages/Proxy-List/main/data/https.json",
 "sstp":"https://sub.cmliussss.net/vpngate",
}
# 左侧为节点使用的优选入口，不是代理池服务器地址。
# 可通过 GitHub Actions 变量 PREFERRED_IPS 覆盖，多个地址用逗号分隔。
DEFAULT_PREFERRED_IPS = ["172.64.229.19:443"]
PROTOCOL_TAG = {"socks5": "S5", "http": "hp", "https": "xh", "sstp": "SP"}
COUNTRY_INITIAL = {"US":"美","JP":"日","SG":"新","DE":"德","FR":"法","GB":"英","UK":"英","CA":"加","AU":"澳","KR":"韩","CN":"中","HK":"港","TW":"台","NL":"荷","CH":"瑞","SE":"瑞","NO":"挪","FI":"芬","IT":"意","ES":"西","PL":"波","RU":"俄","IN":"印","BR":"巴","MX":"墨","ID":"印","MY":"马","TH":"泰","VN":"越","PH":"菲","TR":"土","IE":"爱","BE":"比","AT":"奥","UA":"乌","RO":"罗","CZ":"捷","DK":"丹","NZ":"新","AE":"阿","IL":"以","ZA":"南","AR":"阿","CL":"智","PT":"葡"}
DC=re.compile(r"amazon|\baws\b|google cloud|microsoft|azure|digitalocean|linode|vultr|ovh|hetzner|oracle cloud|cloudflare|hosting|datacenter|data center|colo|server|contabo|leaseweb|akamai connected cloud",re.I)
HOME=re.compile(r"comcast|cox communications|charter|spectrum|verizon|at&t|t-mobile|rogers|bell canada|telus|shaw|vodafone|british telecommunications|\bbt group\b|deutsche telekom|orange s\.a|telefonica|ntt|kddi|softbank|kt corporation|sk broadband|lg u\+|chunghwa|singtel|globe telecom|pldt|telstra|optus|jio|airtel|centurylink",re.I)
_cache={}; _lock=threading.Lock()

def fetch(url):
 req=urllib.request.Request(url,headers={"User-Agent":"ZhuZaiIP/3.0"})
 with urllib.request.urlopen(req,timeout=30) as r: return r.read(25*1024*1024).decode("utf-8-sig","replace")

def parse_uri(uri):
 p=urllib.parse.urlsplit(str(uri or "").strip()); scheme=p.scheme.lower()
 if scheme not in {"socks5","socks5h","http","https","sstp"} or not p.hostname or not p.port or not 1<=p.port<=65535: raise ValueError("代理 URI 无效或协议不支持")
 return {"uri":str(uri).strip(),"scheme":scheme,"protocol":"socks5" if scheme=="socks5h" else scheme,"host":p.hostname,"port":p.port,"username":urllib.parse.unquote(p.username or ""),"password":urllib.parse.unquote(p.password or "")}

def fetch_sources():
 nodes=[]; seen=set()
 for protocol,url in SOURCES.items():
  print(f"[来源] 读取 {protocol}",flush=True); body=fetch(url)
  if protocol=="sstp": values=[x.strip() for x in body.splitlines() if x.strip().lower().startswith("sstp://")]
  else:
   data=json.loads(body)
   if not isinstance(data,list): raise ValueError(f"{protocol} 来源格式错误")
   values=[x.get("proxy","") for x in data if isinstance(x,dict)]
  n=0
  for uri in values:
   if not uri or uri in seen: continue
   try: node=parse_uri(uri)
   except Exception: continue
   if node["protocol"]!=protocol: continue
   seen.add(uri); node["source"]=url; nodes.append(node); n+=1
  print(f"  {n} 条",flush=True)
 return nodes[:MAX_NODES] if MAX_NODES else nodes

def inspect_exit(ip):
 with _lock:
  if ip in _cache: return _cache[ip]
 req=urllib.request.Request("https://ipwho.is/"+urllib.parse.quote(ip,safe=""),headers={"User-Agent":"ZhuZaiIP/3.0"})
 with urllib.request.urlopen(req,timeout=TIMEOUT) as r: d=json.loads(r.read(65536))
 if d.get("success") is not True or d.get("ip")!=ip: raise RuntimeError("出口 IP 属性查询失败")
 c=d.get("connection") or {}; sec=d.get("security") or {}
 isp=str(c.get("isp") or ""); org=str(c.get("org") or ""); network=" ".join((isp,org,str(c.get("asn") or "")))
 hosting=sec.get("hosting") is True; proxy=any(sec.get(k) is True for k in ("proxy","vpn","tor","anonymous"))
 if hosting or proxy or DC.search(network): label="机房/代理"
 elif HOME.search(network): label="疑似住宅"
 elif re.search(r"mobile|cellular|wireless|4g|5g",network,re.I): label="移动网络"
 else: label="待确认"
 result={"classification":label,"country":d.get("country",""),"country_code":d.get("country_code",""),"isp":isp,"org":org,"asn":str(c.get("asn") or ""),"hosting":hosting,"proxy":proxy}
 with _lock: _cache[ip]=result
 return result

def proxy_exit(node):
 uri=node["uri"]
 if node["scheme"]=="socks5": uri="socks5h://"+uri.split("://",1)[1]
 p={"http":uri,"https":uri}
 r=requests.get("https://api.ipify.org?format=json",proxies=p,timeout=(8,TIMEOUT),headers={"User-Agent":"ZhuZaiIP/3.0"})
 r.raise_for_status(); ip=str(r.json().get("ip") or "").strip(); ipaddress.ip_address(ip); return ip

def sstp_exit(node):
 if not shutil.which("sstpc"): raise RuntimeError("未安装 sstpc")
 cmd=["sudo","sstpc","--log-level","0","--log-stderr","--user",node["username"],"--password",node["password"],f'{node["host"]}:{node["port"]}',"noauth","require-mschap-v2","refuse-eap"]
 proc=subprocess.Popen(cmd,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
 try:
  end=time.time()+30
  while time.time()<end:
   if proc.poll() is not None: raise RuntimeError("SSTP 连接失败")
   if subprocess.run(["ip","link","show","ppp0"],capture_output=True).returncode==0: break
   time.sleep(.5)
  else: raise RuntimeError("SSTP 建立超时")
  for _ in range(2):
   r=subprocess.run(["curl","--interface","ppp0","--max-time",str(TIMEOUT),"-fsS","https://api.ipify.org?format=json"],capture_output=True,text=True)
   if r.returncode==0:
    ip=str(json.loads(r.stdout).get("ip") or "").strip(); ipaddress.ip_address(ip); return ip
   time.sleep(1)
  raise RuntimeError("SSTP 未取得出口 IP")
 finally:
  try: os.killpg(proc.pid,signal.SIGTERM)
  except (ProcessLookupError,PermissionError): proc.terminate()
  try: proc.wait(timeout=5)
  except subprocess.TimeoutExpired:
   try: os.killpg(proc.pid,signal.SIGKILL)
   except (ProcessLookupError,PermissionError): proc.kill()
   proc.wait(timeout=2)
  subprocess.run(["sudo","ip","link","delete","ppp0"],capture_output=True)

def check(node):
 row={"protocol":node["protocol"],"proxy_host":node["host"],"proxy_port":node["port"],"exit_ip":"","classification":"检测失败","country":"","country_code":"","isp":"","org":"","asn":"","hosting":"","proxy_flag":"","error":"","_uri":node["uri"]}
 try:
  ip=sstp_exit(node) if node["protocol"]=="sstp" else proxy_exit(node); d=inspect_exit(ip)
  row.update(exit_ip=ip,**d); row["proxy_flag"]=row.pop("proxy")
 except Exception as e: row["error"]=str(e)[:200]
 return row

def preferred_ips():
 raw=os.getenv("PREFERRED_IPS","").strip()
 if raw:
  values=re.split(r"[,;\\s]+",raw)
 else:
  path=ROOT/"data"/"preferred_ips.txt"
  values=path.read_text(encoding="utf-8-sig").splitlines() if path.exists() else DEFAULT_PREFERRED_IPS
 result=[]
 for value in values:
  value=value.strip()
  if not value or value.startswith("#"): continue
  try:
   parsed=urllib.parse.urlsplit("//"+value)
   if not parsed.hostname or not parsed.port: continue
   ipaddress.ip_address(parsed.hostname)
   if not 1<=parsed.port<=65535: continue
  except Exception: continue
  if value not in result: result.append(value)
 return result

def country_initial(row):
 code=str(row.get("country_code") or "").upper()
 if code in COUNTRY_INITIAL: return COUNTRY_INITIAL[code]
 country=str(row.get("country") or "").strip()
 return country[0] if country else "未知"

def format_grok_lines(residential):
 entries=[]
 fronts=preferred_ips()
 for row in residential:
  tag=PROTOCOL_TAG.get(row.get("protocol"),"")
  if not tag: continue
  port=str(row.get("proxy_port") or "")
  country=country_initial(row)
  uri=str(row.get("_uri") or "").strip()
  if not port or not uri: continue
  for front in fronts:
   entries.append(f"{front}#{tag}-{port}-{country}-Grok专用$"+uri)
 return entries

def write_reports(rows,total):
 OUT.mkdir(parents=True,exist_ok=True); PRIVATE.mkdir(parents=True,exist_ok=True)
 residential=[r for r in rows if r["classification"]=="疑似住宅" and r["exit_ip"]]
 failed=[r for r in rows if r["classification"]=="检测失败"]
 fields=["protocol","proxy_host","proxy_port","exit_ip","classification","country","country_code","isp","org","asn","hosting","proxy_flag","error"]
 with (OUT/"住宅代理检测报告.csv").open("w",newline="",encoding="utf-8-sig") as f:
  w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows({k:r.get(k,"") for k in fields} for r in rows)
 (OUT/"住宅IP列表.txt").write_text("".join(r["exit_ip"]+"\n" for r in residential),encoding="utf-8-sig")
 (OUT/"失败节点.txt").write_text("".join(f'{r["protocol"]}://{r["proxy_host"]}:{r["proxy_port"]} | {r["error"]}\n' for r in failed),encoding="utf-8-sig")
 # 含认证信息的 URI 仅保存到私有 Actions Artifact。
 (PRIVATE/"住宅代理上游.txt").write_text("".join(r["_uri"]+"\n" for r in residential),encoding="utf-8-sig")
 (PRIVATE/"Grok专用.txt").write_text("".join(x+"\n" for x in format_grok_lines(residential)),encoding="utf-8-sig")
 stats={"source":"CM-JieDian chain-proxy public pools","source_urls":SOURCES,"total_candidates":total,"tested":len(rows),"suspected_residential":len(residential),"failed":len(failed),"other_or_unconfirmed":len(rows)-len(residential)-len(failed),"note":"疑似住宅依据真实出口与 ISP/hosting/proxy 数据库判断，不构成住宅确证。"}
 (OUT/"检测统计.json").write_text(json.dumps(stats,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")

def main():
 try: nodes=fetch_sources()
 except Exception as e: print(f"[错误] 读取链式代理池失败：{e}",flush=True); return 1
 if not nodes: print("[错误] 没有解析到支持的代理",flush=True); return 1
 print(f"[开始] {len(nodes)} 条候选，并发 {WORKERS}",flush=True); rows=[]
 regular=[n for n in nodes if n["protocol"]!="sstp"]; sstp=[n for n in nodes if n["protocol"]=="sstp"]
 with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
  futures=[pool.submit(check,n) for n in regular]
  for i,f in enumerate(concurrent.futures.as_completed(futures),1):
   r=f.result(); rows.append(r); print(f'[{i}/{len(regular)}] {r["protocol"]} {r["proxy_host"]}:{r["proxy_port"]} -> {r["exit_ip"] or "失败"} / {r["classification"]}',flush=True)
 # ppp0 为固定接口名，SSTP 逐条串行，防止隧道互相覆盖。
 for i,n in enumerate(sstp,1):
  r=check(n); rows.append(r); print(f'[SSTP {i}/{len(sstp)}] {n["host"]}:{n["port"]} -> {r["exit_ip"] or "失败"} / {r["classification"]}',flush=True)
 write_reports(rows,len(nodes)); print(f'[完成] 候选 {len(nodes)}，检测 {len(rows)}，疑似住宅 {sum(r["classification"]=="疑似住宅" for r in rows)}',flush=True); return 0

if __name__=="__main__": sys.exit(main())
