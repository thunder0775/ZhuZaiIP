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

def _flatten_fields(value, out=None):
 if out is None: out={}
 if isinstance(value,dict):
  for k,v in value.items():
   key=re.sub(r"[^a-z0-9]","",str(k).lower())
   if isinstance(v,(str,int,float,bool)) and key:
    out[key]=v
   elif isinstance(v,(dict,list)):
    _flatten_fields(v,out)
 elif isinstance(value,list):
  for item in value: _flatten_fields(item,out)
 return out

def _first(fields,*keys):
 for key in keys:
  value=fields.get(re.sub(r"[^a-z0-9]","",key.lower()))
  if value not in (None,"",[],{}): return value
 return ""

def _get_json(url):
 req=urllib.request.Request(url,headers={"User-Agent":"Mozilla/5.0 ZhuZaiIP/3.1","Accept":"application/json"})
 with urllib.request.urlopen(req,timeout=TIMEOUT) as r:
  return json.loads(r.read(512*1024).decode("utf-8","replace"))

def inspect_exit(ip):
 with _lock:
  if ip in _cache: return _cache[ip]
 # Net.Coffee 的公开查询接口：地理/ASN/ISP 与风险/网络类型分开查询。
 geo={}; risk={}; coffee_error=""
 try:
  with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
   fg=pool.submit(_get_json,"https://ip.net.coffee/api/geoip/"+urllib.parse.quote(ip,safe=""))
   fr=pool.submit(_get_json,"https://ip.net.coffee/api/iprisk/"+urllib.parse.quote(ip,safe=""))
   geo=fg.result(); risk=fr.result()
 except Exception as e:
  coffee_error=str(e)[:180]
 gf=_flatten_fields(geo); rf=_flatten_fields(risk)
 # API 字段兼容多种命名；原始响应保留在结果中，便于后续核对字段变化。
 country=str(_first(gf,"country","countryName") or "")
 country_code=str(_first(gf,"countryCode","country_code","countryIso") or "").upper()
 isp=str(_first(gf,"isp","provider","carrier","asName") or "")
 org=str(_first(gf,"org","organization","company","companyName") or "")
 asn=str(_first(gf,"asn","asNumber","asnNumber") or "")
 if asn and not str(asn).upper().startswith("AS"): asn="AS"+str(asn)
 ip_type=str(_first(rf,"type","ipType","ipCategory","ipClass","networkType","connectionType","usageType","asnType","asType","ispType","classification","category") or _first(gf,"type","ipType","ipCategory","ipClass","networkType","usageType","asnType","asType","ispType") or "")
 trust=_first(rf,"trustScore","trust_score","score")
 hosting_value=_first(rf,"hosting","isHosting","datacenter","isDatacenter")
 proxy_value=_first(rf,"proxy","isProxy","vpn","isVpn","tor","isTor")
 haystack=" ".join(str(x) for x in (ip_type,isp,org))
 is_isp=bool(re.search(r"(^|[^a-z])isp([^a-z]|$)",ip_type,re.I) or re.search(r"(^|[^a-z])isp([^a-z]|$)",haystack,re.I))
 is_residential=bool(re.search(r"residential|home|家庭|家宽",ip_type,re.I))
 is_hosting=bool(re.search(r"hosting|datacenter|data.?center|机房|云服务",ip_type,re.I)) or hosting_value is True
 is_proxy=proxy_value is True or str(proxy_value).lower()=="true"
 if not coffee_error and (is_hosting or is_proxy): label="机房/代理"
 elif not coffee_error and is_isp: label="ISP"
 elif not coffee_error and is_residential: label="住宅"
 elif coffee_error: label="Net.Coffee查询失败"
 else: label="待确认"
 # 其他数据库作为交叉验证与故障回退，不覆盖 Net.Coffee 的原始判断。
 fallback={}
 try:
  d=_get_json("https://ipwho.is/"+urllib.parse.quote(ip,safe=""))
  if d.get("success") is True and d.get("ip")==ip:
   con=d.get("connection") or {}; sec=d.get("security") or {}
   fallback={"country":d.get("country",""),"country_code":d.get("country_code",""),
    "isp":con.get("isp",""),"org":con.get("org",""),"asn":str(con.get("asn") or ""),
    "hosting":sec.get("hosting") is True,
    "proxy":any(sec.get(k) is True for k in ("proxy","vpn","tor","anonymous"))}
 except Exception:
  pass
 if not country: country=str(fallback.get("country") or "")
 if not country_code: country_code=str(fallback.get("country_code") or "").upper()
 if not isp: isp=str(fallback.get("isp") or "")
 if not org: org=str(fallback.get("org") or "")
 if not asn and fallback.get("asn"): asn="AS"+str(fallback["asn"]).removeprefix("AS")
 if label=="Net.Coffee查询失败":
  if fallback.get("hosting") or fallback.get("proxy"): label="机房/代理(回退)"
  else: label="待确认(Net.Coffee失败)"
 result={"classification":label,"country":country,"country_code":country_code,
  "isp":isp,"org":org,"asn":asn,"hosting":is_hosting or fallback.get("hosting",False),
  "proxy":is_proxy or fallback.get("proxy",False),"netcoffee_type":ip_type,
  "netcoffee_isp":is_isp,"netcoffee_trust_score":trust,"netcoffee_error":coffee_error,
  "netcoffee_geo":geo,"netcoffee_iprisk":risk}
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
  values=re.split(r"[,;\s]+",raw)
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
 residential=[r for r in rows if r["classification"] in ("疑似住宅","ISP","住宅") and r["exit_ip"]]
 failed=[r for r in rows if r["classification"]=="检测失败"]
 fields=["protocol","proxy_host","proxy_port","exit_ip","classification","country","country_code","isp","org","asn","hosting","proxy_flag","netcoffee_type","netcoffee_isp","netcoffee_trust_score","netcoffee_error","error"]
 with (OUT/"住宅代理检测报告.csv").open("w",newline="",encoding="utf-8-sig") as f:
  w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows({k:r.get(k,"") for k in fields} for r in rows)
 (OUT/"住宅IP列表.txt").write_text("".join(r["exit_ip"]+"\n" for r in residential),encoding="utf-8-sig")
 (OUT/"失败节点.txt").write_text("".join(f'{r["protocol"]}://{r["proxy_host"]}:{r["proxy_port"]} | {r["error"]}\n' for r in failed),encoding="utf-8-sig")
 # 含认证信息的 URI 仅保存到私有 Actions Artifact。
 (PRIVATE/"住宅代理上游.txt").write_text("".join(r["_uri"]+"\n" for r in residential),encoding="utf-8-sig")
 (PRIVATE/"Grok专用.txt").write_text("".join(x+"\n" for x in format_grok_lines(residential)),encoding="utf-8-sig")
 # 以每轮唯一出口 IP 计数，避免同一出口被多条代理重复放大；跨轮累计保留 ASN/企业出现频次。
 history_path=OUT/"isp_asn_history.json"
 try: history=json.loads(history_path.read_text(encoding="utf-8")) if history_path.exists() else {"asns":{},"companies":{}}
 except Exception: history={"asns":{},"companies":{}}
 seen_ips=set()
 for row in rows:
  ip=row.get("exit_ip")
  if not ip or ip in seen_ips or not row.get("netcoffee_isp"): continue
  seen_ips.add(ip)
  asn=str(row.get("asn") or "UNKNOWN"); company=str(row.get("org") or row.get("isp") or "UNKNOWN")
  for bucket,key,name in ((history.setdefault("asns",{}),asn,"asn"),(history.setdefault("companies",{}),company,"company")):
   item=bucket.setdefault(key,{"count":0,"isp_count":0,"last_seen":""})
   item["count"]+=1; item["isp_count"]+=1; item["last_seen"]=time.strftime("%Y-%m-%d")
   item["isp"]=str(row.get("isp") or ""); item["org"]=str(row.get("org") or "")
 history["updated_at"]=time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime())
 history_path.write_text(json.dumps(history,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
 asn_rank=sorted([{"asn":k,**v} for k,v in history["asns"].items()],key=lambda x:(x.get("isp_count",0),x.get("count",0)),reverse=True)
 company_rank=sorted([{"company":k,**v} for k,v in history["companies"].items()],key=lambda x:(x.get("isp_count",0),x.get("count",0)),reverse=True)
 (OUT/"ISP优先级统计.json").write_text(json.dumps({"asns":asn_rank,"companies":company_rank},ensure_ascii=False,indent=2)+"\\n",encoding="utf-8")
 stats={"source":"CM-JieDian chain-proxy public pools","source_urls":SOURCES,"total_candidates":total,"tested":len(rows),"isp_confirmed_exits":len({r["exit_ip"] for r in rows if r.get("netcoffee_isp") and r.get("exit_ip")}),"residential_or_isp_candidates":len(residential),"failed":len(failed),"other_or_unconfirmed":len(rows)-len(residential)-len(failed),"netcoffee_failures":sum(bool(r.get("netcoffee_error")) for r in rows),"note":"Net.Coffee ISP 标记作为独立类别；ISP/住宅仍需排除 hosting/proxy。历史优先级按跨轮唯一出口 IP 的 ISP 命中次数统计。"}
 (OUT/"检测统计.json").write_text(json.dumps(stats,ensure_ascii=False,indent=2)+"\\n",encoding="utf-8")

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
 write_reports(rows,len(nodes)); print(f'[完成] 候选 {len(nodes)}，检测 {len(rows)}，疑似住宅 {sum(r["classification"] in ("疑似住宅","ISP","住宅") for r in rows)}',flush=True); return 0

if __name__=="__main__": sys.exit(main())
