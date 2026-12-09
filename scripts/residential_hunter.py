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
 req=urllib.request.Request(url,headers={"User-Agent":"ZhuZaiIP/4.0","Accept":"application/json"})
 with urllib.request.urlopen(req,timeout=TIMEOUT) as r:
  body=r.read(1024*1024).decode("utf-8","replace")
  return json.loads(body)

_coffee_rate_lock=threading.Lock()
_coffee_next_request=0.0

def _netcoffee_request(ip):
 # 免费接口限制 100 次/分钟；留出余量，避免触发限流封禁。
 global _coffee_next_request
 url="https://ipnet.coffee/api/v1/ip/"+urllib.parse.quote(ip,safe="")+"?locale=zh"
 last_error=""
 for attempt in range(4):
  with _coffee_rate_lock:
   delay=_coffee_next_request-time.monotonic()
   if delay>0: time.sleep(delay)
   _coffee_next_request=time.monotonic()+0.66
  try:
   return _get_json(url), ""
  except Exception as e:
   last_error=str(e)[:240]
   # 429 / 502 / 临时网络错误均有限重试；不把空响应当成有效结果。
   if attempt<3:
    time.sleep(min(2**attempt,8))
 return {},last_error

def _obj(value):
 return value if isinstance(value,dict) else {}

def inspect_exit(ip):
 with _lock:
  if ip in _cache: return _cache[ip]
 payload,coffee_error=_netcoffee_request(ip)
 root=_obj(payload.get("data")) or _obj(payload)
 location=_obj(root.get("location"))
 network=_obj(root.get("network"))
 registry=_obj(root.get("registry"))
 operator=_obj(registry.get("operator"))
 flags=_obj(root.get("flags"))
 if not payload and not coffee_error: coffee_error="Net.Coffee 返回空响应"
 if payload and not any(k in root for k in ("ip","type","location","network","registry")):
  coffee_error="Net.Coffee 响应缺少 IP 情报字段"

 # 新版 API 字段按官方结构读取；保留原始 JSON 便于逐条核验。
 country=str(location.get("country") or "")
 country_code=str(location.get("country_code") or "").upper()
 isp=str(network.get("isp") or network.get("as_name") or "")
 org=str(network.get("org") or operator.get("name") or registry.get("holder") or "")
 asn=str(network.get("asn") or operator.get("asn") or "")
 if asn and not asn.upper().startswith("AS"): asn="AS"+asn
 ip_type=str(root.get("type") or "").strip().lower()
 operator_type=str(network.get("operator_type") or operator.get("type") or root.get("operator_type") or "").strip().upper()
 native=registry.get("native")
 score=root.get("score")
 data_complete=root.get("data_complete")
 missing=root.get("missing") if isinstance(root.get("missing"),list) else []
 is_native=native is True or str(native).strip().lower() in ("true","1","yes","native","原生","原生ip") or "native" in str(native).lower() or "原生" in str(native)
 is_hosting=flags.get("datacenter") is True or ip_type in ("datacenter","vpn","tor")
 is_proxy=ip_type=="proxy" or any(flags.get(k) is True for k in ("proxy","vpn","tor"))
 is_mobile=flags.get("mobile") is True or ip_type=="mobile"
 # 用户要求：ISP 运营商 + 原生 IP 才纳入家庭住宅候选；明确机房/代理/移动网段排除。
 isp_operator=(operator_type=="ISP" or (ip_type in ("residential","isp") and bool(network.get("isp") or operator.get("name"))))
 complete_ok=(data_complete is True and not missing)
 if coffee_error:
  label="Net.Coffee查询失败"
 elif is_hosting or is_proxy:
  label="机房/代理"
 elif is_mobile:
  label="移动运营商"
 elif isp_operator and is_native and complete_ok:
  label="家庭住宅IP"
 elif isp_operator and not is_native:
  label="非原生ISP"
 elif ip_type=="residential" and not complete_ok:
  label="数据不完整"
 else:
  label="待确认"

 result={"classification":label,"country":country,"country_code":country_code,
  "isp":isp,"org":org,"asn":asn,"hosting":is_hosting,"proxy":is_proxy,
  "netcoffee_type":ip_type,"netcoffee_operator_type":operator_type,
  "netcoffee_native":native,"netcoffee_score":score,"netcoffee_sources":root.get("sources",""),
  "netcoffee_data_complete":data_complete,"netcoffee_valid_response":not bool(coffee_error),"netcoffee_missing":json.dumps(missing,ensure_ascii=False),
  "netcoffee_isp":isp_operator,"netcoffee_trust_score":score,"netcoffee_error":coffee_error,
  "netcoffee_geo":payload,"netcoffee_iprisk":{}}
 with _lock: _cache[ip]=result
 return result

def proxy_exit(node):
 uri=node["uri"]
 if node["scheme"]=="socks5": uri="socks5h://"+uri.split("://",1)[1]
 p={"http":uri,"https":uri}
 errors=[]
 probes=(
  ("https://api.ipify.org?format=json","json"),
  ("https://api64.ipify.org?format=json","json"),
  ("https://ifconfig.co/json","json"),
 )
 for url,kind in probes:
  try:
   r=requests.get(url,proxies=p,timeout=(8,TIMEOUT),headers={"User-Agent":"ZhuZaiIP/4.0"})
   r.raise_for_status()
   data=r.json() if kind=="json" else {}
   ip=str(data.get("ip") or "").strip()
   ipaddress.ip_address(ip)
   return ip
  except Exception as e:
   errors.append(str(e)[:120])
 raise RuntimeError("所有出口探针均失败: "+" | ".join(errors[-3:]))

def classify_error(error):
 msg=str(error).lower()
 if any(x in msg for x in ("name or service not known","temporary failure in name resolution","getaddrinfo failed","nodename nor servname")): return "DNS解析失败"
 if any(x in msg for x in ("connection refused","actively refused")): return "连接被拒绝"
 if "connecttimeout" in msg or "connect timed out" in msg: return "连接超时"
 if "readtimeout" in msg or "read timed out" in msg: return "读取超时"
 if any(x in msg for x in ("certificate_verify_failed","sslcertverificationerror","certificate verify failed")): return "TLS证书验证失败"
 if any(x in msg for x in ("socks5", "socks connection", "sockshttpconnectionpool", "sockshttpsconnectionpool")): return "SOCKS握手/代理错误"
 if any(x in msg for x in ("invalid proxy", "代理 uri 无效")): return "代理地址无效"
 if any(x in msg for x in ("connection reset","connection aborted","remote end closed")): return "上游连接中断"
 return "其他错误"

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
 row={"protocol":node["protocol"],"proxy_host":node["host"],"proxy_port":node["port"],"exit_ip":"","classification":"检测失败","country":"","country_code":"","isp":"","org":"","asn":"","hosting":"","proxy_flag":"","error_class":"","error":"","_uri":node["uri"]}
 try:
  ip=sstp_exit(node) if node["protocol"]=="sstp" else proxy_exit(node); d=inspect_exit(ip)
  row.update(exit_ip=ip,**d); row["proxy_flag"]=row.pop("proxy")
 except Exception as e: row["error_class"]=classify_error(e); row["error"]=str(e)[:500]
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
 residential=[r for r in rows if r["classification"]=="家庭住宅IP" and r["exit_ip"]]
 failed=[r for r in rows if r["classification"]=="检测失败"]
 fields=["protocol","proxy_host","proxy_port","exit_ip","classification","country","country_code","isp","org","asn","hosting","proxy_flag","error_class","netcoffee_type","netcoffee_operator_type","netcoffee_native","netcoffee_score","netcoffee_sources","netcoffee_data_complete","netcoffee_valid_response","netcoffee_missing","netcoffee_isp","netcoffee_trust_score","netcoffee_error","error"]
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
 stats={"source":"CM-JieDian chain-proxy public pools","source_urls":SOURCES,"total_candidates":total,"tested":len(rows),"isp_confirmed_exits":len({r["exit_ip"] for r in rows if r.get("netcoffee_isp") and r.get("exit_ip")}),"residential_or_isp_candidates":len(residential),"failed":len(failed),"other_or_unconfirmed":len(rows)-len(residential)-len(failed),"netcoffee_queried_exits":len({r["exit_ip"] for r in rows if r.get("exit_ip")}),"netcoffee_successes":len({r["exit_ip"] for r in rows if r.get("exit_ip") and r.get("netcoffee_valid_response")}),"netcoffee_failures":len({r["exit_ip"] for r in rows if r.get("exit_ip") and r.get("netcoffee_error")}),"netcoffee_incomplete":len({r["exit_ip"] for r in rows if r.get("exit_ip") and r.get("netcoffee_valid_response") and r.get("netcoffee_data_complete") is not True}),"note":"家庭住宅IP必须同时满足 ISP/住宅网络类型、registry.native=true、数据完整且无机房/代理/移动标记。Net.Coffee 每个唯一出口 IP 查询一次。历史优先级按跨轮唯一出口 IP 统计。"}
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
 write_reports(rows,len(nodes)); print(f'[完成] 候选 {len(nodes)}，检测 {len(rows)}，疑似住宅 {sum(r["classification"] in ("家庭住宅IP",) for r in rows)}',flush=True); return 0

if __name__=="__main__": sys.exit(main())
