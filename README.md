# ZhuZaiIP — CM-JieDian 链式代理住宅出口筛选

直接读取 CM-JieDian 后台「添加链式代理节点 → CM代理池」所用公开代理源，逐条建立真实代理连接，检测实际出口 IP 并筛选疑似家庭宽带上游。

## 数据源
- SOCKS5：`https://raw.githubusercontent.com/EDT-Pages/Proxy-List/main/data/socks5.json`
- HTTP：`https://raw.githubusercontent.com/EDT-Pages/Proxy-List/main/data/http.json`
- HTTPS：`https://raw.githubusercontent.com/EDT-Pages/Proxy-List/main/data/https.json`
- SSTP：`https://sub.cmliussss.net/vpngate`

不再读取普通订阅，不需要 `CM_JIEDIAN_SOURCE_URL`，不把 VLESS/XHTTP 节点误当作代理上游。

## 检测与输出
1. 获取以上代理池并解析 SOCKS5、HTTP、HTTPS、SSTP。
2. 每条代理实际访问公网 IP 回显接口，取得代理出口 IP，不使用代理服务器 IP 或 GitHub Runner IP。
3. 查询出口 IP 的国家、ISP、ASN、hosting/proxy 属性。
4. 仅将通过实测、未被标记为 hosting/proxy 且 ISP 命中常见家宽运营商的节点列为「疑似住宅」。
5. SOCKS5 使用 socks5h 远端 DNS。
6. 认证 URI 只写入私有 Actions Artifact，不提交到公开仓库。

公开报告：
- `data/exports/住宅IP列表.txt`：疑似住宅出口 IP。
- 私有 Artifact `Grok专用.txt`：按 `优选IP:端口#类型-代理端口-落地国家首字-Grok专用$代理URI` 格式生成，可直接复制到后台对应输入框。
- `data/exports/住宅代理检测报告.csv`：出口、ISP、ASN、状态，不含认证信息。
- `data/exports/失败节点.txt`：失败地址与原因。
- `data/exports/检测统计.json`：本轮统计。

私有 Artifact（保留 7 天）：
- `住宅代理上游.txt`：真实可用的代理 URI（可能包含用户名/密码）。
- `Grok专用.txt`：Grok 专用格式，包含优选入口与代理 URI；文件只放私有 Artifact，不提交到公开仓库，避免泄露代理账号密码。

## 住宅判断边界
公开 IP 数据库不能百分之百证明 IP 属于家庭宽带。本项目保守标记为「疑似住宅」；无法明确识别 ISP 的节点为「待确认」，不会混入住宅清单。

## 运行
无需本地电脑常驻。GitHub Actions 手动运行，并每 6 小时自动检测。
可选变量：`PROXY_WORKERS` 默认 16；`PROXY_TIMEOUT` 默认 12 秒；`MAX_NODES` 默认 0（全部）。


## Grok 专用输出格式

默认优选入口为 `172.64.229.19:443`，可在 `data/preferred_ips.txt` 中逐行配置其他 `IP:端口`，或在 Actions 环境变量 `PREFERRED_IPS` 中用逗号分隔覆盖。协议标记：SOCKS5=`S5`、HTTP=`hp`、HTTPS=`xh`、SSTP=`SP`。国家标记使用落地国家/地区中文简称首字。生成文件位于私有 Artifact `residential-proxy-upstreams` 内的 `Grok专用.txt`。
