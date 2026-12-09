# ZhuZaiIP — CM-JieDian 链式代理住宅出口筛选

直接读取 CM-JieDian 后台「添加链式代理节点 → CM代理池」所用公开代理源，逐条建立真实代理连接，检测实际出口 IP 并筛选疑似家庭宽带上游。

## 数据源
- SOCKS5：主源 `https://raw.githubusercontent.com/EDT-Pages/Proxy-List/main/data/socks5.json`；高概率上游 `proxifly/free-proxy-list`、`hookzof/socks5_list`。
- HTTPS：主源 `https://raw.githubusercontent.com/EDT-Pages/Proxy-List/main/data/https.json`；高概率上游 `zloi-user/hideip.me`、`proxifly/free-proxy-list`。
- SSTP：主源 `https://sub.cmliussss.net/vpngate`；同时读取 VPN Gate 官方列表页 `https://www.vpngate.net/en/`，解析其中带端口的 SSTP 主机名。

HTTP 源已移除。不再读取普通订阅，不需要 `CM_JIEDIAN_SOURCE_URL`，不把 VLESS/XHTTP 节点误当作代理上游。

## 检测与输出
1. 获取以上代理池并解析 SOCKS5、HTTPS、SSTP；各来源分别记录原始条数与去重后新增条数，SSTP 主源为空时官方列表仍会作为补充源参与，并在 `检测统计.json` 记录来源计数、回退状态与来源错误。
2. 每条代理实际连接公网出口探针；依次尝试多个 HTTPS 回显服务，不关闭 TLS 证书验证。
3. 对每个唯一出口 IP 查询新版 Net.Coffee API：`https://ipnet.coffee/api/v1/ip/{IP}?locale=zh`。按官方 JSON 字段读取 `type`、`registry.native`、`registry.operator.asn/name`、`flags`、`data_complete` 和纯净度分数。官方响应没有独立 `operator_type` 字段：仅当 `type=residential` 且 `registry.operator` 含 ASN/名称时，程序将运营商类型归一为 ISP。
4. 家庭住宅IP必须满足：`type=residential`、`registry.operator` 含 ASN/运营商名称（归一为 ISP）、`registry.native=true`、`data_complete=true` 且 `missing=[]`，同时没有 datacenter、proxy、VPN、Tor 或 mobile 标记。未满足的记录不混入住宅输出。
5. Net.Coffee 免费接口按每分钟 100 次限制节流，并对临时错误有限重试；报告分别统计唯一出口查询数、有效响应数、失败数和数据不完整数。
6. 代理连接失败按 DNS、连接拒绝、连接超时、读取超时、TLS 证书、SOCKS/代理握手等类别归档。
7. SOCKS5 使用 socks5h 远端 DNS。
8. 认证 URI 只写入私有 Actions Artifact，不提交到公开仓库。

公开报告：
- `data/exports/住宅IP列表.txt`：疑似住宅出口 IP。
- `data/exports/住宅代理检测报告.csv`：出口、ISP、ASN、状态，不含认证信息。
- `data/exports/SSTP节点列表.txt`：测通的 SSTP 入口、地区与分类，不含认证信息。
- `data/exports/SSTP检测报告.csv`：SSTP 出口、地区、ISP、ASN 与分类，不含认证信息。
- `data/exports/失败节点.txt`：失败地址与原因。
- `data/exports/检测统计.json`：本轮统计、各来源计数、SSTP 回退状态及 Net.Coffee 查询失败数。
- `data/exports/ISP优先级统计.json`：跨轮累计出现的 ISP ASN、企业及次数，按 ISP 命中频率排序。
- `data/exports/isp_asn_history.json`：跨轮历史原始计数，由 Actions 自动提交保存。

私有 Artifact（保留 7 天）：
- `住宅代理上游.txt`：真实可用的代理 URI（可能包含用户名/密码）。
- `Grok专用.txt`：住宅节点的 Grok 专用格式，按 `优选IP:端口#类型-代理端口-落地国家首字-Grok专用$代理URI` 生成，可直接复制到后台对应输入框。
- `SSTP可用列表.txt`：所有测通的 SSTP URI，包含 VPN Gate 公开账号 `vpn:vpn`，仅放私有 Artifact。
- `SSTP专用.txt`：测通 SSTP 的 Grok 专用格式，可直接复制到 CM-JieDian 的链式代理输入框。

SSTP 公开池通常会被 Net.Coffee 标记为 VPN/机房，因此不会进入「家庭住宅IP」清单；程序单独输出 `SSTP可用列表.txt` 和 `SSTP专用.txt`，住宅清单仍只保留通过 ISP、原生与数据完整性校验的节点。

CM-JieDian 后台的 `CHAIN_SSTP_LIST_URL` 仍写死为 `https://sub.cmliussss.net/vpngate`。该地址为空时，它的「CM代理池」也会显示空列表；ZhuZaiIP 只负责回退抓取并生成结果，不会修改 CM-JieDian 前端常量。需要让后台自动加载时，应把该常量指向一个持续更新的 SSTP TXT 地址，或直接粘贴 `SSTP专用.txt`。

## 住宅判断边界
公开 IP 数据库不能百分之百证明 IP 属于家庭宽带。本项目保守标记为「疑似住宅」；无法明确识别 ISP 的节点为「待确认」，不会混入住宅清单。

## 运行
无需本地电脑常驻。GitHub Actions 手动运行，并每 6 小时自动检测。
可选变量：`PROXY_WORKERS` 默认 16（Actions 工作流设为 32）；`PROXY_TIMEOUT` 默认 12 秒；`MAX_NODES` 默认 0（全部）。


## Grok 专用输出格式

默认优选入口为 `172.64.229.19:443`，可在 `data/preferred_ips.txt` 中逐行配置其他 `IP:端口`，或在 Actions 环境变量 `PREFERRED_IPS` 中用逗号分隔覆盖。协议标记：SOCKS5=`S5`、HTTP=`hp`、HTTPS=`xh`、SSTP=`SP`。国家标记使用落地国家/地区中文简称首字。住宅节点生成到私有 Artifact `residential-proxy-upstreams` 内的 `Grok专用.txt`，测通 SSTP 生成到同目录的 `SSTP专用.txt`。

## ISP 识别与历史优先级

Net.Coffee 的公开 API 没有独立 `operator_type` 字段；程序根据 `type=residential` 且 `registry.operator` 存在 ASN/名称，将运营商类型归一为 `ISP`。只有 `registry.native=true` 且数据完整时才标记为 `家庭住宅IP` 并生成 Grok 上游。每轮按唯一出口 IP 统计一次，避免同一出口被多条代理重复计数。ASN 与企业出现次数跨 Actions 运行累计，生成 `ISP优先级统计.json`，后续可据此提高常出现 ISP ASN/企业的筛选优先级。Net.Coffee 未返回明确 ISP 类型时不推断为 ISP；查询失败会在 CSV 和统计文件中标明。
