# ZhuZaiIP — 真实出口住宅属性检测

本项目已从旧版 VPN Gate 主机名提取器转向 **CM-JieDian VLESS/XHTTP 节点真实出口检测**。

## 检测流程

1. 从 GitHub Actions Secret `CM_JIEDIAN_SOURCE_URL` 读取 CM-JieDian 生成的订阅。
2. 自动识别 Base64/明文订阅中的 VLESS/XHTTP 节点。
3. 每次只启动一个 Xray 实例，通过节点建立本地 SOCKS5 出口。
4. 访问出口 IP 查询接口，取得真实出口 IP。
5. 查询该出口 IP 的国家、ISP、ASN、hosting/proxy/mobile 属性。
6. 生成出口 IP 列表、对应节点链接和检测报告。

## 当前支持范围

- 支持 VLESS + XHTTP + TLS。
- 支持 VLESS + XHTTP + REALITY（需要链接包含 `pbk`）。
- 支持 SSTP 上游（Linux Runner 使用 sstp-client/PPP 建立真实隧道）。
- 其他传输协议暂时跳过，并在统计中记录数量。
- 不会把节点服务器地址误当作真实出口 IP。
- 不会仅凭域名、主机名或国家地区判断住宅属性。

## 重要：自定义优选不等于住宅出口

CM-JieDian 的普通“自定义优选 IP”用于替换 Cloudflare 连接入口；它不会把该 IP 变成代理上游，也不会自动改变最终出站 IP。

当前 `住宅IP列表.txt` 输出的是**被测节点实际访问公网时显示的出口 IP**，不是代理服务监听地址，不能直接把这些出口 IP 当作 `IP:端口` 填入自定义优选。

如果检测对象是 SSTP，检测成功后会把对应的 `sstp://账号:密码@主机:端口` 写入私有 Actions Artifact，可作为 CM-JieDian 支持的 SSTP `proxyip` 上游。VLESS/XHTTP 节点只验证它们当前配置下的真实出口，不能直接当作 `proxyip` 上游。

## 配置 GitHub Actions

在仓库 Settings → Secrets and variables → Actions → New repository secret 中添加：

| Secret | 内容 |
|---|---|
| `CM_JIEDIAN_SOURCE_URL` | 你自己的 CM-JieDian 订阅 URL（订阅内容需包含待检测的 VLESS/XHTTP 节点） |

请使用自己的订阅地址，不要把带有 UUID/访问凭据的链接写进公开仓库文件。

添加 Secret 后，在 Actions → Residential Egress Hunter → Run workflow 手动运行。默认每 6 小时运行一次。运行结果中的 SSTP 上游凭据只保存在需要登录仓库才能访问的 Actions Artifact，不提交到公开仓库。

## 输出文件

公开报告位于 `data/exports/`；带账号/密码或 UUID 的原始链接只作为私有 Actions Artifact 保存 7 天：

| 文件 | 内容 |
|---|---|
| `住宅IP列表.txt` | 实际出口 IP（不是代理入口地址） |
| 私有 Artifact 中的 `住宅代理上游列表.txt` | 已验证 SSTP 代理 URI，可作为 CM-JieDian SSTP 上游 |
| `住宅IP检测报告.csv` | 出口 IP、国家、ISP、ASN、hosting/proxy/mobile 及错误信息（不含账号/UUID） |
| `检测统计.json` | 检测数量、不支持协议数量、失败数量 |

## 住宅属性判定说明

第三方 IP 数据库的 `hosting`、`proxy`、`mobile` 和 ASN/ISP 字段只能用于筛除明显机房/代理地址，并给出“疑似住宅”标签，不能从公开 IP 数据库百分之百证明某地址属于家庭宽带。因此本项目不会输出“住宅确证”。

## 本地测试

需要 Python 3.11+、Xray-core 和依赖：

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

设置环境变量 `XRAY_BIN`（可选）和 `CM_JIEDIAN_SOURCE_URL` 后运行：

```bash
python scripts/residential_hunter.py
```

本项目不会要求本地电脑长期运行；定时检测由 GitHub Actions 执行。
