# ZhuZaiIP

基于 [HomeIPHunter](https://github.com/KJGX66F/HomeIPHunter) 的独立节点资料提取器，定时获取 VPN Gate 公共节点列表，提取 IP、端口、国家、原始协议等字段。

## 自动更新

- GitHub Actions 每天北京时间 **08:00** 自动运行。
- 支持 Actions 页面手动运行（workflow_dispatch）。
- 先执行 Python 语法检查和单元测试，再获取数据。
- 导出结果通过校验后，只有文件发生变化才提交到 main。
- 获取失败、解析失败、节点数量为 0 或校验失败时，工作流失败，不提交新结果。

## 导出文件

文件位于 `data/exports/`：

| 文件 | 内容 |
|---|---|
| `全部节点.txt` | 全部可解析/未解析端口的节点记录 |
| `疑似家宽.txt` | 按主机名规则识别的疑似家宽 |
| `TCP节点.txt` | 原始 OpenVPN TCP 节点 |
| `UDP节点.txt` | 原始 OpenVPN UDP 节点 |
| `节点详情.csv` | 完整字段，便于筛选和二次处理 |
| `导出信息.json` | 数据来源、更新时间和数量统计 |

TXT 格式：`IP:端口#国家#协议#分类#主机名`

## 本地运行

需要 Python 3.11 或更新版本，无第三方依赖：

```bash
python -m unittest discover -s tests -v
python scripts/extractor.py
```

## 重要说明

1. 本项目只提取 VPN Gate 公共列表中的资料，不建立 VPN 连接，不导出 `.ovpn` 配置。
2. TCP/UDP 是 VPN Gate 原始 OpenVPN 传输方式，**不是 VLESS 协议**，不能直接转换成可用的 VLESS 节点。
3. “疑似家宽”是沿用上游主机名启发式规则，并非真实住宅宽带检测，不能保证准确。
4. 公开节点可能随时离线或变更；导出结果不代表节点当前可用，也不代表速度或匿名性经过本项目验证。
5. 本项目不保存原始 Base64 OpenVPN 配置，只解析协议和端口。
