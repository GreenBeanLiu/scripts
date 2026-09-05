# scripts

零散的单文件工具。目前只有一个。

## test_sub.py — 订阅节点测速

测机场订阅里各节点的连通性和下载速度。

```bash
uv run test_sub.py <URL1> [URL2 ...]
uv run test_sub.py --no-speed <URL>          # 只测连通,跳过下载
uv run test_sub.py --group '节点选择' <URL>  # 指定代理组名
```

用 [uv](https://docs.astral.sh/uv/) 的内联脚本元数据声明依赖
（`pyyaml`、`requests[socks]`），**不要用 `python3 test_sub.py` 直接跑** ——
那样依赖不会被装上，脚本自己会提示"依赖缺失，请用 uv run 执行"。

## 相关

- **glanger-sub** — 订阅聚合器（Cloudflare Worker）
- **clash-monitor** — 自动检测并切换不可用节点
- **proxy-tracker** — 节点状态的单页面
