#!/usr/bin/env -S uv run
# /// script
# requires-python = ">=3.10"
# dependencies = ["pyyaml", "requests[socks]"]
# ///
"""
用法:
  uv run test_sub.py <URL1> [URL2 ...]
  uv run test_sub.py --no-speed <URL>          跳过下载速度测试
  uv run test_sub.py --group '节点选择' <URL>  指定代理组名
"""

import sys
import socket
import time
import base64
import statistics
import argparse
import urllib.request

try:
    import yaml
    import requests
except ImportError:
    print("依赖缺失，请用 uv run 执行")
    sys.exit(1)

# ── 默认配置 ──────────────────────────────────────────────────────────────────
CLASH_API    = "http://127.0.0.1:9090"
CLASH_SECRET = ""
PROXY_PORT   = 7890
PROXY_GROUP  = "GLOBAL"
TCP_COUNT    = 5
SPEED_BYTES  = 5 * 1024 * 1024
SPEED_URL    = f"https://speed.cloudflare.com/__down?bytes={SPEED_BYTES}"


# ── 订阅拉取 & 解析 ───────────────────────────────────────────────────────────

def download_sub(url: str) -> str:
    req = urllib.request.Request(
        url, headers={"User-Agent": "ClashX/1.0 clash-meta"}
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        raw = resp.read()
    text = raw.decode("utf-8", errors="ignore").strip()
    if "proxies:" not in text and "Proxy:" not in text:
        try:
            text = base64.b64decode(text + "==").decode("utf-8", errors="ignore").strip()
        except Exception:
            pass
    return text


def parse_uri_proxies(text: str) -> list:
    """解析 vless:// vmess:// ss:// trojan:// 格式的 URI 列表"""
    import urllib.parse, json as _json
    proxies = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            if line.startswith("vless://") or line.startswith("trojan://"):
                ptype = "vless" if line.startswith("vless://") else "trojan"
                u = urllib.parse.urlparse(line)
                name = urllib.parse.unquote(u.fragment) or u.hostname
                proxies.append({"name": name, "type": ptype,
                                 "server": u.hostname, "port": u.port})
            elif line.startswith("vmess://"):
                raw = base64.b64decode(line[8:] + "==").decode("utf-8", errors="ignore")
                d = _json.loads(raw)
                proxies.append({"name": d.get("ps", d.get("add")),
                                 "type": "vmess",
                                 "server": d.get("add"), "port": int(d.get("port", 0))})
            elif line.startswith("ss://"):
                u = urllib.parse.urlparse(line)
                name = urllib.parse.unquote(u.fragment) or u.hostname
                host, port = u.hostname, u.port
                if not host:
                    # ss://base64@host:port 旧格式
                    decoded = base64.b64decode(u.netloc + "==").decode("utf-8", errors="ignore")
                    parts = decoded.rsplit("@", 1)
                    if len(parts) == 2:
                        hostport = parts[1].rsplit(":", 1)
                        host, port = hostport[0], int(hostport[1])
                proxies.append({"name": name, "type": "ss", "server": host, "port": port})
        except Exception:
            continue
    return proxies


def parse_proxies(text: str) -> list:
    # 优先尝试 YAML
    try:
        config = yaml.safe_load(text)
        if isinstance(config, dict):
            result = config.get("proxies") or config.get("Proxy") or []
            if result:
                return result
    except Exception:
        pass
    # fallback: URI 列表格式
    result = parse_uri_proxies(text)
    if result:
        return result
    return []


# ── TCP 延迟 / 丢包 / 抖动 ────────────────────────────────────────────────────

def tcp_probe(host: str, port: int, timeout: float = 3.0) -> float | None:
    try:
        t0 = time.perf_counter()
        s = socket.create_connection((host, port), timeout=timeout)
        ms = (time.perf_counter() - t0) * 1000
        s.close()
        return ms
    except Exception:
        return None


def measure_tcp(host: str, port: int, count: int = 5):
    """返回 (avg_ms, loss_pct, jitter_ms)"""
    samples = [tcp_probe(host, port) for _ in range(count)]
    ok = [s for s in samples if s is not None]
    loss = (count - len(ok)) / count * 100
    if not ok:
        return None, 100.0, None
    avg = statistics.mean(ok)
    jitter = statistics.stdev(ok) if len(ok) > 1 else 0.0
    return avg, loss, jitter


# ── GeoIP ─────────────────────────────────────────────────────────────────────

_geoip_cache: dict[str, str] = {}

def geoip(host: str) -> str:
    if host in _geoip_cache:
        return _geoip_cache[host]
    # 如果是域名先解析成 IP
    ip = host
    try:
        ip = socket.gethostbyname(host)
    except Exception:
        pass
    try:
        resp = requests.get(
            f"http://ip-api.com/json/{ip}",
            params={"fields": "countryCode,status"},
            timeout=5,
        )
        data = resp.json()
        code = data.get("countryCode", "??") if data.get("status") == "success" else "??"
    except Exception:
        code = "??"
    _geoip_cache[host] = code
    time.sleep(0.06)  # ip-api 免费限速 45 req/min
    return code


# ── 中转检测 ──────────────────────────────────────────────────────────────────

# 节点名关键词 -> 预期 GeoIP 国家码
_NAME_KEYWORDS: list[tuple[list[str], str]] = [
    (["美国", "美 ", "= 美", "US", "United States"], "US"),
    (["香港", "港 ", "= 港", "HK", "Hong Kong"],       "HK"),
    (["日本", "日 ", "= 日", "JP", "Japan"],            "JP"),
    (["新加坡", "狮城", "SG", "Singapore"],            "SG"),
    (["台湾", "台 ", "= 台", "TW", "Taiwan"],          "TW"),
    (["德国", "DE", "Germany"],                         "DE"),
    (["英国", "UK", "GB", "United Kingdom"],            "GB"),
    (["法国", "FR", "France"],                          "FR"),
    (["韩国", "KR", "Korea"],                           "KR"),
    (["荷兰", "NL", "Netherlands"],                     "NL"),
    (["澳大利亚", "澳洲", "AU", "Australia"],           "AU"),
    (["加拿大", "CA", "Canada"],                        "CA"),
    (["印度", "IN", "India"],                           "IN"),
    (["俄罗斯", "RU", "Russia"],                        "RU"),
    (["土耳其", "TR", "Turkey"],                        "TR"),
    (["巴西", "BR", "Brazil"],                          "BR"),
    (["阿根廷", "AR", "Argentina"],                     "AR"),
]


def detect_relay(name: str, actual_country: str) -> bool:
    """节点名声称的国家与 GeoIP 不符时返回 True"""
    for keywords, expected_code in _NAME_KEYWORDS:
        for kw in keywords:
            if kw in name:
                return actual_country not in (expected_code, "??")
    return False


# ── ClashX Meta API ───────────────────────────────────────────────────────────

def clash_headers(secret: str) -> dict:
    h = {"Content-Type": "application/json"}
    if secret:
        h["Authorization"] = f"Bearer {secret}"
    return h


_node_group_map: dict[str, str] = {}

def build_node_group_map(api: str, secret: str) -> dict[str, str]:
    """从 Clash API 拉取所有代理组，建立 节点名->组名 映射"""
    try:
        r = requests.get(f"{api}/proxies", headers=clash_headers(secret), timeout=5)
        data = r.json()
        mapping: dict[str, str] = {}
        for name, info in data.get("proxies", {}).items():
            if info.get("type") in ("Selector", "URLTest", "Fallback", "LoadBalance"):
                for member in info.get("all", []):
                    # 只在还没有映射时写入（优先第一个找到的组）
                    if member not in mapping:
                        mapping[member] = name
        return mapping
    except Exception:
        return {}


def switch_node(api: str, secret: str, group: str, name: str) -> bool:
    global _node_group_map
    # 如果还没建立映射，先拉一次
    if not _node_group_map:
        _node_group_map = build_node_group_map(api, secret)
    # 优先用自动找到的组，否则 fallback 到命令行参数指定的组
    target_group = _node_group_map.get(name, group)
    try:
        r = requests.put(
            f"{api}/proxies/{requests.utils.quote(target_group, safe='')}",
            headers=clash_headers(secret),
            json={"name": name},
            timeout=5,
        )
        return r.status_code == 204
    except Exception:
        return False


# ── 下载速度 ──────────────────────────────────────────────────────────────────

def measure_speed(proxy_port: int, timeout: int = 25) -> float | None:
    """通过本地 socks5 代理下载测试文件，返回 Mbps"""
    proxies = {
        "http":  f"socks5h://127.0.0.1:{proxy_port}",
        "https": f"socks5h://127.0.0.1:{proxy_port}",
    }
    try:
        resp = requests.get(SPEED_URL, proxies=proxies, timeout=timeout, stream=True)
        resp.raise_for_status()
        t0 = time.perf_counter()
        total = 0
        for chunk in resp.iter_content(chunk_size=65536):
            total += len(chunk)
        elapsed = time.perf_counter() - t0
        if elapsed < 0.1 or total == 0:
            return None
        return total * 8 / elapsed / 1_000_000  # Mbps
    except Exception:
        return None


# ── 主流程 ────────────────────────────────────────────────────────────────────

def fmt(val, unit="", none_str="-", fmt_spec=".0f") -> str:
    if val is None:
        return none_str
    return f"{val:{fmt_spec}}{unit}"


def main():
    parser = argparse.ArgumentParser(description="ClashX Meta 订阅节点测速")
    parser.add_argument("urls", nargs="+", help="订阅 URL")
    parser.add_argument("--clash-api",    default=CLASH_API,    help=f"Controller 地址 (默认: {CLASH_API})")
    parser.add_argument("--clash-secret", default=CLASH_SECRET, help="API secret")
    parser.add_argument("--proxy-port",   default=PROXY_PORT,   type=int, help=f"本地混合代理端口 (默认: {PROXY_PORT})")
    parser.add_argument("--group",        default=PROXY_GROUP,  help=f"代理组名 (默认: {PROXY_GROUP})")
    parser.add_argument("--tcp-count",    default=TCP_COUNT,    type=int, help=f"TCP 探测次数 (默认: {TCP_COUNT})")
    parser.add_argument("--no-speed",     action="store_true",  help="跳过下载速度测试")
    args = parser.parse_args()

    if not args.no_speed:
        print(f"注意：速度测试期间会逐个切换 {args.group} 代理组节点，当前连接会短暂中断")
        print()

    # 拉取订阅
    all_proxies: list[dict] = []
    for url in args.urls:
        print(f"▶ 拉取: {url[:80]}")
        try:
            text = download_sub(url)
            proxies = parse_proxies(text)
            print(f"  解析到 {len(proxies)} 个节点")
            all_proxies.extend(proxies)
        except Exception as e:
            print(f"  失败: {e}")

    if not all_proxies:
        print("没有解析到任何节点，退出")
        sys.exit(1)

    print(f"\n共 {len(all_proxies)} 个节点，开始测试…\n")

    # 表头
    if args.no_speed:
        hdr = f"{'节点名':<36} {'类型':<8} {'国家':^5} {'端口':>5}  {'延迟':>7} {'丢包':>6} {'抖动':>6}"
        sep = "─" * 80
    else:
        hdr = f"{'节点名':<36} {'类型':<8} {'国家':^5} {'端口':>5}  {'延迟':>7} {'丢包':>6} {'抖动':>6} {'速度':>9}"
        sep = "─" * 92
    print(hdr)
    print(sep)

    results = []
    for p in all_proxies:
        name   = str(p.get("name",   "?"))
        ptype  = str(p.get("type",   "?"))
        server = str(p.get("server", ""))
        port   = int(p.get("port",   0))

        # TCP
        avg, loss, jitter = measure_tcp(server, port, args.tcp_count)

        # GeoIP
        country = geoip(server) if server else "??"

        # 速度
        speed = None
        if not args.no_speed:
            switched = switch_node(args.clash_api, args.clash_secret, args.group, name)
            if switched:
                time.sleep(0.8)  # 等待节点切换生效
                speed = measure_speed(args.proxy_port)

        # 中转检测
        relay = detect_relay(name, country)
        relay_s = "[中转]" if relay else ""

        # 输出一行
        lat_s   = fmt(avg,    " ms", none_str=" 超时")
        loss_s  = fmt(loss,   "%",   none_str="-")
        jit_s   = fmt(jitter, " ms", none_str="-")
        spd_s   = fmt(speed,  " Mbps", none_str="-", fmt_spec=".1f") if not args.no_speed else ""

        row = f"{name[:36]:<36} {ptype:<8} {country:^5} {port:>5}  {lat_s:>7} {loss_s:>6} {jit_s:>6} {relay_s}"
        if not args.no_speed:
            row += f" {spd_s:>9}"
        print(row)

        sort_key = avg if avg is not None else 99999
        results.append((sort_key, loss, name, ptype, country, port, avg, loss, jitter, speed, relay))

    # 按延迟排序汇总
    results.sort()
    print(sep)
    print("\n按延迟排序（仅可用节点）：\n")
    print(hdr)
    print(sep)
    for row in results:
        sort_key, _, name, ptype, country, port, avg, loss, jitter, speed, relay = row
        if avg is None:
            continue
        lat_s   = fmt(avg,    " ms")
        loss_s  = fmt(loss,   "%")
        jit_s   = fmt(jitter, " ms", none_str="-")
        relay_s = "[中转]" if relay else ""
        line = f"{name[:36]:<36} {ptype:<8} {country:^5} {port:>5}  {lat_s:>7} {loss_s:>6} {jit_s:>6} {relay_s}"
        if not args.no_speed:
            spd_s = fmt(speed, " Mbps", none_str="-", fmt_spec=".1f")
            line += f" {spd_s:>9}"
        print(line)
    print()


if __name__ == "__main__":
    main()
