import json
import socket
import time
import requests
import yaml

# 1. 配置源列表
CLASH_URLS = [
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/quick/1/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/quick/2/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/quick/3/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/quick/4/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/clash.meta2/1/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/clash.meta2/2/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/clash.meta2/3/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/clash.meta2/4/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/clash.meta2/5/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/clash.meta2/6/config.yaml",
]

HYSTERIA_JSON_URLS = [
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria/1/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria/2/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria/3/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria/4/config.json",
]

HYSTERIA2_JSON_URLS = [
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria2/1/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria2/2/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria2/3/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria2/4/config.json",
]

all_proxies = []
seen_nodes = set()
ip_country_cache = {}  # 缓存查询结果，避免重复请求


def get_country_code(host):
  """查询服务器 IP 对应的国家两位简称（如 US, FR, JP）"""
  clean_host = host.strip().strip("[]")
  if clean_host in ip_country_cache:
    return ip_country_cache[clean_host]

  # 如果是域名，先解析为 IP
  target_ip = clean_host
  try:
    addr_info = socket.getaddrinfo(clean_host, None)
    if addr_info:
      target_ip = addr_info[0][4][0]
  except Exception:
    pass

  if target_ip in ip_country_cache:
    return ip_country_cache[target_ip]

  country = "UN"

  # 1. 主接口：使用 "/".join 自动用斜杠连接路径
  url1 = (
      "/".join(["http:", "", "ip-api.com", "json", target_ip])
      + "?fields=status,countryCode"
  )
  try:
    resp = requests.get(url1, timeout=8)
    data = resp.json()
    if data.get("status") == "success" and data.get("countryCode"):
      country = data["countryCode"]
    time.sleep(1.5)
  except Exception as e:
    print(f"主接口查询失败 ({target_ip}): {e}")

  # 2. 备用接口：ipinfo.io
  if country == "UN":
    url2 = "/".join(["https:", "", "ipinfo.io", target_ip, "json"])
    try:
      resp = requests.get(url2, timeout=8)
      data = resp.json()
      if data.get("country"):
        country = data["country"]
    except Exception as e:
      print(f"备用接口查询失败 ({target_ip}): {e}")

  ip_country_cache[clean_host] = country
  ip_country_cache[target_ip] = country
  return country


def fetch_content(url):
  try:
    resp = requests.get(url, timeout=15)
    resp.raise_for_status()
    return resp.text
  except Exception as e:
    print(f"抓取失败 {url}: {e}")
    return None


# 1. 处理 Clash YAML 源
for url in CLASH_URLS:
  content = fetch_content(url)
  if not content:
    continue
  try:
    data = yaml.safe_load(content)
    for p in data.get("proxies", []):
      server = str(p.get("server", "")).strip()
      port = p.get("port")
      ptype = p.get("type")
      node_key = (server, port, ptype)

      if node_key not in seen_nodes:
        seen_nodes.add(node_key)
        country = get_country_code(server)
        p["name"] = f"{country}-节点{len(all_proxies)+1}-{ptype}"
        all_proxies.append(p)
  except Exception as e:
    print(f"解析 YAML 失败 {url}: {e}")

# 2. 处理 Hysteria v1 JSON 源
for url in HYSTERIA_JSON_URLS:
  content = fetch_content(url)
  if not content:
    continue
  try:
    data = json.loads(content)
    server_port = data.get("server", "")
    if ":" in server_port:
      server, port = server_port.rsplit(":", 1)
      server = server.strip()
      node_key = (server, int(port), "hysteria")

      if node_key not in seen_nodes:
        seen_nodes.add(node_key)
        country = get_country_code(server)
        all_proxies.append({
            "name": f"{country}-节点{len(all_proxies)+1}-hy1",
            "type": "hysteria",
            "server": server,
            "port": int(port),
            "auth-str": data.get("auth_str", ""),
            "up": f"{data.get('up_mbps', 11)} Mbps",
            "down": f"{data.get('down_mbps', 55)} Mbps",
            "sni": data.get("server_name", "bing.com"),
            "skip-cert-verify": True,
            "alpn": [data.get("alpn", "h3")],
        })
  except Exception as e:
    print(f"解析 Hysteria JSON 失败 {url}: {e}")

# 3. 处理 Hysteria2 JSON 源
for url in HYSTERIA2_JSON_URLS:
  content = fetch_content(url)
  if not content:
    continue
  try:
    data = json.loads(content)
    server_port = data.get("server", "")
    if ":" in server_port:
      server, port = server_port.rsplit(":", 1)
      server = server.strip()
      node_key = (server, int(port), "hysteria2")

      if node_key not in seen_nodes:
        seen_nodes.add(node_key)
        country = get_country_code(server)
        all_proxies.append({
            "name": f"{country}-节点{len(all_proxies)+1}-hy2",
            "type": "hysteria2",
            "server": server,
            "port": int(port),
            "password": data.get("auth", ""),
            "sni": data.get("tls", {}).get("sni", "https://bing.com"),
            "skip-cert-verify": True,
        })
  except Exception as e:
    print(f"解析 Hysteria2 JSON 失败 {url}: {e}")

# 4. 组装最终的 Clash 配置模板
proxy_names = [p["name"] for p in all_proxies]

clash_config = {
    "mixed-port": 7890,
    "allow-lan": False,
    "mode": "rule",
    "log-level": "info",
    "dns": {
        "enable": True,
        "nameserver": ["119.29.29.29", "223.5.5.5"],
    },
    "proxies": all_proxies,
    "proxy-groups": [
        {
            "name": "🚀 节点选择",
            "type": "select",
            "proxies": ["♻️ 自动选择", "DIRECT"] + proxy_names,
        },
        {
            "name": "♻️ 自动选择",
            "type": "url-test",
            "url": "https://gstatic.com",
            "interval": 300,
            "proxies": proxy_names,
        },
    ],
    "rules": ["MATCH,🚀 节点选择"],
}

with open("sub.yaml", "w", encoding="utf-8") as f:
  yaml.dump(clash_config, f, allow_unicode=True, sort_keys=False)

print(f"成功整合 {len(all_proxies)} 个带国家标识的节点到 sub.yaml")
