import base64
import json
import re
import socket
import time
import urllib.parse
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

uri_list = []
seen_nodes = set()
ip_country_cache = {}  # 缓存查询结果，避免重复请求


def extract_num(val, default=""):
    m = re.search(r"\d+", str(val))
    return m.group(0) if m else default


def format_host(host):
    clean = str(host).strip().strip("[]")
    return f"[{clean}]" if ":" in clean else clean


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

    # 1. 主接口：ip-api.com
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


def clash_proxy_to_uri(p, node_name):
    """将单个 Clash 节点字典转换为通用分享链接 URI"""
    ptype = str(p.get("type", "")).lower()
    server = format_host(p.get("server", ""))
    port = extract_num(p.get("port", ""))
    if not server or not port:
        return None

    remark = urllib.parse.quote(node_name)
    ins = 1 if p.get("skip-cert-verify") else 0

    if ptype == "vless":
        uuid = str(p.get("uuid", ""))
        sni = str(p.get("servername") or p.get("sni", ""))
        net = str(p.get("network", "tcp"))
        flow = str(p.get("flow", ""))
        reality = p.get("reality-opts") or {}
        pbk = str(reality.get("public-key", ""))
        sid = str(reality.get("short-id", ""))
        sec = "reality" if pbk else ("tls" if p.get("tls") else "none")
        ws_opts = p.get("ws-opts") or {}
        grpc_opts = p.get("grpc-opts") or {}
        path = urllib.parse.quote(str(ws_opts.get("path") or grpc_opts.get("grpc-service-name", "")))
        host = urllib.parse.quote(str((ws_opts.get("headers") or {}).get("Host", "")))
        fp = str(p.get("client-fingerprint") or "chrome")
        return (
            f"vless://{uuid}@{server}:{port}?encryption=none&flow={flow}&security={sec}"
            f"&sni={sni}&pbk={pbk}&sid={sid}&type={net}&host={host}&path={path}&fp={fp}&allowInsecure={ins}#{remark}"
        )

    elif ptype == "vmess":
        ws_opts = p.get("ws-opts") or {}
        obj = {
            "v": "2",
            "ps": node_name,
            "add": str(p.get("server", "")).strip(),
            "port": port,
            "id": str(p.get("uuid", "")),
            "aid": str(p.get("alterId", 0)),
            "net": str(p.get("network", "tcp")),
            "type": "none",
            "host": str((ws_opts.get("headers") or {}).get("Host", "")),
            "path": str(ws_opts.get("path", "")),
            "tls": "tls" if p.get("tls") else "",
            "sni": str(p.get("servername") or p.get("sni", "")),
        }
        return "vmess://" + base64.b64encode(json.dumps(obj, ensure_ascii=False).encode("utf-8")).decode("utf-8")

    elif ptype == "trojan":
        pwd = urllib.parse.quote(str(p.get("password", "")))
        sni = str(p.get("sni", ""))
        net = str(p.get("network", "tcp"))
        ws_opts = p.get("ws-opts") or {}
        path = urllib.parse.quote(str(ws_opts.get("path", "")))
        host = urllib.parse.quote(str((ws_opts.get("headers") or {}).get("Host", "")))
        return f"trojan://{pwd}@{server}:{port}?sni={sni}&type={net}&host={host}&path={path}&allowInsecure={ins}#{remark}"

    elif ptype == "ss":
        cipher = str(p.get("cipher", ""))
        pwd = str(p.get("password", ""))
        user_info = base64.b64encode(f"{cipher}:{pwd}".encode("utf-8")).decode("utf-8")
        return f"ss://{user_info}@{server}:{port}#{remark}"

    elif ptype == "hysteria":
        auth = urllib.parse.quote(str(p.get("auth-str") or p.get("auth_str", "")))
        sni = str(p.get("sni", ""))
        up = extract_num(p.get("up"), "11")
        down = extract_num(p.get("down"), "55")
        alpn = ",".join(p.get("alpn", ["h3"]))
        return f"hysteria://{server}:{port}?auth={auth}&peer={sni}&insecure={ins}&upmbps={up}&downmbps={down}&alpn={alpn}#{remark}"

    elif ptype == "hysteria2":
        pwd = urllib.parse.quote(str(p.get("password", "")))
        sni = str(p.get("sni", ""))
        return f"hysteria2://{pwd}@{server}:{port}?sni={sni}&insecure={ins}#{remark}"

    elif ptype == "tuic":
        uuid = str(p.get("uuid", ""))
        pwd = urllib.parse.quote(str(p.get("password", "")))
        sni = str(p.get("sni", ""))
        cc = str(p.get("congestion-controller", "bbr"))
        alpn = ",".join(p.get("alpn", ["h3"]))
        return f"tuic://{uuid}:{pwd}@{server}:{port}?sni={sni}&congestion_control={cc}&alpn={alpn}&allow_insecure={ins}#{remark}"

    return None


# 1. 处理 Clash YAML 源
for url in CLASH_URLS:
    content = fetch_content(url)
    if not content:
        continue
    try:
        data = yaml.safe_load(content)
        for p in data.get("proxies", []):
            if not isinstance(p, dict):
                continue
            server = str(p.get("server", "")).strip()
            port = extract_num(p.get("port", ""))
            ptype = str(p.get("type", "")).lower()
            if not server or not port or not ptype:
                continue

            node_key = (server, int(port), ptype)
            if node_key not in seen_nodes:
                country = get_country_code(server)
                node_name = f"{country}-节点{len(uri_list) + 1}-{ptype}"
                uri = clash_proxy_to_uri(p, node_name)
                if uri:
                    seen_nodes.add(node_key)
                    uri_list.append(uri)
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
            port_num = extract_num(port)
            node_key = (server, int(port_num), "hysteria")

            if node_key not in seen_nodes:
                seen_nodes.add(node_key)
                country = get_country_code(server)
                node_name = f"{country}-节点{len(uri_list) + 1}-hy1"
                remark = urllib.parse.quote(node_name)
                auth = urllib.parse.quote(str(data.get("auth_str", "")))
                up = extract_num(data.get("up_mbps"), "11")
                down = extract_num(data.get("down_mbps"), "55")
                sni = str(data.get("server_name", "bing.com"))
                alpn = str(data.get("alpn", "h3"))
                uri = (
                    f"hysteria://{format_host(server)}:{port_num}"
                    f"?auth={auth}&peer={sni}&insecure=1&upmbps={up}&downmbps={down}&alpn={alpn}#{remark}"
                )
                uri_list.append(uri)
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
            port_num = extract_num(port)
            node_key = (server, int(port_num), "hysteria2")

            if node_key not in seen_nodes:
                seen_nodes.add(node_key)
                country = get_country_code(server)
                node_name = f"{country}-节点{len(uri_list) + 1}-hy2"
                remark = urllib.parse.quote(node_name)
                pwd = urllib.parse.quote(str(data.get("auth", "")))
                sni = str((data.get("tls") or {}).get("sni", "bing.com")).replace("https://", "").replace("http://", "")
                uri = f"hysteria2://{pwd}@{format_host(server)}:{port_num}?sni={sni}&insecure=1#{remark}"
                uri_list.append(uri)
    except Exception as e:
        print(f"解析 Hysteria2 JSON 失败 {url}: {e}")

# 4. 输出通用的 Base64 订阅文件 (sub.txt) 与明文节点文件 (nodes_plain.txt)
raw_text = chr(10).join(uri_list)
b64_text = base64.b64encode(raw_text.encode("utf-8")).decode("utf-8")

with open("sub.txt", "w", encoding="utf-8") as f:
    f.write(b64_text)

with open("nodes_plain.txt", "w", encoding="utf-8") as f:
    f.write(raw_text)

print(f"成功整合 {len(uri_list)} 个带国家标识的通用节点到 sub.txt 和 nodes_plain.txt")
