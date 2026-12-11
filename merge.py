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

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
}

uri_list = []
sb_outbounds = []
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
    targets = [url]
    if "gitlab.com/free9999/ipupdate/-/raw/master/" in url:
        targets.insert(0, url.replace(
            "https://gitlab.com/free9999/ipupdate/-/raw/master/",
            "https://www.gitlabip.xyz/Alvin9999/PAC/master/"
        ))
    for target in targets:
        try:
            resp = requests.get(target, headers=HEADERS, timeout=15)
            if resp.status_code == 200 and not resp.text.lstrip().startswith("<"):
                return resp.text
        except Exception:
            continue
    print(f"抓取失败 {url}")
    return None


def build_sb_tls(enabled, sni="", insecure=False, alpn=None, pbk="", sid="", fp="chrome"):
    if not enabled and not pbk:
        return None
    tls = {
        "enabled": True,
        "insecure": bool(insecure),
    }
    if sni:
        tls["server_name"] = sni
    if alpn:
        tls["alpn"] = alpn if isinstance(alpn, list) else [alpn]
    if pbk:
        tls["utls"] = {"enabled": True, "fingerprint": fp or "chrome"}
        tls["reality"] = {"enabled": True, "public_key": pbk, "short_id": sid}
    return tls


def build_sb_transport(net, path="", host=""):
    net = str(net or "tcp").lower()
    if net == "ws":
        tr = {"type": "ws"}
        if path:
            tr["path"] = path
        if host:
            tr["headers"] = {"Host": host}
        return tr
    elif net == "grpc":
        return {"type": "grpc", "service_name": path.lstrip("/") if path else ""}
    elif net in ("http", "h2"):
        tr = {"type": "http"}
        if path:
            tr["path"] = path
        if host:
            tr["host"] = [host]
        return tr
    return None


def convert_clash_proxy(p, node_name):
    """同时返回 (通用分享链接 URI, sing-box 出站节点字典)"""
    ptype = str(p.get("type", "")).lower()
    clean_server = str(p.get("server", "")).strip().strip("[]")
    server_host = format_host(clean_server)
    port_str = extract_num(p.get("port", ""))
    if not clean_server or not port_str:
        return None, None

    port_int = int(port_str)
    remark = urllib.parse.quote(node_name)
    ins_bool = bool(p.get("skip-cert-verify"))
    ins_int = 1 if ins_bool else 0

    if ptype == "vless":
        uuid = str(p.get("uuid", ""))
        sni = str(p.get("servername") or p.get("sni", ""))
        net = str(p.get("network", "tcp"))
        flow = str(p.get("flow", ""))
        reality = p.get("reality-opts") or {}
        pbk = str(reality.get("public-key", ""))
        sid = str(reality.get("short-id", ""))
        tls_enabled = bool(p.get("tls"))
        sec = "reality" if pbk else ("tls" if tls_enabled else "none")
        ws_opts = p.get("ws-opts") or {}
        grpc_opts = p.get("grpc-opts") or {}
        raw_path = str(ws_opts.get("path") or grpc_opts.get("grpc-service-name", ""))
        raw_host = str((ws_opts.get("headers") or {}).get("Host", ""))
        path = urllib.parse.quote(raw_path)
        host = urllib.parse.quote(raw_host)
        fp = str(p.get("client-fingerprint") or "chrome")

        uri = (
            f"vless://{uuid}@{server_host}:{port_str}?encryption=none&flow={flow}&security={sec}"
            f"&sni={sni}&pbk={pbk}&sid={sid}&type={net}&host={host}&path={path}&fp={fp}&allowInsecure={ins_int}#{remark}"
        )
        sb_node = None
        if net not in ("xhttp", "splithttp"):
            sb_node = {
                "type": "vless",
                "tag": node_name,
                "server": clean_server,
                "server_port": port_int,
                "uuid": uuid,
            }
            if flow:
                sb_node["flow"] = flow
            sb_tls = build_sb_tls(tls_enabled or bool(pbk), sni, ins_bool, None, pbk, sid, fp)
            if sb_tls:
                sb_node["tls"] = sb_tls
            sb_tr = build_sb_transport(net, raw_path, raw_host)
            if sb_tr:
                sb_node["transport"] = sb_tr
        return uri, sb_node

    elif ptype == "vmess":
        ws_opts = p.get("ws-opts") or {}
        raw_host = str((ws_opts.get("headers") or {}).get("Host", ""))
        raw_path = str(ws_opts.get("path", ""))
        net = str(p.get("network", "tcp"))
        is_tls = bool(p.get("tls"))
        sni = str(p.get("servername") or p.get("sni") or raw_host or clean_server)
        uuid = str(p.get("uuid", ""))
        aid = int(p.get("alterId", 0))

        obj = {
            "v": "2",
            "ps": node_name,
            "add": clean_server,
            "port": port_str,
            "id": uuid,
            "aid": str(aid),
            "net": net,
            "type": "none",
            "host": raw_host,
            "path": raw_path,
            "tls": "tls" if is_tls else "",
            "sni": sni if is_tls else "",
        }
        uri = "vmess://" + base64.b64encode(json.dumps(obj, ensure_ascii=False).encode("utf-8")).decode("utf-8")
        sb_node = {
            "type": "vmess",
            "tag": node_name,
            "server": clean_server,
            "server_port": port_int,
            "uuid": uuid,
            "security": "auto",
            "alter_id": aid,
        }
        sb_tls = build_sb_tls(is_tls, sni, ins_bool)
        if sb_tls:
            sb_node["tls"] = sb_tls
        sb_tr = build_sb_transport(net, raw_path, raw_host)
        if sb_tr:
            sb_node["transport"] = sb_tr
        return uri, sb_node

    elif ptype == "trojan":
        raw_pwd = str(p.get("password", ""))
        pwd = urllib.parse.quote(raw_pwd)
        sni = str(p.get("sni", ""))
        net = str(p.get("network", "tcp"))
        ws_opts = p.get("ws-opts") or {}
        raw_path = str(ws_opts.get("path", ""))
        raw_host = str((ws_opts.get("headers") or {}).get("Host", ""))
        path = urllib.parse.quote(raw_path)
        host = urllib.parse.quote(raw_host)

        uri = f"trojan://{pwd}@{server_host}:{port_str}?sni={sni}&type={net}&host={host}&path={path}&allowInsecure={ins_int}#{remark}"
        sb_node = {
            "type": "trojan",
            "tag": node_name,
            "server": clean_server,
            "server_port": port_int,
            "password": raw_pwd,
            "tls": build_sb_tls(True, sni, ins_bool),
        }
        sb_tr = build_sb_transport(net, raw_path, raw_host)
        if sb_tr:
            sb_node["transport"] = sb_tr
        return uri, sb_node

    elif ptype == "ss":
        cipher = str(p.get("cipher", ""))
        raw_pwd = str(p.get("password", ""))
        user_info = base64.b64encode(f"{cipher}:{raw_pwd}".encode("utf-8")).decode("utf-8")
        uri = f"ss://{user_info}@{server_host}:{port_str}#{remark}"
        sb_node = {
            "type": "shadowsocks",
            "tag": node_name,
            "server": clean_server,
            "server_port": port_int,
            "method": cipher,
            "password": raw_pwd,
        }
        return uri, sb_node

    elif ptype == "hysteria":
        raw_auth = str(p.get("auth-str") or p.get("auth_str", ""))
        auth = urllib.parse.quote(raw_auth)
        sni = str(p.get("sni", ""))
        up = extract_num(p.get("up"), "11")
        down = extract_num(p.get("down"), "55")
        alpn_list = p.get("alpn", ["h3"])
        alpn = ",".join(alpn_list)

        uri = f"hysteria://{server_host}:{port_str}?auth={auth}&peer={sni}&insecure={ins_int}&upmbps={up}&downmbps={down}&alpn={alpn}#{remark}"
        sb_node = {
            "type": "hysteria",
            "tag": node_name,
            "server": clean_server,
            "server_port": port_int,
            "up_mbps": int(up),
            "down_mbps": int(down),
            "auth_str": raw_auth,
            "tls": build_sb_tls(True, sni, ins_bool, alpn_list),
        }
        return uri, sb_node

    elif ptype == "hysteria2":
        raw_pwd = str(p.get("password", ""))
        pwd = urllib.parse.quote(raw_pwd)
        sni = str(p.get("sni", ""))

        uri = f"hysteria2://{pwd}@{server_host}:{port_str}?sni={sni}&insecure={ins_int}#{remark}"
        sb_node = {
            "type": "hysteria2",
            "tag": node_name,
            "server": clean_server,
            "server_port": port_int,
            "password": raw_pwd,
            "tls": build_sb_tls(True, sni, ins_bool, ["h3"]),
        }
        return uri, sb_node

    elif ptype == "tuic":
        uuid = str(p.get("uuid", ""))
        raw_pwd = str(p.get("password", ""))
        pwd = urllib.parse.quote(raw_pwd)
        sni = str(p.get("sni", ""))
        cc = str(p.get("congestion-controller", "bbr"))
        alpn_list = p.get("alpn", ["h3"])
        alpn = ",".join(alpn_list)

        uri = f"tuic://{uuid}:{pwd}@{server_host}:{port_str}?sni={sni}&congestion_control={cc}&alpn={alpn}&allow_insecure={ins_int}#{remark}"
        sb_node = {
            "type": "tuic",
            "tag": node_name,
            "server": clean_server,
            "server_port": port_int,
            "uuid": uuid,
            "password": raw_pwd,
            "congestion_control": cc,
            "tls": build_sb_tls(True, sni, ins_bool, alpn_list),
        }
        return uri, sb_node

    return None, None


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
                uri, sb_node = convert_clash_proxy(p, node_name)
                if uri:
                    seen_nodes.add(node_key)
                    uri_list.append(uri)
                    if sb_node:
                        sb_outbounds.append(sb_node)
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
            server = server.strip().strip("[]")
            port_num = extract_num(port)
            node_key = (server, int(port_num), "hysteria")

            if node_key not in seen_nodes:
                seen_nodes.add(node_key)
                country = get_country_code(server)
                node_name = f"{country}-节点{len(uri_list) + 1}-hy1"
                remark = urllib.parse.quote(node_name)
                raw_auth = str(data.get("auth_str", ""))
                auth = urllib.parse.quote(raw_auth)
                up = extract_num(data.get("up_mbps"), "11")
                down = extract_num(data.get("down_mbps"), "55")
                sni = str(data.get("server_name", "bing.com"))
                alpn = str(data.get("alpn", "h3"))

                uri = (
                    f"hysteria://{format_host(server)}:{port_num}"
                    f"?auth={auth}&peer={sni}&insecure=1&upmbps={up}&downmbps={down}&alpn={alpn}#{remark}"
                )
                uri_list.append(uri)
                sb_outbounds.append({
                    "type": "hysteria",
                    "tag": node_name,
                    "server": server,
                    "server_port": int(port_num),
                    "up_mbps": int(up),
                    "down_mbps": int(down),
                    "auth_str": raw_auth,
                    "tls": build_sb_tls(True, sni, True, [alpn]),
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
            server = server.strip().strip("[]")
            port_num = extract_num(port)
            node_key = (server, int(port_num), "hysteria2")

            if node_key not in seen_nodes:
                seen_nodes.add(node_key)
                country = get_country_code(server)
                node_name = f"{country}-节点{len(uri_list) + 1}-hy2"
                remark = urllib.parse.quote(node_name)
                raw_pwd = str(data.get("auth", ""))
                pwd = urllib.parse.quote(raw_pwd)
                sni = str((data.get("tls") or {}).get("sni", "bing.com")).replace("https://", "").replace("http://", "")

                uri = f"hysteria2://{pwd}@{format_host(server)}:{port_num}?sni={sni}&insecure=1#{remark}"
                uri_list.append(uri)
                sb_outbounds.append({
                    "type": "hysteria2",
                    "tag": node_name,
                    "server": server,
                    "server_port": int(port_num),
                    "password": raw_pwd,
                    "tls": build_sb_tls(True, sni, True, ["h3"]),
                })
    except Exception as e:
        print(f"解析 Hysteria2 JSON 失败 {url}: {e}")


def generate_singbox_config(nodes):
    """生成符合最新 sing-box (1.14+ / 1.16+) 规范的完整配置文件（使用 http_clients 替代已弃用的 download_detour）"""
    node_tags = [n["tag"] for n in nodes]
    if not node_tags:
        node_tags = ["direct"]

    return {
        "log": {"level": "info", "timestamp": True},
        "dns": {
            "servers": [
                {"tag": "proxy_dns", "type": "https", "server": "1.1.1.1", "detour": "🚀 节点选择"},
                {"tag": "local_dns", "type": "https", "server": "223.5.5.5"},
            ],
            "rules": [
                {"rule_set": "geosite-cn", "server": "local_dns"}
            ],
            "final": "proxy_dns",
            "strategy": "prefer_ipv4",
        },
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-in",
                "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                "auto_route": True,
                "strict_route": True,
                "stack": "mixed",
            }
        ],
        "outbounds": [
            {
                "type": "selector",
                "tag": "🚀 节点选择",
                "outbounds": ["⚡ 自动选择"] + node_tags + ["direct"],
                "default": "⚡ 自动选择",
            },
            {
                "type": "urltest",
                "tag": "⚡ 自动选择",
                "outbounds": node_tags,
                "url": "https://www.gstatic.com/generate_204",
                "interval": "5m",
                "tolerance": 50,
            },
            *nodes,
            {"type": "direct", "tag": "direct"},
        ],
        "http_clients": [
            {
                "tag": "rule_set_http",
                "detour": "🚀 节点选择",
            }
        ],
        "route": {
            "rules": [
                {"action": "sniff"},
                {"protocol": "dns", "action": "hijack-dns"},
                {"ip_is_private": True, "outbound": "direct"},
                {"rule_set": "geosite-category-ads-all", "action": "reject"},
                {"rule_set": ["geosite-cn", "geoip-cn"], "outbound": "direct"},
            ],
            "rule_set": [
                {
                    "tag": "geosite-category-ads-all",
                    "type": "remote",
                    "format": "binary",
                    "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
                    "http_client": "rule_set_http",
                },
                {
                    "tag": "geosite-cn",
                    "type": "remote",
                    "format": "binary",
                    "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
                    "http_client": "rule_set_http",
                },
                {
                    "tag": "geoip-cn",
                    "type": "remote",
                    "format": "binary",
                    "url": "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
                    "http_client": "rule_set_http",
                },
            ],
            "final": "🚀 节点选择",
            "auto_detect_interface": True,
            "default_domain_resolver": "local_dns",
            "default_http_client": "rule_set_http",
        },
        "experimental": {
            "cache_file": {"enabled": True, "store_fakeip": False}
        },
    }


# 4. 输出通用的 Base64 订阅文件 (sub.txt) 与明文节点文件 (nodes_plain.txt)
raw_text = chr(10).join(uri_list)
b64_text = base64.b64encode(raw_text.encode("utf-8")).decode("utf-8")

with open("sub.txt", "w", encoding="utf-8") as f:
    f.write(b64_text)

with open("nodes_plain.txt", "w", encoding="utf-8") as f:
    f.write(raw_text)

# 5. 输出 sing-box 专用配置文件 (singbox.json)
sb_config = generate_singbox_config(sb_outbounds)
with open("singbox.json", "w", encoding="utf-8") as f:
    json.dump(sb_config, f, ensure_ascii=False, indent=2)

print(f"成功整合 {len(uri_list)} 个带国家标识的通用节点到 sub.txt，并生成 {len(sb_outbounds)} 个 sing-box 节点到 singbox.json")
