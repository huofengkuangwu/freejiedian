import base64
import json
import re
import urllib.parse
import urllib.request
import yaml

URLS = [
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
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria/1/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria/2/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria/3/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria/4/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria2/1/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria2/2/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria2/3/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria2/4/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/juicity/1/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/juicity/2/config.json",
    "https://www.gitlabip.xyz/Alvin9999/PAC/master/backup/img/1/2/ipp/mieru/1/config.json",
    "https://www.gitlabip.xyz/Alvin9999/PAC/master/backup/img/1/2/ipp/mieru/2/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/naiveproxy/1/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/naiveproxy/2/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/shadowquic/1/client.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/shadowquic/2/client.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/singbox/1/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/singbox/2/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/xray/1/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/xray/2/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/xray/3/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/xray/4/config.json",
]


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def parse_mbps(val, default=50):
    if isinstance(val, (int, float)):
        return int(val)
    m = re.search(r"(\d+)", str(val))
    return int(m.group(1)) if m else default


def format_host(host):
    host = str(host).strip()
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


def parse_server_port(server_str):
    host, port_part = str(server_str).rsplit(":", 1)
    host = host.strip("[]")
    # 兼容端口跳跃格式如 20000-30000 或 443,8443
    m = re.match(r"(\d+)", port_part.strip())
    port = int(m.group(1)) if m else 443
    ports = port_part.strip() if ("-" in port_part or "," in port_part) else ""
    return host, port, ports


def as_list(val):
    if not val:
        return []
    return list(val) if isinstance(val, (list, tuple)) else [str(val)]


def parse_clash_proxy(p):
    ptype = str(p.get("type", "")).lower().strip()
    server = str(p.get("server", "")).strip()
    if not server or not p.get("port"):
        return None
    port = int(p["port"])

    if ptype == "hysteria":
        auth = str(p.get("auth-str") or p.get("auth_str") or "")
        key = ("hysteria", server, port, auth)
        return key, {
            "type": "hysteria",
            "server": server,
            "port": port,
            "auth": auth,
            "sni": str(p.get("sni", "")),
            "up": parse_mbps(p.get("up"), 11),
            "down": parse_mbps(p.get("down"), 55),
            "insecure": bool(p.get("skip-cert-verify", True)),
            "alpn": (as_list(p.get("alpn")) or ["h3"])[0],
        }

    elif ptype == "hysteria2":
        pwd = str(p.get("password", ""))
        key = ("hysteria2", server, port, pwd)
        node = {
            "type": "hysteria2",
            "server": server,
            "port": port,
            "password": pwd,
            "sni": str(p.get("sni", "")),
            "insecure": bool(p.get("skip-cert-verify", True)),
            "alpn": as_list(p.get("alpn")),
            "obfs": str(p.get("obfs", "")),
            "obfs_password": str(p.get("obfs-password", "")),
            "ports": str(p.get("ports", "")),
        }
        return key, node

    elif ptype == "ss":
        cipher = str(p.get("cipher", ""))
        pwd = str(p.get("password", ""))
        key = ("shadowsocks", server, port, f"{cipher}:{pwd}")
        return key, {
            "type": "shadowsocks",
            "server": server,
            "port": port,
            "method": cipher,
            "password": pwd,
        }

    elif ptype == "trojan":
        pwd = str(p.get("password", ""))
        ws_opts = p.get("ws-opts") or {}
        grpc_opts = p.get("grpc-opts") or {}
        key = ("trojan", server, port, pwd)
        return key, {
            "type": "trojan",
            "server": server,
            "port": port,
            "password": pwd,
            "sni": str(p.get("sni", "")),
            "insecure": bool(p.get("skip-cert-verify", False)),
            "alpn": as_list(p.get("alpn")),
            "network": str(p.get("network", "tcp")),
            "ws_path": str(ws_opts.get("path", "")),
            "ws_host": str((ws_opts.get("headers") or {}).get("Host", "")),
            "grpc_service": str(grpc_opts.get("grpc-service-name", "")),
        }

    elif ptype == "vless":
        uuid = str(p.get("uuid", ""))
        ws_opts = p.get("ws-opts") or {}
        grpc_opts = p.get("grpc-opts") or {}
        reality = p.get("reality-opts") or {}
        key = ("vless", server, port, uuid)
        return key, {
            "type": "vless",
            "server": server,
            "port": port,
            "uuid": uuid,
            "tls": bool(p.get("tls", False)) or bool(reality),
            "sni": str(p.get("servername") or p.get("sni") or ""),
            "insecure": bool(p.get("skip-cert-verify", False)),
            "alpn": as_list(p.get("alpn")),
            "flow": str(p.get("flow", "")),
            "fingerprint": str(p.get("client-fingerprint", "")),
            "network": str(p.get("network", "tcp")),
            "ws_path": str(ws_opts.get("path", "")),
            "ws_host": str((ws_opts.get("headers") or {}).get("Host", "")),
            "grpc_service": str(grpc_opts.get("grpc-service-name", "")),
            "reality_pbk": str(reality.get("public-key", "")),
            "reality_sid": str(reality.get("short-id", "")),
        }

    elif ptype == "vmess":
        uuid = str(p.get("uuid", ""))
        ws_opts = p.get("ws-opts") or {}
        grpc_opts = p.get("grpc-opts") or {}
        key = ("vmess", server, port, uuid)
        return key, {
            "type": "vmess",
            "server": server,
            "port": port,
            "uuid": uuid,
            "alter_id": int(p.get("alterId", 0)),
            "cipher": str(p.get("cipher", "auto")),
            "tls": bool(p.get("tls", False)),
            "sni": str(p.get("servername") or p.get("sni") or ""),
            "insecure": bool(p.get("skip-cert-verify", False)),
            "network": str(p.get("network", "tcp")),
            "ws_path": str(ws_opts.get("path", "")),
            "ws_host": str((ws_opts.get("headers") or {}).get("Host", "")),
            "grpc_service": str(grpc_opts.get("grpc-service-name", "")),
        }

    return None


def parse_singbox_outbound(ob):
    ptype = str(ob.get("type", "")).lower().strip()
    if ptype not in ("hysteria", "hysteria2", "vless", "vmess", "trojan", "shadowsocks"):
        return None
    server = str(ob.get("server", "")).strip()
    port = int(ob.get("server_port", 0))
    if not server or not port:
        return None

    cred = str(ob.get("password") or ob.get("uuid") or ob.get("auth_str") or "")
    key = (ptype, server, port, cred)

    tls = ob.get("tls") or {}
    reality = tls.get("reality") or {}
    utls = tls.get("utls") or {}
    transport = ob.get("transport") or {}
    net = str(transport.get("type", "tcp"))

    node = {
        "type": ptype,
        "server": server,
        "port": port,
        "raw_singbox": dict(ob),
        "tls": bool(tls.get("enabled", False)),
        "sni": str(tls.get("server_name", "")),
        "insecure": bool(tls.get("insecure", False)),
        "alpn": as_list(tls.get("alpn")),
        "fingerprint": str(utls.get("fingerprint", "")) if utls.get("enabled") else "",
        "reality_pbk": str(reality.get("public_key", "")) if reality.get("enabled") else "",
        "reality_sid": str(reality.get("short_id", "")) if reality.get("enabled") else "",
        "network": net,
        "ws_path": str(transport.get("path", "")),
        "ws_host": str((transport.get("headers") or {}).get("Host", "")),
        "grpc_service": str(transport.get("service_name", "")),
    }

    if ptype == "hysteria":
        node["auth"] = str(ob.get("auth_str", ""))
        node["up"] = int(ob.get("up_mbps", 11))
        node["down"] = int(ob.get("down_mbps", 55))
        node["alpn"] = (node["alpn"] or ["h3"])[0]
    elif ptype == "hysteria2":
        node["password"] = str(ob.get("password", ""))
        obfs = ob.get("obfs") or {}
        node["obfs"] = str(obfs.get("type", ""))
        node["obfs_password"] = str(obfs.get("password", ""))
    elif ptype == "shadowsocks":
        node["method"] = str(ob.get("method", ""))
        node["password"] = str(ob.get("password", ""))
    elif ptype == "trojan":
        node["password"] = str(ob.get("password", ""))
    elif ptype == "vless":
        node["uuid"] = str(ob.get("uuid", ""))
        node["flow"] = str(ob.get("flow", ""))
    elif ptype == "vmess":
        node["uuid"] = str(ob.get("uuid", ""))
        node["alter_id"] = int(ob.get("alter_id", 0))
        node["cipher"] = str(ob.get("security", "auto"))

    return key, node


def node_to_singbox(n, tag):
    if "raw_singbox" in n:
        ob = dict(n["raw_singbox"])
        ob["tag"] = tag
        return ob

    ptype = n["type"]
    if ptype == "hysteria":
        return {
            "type": "hysteria",
            "tag": tag,
            "server": n["server"],
            "server_port": n["port"],
            "up_mbps": n["up"],
            "down_mbps": n["down"],
            "auth_str": n["auth"],
            "tls": {
                "enabled": True,
                "server_name": n["sni"],
                "insecure": n["insecure"],
                "alpn": [n["alpn"]],
            },
        }

    elif ptype == "hysteria2":
        ob = {
            "type": "hysteria2",
            "tag": tag,
            "server": n["server"],
            "server_port": n["port"],
            "password": n["password"],
            "tls": {
                "enabled": True,
                "server_name": n["sni"],
                "insecure": n["insecure"],
            },
        }
        if n.get("alpn"):
            ob["tls"]["alpn"] = n["alpn"]
        if n.get("obfs") == "salamander" and n.get("obfs_password"):
            ob["obfs"] = {"type": "salamander", "password": n["obfs_password"]}
        return ob

    elif ptype == "shadowsocks":
        return {
            "type": "shadowsocks",
            "tag": tag,
            "server": n["server"],
            "server_port": n["port"],
            "method": n["method"],
            "password": n["password"],
        }

    elif ptype in ("trojan", "vless", "vmess"):
        ob = {
            "type": ptype,
            "tag": tag,
            "server": n["server"],
            "server_port": n["port"],
        }
        if ptype == "trojan":
            ob["password"] = n["password"]
        elif ptype == "vless":
            ob["uuid"] = n["uuid"]
            if n.get("flow"):
                ob["flow"] = n["flow"]
        elif ptype == "vmess":
            ob["uuid"] = n["uuid"]
            ob["alter_id"] = n.get("alter_id", 0)
            ob["security"] = n.get("cipher", "auto")

        if ptype == "trojan" or n.get("tls"):
            tls = {
                "enabled": True,
                "server_name": n.get("sni", ""),
                "insecure": n.get("insecure", False),
            }
            if n.get("alpn"):
                tls["alpn"] = n["alpn"]
            if n.get("fingerprint"):
                tls["utls"] = {"enabled": True, "fingerprint": n["fingerprint"]}
            if n.get("reality_pbk"):
                tls["reality"] = {
                    "enabled": True,
                    "public_key": n["reality_pbk"],
                    "short_id": n.get("reality_sid", ""),
                }
            ob["tls"] = tls

        net = n.get("network", "tcp")
        if net == "ws":
            tr = {"type": "ws", "path": n.get("ws_path") or "/"}
            if n.get("ws_host"):
                tr["headers"] = {"Host": n["ws_host"]}
            ob["transport"] = tr
        elif net == "grpc":
            ob["transport"] = {"type": "grpc", "service_name": n.get("grpc_service", "")}

        return ob

    return None


def node_to_meow(n, tag):
    """
    转换为 meow-rs 兼容的 YAML proxy 字典。
    注意：meow-rs 不支持 hysteria v1，返回 None 跳过。
    """
    ptype = n["type"]
    if ptype == "hysteria":
        return None

    if ptype == "hysteria2":
        p = {
            "name": tag,
            "type": "hysteria2",
            "server": n["server"],
            "port": n["port"],
            "password": n["password"],
            "skip-cert-verify": bool(n.get("insecure", True)),
            "udp": True,
        }
        if n.get("sni"):
            p["sni"] = n["sni"]
        if n.get("ports"):
            p["ports"] = n["ports"]
        if n.get("alpn"):
            p["alpn"] = n["alpn"]
        if n.get("obfs") == "salamander" and n.get("obfs_password"):
            p["obfs"] = "salamander"
            p["obfs-password"] = n["obfs_password"]
        return p

    elif ptype == "shadowsocks":
        return {
            "name": tag,
            "type": "ss",
            "server": n["server"],
            "port": n["port"],
            "cipher": n["method"],
            "password": n["password"],
            "udp": True,
        }

    elif ptype == "trojan":
        p = {
            "name": tag,
            "type": "trojan",
            "server": n["server"],
            "port": n["port"],
            "password": n["password"],
            "skip-cert-verify": bool(n.get("insecure", False)),
            "udp": True,
        }
        if n.get("sni"):
            p["sni"] = n["sni"]
        if n.get("alpn"):
            p["alpn"] = n["alpn"]
        net = n.get("network", "tcp")
        if net == "ws":
            p["network"] = "ws"
            ws_opts = {"path": n.get("ws_path") or "/"}
            if n.get("ws_host"):
                ws_opts["headers"] = {"Host": n["ws_host"]}
            p["ws-opts"] = ws_opts
        elif net == "grpc":
            p["network"] = "grpc"
            p["grpc-opts"] = {"grpc-service-name": n.get("grpc_service", "")}
        return p

    elif ptype == "vless":
        net = n.get("network", "tcp")
        if net not in ("tcp", "ws", "grpc", "h2", "httpupgrade"):
            return None
        p = {
            "name": tag,
            "type": "vless",
            "server": n["server"],
            "port": n["port"],
            "uuid": n["uuid"],
            "tls": bool(n.get("tls", False)),
            "skip-cert-verify": bool(n.get("insecure", False)),
            "udp": True,
            "network": net,
        }
        if n.get("sni"):
            p["servername"] = n["sni"]
        # meow-rs 仅允许 xtls-rprx-vision (且仅限 tcp)，其他 flow 会报错
        if net == "tcp" and n.get("flow") == "xtls-rprx-vision":
            p["flow"] = "xtls-rprx-vision"
        if n.get("fingerprint"):
            p["client-fingerprint"] = n["fingerprint"]
        if n.get("reality_pbk"):
            p["tls"] = True
            p["reality-opts"] = {
                "public-key": n["reality_pbk"],
                "short-id": n.get("reality_sid", ""),
            }
        if net == "ws":
            ws_opts = {"path": n.get("ws_path") or "/"}
            if n.get("ws_host"):
                ws_opts["headers"] = {"Host": n["ws_host"]}
            p["ws-opts"] = ws_opts
        elif net == "grpc":
            p["grpc-opts"] = {"grpc-service-name": n.get("grpc_service", "")}
        return p

    elif ptype == "vmess":
        net = n.get("network", "tcp")
        if net not in ("tcp", "ws", "grpc", "h2"):
            return None
        p = {
            "name": tag,
            "type": "vmess",
            "server": n["server"],
            "port": n["port"],
            "uuid": n["uuid"],
            "alterId": int(n.get("alter_id", 0)),
            "cipher": n.get("cipher", "auto") or "auto",
            "tls": bool(n.get("tls", False)),
            "skip-cert-verify": bool(n.get("insecure", False)),
            "udp": True,
            "network": net,
        }
        if n.get("sni"):
            p["servername"] = n["sni"]
        if net == "ws":
            ws_opts = {"path": n.get("ws_path") or "/"}
            if n.get("ws_host"):
                ws_opts["headers"] = {"Host": n["ws_host"]}
            p["ws-opts"] = ws_opts
        elif net == "grpc":
            p["grpc-opts"] = {"grpc-service-name": n.get("grpc_service", "")}
        return p

    return None


def node_to_uri(n, tag):
    ptype = n["type"]
    host = format_host(n["server"])
    port = n["port"]
    quoted_tag = urllib.parse.quote(tag)

    if ptype == "hysteria":
        q = urllib.parse.urlencode({
            "protocol": "udp",
            "auth": n["auth"],
            "peer": n.get("sni", ""),
            "insecure": int(n.get("insecure", True)),
            "upmbps": n["up"],
            "downmbps": n["down"],
            "alpn": n["alpn"],
        })
        return f"hysteria://{host}:{port}?{q}#{quoted_tag}"

    elif ptype == "hysteria2":
        params = {
            "sni": n.get("sni", ""),
            "insecure": int(n.get("insecure", True)),
        }
        if n.get("obfs") == "salamander" and n.get("obfs_password"):
            params["obfs"] = "salamander"
            params["obfs-password"] = n["obfs_password"]
        q = urllib.parse.urlencode(params)
        return f"hysteria2://{urllib.parse.quote(n['password'])}@{host}:{port}?{q}#{quoted_tag}"

    elif ptype == "shadowsocks":
        userinfo = base64.urlsafe_b64encode(f"{n['method']}:{n['password']}".encode("utf-8")).decode("utf-8").rstrip("=")
        return f"ss://{userinfo}@{host}:{port}#{quoted_tag}"

    elif ptype == "trojan":
        params = {
            "sni": n.get("sni", ""),
            "allowInsecure": int(n.get("insecure", False)),
            "type": n.get("network", "tcp"),
        }
        if n.get("network") == "ws":
            params["path"] = n.get("ws_path") or "/"
            if n.get("ws_host"):
                params["host"] = n["ws_host"]
        elif n.get("network") == "grpc":
            params["serviceName"] = n.get("grpc_service", "")
        q = urllib.parse.urlencode({k: v for k, v in params.items() if v != ""})
        return f"trojan://{urllib.parse.quote(n['password'])}@{host}:{port}?{q}#{quoted_tag}"

    elif ptype == "vless":
        params = {
            "type": n.get("network", "tcp"),
            "encryption": "none",
        }
        if n.get("reality_pbk"):
            params["security"] = "reality"
            params["pbk"] = n["reality_pbk"]
            if n.get("reality_sid"):
                params["sid"] = n["reality_sid"]
        elif n.get("tls"):
            params["security"] = "tls"
        else:
            params["security"] = "none"

        if n.get("sni"):
            params["sni"] = n["sni"]
        if n.get("fingerprint"):
            params["fp"] = n["fingerprint"]
        if n.get("flow"):
            params["flow"] = n["flow"]
        if n.get("network") == "ws":
            params["path"] = n.get("ws_path") or "/"
            if n.get("ws_host"):
                params["host"] = n["ws_host"]
        elif n.get("network") == "grpc":
            params["serviceName"] = n.get("grpc_service", "")

        q = urllib.parse.urlencode(params)
        return f"vless://{n['uuid']}@{host}:{port}?{q}#{quoted_tag}"

    elif ptype == "vmess":
        vmess_obj = {
            "v": "2",
            "ps": tag,
            "add": n["server"],
            "port": str(port),
            "id": n["uuid"],
            "aid": str(n.get("alter_id", 0)),
            "scy": n.get("cipher", "auto"),
            "net": n.get("network", "tcp"),
            "type": "none",
            "host": n.get("ws_host", ""),
            "path": n.get("ws_path", ""),
            "tls": "tls" if n.get("tls") else "",
            "sni": n.get("sni", ""),
        }
        b64 = base64.b64encode(json.dumps(vmess_obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).decode("utf-8")
        return f"vmess://{b64}"

    return None


def main():
    nodes = {}

    for url in URLS:
        try:
            raw = fetch(url)
        except Exception as e:
            print(f"[Skip] {url}: {e}")
            continue

        if url.endswith(".yaml") and "proxies:" in raw:
            try:
                data = yaml.safe_load(raw)
                for p in data.get("proxies", []):
                    res = parse_clash_proxy(p)
                    if res:
                        key, node = res
                        nodes[key] = node
            except Exception as e:
                print(f"[YAML Error] {url}: {e}")

        elif url.endswith(".json"):
            try:
                data = json.loads(raw)
                if "/hysteria/" in url and "server" in data:
                    host, port, _ = parse_server_port(data["server"])
                    auth = data.get("auth_str", "")
                    key = ("hysteria", host, port, auth)
                    nodes[key] = {
                        "type": "hysteria",
                        "server": host,
                        "port": port,
                        "auth": auth,
                        "sni": data.get("server_name", ""),
                        "up": data.get("up_mbps", 11),
                        "down": data.get("down_mbps", 55),
                        "insecure": bool(data.get("insecure", True)),
                        "alpn": data.get("alpn", "h3"),
                    }
                elif "/hysteria2/" in url and "server" in data:
                    host, port, ports = parse_server_port(data["server"])
                    pwd = data.get("auth", "")
                    tls = data.get("tls", {})
                    obfs = data.get("obfs") or {}
                    obfs_type = str(obfs.get("type", ""))
                    obfs_pwd = ""
                    if obfs_type == "salamander":
                        obfs_pwd = str((obfs.get("salamander") or {}).get("password", "") or obfs.get("password", ""))
                    key = ("hysteria2", host, port, pwd)
                    nodes[key] = {
                        "type": "hysteria2",
                        "server": host,
                        "port": port,
                        "ports": ports,
                        "password": pwd,
                        "sni": tls.get("sni", ""),
                        "insecure": bool(tls.get("insecure", True)),
                        "alpn": as_list(tls.get("alpn")),
                        "obfs": obfs_type,
                        "obfs_password": obfs_pwd,
                    }
                elif "/singbox/" in url and "outbounds" in data:
                    for ob in data["outbounds"]:
                        res = parse_singbox_outbound(ob)
                        if res:
                            key, node = res
                            nodes[key] = node
            except Exception as e:
                print(f"[JSON Error] {url}: {e}")

    singbox_outbounds = []
    meow_proxies = []
    uri_list = []

    for i, (_, n) in enumerate(nodes.items(), 1):
        tag = f"Node-{i:02d}-{n.get('type', 'proxy')}"

        sb = node_to_singbox(n, tag)
        if sb:
            singbox_outbounds.append(sb)

        mp = node_to_meow(n, tag)
        if mp:
            meow_proxies.append(mp)

        uri = node_to_uri(n, tag)
        if uri:
            uri_list.append(uri)

    # 1. 输出 singbox.json
    sb_tags = [o["tag"] for o in singbox_outbounds]
    sb_auto = [{"type": "urltest", "tag": "⚡ 自动选择", "outbounds": sb_tags, "url": "https://www.gstatic.com/generate_204", "interval": "3m"}] if sb_tags else []
    sb_selector_list = (["⚡ 自动选择", "direct"] + sb_tags) if sb_tags else ["direct"]

    singbox_config = {
        "log": {"level": "info"},
        "outbounds": [
            {"type": "selector", "tag": "🚀 节点选择", "outbounds": sb_selector_list},
            *sb_auto,
            *singbox_outbounds,
            {"type": "direct", "tag": "direct"},
            {"type": "block", "tag": "block"},
        ],
        "route": {"final": "🚀 节点选择"},
    }
    with open("singbox.json", "w", encoding="utf-8") as f:
        json.dump(singbox_config, f, indent=2, ensure_ascii=False)

    # 2. 输出 meow.yaml (meow-rs 兼容格式)
    meow_names = [p["name"] for p in meow_proxies]
    if meow_names:
        meow_groups = [
            {
                "name": "🚀 节点选择",
                "type": "select",
                "proxies": ["⚡ 自动选择", "DIRECT"] + meow_names,
            },
            {
                "name": "⚡ 自动选择",
                "type": "url-test",
                "proxies": meow_names,
                "url": "http://www.gstatic.com/generate_204",
                "interval": 300,
            },
        ]
    else:
        meow_groups = [
            {
                "name": "🚀 节点选择",
                "type": "select",
                "proxies": ["DIRECT"],
            }
        ]

    meow_config = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "info",
        "ipv6": False,
        "external-controller": "127.0.0.1:9090",
        "dns": {
            "enable": True,
            "listen": "127.0.0.1:1053",
            "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.0/16",
            "default-nameserver": ["223.5.5.5", "119.29.29.29"],
            "nameserver": ["223.5.5.5", "119.29.29.29"],
            "fallback": ["1.1.1.1", "8.8.8.8"],
        },
        "proxies": meow_proxies,
        "proxy-groups": meow_groups,
        "rules": [
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
            "GEOIP,CN,DIRECT",
            "MATCH,🚀 节点选择",
        ],
    }
    with open("meow.yaml", "w", encoding="utf-8") as f:
        yaml.safe_dump(meow_config, f, sort_keys=False, allow_unicode=True, default_flow_style=False)

    # 3. 输出 Base64 订阅 (sub.txt) 与明文节点 (nodes_plain.txt)
    sub_b64 = base64.b64encode("\n".join(uri_list).encode("utf-8")).decode("utf-8")
    with open("sub.txt", "w", encoding="utf-8") as f:
        f.write(sub_b64)
    with open("nodes_plain.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(uri_list))

    print(
        f"Done! singbox.json: {len(sb_tags)} nodes | "
        f"meow.yaml: {len(meow_names)} nodes (Hysteria v1 skipped) | "
        f"sub.txt (Base64): {len(uri_list)} nodes."
    )


if __name__ == "__main__":
    main()