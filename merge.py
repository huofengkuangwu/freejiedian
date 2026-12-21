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
                    ptype = p.get("type")
                    server = str(p.get("server", "")).strip()
                    port = int(p.get("port", 0))
                    if ptype == "hysteria":
                        auth = p.get("auth-str", "")
                        key = ("hysteria", server, port, auth)
                        nodes[key] = {
                            "type": "hysteria",
                            "server": server,
                            "port": port,
                            "auth": auth,
                            "sni": p.get("sni", ""),
                            "up": parse_mbps(p.get("up"), 11),
                            "down": parse_mbps(p.get("down"), 55),
                            "insecure": bool(p.get("skip-cert-verify", True)),
                            "alpn": p.get("alpn", ["h3"])[0] if p.get("alpn") else "h3",
                        }
                    elif ptype == "hysteria2":
                        pwd = p.get("password", "")
                        key = ("hysteria2", server, port, pwd)
                        nodes[key] = {
                            "type": "hysteria2",
                            "server": server,
                            "port": port,
                            "password": pwd,
                            "sni": p.get("sni", ""),
                            "insecure": bool(p.get("skip-cert-verify", True)),
                        }
            except Exception as e:
                print(f"[YAML Error] {url}: {e}")

        elif url.endswith(".json"):
            try:
                data = json.loads(raw)
                if "/hysteria/" in url and "server" in data:
                    host, port = data["server"].rsplit(":", 1)
                    host = host.strip("[]")
                    port = int(port)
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
                    host, port = data["server"].rsplit(":", 1)
                    host = host.strip("[]")
                    port = int(port)
                    pwd = data.get("auth", "")
                    tls = data.get("tls", {})
                    key = ("hysteria2", host, port, pwd)
                    nodes[key] = {
                        "type": "hysteria2",
                        "server": host,
                        "port": port,
                        "password": pwd,
                        "sni": tls.get("sni", ""),
                        "insecure": bool(tls.get("insecure", True)),
                    }
                elif "/singbox/" in url and "outbounds" in data:
                    for ob in data["outbounds"]:
                        if ob.get("type") in ("hysteria", "hysteria2", "vless", "vmess", "trojan", "shadowsocks"):
                            ob_copy = dict(ob)
                            cred = str(ob_copy.get("password") or ob_copy.get("uuid") or ob_copy.get("auth_str"))
                            key = (ob_copy.get("type"), ob_copy.get("server"), ob_copy.get("server_port"), cred)
                            nodes[key] = {"type": "raw_singbox", "outbound": ob_copy}
            except Exception as e:
                print(f"[JSON Error] {url}: {e}")

    singbox_outbounds = []
    uri_list = []

    for i, (_, n) in enumerate(nodes.items(), 1):
        tag = f"Node-{i:02d}-{n.get('type', 'proxy')}"
        if n["type"] == "hysteria":
            singbox_outbounds.append({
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
                }
            })
            q = urllib.parse.urlencode({
                "protocol": "udp",
                "auth": n["auth"],
                "peer": n["sni"],
                "insecure": int(n["insecure"]),
                "upmbps": n["up"],
                "downmbps": n["down"],
                "alpn": n["alpn"],
            })
            uri_list.append(f"hysteria://{format_host(n['server'])}:{n['port']}?{q}#{urllib.parse.quote(tag)}")

        elif n["type"] == "hysteria2":
            singbox_outbounds.append({
                "type": "hysteria2",
                "tag": tag,
                "server": n["server"],
                "server_port": n["port"],
                "password": n["password"],
                "tls": {
                    "enabled": True,
                    "server_name": n["sni"],
                    "insecure": n["insecure"],
                }
            })
            q = urllib.parse.urlencode({
                "sni": n["sni"],
                "insecure": int(n["insecure"]),
            })
            uri_list.append(f"hysteria2://{urllib.parse.quote(n['password'])}@{format_host(n['server'])}:{n['port']}?{q}#{urllib.parse.quote(tag)}")

        elif n["type"] == "raw_singbox":
            ob = n["outbound"]
            ob["tag"] = tag
            singbox_outbounds.append(ob)

    tags = [o["tag"] for o in singbox_outbounds]

    singbox_config = {
        "log": {"level": "info"},
        "outbounds": [
            {"type": "selector", "tag": "🚀 节点选择", "outbounds": ["⚡ 自动选择", "direct"] + tags},
            {"type": "urltest", "tag": "⚡ 自动选择", "outbounds": tags, "url": "https://www.gstatic.com/generate_204", "interval": "3m"},
            *singbox_outbounds,
            {"type": "direct", "tag": "direct"},
            {"type": "block", "tag": "block"}
        ],
        "route": {"final": "🚀 节点选择"}
    }

    with open("singbox.json", "w", encoding="utf-8") as f:
        json.dump(singbox_config, f, indent=2, ensure_ascii=False)

    sub_b64 = base64.b64encode("\n".join(uri_list).encode("utf-8")).decode("utf-8")
    with open("sub.txt", "w", encoding="utf-8") as f:
        f.write(sub_b64)
    with open("nodes_plain.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(uri_list))


    print(f"Done! Generated {len(tags)} nodes.")

if __name__ == "__main__":
    main()
