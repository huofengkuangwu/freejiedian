import base64
import json
import re
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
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

CONCORD_TYPES = {
    "ss", "ssr", "vmess", "vless", "trojan", "hysteria", "hysteria2",
    "tuic", "anytls", "mieru", "naive", "shadowquic", "snell", "wireguard", "socks5", "http"
}


def as_list(v):
    return list(v) if isinstance(v, (list, tuple)) else ([str(v)] if v else [])


def mbps(v, default=50):
    if isinstance(v, (int, float)):
        return int(v)
    m = re.search(r"(\d+)", str(v or ""))
    return int(m.group(1)) if m else default


def split_hp(s):
    host, p = str(s).rsplit(":", 1)
    host = host.strip("[]")
    p = p.strip()
    m = re.match(r"(\d+)", p)
    return host, (int(m.group(1)) if m else 443), (p if ("-" in p or "," in p) else "")


def fmt_host(h):
    h = str(h).strip()
    return f"[{h}]" if ":" in h and not h.startswith("[") else h


def add_node(nodes, p, raw_sb=None):
    if not isinstance(p, dict):
        return
    t = str(p.get("type", "")).lower().strip()
    if t == "shadowsocks":
        t = "ss"
    if t not in CONCORD_TYPES:
        return
    srv = str(p.get("server", "")).strip()
    port = p.get("port") or p.get("port-range")
    if not srv or not port:
        return

    node = dict(p, type=t, server=srv)
    if t == "vless" and node.get("reality-opts") and not node.get("client-fingerprint"):
        node["client-fingerprint"] = "chrome"  # Concord 要求 REALITY 必须有指纹

    cred = "|".join(str(node.get(k, "")) for k in ("uuid", "password", "auth-str", "auth_str", "token", "username", "private-key"))
    key = (t, srv, str(port), cred)
    if raw_sb:
        node["_sb"] = raw_sb
    nodes[key] = node


def parse_xray(ob):
    t = {"shadowsocks": "ss"}.get(str(ob.get("protocol", "")).lower(), str(ob.get("protocol", "")).lower())
    if t not in ("vless", "vmess", "trojan", "ss"):
        return []
    st = ob.get("streamSettings") or {}
    net = {"raw": "tcp", "splithttp": "xhttp", "http": "h2"}.get(st.get("network", "tcp"), st.get("network", "tcp"))
    sec = st.get("security", "none")
    tls_s = st.get("tlsSettings") or {}
    rel_s = st.get("realitySettings") or {}
    cfg_s = rel_s if sec == "reality" else tls_s

    base = {"type": t, "udp": True}
    if t in ("vless", "vmess"):
        base["network"] = "ws" if net == "httpupgrade" else net
    elif net != "tcp":
        base["network"] = net

    if sec in ("tls", "reality") or t == "trojan":
        base["tls"] = True
        sni = cfg_s.get("serverName") or ""
        if sni:
            base["servername" if t in ("vless", "vmess") else "sni"] = sni
        if tls_s.get("allowInsecure"):
            base["skip-cert-verify"] = True
        if tls_s.get("alpn"):
            base["alpn"] = as_list(tls_s["alpn"])
        if cfg_s.get("fingerprint"):
            base["client-fingerprint"] = cfg_s["fingerprint"]
        if sec == "reality" and rel_s.get("publicKey"):
            base["reality-opts"] = {"public-key": rel_s["publicKey"], "short-id": rel_s.get("shortId", "")}

    if net in ("ws", "httpupgrade"):
        s = st.get("httpupgradeSettings" if net == "httpupgrade" else "wsSettings") or {}
        ws = {"path": s.get("path") or "/"}
        h = s.get("host") or (s.get("headers") or {}).get("Host")
        if h:
            ws["headers"] = {"Host": h}
        if net == "httpupgrade":
            ws["v2ray-http-upgrade"] = True
        base["ws-opts"] = ws
    elif net == "grpc":
        base["grpc-opts"] = {"grpc-service-name": (st.get("grpcSettings") or {}).get("serviceName", "")}
    elif net == "xhttp":
        xs = st.get("xhttpSettings") or {}
        base["xhttp-opts"] = {k: v for k, v in {
            "path": xs.get("path") or "/", "host": xs.get("host", ""), "mode": xs.get("mode", "auto")
        }.items() if v}

    out = []
    settings = ob.get("settings") or {}
    if t in ("vless", "vmess"):
        for v in settings.get("vnext", []):
            u = (v.get("users") or [{}])[0]
            n = {**base, "server": v.get("address", ""), "port": int(v.get("port", 0)), "uuid": u.get("id", "")}
            if t == "vless" and u.get("flow"):
                n["flow"] = u["flow"]
            if t == "vmess":
                n["alterId"], n["cipher"] = int(u.get("alterId", 0)), u.get("security", "auto")
            out.append(n)
    else:
        for s in settings.get("servers", []):
            n = {**base, "server": s.get("address", ""), "port": int(s.get("port", 0)), "password": s.get("password", "")}
            if t == "ss":
                n["cipher"] = s.get("method", "")
            out.append(n)
    return out


def parse_singbox(ob):
    t = str(ob.get("type", "")).lower()
    if t not in ("hysteria", "hysteria2", "vless", "vmess", "trojan", "shadowsocks", "tuic", "anytls", "naive"):
        return None
    srv, port = ob.get("server", ""), int(ob.get("server_port", 0))
    if not srv or not port:
        return None

    tls = ob.get("tls") or {}
    rel, utls, tr = tls.get("reality") or {}, tls.get("utls") or {}, ob.get("transport") or {}
    net = tr.get("type", "tcp")
    p = {"type": "ss" if t == "shadowsocks" else t, "server": srv, "port": port, "udp": True}

    if tls.get("enabled"):
        p["tls"] = True
        if tls.get("server_name"):
            p["servername" if p["type"] in ("vless", "vmess") else "sni"] = tls["server_name"]
        if tls.get("insecure"):
            p["skip-cert-verify"] = True
        if tls.get("alpn"):
            p["alpn"] = as_list(tls["alpn"])
        if utls.get("enabled") and utls.get("fingerprint"):
            p["client-fingerprint"] = utls["fingerprint"]
        if rel.get("enabled"):
            p["reality-opts"] = {"public-key": rel.get("public_key", ""), "short-id": rel.get("short_id", "")}

    if net == "ws":
        p["network"] = "ws"
        ws = {"path": tr.get("path") or "/"}
        if (tr.get("headers") or {}).get("Host"):
            ws["headers"] = {"Host": tr["headers"]["Host"]}
        p["ws-opts"] = ws
    elif net == "grpc":
        p["network"] = "grpc"
        p["grpc-opts"] = {"grpc-service-name": tr.get("service_name", "")}
    elif net != "tcp":
        p["network"] = net

    if t == "hysteria":
        p.update({"auth-str": ob.get("auth_str", ""), "up": ob.get("up_mbps", 11), "down": ob.get("down_mbps", 55), "protocol": "udp"})
    elif t == "hysteria2":
        p["password"] = ob.get("password", "")
        obfs = ob.get("obfs") or {}
        if obfs.get("type") == "salamander" and obfs.get("password"):
            p["obfs"], p["obfs-password"] = "salamander", obfs["password"]
    elif t == "shadowsocks":
        p["cipher"], p["password"] = ob.get("method", ""), ob.get("password", "")
    elif t == "trojan":
        p["password"] = ob.get("password", "")
    elif t == "vless":
        p["uuid"] = ob.get("uuid", "")
        if ob.get("flow"):
            p["flow"] = ob["flow"]
    elif t == "vmess":
        p.update({"uuid": ob.get("uuid", ""), "alterId": int(ob.get("alter_id", 0)), "cipher": ob.get("security", "auto")})
    elif t == "tuic":
        p.update({"uuid": ob.get("uuid", ""), "password": ob.get("password", ""), "congestion-controller": ob.get("congestion_control", "bbr"), "udp-relay-mode": ob.get("udp_relay_mode", "native")})
    elif t in ("anytls", "naive"):
        p["password"] = ob.get("password", "")
        if t == "naive":
            p.update({"username": ob.get("username", ""), "quic": bool(ob.get("quic", False))})
    return p


def parse_source(url, raw):
    items = []
    if url.endswith(".yaml"):
        data = yaml.safe_load(raw) or {}
        if "proxies" in data:
            for p in data["proxies"] or []:
                items.append((p, None))
        elif "/shadowquic/" in url:
            obs = ([data["outbound"]] if "outbound" in data else []) + (data.get("outbounds") or [])
            for ob in obs:
                if str(ob.get("type", "")).lower() == "shadowquic" and "addr" in ob:
                    host, port, _ = split_hp(ob["addr"])
                    p = {
                        "type": "shadowquic", "server": host, "port": port,
                        "username": ob.get("username", ""), "password": ob.get("password", ""),
                        "sni": ob.get("server-name") or ob.get("sni") or "",
                        "alpn": as_list(ob.get("alpn") or ["h3"]),
                        "congestion-controller": ob.get("congestion-control", "bbr"),
                        "udp-over-stream": bool(ob.get("over-stream", False)),
                        "zero-rtt": bool(ob.get("zero-rtt", True)),
                    }
                    items.append((p, None))
        return items

    data = json.loads(raw)
    if "/hysteria/" in url and "server" in data:
        host, port, _ = split_hp(data["server"])
        items.append(({
            "type": "hysteria", "server": host, "port": port,
            "auth-str": data.get("auth_str") or data.get("auth") or "",
            "sni": data.get("server_name", ""), "up": data.get("up_mbps", 11),
            "down": data.get("down_mbps", 55), "skip-cert-verify": bool(data.get("insecure", True)),
            "alpn": as_list(data.get("alpn") or ["h3"]), "protocol": "udp", "udp": True,
        }, None))
    elif "/hysteria2/" in url and "server" in data:
        host, port, ports = split_hp(data["server"])
        tls, obfs = data.get("tls") or {}, data.get("obfs") or {}
        p = {
            "type": "hysteria2", "server": host, "port": port, "password": data.get("auth", ""),
            "sni": tls.get("sni", ""), "skip-cert-verify": bool(tls.get("insecure", True)), "udp": True,
        }
        if ports:
            p["ports"] = ports
        if tls.get("alpn"):
            p["alpn"] = as_list(tls["alpn"])
        if obfs.get("type") == "salamander":
            pwd = (obfs.get("salamander") or {}).get("password") or obfs.get("password") or ""
            if pwd:
                p["obfs"], p["obfs-password"] = "salamander", pwd
        items.append((p, None))
    elif "/mieru/" in url:
        for prof in data.get("profiles") or []:
            u = prof.get("user") or {}
            for srv in prof.get("servers") or []:
                host = srv.get("domainName") or srv.get("ipAddress") or ""
                for pb in srv.get("portBindings") or []:
                    p = {
                        "type": "mieru", "server": host, "transport": str(pb.get("protocol", "TCP")).upper(),
                        "username": u.get("name", ""), "password": u.get("password", ""),
                        "multiplexing": "MULTIPLEXING_LOW", "handshake-mode": "HANDSHAKE_STANDARD", "udp": True,
                    }
                    if pb.get("portRange"):
                        p["port-range"] = str(pb["portRange"])
                    elif pb.get("port"):
                        p["port"] = int(pb["port"])
                    items.append((p, None))
    elif "/naiveproxy/" in url and "proxy" in data:
        u = urllib.parse.urlparse(data["proxy"])
        host = u.hostname or ""
        srv = host
        m = re.search(rf"MAP\s+{re.escape(host)}\s+([^\s,;]+)", str(data.get("host-resolver-rules", "")))
        if m:
            srv = m.group(1)
        items.append(({
            "type": "naive", "server": srv, "port": u.port or 443,
            "username": urllib.parse.unquote(u.username or ""), "password": urllib.parse.unquote(u.password or ""),
            "sni": host, "quic": u.scheme.lower() == "quic", "skip-cert-verify": False,
        }, None))
    elif "/singbox/" in url and "outbounds" in data:
        for ob in data["outbounds"]:
            p = parse_singbox(ob)
            if p:
                items.append((p, ob))
    elif "/xray/" in url and "outbounds" in data:
        for ob in data["outbounds"]:
            for p in parse_xray(ob):
                items.append((p, None))
    return items


def to_singbox(n, tag):
    if "_sb" in n:
        if (n["_sb"].get("transport") or {}).get("type") == "xhttp":
            return None
        return {**n["_sb"], "tag": tag}

    t = n["type"]
    # 官方 sing-box 不支持 mieru / shadowquic / ssr / xhttp
    if t not in ("hysteria", "hysteria2", "vless", "vmess", "trojan", "ss", "tuic", "anytls", "naive"):
        return None
    if t == "vless" and n.get("network") == "xhttp":
        return None

    ob = {"type": "shadowsocks" if t == "ss" else t, "tag": tag, "server": n["server"], "server_port": int(n["port"])}
    sni = n.get("servername") or n.get("sni") or ""
    insecure = bool(n.get("skip-cert-verify", False))

    if t == "hysteria":
        ob.update({"up_mbps": mbps(n.get("up"), 11), "down_mbps": mbps(n.get("down"), 55), "auth_str": str(n.get("auth-str") or n.get("auth_str") or ""),
                   "tls": {"enabled": True, "server_name": sni, "insecure": insecure, "alpn": as_list(n.get("alpn") or ["h3"])}})
    elif t == "hysteria2":
        ob.update({"password": str(n.get("password", "")), "tls": {"enabled": True, "server_name": sni, "insecure": insecure}})
        if n.get("alpn"):
            ob["tls"]["alpn"] = as_list(n["alpn"])
        if n.get("obfs") == "salamander" and n.get("obfs-password"):
            ob["obfs"] = {"type": "salamander", "password": n["obfs-password"]}
    elif t == "ss":
        ob.update({"method": n.get("cipher", ""), "password": n.get("password", "")})
    elif t == "naive":
        ob.update({"username": n.get("username", ""), "password": n.get("password", ""), "quic": bool(n.get("quic", False)),
                   "tls": {"enabled": True, "server_name": sni, "insecure": insecure}})  # sing-box naive 不支持 alpn
    elif t in ("trojan", "vless", "vmess", "tuic", "anytls"):
        if t in ("trojan", "anytls"):
            ob["password"] = n.get("password", "")
        elif t == "vless":
            ob["uuid"] = n.get("uuid", "")
            if n.get("flow"):
                ob["flow"] = n["flow"]
        elif t == "vmess":
            ob.update({"uuid": n.get("uuid", ""), "alter_id": int(n.get("alterId", 0)), "security": n.get("cipher", "auto")})
        elif t == "tuic":
            ob.update({"uuid": n.get("uuid", ""), "password": n.get("password", ""),
                       "congestion_control": n.get("congestion-controller", "bbr"), "udp_relay_mode": n.get("udp-relay-mode", "native")})

        if t in ("trojan", "tuic", "anytls") or n.get("tls") or n.get("reality-opts"):
            tls = {"enabled": True, "server_name": sni, "insecure": insecure}
            if n.get("alpn"):
                tls["alpn"] = as_list(n["alpn"])
            if n.get("client-fingerprint"):
                tls["utls"] = {"enabled": True, "fingerprint": n["client-fingerprint"]}
            if n.get("reality-opts"):
                tls["reality"] = {"enabled": True, "public_key": n["reality-opts"].get("public-key", ""), "short_id": n["reality-opts"].get("short-id", "")}
            ob["tls"] = tls

        net = n.get("network", "tcp")
        if net == "ws":
            ws = n.get("ws-opts") or {}
            tr = {"type": "httpupgrade" if ws.get("v2ray-http-upgrade") else "ws", "path": ws.get("path") or "/"}
            if (ws.get("headers") or {}).get("Host"):
                tr["headers"] = {"Host": ws["headers"]["Host"]}
            ob["transport"] = tr
        elif net == "grpc":
            ob["transport"] = {"type": "grpc", "service_name": (n.get("grpc-opts") or {}).get("grpc-service-name", "")}
    return ob


def to_uri(n, tag):
    t, host, port = n["type"], fmt_host(n["server"]), n.get("port", "")
    qtag = urllib.parse.quote(tag)
    sni = n.get("servername") or n.get("sni") or ""
    insecure = int(bool(n.get("skip-cert-verify", False)))
    enc = urllib.parse.urlencode

    if t == "hysteria":
        return f"hysteria://{host}:{port}?{enc({'protocol': 'udp', 'auth': n.get('auth-str') or n.get('auth_str') or '', 'peer': sni, 'insecure': insecure, 'upmbps': mbps(n.get('up'), 11), 'downmbps': mbps(n.get('down'), 55), 'alpn': (as_list(n.get('alpn')) or ['h3'])[0]})}#{qtag}"
    if t == "hysteria2":
        p = {"sni": sni, "insecure": insecure}
        if n.get("obfs") == "salamander" and n.get("obfs-password"):
            p["obfs"], p["obfs-password"] = "salamander", n["obfs-password"]
        return f"hysteria2://{urllib.parse.quote(str(n.get('password', '')))}@{host}:{port}?{enc(p)}#{qtag}"
    if t == "ss":
        info = base64.urlsafe_b64encode(f"{n.get('cipher', '')}:{n.get('password', '')}".encode()).decode().rstrip("=")
        return f"ss://{info}@{host}:{port}#{qtag}"
    if t == "trojan":
        p = {"sni": sni, "allowInsecure": insecure, "type": n.get("network", "tcp")}
        if p["type"] == "ws":
            ws = n.get("ws-opts") or {}
            p["path"] = ws.get("path") or "/"
            if (ws.get("headers") or {}).get("Host"):
                p["host"] = ws["headers"]["Host"]
        elif p["type"] == "grpc":
            p["serviceName"] = (n.get("grpc-opts") or {}).get("grpc-service-name", "")
        return f"trojan://{urllib.parse.quote(str(n.get('password', '')))}@{host}:{port}?{enc({k: v for k, v in p.items() if v != ''})}#{qtag}"
    if t == "vless":
        net = n.get("network", "tcp")
        p = {"type": "httpupgrade" if (net == "ws" and (n.get("ws-opts") or {}).get("v2ray-http-upgrade")) else net, "encryption": "none"}
        if n.get("reality-opts"):
            p.update({"security": "reality", "pbk": n["reality-opts"].get("public-key", ""), "sid": n["reality-opts"].get("short-id", "")})
        else:
            p["security"] = "tls" if n.get("tls") else "none"
        for k, v in (("sni", sni), ("fp", n.get("client-fingerprint", "")), ("flow", n.get("flow", ""))):
            if v:
                p[k] = v
        if net == "ws":
            ws = n.get("ws-opts") or {}
            p["path"] = ws.get("path") or "/"
            if (ws.get("headers") or {}).get("Host"):
                p["host"] = ws["headers"]["Host"]
        elif net == "grpc":
            p["serviceName"] = (n.get("grpc-opts") or {}).get("grpc-service-name", "")
        elif net == "xhttp":
            xs = n.get("xhttp-opts") or {}
            p["path"] = xs.get("path") or "/"
            for k in ("host", "mode"):
                if xs.get(k):
                    p[k] = xs[k]
        return f"vless://{n.get('uuid', '')}@{host}:{port}?{enc({k: v for k, v in p.items() if v != ''})}#{qtag}"
    if t == "vmess":
        ws = n.get("ws-opts") or {}
        obj = {"v": "2", "ps": tag, "add": n["server"], "port": str(port), "id": n.get("uuid", ""), "aid": str(n.get("alterId", 0)),
               "scy": n.get("cipher", "auto"), "net": n.get("network", "tcp"), "type": "none", "host": (ws.get("headers") or {}).get("Host", ""),
               "path": ws.get("path", ""), "tls": "tls" if n.get("tls") else "", "sni": sni}
        return "vmess://" + base64.b64encode(json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode()).decode()
    if t == "tuic":
        return f"tuic://{n.get('uuid', '')}:{urllib.parse.quote(str(n.get('password', '')))}@{host}:{port}?{enc({'sni': sni, 'allow_insecure': insecure, 'congestion_control': n.get('congestion-controller', 'bbr')})}#{qtag}"
    if t == "anytls":
        return f"anytls://{urllib.parse.quote(str(n.get('password', '')))}@{host}:{port}?{enc({'sni': sni, 'insecure': insecure})}#{qtag}"
    if t == "naive":
        scheme = "naive+quic" if n.get("quic") else "naive+https"
        return f"{scheme}://{urllib.parse.quote(str(n.get('username', '')))}:{urllib.parse.quote(str(n.get('password', '')))}@{host}:{port}?{enc({'sni': sni, 'padding': 1})}#{qtag}"
    return None


def fetch_one(url):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0", "Accept": "*/*"})
        with urllib.request.urlopen(req, timeout=15) as r:
            return parse_source(url, r.read().decode("utf-8", errors="ignore"))
    except Exception as e:
        print(f"[Skip] {url}: {e}")
        return []


def main():
    nodes = {}
    with ThreadPoolExecutor(max_workers=12) as pool:
        for items in pool.map(fetch_one, URLS):
            for p, raw_sb in items:
                add_node(nodes, p, raw_sb)

    concord_proxies, sb_outbounds, uris = [], [], []
    for i, n in enumerate(nodes.values(), 1):
        tag = f"Node-{i:02d}-{n['type']}"
        cp = {k: v for k, v in n.items() if k != "_sb"}
        cp["name"] = tag
        concord_proxies.append(cp)

        sb = to_singbox(n, tag)
        if sb:
            sb_outbounds.append(sb)
        uri = to_uri(n, tag)
        if uri:
            uris.append(uri)

    # 1. concord.yaml
    c_names = [p["name"] for p in concord_proxies]
    udp_names = [p["name"] for p in concord_proxies if p["type"] in ("hysteria", "hysteria2", "tuic", "shadowquic")]
    c_groups = [{"name": "🚀 节点选择", "type": "select", "proxies": (["⚡ 自动选择"] + (["🎮 UDP优选"] if udp_names else []) + ["DIRECT"] + c_names)}] if c_names else [{"name": "🚀 节点选择", "type": "select", "proxies": ["DIRECT"]}]
    if c_names:
        c_groups.append({"name": "⚡ 自动选择", "type": "url-test", "proxies": c_names, "url": "http://www.gstatic.com/generate_204", "interval": 300})
    if udp_names:
        c_groups.append({"name": "🎮 UDP优选", "type": "url-test", "proxies": udp_names, "url": "http://www.gstatic.com/generate_204", "interval": 300})

    concord_cfg = {
        "mixed-port": 7890, "allow-lan": False, "mode": "rule", "log-level": "info", "ipv6": False,
        "external-controller": "127.0.0.1:9090",
        "dns": {
            "enable": True, "listen": "127.0.0.1:1053", "enhanced-mode": "fake-ip", "fake-ip-range": "198.18.0.0/16",
            "default-nameserver": ["223.5.5.5", "119.29.29.29"], "nameserver": ["223.5.5.5", "119.29.29.29"], "fallback": ["1.1.1.1", "8.8.8.8"],
        },
        "proxies": concord_proxies,
        "proxy-groups": c_groups,
        "rules": ["IP-CIDR,127.0.0.0/8,DIRECT,no-resolve", "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
                  "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve", "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
                  "GEOIP,CN,DIRECT", "MATCH,🚀 节点选择"],
    }
    with open("concord.yaml", "w", encoding="utf-8") as f:
        yaml.safe_dump(concord_cfg, f, sort_keys=False, allow_unicode=True, default_flow_style=False)

    # 2. singbox.json
    sb_tags = [o["tag"] for o in sb_outbounds]
    sb_auto = [{"type": "urltest", "tag": "⚡ 自动选择", "outbounds": sb_tags, "url": "https://www.gstatic.com/generate_204", "interval": "3m"}] if sb_tags else []
    sb_cfg = {
        "log": {"level": "info"},
        "outbounds": [
            {"type": "selector", "tag": "🚀 节点选择", "outbounds": (["⚡ 自动选择", "direct"] + sb_tags) if sb_tags else ["direct"]},
            *sb_auto, *sb_outbounds, {"type": "direct", "tag": "direct"}, {"type": "block", "tag": "block"},
        ],
        "route": {"final": "🚀 节点选择"},
    }
    with open("singbox.json", "w", encoding="utf-8") as f:
        json.dump(sb_cfg, f, indent=2, ensure_ascii=False)

    # 3. 通用格式 (Base64 + 明文链接)
    with open("sub.txt", "w", encoding="utf-8") as f:
        f.write(base64.b64encode("\n".join(uris).encode()).decode())
    with open("nodes_plain.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(uris))

    print(f"Done! concord.yaml: {len(c_names)} | singbox.json: {len(sb_tags)} | sub.txt/plain: {len(uris)}")


if __name__ == "__main__":
    main()