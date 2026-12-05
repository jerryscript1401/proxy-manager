"""Parse subscription formats and render client-supported node types."""
import base64
import binascii
import json
import re
from urllib.parse import parse_qs, unquote, urlsplit

import yaml


def decode64(value):
    data = "".join(value.split()).encode("ascii")
    return base64.b64decode(data + b"=" * (-len(data) % 4), altchars=b"-_", validate=True).decode("utf-8")


def uri_node(line):
    scheme, _, rest = line.partition("://")
    if scheme == "vmess":
        config = json.loads(decode64(rest))
        if not isinstance(config, dict):
            raise ValueError
        node = {
            "name": config.get("ps") or config.get("add"), "type": scheme,
            "server": config.get("add"), "port": int(config["port"]),
            "uuid": config["id"], "alterId": int(config.get("aid") or 0),
            "cipher": config.get("scy") or "auto",
            "tls": config.get("tls") == "tls",
        }
        network = config.get("net") or "tcp"
        if network != "tcp":
            node["network"] = network
        if config.get("sni"):
            node["servername"] = config["sni"]
        if network == "ws":
            node["ws-opts"] = {"path": config.get("path") or "/", "headers": {"Host": config.get("host") or node["server"]}}
        if network == "grpc":
            node["grpc-opts"] = {"grpc-service-name": config.get("path", "")}
        return node
    if scheme == "ss":
        payload, _, label = rest.partition("#")
        address, _, query = payload.partition("?")
        if "@" not in address:
            address = decode64(unquote(address))
        auth, host = address.rsplit("@", 1)
        auth = unquote(auth)
        if ":" not in auth:
            auth = decode64(auth)
        cipher, password = auth.split(":", 1)
        url = urlsplit("ss://" + host.rstrip("/"))
        node = {"name": unquote(label) or url.hostname, "type": scheme, "server": url.hostname,
                "port": url.port, "cipher": cipher, "password": password}
        plugin = parse_qs(query).get("plugin", [""])[0]
        if plugin:
            name, *options = plugin.split(";")
            node["plugin"] = {"obfs-local": "obfs", "simple-obfs": "obfs"}.get(name, name)
            node["plugin-opts"] = {}
            for option in options:
                key, flag, value = option.partition("=")
                key = {"obfs": "mode", "obfs-host": "host"}.get(key, key)
                if key:
                    node["plugin-opts"][key] = value if flag else True
        return node
    if scheme not in {"trojan", "vless", "hysteria2", "hy2", "tuic", "socks5", "http", "https"}:
        raise ValueError
    url = urlsplit(line)
    opts = {key: values[0] for key, values in parse_qs(url.query).items()}
    kind = {"hy2": "hysteria2", "https": "http"}.get(scheme, scheme)
    node = {"name": unquote(url.fragment) or url.hostname, "type": kind,
            "server": url.hostname, "port": url.port or (443 if scheme == "https" else 80 if scheme == "http" else None)}
    user = unquote(url.username or "")
    if kind in {"trojan", "hysteria2"}:
        node["password"] = user
    elif kind in {"vless", "tuic"}:
        node["uuid"] = user
    if kind == "tuic":
        node["password"] = unquote(url.password or "")
        for key in ("congestion_control", "udp_relay_mode"):
            if key in opts:
                node[key.replace("_", "-")] = opts[key]
    if kind in {"socks5", "http"} and user:
        node.update(username=user, password=unquote(url.password or ""))
    if kind in {"trojan", "vless"}:
        network = opts.get("type", "tcp")
        if network != "tcp":
            node["network"] = network
        if network == "ws":
            node["ws-opts"] = {"path": opts.get("path", "/"), "headers": {"Host": opts.get("host", url.hostname)}}
        if network == "grpc":
            node["grpc-opts"] = {"grpc-service-name": opts.get("serviceName", "")}
    if opts.get("security") in {"tls", "reality"} or scheme == "https":
        node["tls"] = True
    if opts.get("security") == "reality":
        node["reality-opts"] = {"public-key": opts["pbk"], "short-id": opts.get("sid", "")}
    if "fp" in opts:
        node["client-fingerprint"] = opts["fp"]
    if "sni" in opts:
        node["servername" if kind == "vless" else "sni"] = opts["sni"]
    if opts.get("insecure") == "1" or opts.get("allowInsecure") == "1":
        node["skip-cert-verify"] = True
    if kind == "hysteria2" and opts.get("obfs") == "salamander":
        node.update(obfs="salamander", **{"obfs-password": opts.get("obfs-password", "")})
    if kind == "vless" and opts.get("flow"):
        node["flow"] = opts["flow"]
    return node


def surge_node(body):
    """Translate a conservative subset while keeping original Surge options."""
    parts = [part.strip() for part in body.split(",")]
    if len(parts) < 3:
        return None
    kind, host, port, *extra = parts
    kind = {"https": "http", "socks5-tls": "socks5"}.get(kind, kind)
    if kind not in {"ss", "trojan", "http", "socks5", "vmess", "hysteria2"}:
        return None
    options = dict(part.split("=", 1) for part in extra if "=" in part)
    if set(options) - {"encrypt-method", "password", "username", "sni", "tls", "skip-cert-verify",
                       "udp-relay", "vmess-aead", "ws", "ws-path", "ws-headers"}:
        return None
    if any(option and "=" not in option for option in extra):
        return None
    try:
        proxy = {"type": kind, "server": host, "port": int(port)}
    except ValueError:
        return None
    for old, new in {"encrypt-method": "cipher", "password": "password", "username": "username",
                     "sni": "sni" if kind in {"trojan", "hysteria2"} else "servername"}.items():
        if old in options:
            proxy[new] = options[old]
    if kind == "vmess":
        proxy.update(uuid=proxy.pop("username", ""), alterId=0 if options.get("vmess-aead", "true") == "true" else 16, cipher="auto")
    if options.get("ws") == "true":
        headers = dict(item.split(":", 1) for item in options.get("ws-headers", "").split("|") if ":" in item)
        proxy.update(network="ws", **{"ws-opts": {"path": options.get("ws-path", "/"), "headers": headers}})
    if options.get("tls") == "true" or parts[0] in {"https", "socks5-tls"}:
        proxy["tls"] = True
    for old, new in (("skip-cert-verify", "skip-cert-verify"), ("udp-relay", "udp")):
        if old in options:
            proxy[new] = options[old] == "true"
    return proxy


def plausible(proxy):
    return (isinstance(proxy, dict) and isinstance(proxy.get("name"), str)
            and isinstance(proxy.get("server"), str) and proxy["server"]
            and type(proxy.get("port")) is int and 0 < proxy["port"] < 65536
            and isinstance(proxy.get("type"), str))


def parse_nodes(content):
    content = content.strip().lstrip("\ufeff")
    try:
        decoded = decode64(content)
        if "://" in decoded:
            content = decoded
    except (UnicodeError, binascii.Error, ValueError):
        pass
    if re.search(r"(?m)^\s*proxies\s*:", content) or content.startswith("{"):
        try:
            # Disallow anchors so a subscription cannot expand aliases or carry cycles.
            if any(isinstance(token, (yaml.tokens.AnchorToken, yaml.tokens.AliasToken))
                   for token in yaml.scan(content, Loader=yaml.SafeLoader)):
                raise ValueError("订阅 YAML 不支持锚点和别名")
            root = yaml.safe_load(content)
            if isinstance(root, dict) and isinstance(root.get("proxies"), list):
                return [{"name": proxy["name"], "mihomo": proxy}
                        for proxy in root["proxies"] if plausible(proxy)]
        except (yaml.YAMLError, RecursionError):
            raise ValueError("无效的 Mihomo YAML") from None
    nodes = []
    has_sections = bool(re.search(r"(?m)^\s*\[[^\n]+\]\s*$", content))
    in_proxy = not has_sections
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "//", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            in_proxy = line.lower() == "[proxy]"
            continue
        if not in_proxy:
            continue
        if "://" in line and " " not in line.partition("://")[0]:
            try:
                proxy = uri_node(line)
                if plausible(proxy):
                    nodes.append({"name": proxy["name"], "mihomo": proxy})
            except (ValueError, UnicodeError, binascii.Error, TypeError, KeyError, AttributeError):
                continue
        elif "=" in line:
            name, body = (part.strip() for part in line.split("=", 1))
            parts = [part.strip() for part in body.split(",", 3)]
            if len(parts) < 3 or not parts[0] or not parts[1] or not parts[2].isdigit():
                continue
            port = int(parts[2]) if len(parts[2]) <= 5 else 0
            if not 0 < port < 65536:
                continue
            proxy = surge_node(body)
            if proxy:
                proxy["name"] = name
            nodes.append({"name": name, "surge": body, "mihomo": proxy})
    return nodes


def to_surge(node):
    if node.get("surge"):
        return node["surge"]
    proxy = node.get("mihomo") or {}
    kind = proxy.get("type")
    if kind not in {"ss", "trojan", "http", "socks5", "vmess", "hysteria2"}:
        return None
    if proxy.get("plugin") or proxy.get("reality-opts") or proxy.get("obfs"):
        return None
    network = proxy.get("network", "tcp")
    if network not in {"tcp", "ws"} or (network == "ws" and kind != "vmess"):
        return None
    if kind in {"http", "socks5"} and proxy.get("tls"):
        kind = {"http": "https", "socks5": "socks5-tls"}[kind]
    parts = [kind, proxy["server"], proxy["port"]]
    if any(re.search(r"[,\r\n]", str(value)) for value in parts):
        return None

    def option(key, value):
        if value is None or value == "":
            return
        if isinstance(value, bool):
            value = str(value).lower()
        if re.search(r"[,\r\n]", str(value)):
            raise ValueError
        parts.append(f"{key}={value}")

    try:
        if kind == "ss":
            option("encrypt-method", proxy.get("cipher"))
        if kind == "vmess":
            if proxy.get("alterId", 0) != 0:
                return None
            option("username", proxy.get("uuid"))
            option("vmess-aead", True)
        else:
            option("username", proxy.get("username"))
        option("password", proxy.get("password"))
        option("sni", proxy.get("sni") or proxy.get("servername"))
        option("skip-cert-verify", proxy.get("skip-cert-verify"))
        if kind == "vmess" and proxy.get("tls"):
            option("tls", True)
        if kind in {"ss", "socks5", "socks5-tls", "vmess"}:
            option("udp-relay", proxy.get("udp"))
        if network == "ws":
            opts = proxy.get("ws-opts", {})
            if set(opts) - {"path", "headers"}:
                return None
            option("ws", True)
            option("ws-path", opts.get("path"))
            headers = opts.get("headers", {})
            option("ws-headers", "|".join(f"{key}:{value}" for key, value in headers.items()))
    except (ValueError, TypeError, AttributeError):
        return None
    return ", ".join(map(str, parts))
