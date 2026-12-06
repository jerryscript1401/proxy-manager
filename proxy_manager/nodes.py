"""Parse subscription formats and render client-supported node types."""
import base64
import binascii
import ipaddress
import json
import re
from urllib.parse import parse_qs, unquote, urlsplit

import yaml

from .ech import ECHError, ECHLookup, inline_ech_config


# Increment when existing source snapshots need to be parsed again.
PARSER_VERSION = 1
TEXT_FIELDS = {"password", "username", "uuid", "cipher", "token", "psk", "obfs-password", "short-id"}


class SubscriptionLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        # YAML 1.1 treats some bare passwords as booleans or octal numbers.
        if not isinstance(node, yaml.MappingNode):
            return super().construct_mapping(node, deep=deep)
        for key, value in node.value:
            if (isinstance(key, yaml.ScalarNode) and key.value in TEXT_FIELDS
                    and isinstance(value, yaml.ScalarNode) and value.tag in {
                        "tag:yaml.org,2002:bool", "tag:yaml.org,2002:int", "tag:yaml.org,2002:float",
                    }):
                value.tag = "tag:yaml.org,2002:str"
        return super().construct_mapping(node, deep=deep)


def decode64(value):
    data = "".join(value.split()).encode("ascii")
    return base64.b64decode(data + b"=" * (-len(data) % 4), altchars=b"-_", validate=True).decode("utf-8")


def uri_node(line):
    scheme, _, rest = line.partition("://")
    scheme = scheme.lower()
    if scheme == "vmess" and "@" not in rest.split("?", 1)[0].split("#", 1)[0]:
        encoded, separator, label = rest.partition("#")
        encoded, query_sep, query = encoded.partition("?")
        decoded = decode64(unquote(encoded))
        if not decoded.lstrip().startswith("{"):
            if "@" not in decoded:
                raise ValueError
            # Shadowrocket encodes the URI authority rather than a JSON object.
            return uri_node("vmess://" + decoded + (query_sep + query if query_sep else "") + (separator + label if separator else ""))
        config = json.loads(decoded)
        node = {
            "name": unquote(label) or config.get("ps") or config.get("add"), "type": scheme,
            "server": config.get("add"), "port": int(config["port"]),
            "uuid": config["id"], "alterId": int(config.get("aid") or 0),
            "cipher": config.get("scy") or "auto",
            "tls": config.get("tls") in ("tls", "true", True),
        }
        if config.get("sni"):
            node["servername"] = config["sni"]
        network = config.get("net") or "tcp"
        if network == "httpupgrade":
            node.update(network="ws", **{"ws-opts": {"path": config.get("path") or "/",
                        "headers": {"Host": config.get("host") or node["server"]}, "v2ray-http-upgrade": True}})
            return node
        if network not in {"tcp", "raw"}:
            node["network"] = network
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
    if scheme not in {"vmess", "trojan", "vless", "hysteria2", "hy2", "tuic", "anytls", "snell", "ssh", "socks5", "http", "https"}:
        raise ValueError
    url = urlsplit(scheme + "://" + rest)
    opts = {key: values[0] for key, values in parse_qs(url.query).items()}
    kind = {"hy2": "hysteria2", "https": "http"}.get(scheme, scheme)
    ports = opts.get("mport") if kind in {"hysteria2", "tuic"} else None
    default_ports = {"https": 443, "http": 80, "ssh": 22, "hysteria2": 443, "anytls": 443}
    host = url.hostname
    try:
        port = url.port
    except ValueError:
        # Hysteria URI authorities can contain a port list or range.
        port_list = url.netloc.rsplit("@", 1)[-1].rsplit(":", 1)[-1]
        if kind != "hysteria2" or not re.fullmatch(r"[0-9]{1,5}(?:[-,][0-9]{1,5})+", port_list):
            raise
        ports = ports or port_list
        port = int(re.split("[-,]", port_list, maxsplit=1)[0])
    node = {"name": unquote(url.fragment) or host, "type": kind, "server": host,
            "port": port if port is not None else default_ports.get(scheme) or default_ports.get(kind)}
    user = unquote(url.username or "")
    password = unquote(url.password) if url.password is not None else None
    if kind in {"trojan", "hysteria2", "anytls"}:
        node["password"] = user if password is None else f"{user}:{password}"
    elif kind == "vless":
        node["uuid"] = user
    elif kind == "vmess":
        node.update(uuid=password if password is not None else user,
                    cipher=opts.get("scy") or opts.get("method") or opts.get("encryption")
                    or (user if password is not None else "auto"),
                    alterId=int(opts.get("alterId") or opts.get("aid") or 0))
    elif kind == "tuic":
        node.update({"token": user} if password is None else {"uuid": user, "password": password})
        if "congestion_control" in opts:
            node["congestion-controller"] = opts["congestion_control"]
        if "udp_relay_mode" in opts:
            node["udp-relay-mode"] = opts["udp_relay_mode"]
    elif kind == "snell":
        node.update(psk=user if password is None else f"{user}:{password}", version=int(opts.get("version", 4)))
        if opts.get("obfs"):
            node["obfs-opts"] = {"mode": opts["obfs"], "host": opts.get("obfs-host", "")}
    elif user:
        node.update(username=user, password=password or "")
        if kind == "ssh" and opts.get("hk"):
            node["host-key"] = [opts["hk"]]
    if kind in {"vmess", "trojan", "vless"}:
        network = opts.get("type") or opts.get("network") or opts.get("obfs") or "tcp"
        if kind == "vmess" and network in {"websocket", "webSocket"}:
            network = "ws"
        if network == "httpupgrade":
            node.update(network="ws", **{"ws-opts": {
                "path": opts.get("path", "/"), "headers": {"Host": opts.get("host", host)}, "v2ray-http-upgrade": True,
            }})
        elif network == "ws":
            node.update(network=network, **{"ws-opts": {"path": opts.get("path", "/"), "headers": {"Host": opts.get("host") or opts.get("obfsParam") or host}}})
        elif network == "grpc":
            node.update(network=network, **{"grpc-opts": {"grpc-service-name": opts.get("serviceName", "")}})
        elif network in {"xhttp", "splithttp"}:
            node.update(network="xhttp", **{"xhttp-opts": {key: opts[key] for key in ("path", "host", "mode") if key in opts}})
        elif network not in {"tcp", "raw"}:
            node["network"] = network
    security = opts.get("security", "tls" if scheme == "https" else "none")
    if kind == "vless" and security not in {"none", "tls", "reality"}:
        raise ValueError
    if security in {"tls", "reality"} or scheme == "https" or (kind == "vmess" and opts.get("tls") == "1"):
        node["tls"] = True
    if security == "reality":
        node["reality-opts"] = {"public-key": opts["pbk"], "short-id": opts.get("sid", "")}
        if opts.get("pqv"):
            node["reality-opts"]["mldsa65-verify"] = opts["pqv"]
    if "fp" in opts:
        node["client-fingerprint"] = opts["fp"]
    sni = opts.get("sni") or opts.get("peer")
    if sni:
        node["servername" if kind in {"vmess", "vless"} else "sni"] = sni
    if opts.get("alpn"):
        node["alpn"] = [option for item in re.split(r"[,|]", opts["alpn"]) if (option := item.strip())]
    if pin := opts.get("pinSHA256") or opts.get("pcs"):
        node["fingerprint"] = pin
    if opts.get("vcn"):
        node["name-cert-verify"] = opts["vcn"]
    if any(opts.get(key) in {"1", "true"} for key in ("insecure", "allowInsecure")):
        node["skip-cert-verify"] = True
    if ports:
        node["ports"] = ports
    if kind == "hysteria2" and opts.get("obfs"):
        node.update(obfs=opts["obfs"], **{"obfs-password": opts.get("obfs-password", "")})
    if kind == "vless":
        for key in ("flow", "encryption"):
            if opts.get(key):
                node[key] = opts[key]
        if node.get("network") == "grpc":
            for uri_key, key in (("authority", "grpc-authority"), ("mode", "grpc-mode")):
                if opts.get(uri_key) and opts[uri_key] != "gun":
                    node["grpc-opts"][key] = opts[uri_key]
        if node.get("network") == "xhttp" and opts.get("extra"):
            extra = json.loads(opts["extra"])
            if not isinstance(extra, dict):
                raise ValueError
            # Keep client-specific settings visible to the exporter: an unknown
            # option must not become a different Surge transport.
            node["xhttp-opts"].update({XHTTP_URI_KEYS.get(key, key): value for key, value in extra.items()})
    return node


def split_surge_options(body):
    fields = []
    start = 0
    quoted = escape = False
    for index, char in enumerate(body):
        if escape:
            escape = False
        elif quoted and char == "\\":
            escape = True
        elif char == '"':
            quoted = not quoted
        elif char == "," and not quoted:
            fields.append(body[start:index].strip())
            start = index + 1
    if quoted or escape:
        raise ValueError
    fields.append(body[start:].strip())
    return fields


def surge_node(body):
    """Translate a conservative subset while keeping original Surge options."""
    try:
        parts = split_surge_options(body)
    except ValueError:
        return None
    if len(parts) < 3:
        return None
    kind, host, port, *extra = parts
    kind = {"https": "http", "socks5-tls": "socks5"}.get(kind, kind)
    if kind not in {"ss", "trojan", "http", "socks5", "vmess", "hysteria2", "anytls"}:
        return None
    options = {}
    for part in extra:
        key, separator, value = part.partition("=")
        if not separator:
            return None
        value = value.strip()
        try:
            options[key.strip()] = json.loads(value) if value.startswith('"') else value
        except ValueError:
            return None
    if set(options) - {"encrypt-method", "password", "username", "sni", "tls", "skip-cert-verify",
                       "udp-relay", "vmess-aead", "ws", "ws-path", "ws-headers", "ws-http-upgrade",
                       "alpn", "server-cert-verify-name", "server-cert-fingerprint-sha256"}:
        return None
    try:
        proxy = {"type": kind, "server": host, "port": int(port)}
    except ValueError:
        return None
    for old, new in {"encrypt-method": "cipher", "password": "password", "username": "username",
                     "sni": "sni" if kind in {"trojan", "hysteria2", "anytls"} else "servername",
                     "server-cert-verify-name": "name-cert-verify", "server-cert-fingerprint-sha256": "fingerprint"}.items():
        if old in options:
            proxy[new] = options[old]
    if kind == "vmess":
        cipher = {"chacha20-ietf-poly1305": "chacha20-poly1305"}.get(proxy.get("cipher"), proxy.get("cipher", "auto"))
        proxy.update(uuid=proxy.pop("username", ""), alterId=0 if options.get("vmess-aead", "false") == "true" else 1, cipher=cipher)
    if kind == "anytls" and proxy.get("sni") == "off":
        verify_name = proxy.get("name-cert-verify") or host
        try:
            proxy["sni"] = str(ipaddress.ip_address(verify_name.strip("[]")))
        except ValueError:
            return None
    if options.get("alpn"):
        proxy["alpn"] = [value.strip() for value in options["alpn"].split(",")]
    if options.get("ws") == "true":
        headers = dict(item.split(":", 1) for item in options.get("ws-headers", "").split("|") if ":" in item)
        proxy.update(network="ws", **{"ws-opts": {"path": options.get("ws-path", "/"), "headers": headers}})
        if options.get("ws-http-upgrade") == "true":
            proxy["ws-opts"]["v2ray-http-upgrade"] = True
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
            root = yaml.load(content, Loader=SubscriptionLoader)
            if isinstance(root, dict) and isinstance(root.get("proxies"), list):
                nodes = []
                for proxy in root["proxies"]:
                    if not isinstance(proxy, dict):
                        continue
                    kind = proxy.get("type")
                    port = proxy.get("port")
                    if isinstance(kind, str):
                        proxy["type"] = kind.strip().lower()
                    if isinstance(port, str) and re.fullmatch(r"[0-9]{1,5}", port.strip()):
                        proxy["port"] = int(port)
                    if plausible(proxy):
                        nodes.append({"name": proxy["name"], "mihomo": proxy})
                return nodes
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
            if len(parts) < 3 or not parts[0] or parts[0].lower() == "external" or not parts[1] or not parts[2].isdigit():
                continue
            port = int(parts[2]) if len(parts[2]) <= 5 else 0
            if not 0 < port < 65536:
                continue
            proxy = surge_node(body)
            if proxy:
                proxy["name"] = name
            nodes.append({"name": name, "surge": body, "mihomo": proxy})
    return nodes


# Surge fields documented under the respective protocol. Client-specific options
# that change the transport or verification must be mapped or left to Mihomo.
SURGE_TRANSPORTS = {
    "vless": {"tcp", "ws", "grpc", "xhttp"},
    "vmess": {"tcp", "ws"},
    "trojan": {"tcp", "ws"},
}
SURGE_KINDS = {"ss", "trojan", "http", "socks5", "vmess", "hysteria2", "vless", "tuic", "anytls", "snell", "ssh"}
SURGE_SS_CIPHERS = {
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
    "rc4", "rc4-md5", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
    "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "salsa20", "chacha20", "chacha20-ietf", "none",
}

# For XHTTP the same option has different names in Mihomo, Xray share
# links, and Surge profiles.
XHTTP_OPTIONS = (
    ("x-padding-bytes", "xPaddingBytes", "padding-bytes"),
    ("x-padding-obfs-mode", "xPaddingObfsMode", "padding-obfs"),
    ("x-padding-key", "xPaddingKey", "padding-key"),
    ("x-padding-header", "xPaddingHeader", "padding-header"),
    ("x-padding-placement", "xPaddingPlacement", "padding-placement"),
    ("x-padding-method", "xPaddingMethod", "padding-method"),
    ("uplink-http-method", "uplinkHTTPMethod", "uplink-method"),
    ("session-placement", "sessionPlacement", "session-placement"),
    ("session-key", "sessionKey", "session-key"),
    ("session-table", "sessionIDTable", "session-table"),
    ("session-length", "sessionIDLength", "session-length"),
    ("seq-placement", "seqPlacement", "seq-placement"),
    ("seq-key", "seqKey", "seq-key"),
    ("uplink-data-placement", "uplinkDataPlacement", "uplink-data-placement"),
    ("uplink-data-key", "uplinkDataKey", "uplink-data-key"),
    ("uplink-chunk-size", "uplinkChunkSize", "uplink-chunk-size"),
    ("no-grpc-header", "noGRPCHeader", "no-grpc-header"),
    ("sc-max-each-post-bytes", "scMaxEachPostBytes", "max-each-post-bytes"),
    ("sc-min-posts-interval-ms", "scMinPostsIntervalMs", "min-posts-interval"),
)
XHTTP_URI_KEYS = {uri: mihomo for mihomo, uri, _ in XHTTP_OPTIONS}


class UnsupportedSurgeOption(ValueError):
    """A fixed diagnostic key that is safe to display in the preview."""


def option_enabled(value):
    if isinstance(value, str) and value.strip().lower() in {"false", "0", "f"}:
        return False
    return bool(value)


def header_pairs(headers):
    if any(":" in key or "|" in key or "|" in value for key, value in headers.items()):
        raise UnsupportedSurgeOption("headers")
    return "|".join(f"{key}:{value}" for key, value in headers.items())


def surge_transport(proxy, kind, reality):
    network = (proxy.get("network") or "tcp").strip().lower()
    network = {"raw": "tcp", "websocket": "ws"}.get(network, network)
    if kind == "anytls" and network == "tls":
        network = "tcp"
    upgrade = network == "httpupgrade"
    if upgrade:
        network = "ws"
    if network not in SURGE_TRANSPORTS.get(kind, {"tcp"}):
        raise UnsupportedSurgeOption("transport")
    if kind == "vless":
        flow = proxy.get("flow") or ""
        encrypted = proxy.get("encryption") not in (None, "", "none")
        if (flow not in ("", "xtls-rprx-vision", "xtls-rprx-vision-udp443")
                or proxy.get("packet-encoding") not in (None, "", "xudp")):
            raise ValueError
        if flow and (network == "grpc" or (not encrypted and (network != "tcp" or not (reality or proxy.get("tls"))))):
            raise ValueError
    if network == "ws":
        opts = proxy.get("ws-opts") or {}
        known = {"path", "headers", "v2ray-http-upgrade", "max-early-data", "early-data-header-name"}
        if (reality or any(value for key, value in opts.items() if key not in known)
                or (opts.get("max-early-data") and not (upgrade or opts.get("v2ray-http-upgrade")))):
            raise UnsupportedSurgeOption("websocket")
        return {
            "ws": True, "ws-path": opts.get("path"),
            "ws-headers": header_pairs(opts.get("headers") or {}),
            "ws-http-upgrade": True if upgrade or opts.get("v2ray-http-upgrade") else None,
        }
    if network == "grpc":
        opts = proxy.get("grpc-opts") or {}
        names = {"grpc-service-name", "grpc-authority", "grpc-mode"}
        if not (reality or proxy.get("tls")) or any(value for key, value in opts.items() if key not in names):
            raise UnsupportedSurgeOption("grpc")
        return {"grpc": True, **{key: value for key, value in opts.items() if key in names}}
    if network == "xhttp":
        opts = proxy.get("xhttp-opts") or {}
        fields = {mihomo: surge for mihomo, _, surge in XHTTP_OPTIONS}
        if any(value for key, value in opts.items() if key not in {"path", "host", "mode", "headers"} and key not in fields):
            raise UnsupportedSurgeOption("xhttp")
        return {
            "xhttp": True, "xhttp-path": opts.get("path"), "xhttp-host": opts.get("host"),
            "xhttp-mode": opts.get("mode"), "xhttp-headers": header_pairs(opts.get("headers") or {}),
            **{f"xhttp-{fields[key]}": value for key, value in opts.items() if key in fields},
        }
    return {}


def surge_quic(proxy):
    options = {}
    if proxy.get("ports"):
        ports = re.split(r"[,;]", str(proxy["ports"]))
        for item in ports:
            if not re.fullmatch(r"[0-9]{1,5}(?:-[0-9]{1,5})?", item.strip()):
                raise ValueError
            ends = list(map(int, item.strip().split("-")))
            if not 1 <= ends[0] <= ends[-1] <= 65535:
                raise ValueError
        options["port-hopping"] = ";".join(item.strip() for item in ports)
    if proxy.get("hop-interval"):
        interval = str(proxy["hop-interval"])
        if not interval.isascii() or not interval.isdecimal() or len(interval) > 9 or int(interval) < 1:
            raise ValueError
        options["port-hopping-interval"] = interval
    return options


def surge_auth(proxy, kind):
    password = proxy.get("password")
    if kind == "ss":
        cipher = proxy.get("cipher")
        if cipher not in SURGE_SS_CIPHERS or (cipher != "none" and not password):
            raise ValueError
        options = {"encrypt-method": cipher, "password": password, "udp-port": proxy.get("udp-port")}
        if proxy.get("plugin"):
            obfs = proxy.get("plugin-opts") or {}
            if proxy["plugin"] != "obfs" or obfs.get("mode") not in {"http", "tls"} or set(obfs) - {"mode", "host", "uri"}:
                raise ValueError
            options.update({"obfs": obfs["mode"], "obfs-host": obfs.get("host"), "obfs-uri": obfs.get("uri")})
        return kind, options
    if kind == "vmess":
        cipher = (proxy.get("cipher") or "auto").strip().lower()
        aid = proxy.get("alterId")
        if aid is None or aid == "":
            aid = 0
        if not proxy.get("uuid"):
            raise UnsupportedSurgeOption("uuid")
        if not re.fullmatch(r"[0-9]{1,5}", str(aid)) or int(aid) > 65535:
            raise UnsupportedSurgeOption("alter_id")
        # VMess servers read the client's cipher from its request. Keep the
        # previous AES-GCM fallback for none/zero, which Surge cannot declare.
        ciphers = {
            "auto": None, "none": "aes-128-gcm", "zero": "aes-128-gcm",
            "aes-128-gcm": "aes-128-gcm", "chacha20-poly1305": "chacha20-ietf-poly1305",
            "chacha20-ietf-poly1305": "chacha20-ietf-poly1305",
        }
        if cipher not in ciphers:
            raise UnsupportedSurgeOption("cipher")
        return kind, {"username": proxy["uuid"], "vmess-aead": int(aid) == 0, "encrypt-method": ciphers[cipher]}
    if kind == "vless":
        encryption = proxy.get("encryption")
        if not proxy.get("uuid") or (encryption not in (None, "", "none") and not encryption.startswith("mlkem768x25519plus.")):
            raise ValueError
        return kind, {"username": proxy["uuid"], "flow": proxy.get("flow"), "encryption": encryption}
    if kind == "tuic":
        if proxy.get("token") and not (proxy.get("uuid") or password):
            return "tuic", {"token": proxy["token"]}
        if not proxy.get("token") and proxy.get("uuid") and password:
            return "tuic-v5", {"uuid": proxy["uuid"], "password": password}
        raise ValueError
    if kind == "snell":
        version = proxy.get("version") or 4
        obfs = proxy.get("obfs-opts") or {}
        if (not proxy.get("psk") or type(version) is not int or not 1 <= version <= 6
                or proxy.get("userkey") or set(obfs) - {"mode", "host"}):
            raise ValueError
        mode = obfs.get("mode")
        if mode and (version == 6 or mode not in ({"http", "tls"} if version <= 3 else {"http"})):
            raise ValueError
        return kind, {"psk": proxy["psk"], "version": version, "obfs": mode, "obfs-host": obfs.get("host"),
                      "reuse": proxy.get("reuse") if version >= 4 else None, "mode": proxy.get("mode") if version == 6 else None}
    if kind == "ssh":
        # Key-based SSH needs an explicit Surge Keystore section.
        if proxy.get("private-key") or not (proxy.get("username") and password):
            raise ValueError
        entries = proxy.get("host-key") or []
        if entries and (not isinstance(entries, list) or any(" " not in key for key in entries)):
            raise ValueError
        return kind, {"username": proxy["username"], "password": password, "server-fingerprint": entries}
    if kind in {"trojan", "anytls", "hysteria2"} and not password:
        raise UnsupportedSurgeOption("password")
    return kind, {"username": proxy.get("username"), "password": password}


def surge_tls(proxy, kind, reality, lookup_ech):
    ech = proxy.get("ech-opts") or {}
    if proxy.get("certificate") or proxy.get("private-key"):
        raise UnsupportedSurgeOption("client_certificate")
    ech_config = None
    if option_enabled(ech.get("enable")):
        if reality:
            raise UnsupportedSurgeOption("ech_reality")
        implicit_tls = kind in {"anytls", "trojan", "tuic", "hysteria2"}
        explicit_tls = kind in {"http", "socks5", "vmess", "vless"} and option_enabled(proxy.get("tls"))
        if not (implicit_tls or explicit_tls):
            raise UnsupportedSurgeOption("ech_tls")
        configured = ech.get("config")
        try:
            if configured not in (None, ""):
                ech_config = inline_ech_config(configured)
            else:
                name = ech.get("query-server-name") or proxy.get("sni") or proxy.get("servername") or proxy["server"]
                ech_config = lookup_ech(name)
        except ECHError as exc:
            raise UnsupportedSurgeOption(exc.args[0]) from None
    if reality:
        if kind != "vless" or not reality.get("public-key") or set(reality) - {"public-key", "short-id", "mldsa65-verify"}:
            raise UnsupportedSurgeOption("reality")
        if any(proxy.get(key) for key in ("fingerprint", "name-cert-verify", "skip-cert-verify")):
            raise UnsupportedSurgeOption("reality_verification")
    fingerprint = proxy.get("fingerprint")
    if fingerprint:
        if not isinstance(fingerprint, str):
            raise UnsupportedSurgeOption("fingerprint")
        fingerprint = fingerprint.strip().replace(":", "").lower()
        if not re.fullmatch(r"[a-f0-9]{64}", fingerprint):
            raise UnsupportedSurgeOption("fingerprint")
    protocols = proxy.get("alpn")
    if isinstance(protocols, str):
        protocols = [item.strip() for item in re.split(r"[,|]", protocols) if item.strip()]
    if protocols and (not isinstance(protocols, list) or any(not re.fullmatch(r"[A-Za-z0-9._/+-]+", item) for item in protocols)):
        raise UnsupportedSurgeOption("alpn")
    sni = proxy.get("sni") or proxy.get("servername")
    verify_name = proxy.get("name-cert-verify")
    if kind == "tuic" and proxy.get("disable-sni"):
        sni = "off"
    if kind == "anytls" and sni:
        try:
            ip = str(ipaddress.ip_address(sni))
        except ValueError:
            pass
        else:
            sni = "off"
            if not verify_name and ip != proxy["server"]:
                verify_name = ip
    return {
        "sni": sni,
        "skip-cert-verify": proxy.get("skip-cert-verify"),
        "server-cert-verify-name": verify_name,
        "server-cert-fingerprint-sha256": fingerprint, "alpn": protocols, "ech-config": ech_config,
        "tls": True if kind in {"vmess", "vless"} and not reality and option_enabled(proxy.get("tls")) else None,
        "reality-public-key": reality.get("public-key"), "reality-short-id": reality.get("short-id"),
        "reality-mldsa65-verify": reality.get("mldsa65-verify"),
    }


def surge_option(key, value):
    if isinstance(value, bool):
        value = str(value).lower()
    if isinstance(value, list):
        if any(not isinstance(item, str) or "," in item for item in value):
            raise ValueError
        value = ",".join(value)
        if re.search(r"[\x00-\x1f]", value):
            raise ValueError
        return f"{key}={json.dumps(value, ensure_ascii=False)}"
    if not isinstance(value, (str, int, float)):
        raise ValueError
    value = str(value)
    if re.search(r"[\x00-\x1f]", value):
        raise ValueError
    if value != value.strip() or re.search(r'[,"\\]|\s(?:[;#]|//)', value):
        value = json.dumps(value, ensure_ascii=False)
    return f"{key}={value}"


def surge_conversion(node, lookup_ech=None):
    if node.get("surge"):
        body = node["surge"]
        # An upstream subscription must not be able to launch a Mac process.
        return (None, "external") if body.partition(",")[0].strip().lower() == "external" else (body, None)
    proxy = node.get("mihomo") or {}
    kind = proxy.get("type")
    try:
        if kind not in SURGE_KINDS:
            return None, "protocol"
        if kind != "ss" and proxy.get("plugin"):
            return None, "plugin"
        if proxy.get("dialer-proxy"):
            return None, "dialer_proxy"
        if option_enabled((proxy.get("smux") or {}).get("enabled")):
            return None, "smux"
        reality = proxy.get("reality-opts") or {}
        wire_kind, options = surge_auth(proxy, kind)
        options.update(surge_transport(proxy, kind, reality))
        options.update(surge_tls(proxy, kind, reality, lookup_ech or ECHLookup()))
        if kind in {"http", "socks5"} and option_enabled(proxy.get("tls")):
            wire_kind = {"http": "https", "socks5": "socks5-tls"}[kind]
        if kind in {"ss", "socks5"}:
            options["udp-relay"] = proxy.get("udp")
        if kind in {"tuic", "hysteria2"}:
            options.update(surge_quic(proxy))
        if kind == "hysteria2":
            if proxy.get("realm-opts") or proxy.get("obfs-min-packet-size") or proxy.get("obfs-max-packet-size"):
                return None, "hysteria2_options"
            obfs = proxy.get("obfs")
            if obfs:
                if obfs not in {"salamander", "gecko"} or not proxy.get("obfs-password"):
                    return None, "hysteria2_obfs"
                options[f"{obfs}-password"] = proxy["obfs-password"]
            if proxy.get("down"):
                bandwidth = re.fullmatch(r"(\d+)(?:\s*Mbps)?", str(proxy["down"]), re.IGNORECASE)
                if not bandwidth:
                    return None, "hysteria2_bandwidth"
                options["download-bandwidth"] = bandwidth[1]
        host, port = proxy["server"], proxy["port"]
        if re.search(r'[,\s"\x00-\x1f]', host):
            return None, "server"
        parts = [wire_kind, host, str(port)]
        parts.extend(surge_option(key, value) for key, value in options.items() if value not in (None, "", []))
    except UnsupportedSurgeOption as exc:
        return None, exc.args[0]
    except (ValueError, TypeError, AttributeError, KeyError):
        return None, "fields"
    return ", ".join(parts), None


def to_surge(node):
    return surge_conversion(node)[0]
