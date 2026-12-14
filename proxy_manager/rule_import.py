"""Materialize upstream Mihomo providers as policy-free inline rules."""

import http.client
import re
from ipaddress import ip_network

import yaml

from .fetch import download

MAX_IMPORTED_RULES = 10000
DESTINATION_IP_TYPES = {"IP-CIDR", "IP-CIDR6", "IP-ASN", "GEOIP", "IP-SUFFIX"}
MIHOMO_TYPES = DESTINATION_IP_TYPES | {
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD", "DOMAIN-REGEX", "GEOSITE",
    "SRC-IP-CIDR", "SRC-IP-SUFFIX", "SRC-IP-ASN", "SRC-GEOIP", "DST-PORT", "SRC-PORT", "IN-PORT",
    "IN-TYPE", "IN-USER", "IN-NAME", "PROCESS-NAME", "PROCESS-PATH", "PROCESS-NAME-WILDCARD",
    "PROCESS-PATH-WILDCARD", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX", "NETWORK", "UID", "DSCP",
}
LOGICAL_TYPES = {"AND", "OR", "NOT"}
SURGE_TYPES = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6", "GEOIP", "IP-ASN"}
HOST_LABEL = re.compile(r"[a-z0-9_\-]{1,63}", re.IGNORECASE | re.ASCII)


def rule_lines(content):
    if "\0" in content:
        raise ValueError("规则集含有空字符")
    content = content.lstrip("\ufeff")
    lines = [line.strip() for line in content.splitlines()
             if line.strip() and not line.lstrip().startswith(("#", "//", ";"))]
    if not lines:
        return []
    if re.match(r"(?:---(?:\s|$)|payload\s*:|\{)", lines[0]):
        try:
            if any(isinstance(token, (yaml.tokens.AnchorToken, yaml.tokens.AliasToken))
                   for token in yaml.scan(content, Loader=yaml.SafeLoader)):
                raise ValueError("规则集 YAML 不支持锚点或别名")
            document = yaml.safe_load(content)
        except (yaml.YAMLError, RecursionError):
            raise ValueError("规则集 YAML 无法解析") from None
        if not isinstance(document, dict) or not isinstance(document.get("payload"), list):
            raise ValueError("规则集 YAML 必须包含 payload 列表")
        return document["payload"]
    return lines


def domain_rule(value):
    value = value.rstrip(".").lower()
    prefix = ""
    if value.startswith("+."):
        prefix, value = "+", value[2:]
    elif value.startswith("."):
        prefix, value = ".", value[1:]
    labels = value.split(".")
    if not all(HOST_LABEL.fullmatch(label) or label == "*" for label in labels):
        raise ValueError
    if prefix == "+" and "*" not in labels:
        return "DOMAIN-SUFFIX," + value
    if "*" not in labels and not prefix:
        return "DOMAIN," + value
    # In a domain provider '*' matches one label. Surge wildcards cross dots.
    pattern = r"\.".join(r"[^.]+" if label == "*" else re.escape(label) for label in labels)
    if prefix:
        pattern = (r"(?:[^.]+\.)*" if prefix == "+" else r"(?:[^.]+\.)+") + pattern
    return "DOMAIN-REGEX,(?i)^" + pattern + "$"


def cidr(value):
    if "/" not in value:
        raise ValueError
    return ip_network(value, strict=False)


def logical_members(value):
    if not value.startswith("(") or not value.endswith(")"):
        raise ValueError
    inner = value[1:-1]
    depth, start = 0, 0
    for index, char in enumerate(inner):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth < 0:
                raise ValueError
        elif char == "," and depth == 0:
            yield inner[start:index].strip()
            start = index + 1
    if depth:
        raise ValueError
    yield inner[start:].strip()


def classical_rule(value, depth=0):
    kind, comma, value = value.partition(",")
    kind, value = kind.strip().upper(), value.strip()
    if not comma or not value or depth > 8:
        raise ValueError
    if kind in LOGICAL_TYPES:
        members = list(logical_members(value))
        if (len(members) == 1) != (kind == "NOT"):
            raise ValueError
        parsed = []
        for member in members:
            if not member.startswith("(") or not member.endswith(")"):
                raise ValueError
            parsed.append("(" + classical_rule(member[1:-1], depth + 1) + ")")
        return f"{kind},(" + ",".join(parsed) + ")"
    if kind not in MIHOMO_TYPES:
        raise ValueError
    operand, extra, options = value.partition(",")
    operand = operand.strip()
    if not operand or (extra and (kind not in DESTINATION_IP_TYPES or options.strip().lower() != "no-resolve")):
        raise ValueError
    if kind in {"IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR"}:
        network = cidr(operand)
        operand = str(network)
        if kind != "SRC-IP-CIDR":
            kind = "IP-CIDR" if network.version == 4 else "IP-CIDR6"
    elif kind in {"DOMAIN", "DOMAIN-SUFFIX"}:
        operand = operand.rstrip(".").lower()
        if not all(HOST_LABEL.fullmatch(label) for label in operand.split(".")):
            raise ValueError
    return f"{kind},{operand}" + (",no-resolve" if extra else "")


def parse_rule_provider(content, behavior):
    lines = rule_lines(content)
    if not lines:
        raise ValueError("规则集未包含可导入的规则")
    if len(lines) > MAX_IMPORTED_RULES:
        raise ValueError("规则集条目数量超过 10000")
    result = []
    for index, line in enumerate(lines, 1):
        try:
            if not isinstance(line, str) or len(line) > 1000 or any(ord(c) < 32 or ord(c) == 127 for c in line):
                raise ValueError
            if behavior == "classical":
                rule = classical_rule(line.strip())
            elif behavior == "domain":
                rule = domain_rule(line.strip())
            else:
                network = cidr(line.strip())
                rule = f"{'IP-CIDR' if network.version == 4 else 'IP-CIDR6'},{network}"
            result.append(rule)
        except ValueError:
            raise ValueError(f"规则集第 {index} 项格式不受支持，请检查类型和内容") from None
    return result


def materialize_rules(spec):
    try:
        content = download(spec["url"], "proxy-manager/1.0")
    except (http.client.HTTPException, OSError, UnicodeError) as exc:
        raise ValueError("无法下载规则集，请检查地址、编码和服务器连通性") from exc
    return parse_rule_provider(content, spec["behavior"])


def surge_match(match):
    kind, _, value = match.partition(",")
    if kind in {"DST-PORT", "SRC-PORT"}:
        if not re.fullmatch(r"[0-9]{1,5}(?:-[0-9]{1,5})?", value):
            return None
        ports = [int(port) for port in value.split("-")]
        if not 0 <= ports[0] <= ports[-1] <= 65535:
            return None
        return f"DEST-PORT,{value}" if kind == "DST-PORT" else match
    if kind == "DOMAIN-KEYWORD" and not re.fullmatch(r"[a-zA-Z0-9_.-]+", value):
        return None
    if kind == "SRC-IP-CIDR":
        return f"SRC-IP,{value}"
    if kind == "GEOIP" and not re.fullmatch(r"[A-Za-z]{2}(?:,no-resolve)?", value):
        return None
    if kind == "IP-ASN" and not re.fullmatch(r"[0-9]+(?:,no-resolve)?", value):
        return None
    return match if kind in SURGE_TYPES else None
