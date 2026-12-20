"""Materialize upstream rule sets as policy-free inline rules."""

import http.client
import re
from ipaddress import ip_network

import yaml

from .fetch import download

MAX_IMPORTED_RULES = 100_000
DESTINATION_IP_TYPES = {"IP-CIDR", "IP-CIDR6", "IP-ASN", "GEOIP", "IP-SUFFIX"}
MIHOMO_TYPES = DESTINATION_IP_TYPES | {
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD", "DOMAIN-REGEX", "GEOSITE",
    "SRC-IP-CIDR", "SRC-IP-SUFFIX", "SRC-IP-ASN", "SRC-GEOIP", "DST-PORT", "SRC-PORT", "IN-PORT",
    "IN-TYPE", "IN-USER", "IN-NAME", "PROCESS-NAME", "PROCESS-PATH", "PROCESS-NAME-WILDCARD",
    "PROCESS-PATH-WILDCARD", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX", "NETWORK", "UID", "DSCP",
}
LOGICAL_TYPES = {"AND", "OR", "NOT"}
SURGE_TYPES = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6", "GEOIP", "IP-ASN"}
SURGE_IMPORT_TYPES = SURGE_TYPES | {"DEST-PORT", "SRC-PORT", "SRC-IP"}
SURGE_NATIVE_TYPES = {"USER-AGENT", "URL-REGEX", "PROCESS-NAME", "DOMAIN-WILDCARD"}
HOST_LABEL = re.compile(r"[a-z0-9_\-]{1,63}", re.IGNORECASE | re.ASCII)


def rule_lines(content):
    if "\0" in content:
        raise ValueError("规则集含有空字符")
    content = content.lstrip("\ufeff")
    lines = [line.strip() for line in content.splitlines()
             if line.strip() and not line.lstrip().startswith(("#", "//", ";"))]
    if not lines:
        return [], False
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
        return document["payload"], True
    return lines, False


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


def cidr_rule(value):
    network = cidr(value)
    return f"{'IP-CIDR' if network.version == 4 else 'IP-CIDR6'},{network}"


def surge_domain_rule(value):
    suffix = value.startswith(".")
    kind = "DOMAIN-SUFFIX" if suffix else "DOMAIN"
    return classical_rule(f"{kind},{value[1:] if suffix else value}")


def surge_text_rule(line):
    kind, _, operand = line.partition(",")
    kind = kind.strip().upper()
    if kind not in SURGE_IMPORT_TYPES:
        raise ValueError
    if kind == "SRC-IP":
        operand = str(ip_network(operand.strip(), strict=False))
        kind = "SRC-IP-CIDR"
    elif kind == "DEST-PORT":
        kind = "DST-PORT"
    match = classical_rule(f"{kind},{operand}")
    if surge_match(match) is None:
        raise ValueError
    return match


def parse_lines(lines, parser):
    if not lines:
        raise ValueError("规则集未包含可导入的规则")
    if len(lines) > MAX_IMPORTED_RULES:
        raise ValueError(f"规则集条目数量超过 {MAX_IMPORTED_RULES}")
    result = []
    for index, line in enumerate(lines, 1):
        try:
            if not isinstance(line, str) or len(line) > 1000 or any(ord(c) < 32 or ord(c) == 127 for c in line):
                raise ValueError
            result.append(parser(line.strip()))
        except ValueError:
            raise ValueError(f"规则集第 {index} 项格式不受支持，请检查类型和内容") from None
    return result


def parse_rule_provider(content, behavior, *, expected_yaml=None):
    lines, is_yaml = rule_lines(content)
    if expected_yaml is not None and is_yaml != expected_yaml:
        raise ValueError("Mihomo 规则集内容与所选文件格式不符")
    parser = {"classical": classical_rule, "domain": domain_rule, "ipcidr": cidr_rule}[behavior]
    return parse_lines(lines, parser)


def parse_ruleset(content, source_format):
    lines, is_yaml = rule_lines(content)
    first = lines[0] if lines and isinstance(lines[0], str) else ""
    mihomo_parser = classical_rule if "," in first else cidr_rule if "/" in first else domain_rule
    surge_parser = surge_text_rule if "," in first else surge_domain_rule
    if source_format == "surge":
        if is_yaml:
            raise ValueError("Surge 规则集使用纯文本，请选择 Mihomo 或自动识别来导入 YAML")
        return parse_lines(lines, surge_parser)
    if is_yaml or source_format == "mihomo":
        return parse_lines(lines, mihomo_parser)

    try:
        mihomo = parse_lines(lines, mihomo_parser)
    except ValueError as mihomo_error:
        try:
            return parse_lines(lines, surge_parser)
        except ValueError:
            raise mihomo_error from None
    try:
        surge = parse_lines(lines, surge_parser)
    except ValueError:
        return mihomo
    if mihomo != surge:
        raise ValueError("规则集在 Mihomo 和 Surge 中的匹配含义不同，请选择上游标注的格式")
    return mihomo


def download_rules(url):
    try:
        return download(url, "proxy-manager/1.0")
    except (http.client.HTTPException, OSError, UnicodeError) as exc:
        raise ValueError("无法下载规则集，请检查地址、编码和服务器连通性") from exc


def paired_surge_rule(line):
    kind, _, operand = line.partition(",")
    kind, operand = kind.strip().upper(), operand.strip()
    if kind not in SURGE_NATIVE_TYPES:
        return surge_text_rule(line)
    # A quoted URL regex may contain commas. Reject extra fields so the
    # exporter can append the policy without changing the rule parameters.
    if operand and (not any(char in operand for char in ',"')
                    or kind == "URL-REGEX" and re.fullmatch(r'"[^"]+"', operand)):
        return f"{kind},{operand}"
    raise ValueError


def paired_snapshot(mihomo, surge):
    if not set(mihomo).issubset(surge):
        raise ValueError("Surge 规则集未包含全部 Mihomo 规则")
    return {"mihomo": mihomo, "surge": [surge_match(rule) or rule for rule in surge]}


def pair_rules(pair, target):
    if target == "mihomo":
        if pair["format"] == "mrs":
            raise ValueError("MRS 规则集请使用从 URL 引用")
        return parse_rule_provider(download_rules(pair["mihomo_url"]), pair["behavior"],
                                   expected_yaml=pair["format"] == "yaml")
    lines, is_yaml = rule_lines(download_rules(pair["surge_url"]))
    if is_yaml:
        raise ValueError("Surge 规则集使用纯文本，请选择 Mihomo 或自动识别来导入 YAML")
    return parse_lines(lines, paired_surge_rule)


def materialize_pair(pair):
    return paired_snapshot(pair_rules(pair, "mihomo"), pair_rules(pair, "surge"))


def materialize_auto_pair(pair):
    snapshot = {}
    for target in ("mihomo", "surge"):
        try:
            rules = pair_rules(pair, target)
        except ValueError:
            continue
        snapshot[target] = [surge_match(rule) or rule for rule in rules] if target == "surge" else rules
    if not snapshot:
        raise ValueError("规则集暂时使用 URL 引用")
    return snapshot


def materialize_rules(spec):
    if pair := spec.get("paired_import"):
        return (materialize_auto_pair if spec.get("auto_merge") else materialize_pair)(pair)
    content = download_rules(spec["url"])
    if source_format := spec.get("import_format"):
        return parse_ruleset(content, source_format)
    return parse_rule_provider(content, spec.get("behavior", "classical"))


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
