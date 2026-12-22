"""Generate a routing report from the actual merged configuration."""

import re

import yaml

from .models import BUILTINS
from .raw import assignment, surge_sections

RULE_OPTIONS = {"no-resolve", "extended-matching", "pre-matching"}
SENSITIVE_PREDICATES = {"URL-REGEX", "USER-AGENT", "IN-USER", "SCRIPT"}
GROUP_NUMBERS = {"interval", "timeout", "tolerance", "update-interval"}
PROVIDER_FIELDS = {
    "type": {"file", "http", "inline"}, "behavior": {"classical", "domain", "ipcidr"},
    "format": {"yaml", "text", "mrs"},
}
GROUP_TYPES = {
    "select", "url-test", "fallback", "load-balance", "relay", "smart", "ssid", "subnet",
}


def fields(line):
    start, depth, quote, escaped = 0, 0, False, False
    for index, char in enumerate(line):
        if escaped:
            escaped = False
        elif char == "\\" and quote:
            escaped = True
        elif char == '"':
            quote = not quote
        elif not quote:
            if char == "(":
                depth += 1
            elif char == ")" and depth:
                depth -= 1
            elif char == "," and not depth:
                yield line[start:index].strip()
                start = index + 1
    yield line[start:].strip()


def aliases(nodes, groups):
    taken = BUILTINS | set(nodes) | set(groups)
    result = {}
    index = 1
    for name in nodes:
        while f"NODE_{index:04d}" in taken:
            index += 1
        result[name] = f"NODE_{index:04d}"
        index += 1
    return result


def is_http_url(value):
    return isinstance(value, str) and value.lower().startswith(("http://", "https://"))


def routing_rules(lines, nodes, target, *, include_rule_urls=True):
    remote = {}
    for line in lines:
        line = line.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        parts = list(fields(line))
        kind = parts[0].upper()
        if len(parts) < (2 if kind in {"MATCH", "FINAL"} else 3):
            continue
        if kind in SENSITIVE_PREDICATES or (kind in {"AND", "OR", "NOT"} and
                any(re.search(r"(?i)(?:https?://|\b(?:URL-REGEX|USER-AGENT|IN-USER|SCRIPT),)", part) for part in parts[1:-1])):
            parts[1] = "REDACTED"
        value_count = 2 if kind in {"MATCH", "FINAL"} else 3
        policy = parts[value_count - 1]
        parts[value_count - 1] = nodes.get(policy.strip('"'), policy)
        flags = [item for item in parts[value_count:] if item in RULE_OPTIONS or re.fullmatch(r"update-interval=\d+", item)]
        if kind in {"RULE-SET", "DOMAIN-SET"} and target == "surge":
            source = parts[1].strip('"')
            if source.lower() not in {"system", "lan"} and not (include_rule_urls and is_http_url(source)):
                parts[1] = remote.setdefault(source, f"REDACTED_RULESET_{len(remote) + 1}")
        elif any(re.search(r"(?i)\b(?:https?|file)://", part) for part in parts[1:value_count - 1]):
            parts[1] = "REDACTED"
        yield ",".join(parts[:value_count] + flags)


def provider_info(providers, *, include_url=False):
    result = {}
    if isinstance(providers, dict):
        for name, value in providers.items():
            if not isinstance(value, dict):
                continue
            result[name] = {key: value[key] for key, choices in PROVIDER_FIELDS.items()
                            if isinstance(value.get(key), str) and value[key] in choices}
            if type(value.get("interval")) is int:
                result[name]["interval"] = value["interval"]
            if include_url and result[name].get("type") == "http" and is_http_url(value.get("url")):
                result[name]["url"] = value["url"]
    return result


def debug_mihomo(text, *, include_rule_urls=True, include_groups=True):
    config = yaml.safe_load(text)
    nodes = aliases([item["name"] for item in config["proxies"]], [item["name"] for item in config["proxy-groups"]])
    groups = []
    for group in config["proxy-groups"]:
        row = {"name": group["name"]}
        if isinstance(group.get("type"), str) and group["type"] in GROUP_TYPES:
            row["type"] = group["type"]
        for key in ("proxies", "use"):
            if isinstance(group.get(key), list):
                row[key] = [nodes.get(value, value) if key == "proxies" else value
                            for value in group[key] if isinstance(value, str)]
        row.update({key: group[key] for key in GROUP_NUMBERS if type(group.get(key)) is int})
        groups.append(row)
    result = {"proxy-groups": groups} if include_groups else {}
    result["rules"] = list(routing_rules(config["rules"], nodes, "mihomo"))
    if isinstance(config.get("mode"), str) and config["mode"].lower() in {"rule", "global", "direct"}:
        result["mode"] = config["mode"]
    if include_groups and "proxy-providers" in config:
        result["proxy-providers"] = provider_info(config["proxy-providers"])
    if "rule-providers" in config:
        result["rule-providers"] = provider_info(config["rule-providers"], include_url=include_rule_urls)
    if isinstance(config.get("sub-rules"), dict):
        result["sub-rules"] = {
            key: list(routing_rules((line for line in rules if isinstance(line, str)), nodes, "mihomo"))
            for key, rules in config["sub-rules"].items() if isinstance(key, str) and isinstance(rules, list)
        }
    return "# Routing diagnostics\n" + yaml.safe_dump(result, allow_unicode=True, sort_keys=False, width=1000)


def debug_surge(text, *, include_rule_urls=True, include_groups=True):
    sections = surge_sections(text)
    group_lines = sections["proxy group"][1]
    group_names = {assignment(line) for line in group_lines} - {""}
    nodes = aliases([name for line in sections["proxy"][1] if (name := assignment(line))], group_names)
    groups = []
    for line in group_lines:
        name = assignment(line)
        if not name:
            continue
        kind, *members = fields(line.partition("=")[2])
        output = [kind] if kind in GROUP_TYPES else ["UNKNOWN"]
        for member in members:
            key, _, value = member.partition("=")
            policy = member.strip('"')
            if policy in nodes:
                output.append(nodes[policy])
            elif policy in group_names or policy in BUILTINS:
                output.append(member)
            elif key.strip() in GROUP_NUMBERS and value.strip().isdecimal():
                output.append(member)
            elif key.strip() == "policy-path":
                output.append("policy-path=REDACTED")
        groups.append(f"{name} = " + ", ".join(output))
    rules = routing_rules(sections["rule"][1], nodes, "surge", include_rule_urls=include_rule_urls)
    group_section = ["[Proxy Group]", *groups, ""] if include_groups else []
    return "\n".join(["# Routing diagnostics", *group_section, "[Rule]", *rules, ""])


def debug_profile(text, target, *, include_rule_urls=True, include_groups=True):
    render = debug_mihomo if target == "mihomo" else debug_surge
    return render(text, include_rule_urls=include_rule_urls, include_groups=include_groups)
