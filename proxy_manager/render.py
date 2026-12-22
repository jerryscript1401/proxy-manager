import re
from collections import Counter
from fnmatch import fnmatchcase
from hashlib import sha256

import yaml

from .ech import ECHLookup
from .models import BUILTINS, Profile, Source
from .node_order import duplicate_key, finish_nodes
from .nodes import split_surge_options, surge_conversion, surge_option
from .raw import merge_mihomo, merge_surge, surge_sections
from .rename import rename_pattern, renamed_node
from .rule_conflicts import find_rule_conflicts
from .rule_import import surge_match

TEST_URL = "https://www.gstatic.com/generate_204"
MAX_NODES = 10000
MAX_IMPORTED_PROFILE_RULES = 100000


def matches(name, filters):
    def has(patterns):
        return any(fnmatchcase(name.casefold(), pattern.strip().casefold()) for pattern in patterns if pattern.strip())

    return (not any(pattern.strip() for pattern in filters.include) or has(filters.include)) and not has(filters.exclude)


def safe_name(name):
    return "".join("_" if char in ",=[]:#|" or ord(char) < 32 else char for char in name).strip() or "Node"


def select_nodes(source_rows, target, reserved=(), sort=False, *, patterns=(), duplicates=None):
    nodes = {}
    result = []
    occupied = {name.casefold() for name in BUILTINS | set(reserved)}
    unsupported = Counter()
    reasons = {}
    lookup_ech = ECHLookup() if target == "surge" else None
    for row in source_rows:
        source = Source.model_validate(row["spec"])
        replacements = [(rename_pattern(rule.pattern), rule.replacement) for rule in source.name_replacements]
        for node in row["nodes"] or []:
            original = node["name"]
            if not matches(original, source.filters):
                continue
            if target == "surge":
                value, reason = surge_conversion(node, lookup_ech)
            else:
                value, reason = node.get("mihomo"), None
            if not value:
                proxy = node.get("mihomo") or {}
                kind = proxy.get("type") or (node.get("surge") or "").partition(",")[0].strip()
                kind = kind.lower() if isinstance(kind, str) and re.fullmatch(r"[A-Za-z0-9-]{1,30}", kind) else "unknown"
                unsupported[kind] += 1
                if reason:
                    reasons.setdefault(kind, Counter())[reason] += 1
                continue
            name = safe_name(renamed_node(original, source, replacements))
            origins = [(row["id"], original)]
            item = {"name": name, "value": value, "origins": origins}
            if duplicates:
                item["duplicate_key"] = duplicate_key(name, node.get("mihomo") or {}, duplicates.fields)
            else:
                identity = yaml.safe_dump({k: v for k, v in value.items() if k != "name"}, sort_keys=True) if target == "mihomo" else value
                if identity in nodes:
                    nodes[identity]["origins"].extend(origins)
                    continue
                nodes[identity] = item
            result.append(item)
            if len(result) > MAX_NODES:
                raise ValueError("选中的订阅节点过多")
    return finish_nodes(result, occupied, sort, patterns, duplicates), unsupported, reasons


def scope_matches(rule, target):
    return rule.scope in ("common", target)


def rule_line(operands, policy=None, no_resolve=False):
    suffix = ""
    if operands.endswith(",no-resolve"):
        operands = operands[:-len(",no-resolve")]
        suffix = ",no-resolve"
    if no_resolve and operands.partition(",")[0] in {"IP-CIDR", "IP-CIDR6", "GEOIP", "IP-ASN"}:
        suffix = ",no-resolve"
    return operands + (f",{policy}" if policy else "") + suffix


def dump_yaml(data):
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=1000)


def ruleset_matches(ruleset, snapshot, target, skipped):
    if ruleset.paired_import:
        yield from (snapshot or {}).get(target, ())
        return
    if not ruleset.url:
        yield from (rule.match for rule in ruleset.rules if scope_matches(rule, target))
        return
    for match in snapshot or ():
        value = surge_match(match) if target == "surge" else match
        if value:
            yield value
        elif skipped is not None:
            key = (ruleset.name, match.partition(",")[0])
            skipped[key] += 1


def rules_file(ruleset, target, snapshot=None, skipped=None):
    rules = list(ruleset_matches(ruleset, snapshot, target, skipped))
    return "\n".join(rules) + "\n" if target == "surge" else dump_yaml({"payload": rules})


def node_file(nodes, target):
    if target == "mihomo":
        return dump_yaml({"proxies": [{**item["value"], "name": item["name"]} for item in nodes]})
    return "\n".join(f'{item["name"]} = {item["value"]}' for item in nodes) + "\n"


def reference_rule(route, reference, target, providers):
    interval = reference.refresh_minutes * 60
    if target == "surge":
        parts = ["RULE-SET", reference.surge_url, route.policy, f"update-interval={interval}"]
    else:
        name = f"proxy-manager-{route.ruleset}"
        extension = "list" if reference.format == "text" else reference.format
        providers[name] = {
            "type": "http", "url": reference.mihomo_url, "interval": interval,
            "behavior": reference.behavior, "format": reference.format,
            "path": f"./rule-providers/{name}.{extension}",
        }
        parts = ["RULE-SET", name, route.policy]
    if route.no_resolve:
        parts.append("no-resolve")
    return ",".join(parts)


def chained_node(item, relay, target, occupied):
    base = f"{item['name']} (via {relay})"
    name = base
    suffix = 2
    while name.casefold() in occupied:
        name = f"{base} ({suffix})"
        suffix += 1
    occupied.add(name.casefold())

    if target == "mihomo":
        value = {**item["value"], "dialer-proxy": relay}
    else:
        fields = split_surge_options(item["value"])
        options = {field.partition("=")[0].strip() for field in fields[3:]}
        if "port-hopping" in options:
            raise ValueError(f"Surge 节点「{item['name']}」使用端口跳跃，无法经由中继跳板")
        fields = [field for field in fields if field.partition("=")[0].strip() != "underlying-proxy"]
        value = ", ".join([*fields, surge_option("underlying-proxy", relay)])
    return {"name": name, "value": value}


def profile_file(profile: Profile, nodes, rulesets, target, *, snapshots=None, report=None, prefer_rule_references=False):
    groups = []
    chained = {}
    occupied = {name.casefold() for name in BUILTINS | set(profile.extra_policies(target))}
    occupied.update(group.name.casefold() for group in profile.groups)
    occupied.update(item["name"].casefold() for item in nodes)
    for group in profile.groups:
        members = list(group.member_groups)
        if group.include_nodes:
            eligible = set(group.sources or profile.sources)
            for item in nodes:
                if not any(source_id in eligible and matches(original, group.filters)
                           for source_id, original in item["origins"]):
                    continue
                if not group.relay_group:
                    members.append(item["name"])
                    continue
                key = item["name"], group.relay_group
                if key not in chained:
                    if len(nodes) + len(chained) >= MAX_NODES:
                        raise ValueError("选中的订阅节点过多")
                    chained[key] = chained_node(item, group.relay_group, target, occupied)
                members.append(chained[key]["name"])
        if group.mode == "select":
            if group.direct:
                members.append("DIRECT")
            if group.reject:
                members.append("REJECT")
        mode = group.mode
        if mode == "relay":
            mode = "select"
        elif mode == "smart" and target == "mihomo":
            mode = "url-test"
        # The exported profile remains importable when a group has no members.
        external = group.surge_policy_path if target == "surge" else group.mihomo_provider
        if not members and not external:
            fallback = "REJECT" if group.mode == "relay" or group.relay_group else "DIRECT"
            members.append(fallback)
            if mode == "smart" or group.relay_group:
                mode = "select"
                if report is not None and fallback == "DIRECT":
                    report.setdefault("empty_smart_groups", []).append(group.name)
        groups.append((group, mode, members))
    nodes = [*nodes, *chained.values()]
    if report is not None:
        report["node_count"] = len(nodes)
    rules = []
    rule_providers = {}
    origins = []
    skipped = report["skipped"] if report is not None else None
    snapshots = snapshots or {}
    # Reserve space for the existing URL imports. Paired imports can still
    # fall back to their original URLs if the total exceeds the profile limit.
    imported_count = sum(len(snapshots.get(route.ruleset) or ()) for route in profile.routes
                         if route.ruleset and rulesets[route.ruleset].url)
    if imported_count > MAX_IMPORTED_PROFILE_RULES:
        raise ValueError("配置引用的远程规则超过 100000 条")
    for route in profile.routes:
        ruleset = rulesets[route.ruleset] if route.ruleset else None
        snapshot = snapshots.get(route.ruleset)
        reference = ruleset.reference if ruleset else None
        if ruleset and ruleset.paired_import:
            size = len((snapshot or {}).get(target, ()))
            if prefer_rule_references or not size or imported_count + size > MAX_IMPORTED_PROFILE_RULES:
                reference = ruleset.paired_import
                if report is not None and not prefer_rule_references:
                    report.setdefault("reference_fallbacks", set()).add(ruleset.name)
            else:
                imported_count += size
        if reference:
            rules.append(reference_rule(route, reference, target, rule_providers))
            if report is not None:
                origins.append(ruleset.name)
            continue
        if ruleset:
            entries = ruleset_matches(ruleset, snapshot, target, skipped)
        else:
            entries = [route.rule.match] if scope_matches(route.rule, target) else []
        for entry in entries:
            rules.append(rule_line(entry, route.policy, route.no_resolve))
            if report is not None:
                origins.append(ruleset.name if ruleset else "")
    if target == "mihomo":
        providers = {}
        group_rows = []
        for group, mode, members in groups:
            row = {"name": group.name, "type": mode}
            if members:
                row["proxies"] = members
            if mode != "select":
                row.update(url=TEST_URL, interval=group.interval)
            if group.mihomo_provider:
                stamp = sha256(f"{group.provider_interval}\0{group.mihomo_provider}".encode()).hexdigest()[:20]
                name = f"proxy-manager-{stamp}"
                providers[name] = {
                    "type": "http", "url": group.mihomo_provider, "interval": group.provider_interval,
                    "path": f"./proxy-providers/{name}.yaml",
                }
                row["use"] = [name]
            group_rows.append(row)
        config = {
            "mixed-port": 7890, "allow-lan": False, "mode": "rule",
            "proxies": [{**item["value"], "name": item["name"]} for item in nodes],
            "proxy-groups": group_rows,
            "rules": rules,
        }
        if providers:
            config["proxy-providers"] = providers
        if rule_providers:
            config["rule-providers"] = rule_providers
        config = merge_mihomo(config, profile.raw_mihomo, profile.fallback)
        if report is not None:
            report["conflicts"] = find_rule_conflicts(config["rules"], origins)
        return dump_yaml(config)
    group_lines = []
    for group, mode, members in groups:
        entries = [mode, *members]
        if mode not in {"select", "smart"}:
            entries.append(f"interval={group.interval}")
        if group.surge_policy_path:
            entries.extend([f"policy-path={group.surge_policy_path}", f"update-interval={group.provider_interval}"])
        group_lines.append(f"{group.name} = " + ", ".join(entries))
    body = "\n".join([
        "[General]", "loglevel = notify", f"proxy-test-url = {TEST_URL}", "", "[Proxy]", node_file(nodes, target).rstrip(),
        "", "[Proxy Group]", *group_lines, "", "[Rule]", *rules,
    ])
    body = merge_surge(body, profile.raw_surge, profile.fallback)
    if report is not None:
        report["conflicts"] = find_rule_conflicts(surge_sections(body)["rule"][1], origins)
    return body
