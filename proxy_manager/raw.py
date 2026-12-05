"""Merge trusted administrator-supplied, client-specific profile fragments."""

import re

import yaml


def surge_sections(text):
    sections = {}
    current = None
    for line in text.splitlines():
        header = re.fullmatch(r"\[([^\[\]]+)\]", line.strip())
        if header:
            name = header[1].strip()
            if not name:
                raise ValueError("Surge 原始配置的节名称不能为空")
            current = sections.setdefault(name.casefold(), (name, []))[1]
        elif current is not None:
            current.append(line)
        elif line.strip() and not line.lstrip().startswith(("#", ";", "//")):
            raise ValueError("Surge 原始配置请先填写节标题，例如 [General]")
    return sections


def mihomo_config(text):
    try:
        if any(isinstance(token, (yaml.tokens.AnchorToken, yaml.tokens.AliasToken))
               for token in yaml.scan(text, Loader=yaml.SafeLoader)):
            raise ValueError("Mihomo 原始配置不支持 YAML 锚点或别名")
        raw = yaml.safe_load(text)
    except (yaml.YAMLError, RecursionError):
        raise ValueError("Mihomo 原始配置不是有效的 YAML") from None
    if raw is None:
        return {}
    if not isinstance(raw, dict) or any(not isinstance(key, str) for key in raw):
        raise ValueError("Mihomo 原始配置的顶层必须是 YAML 键值表")
    for key in ("proxies", "proxy-groups"):
        rows = raw.get(key, [])
        if not isinstance(rows, list) or any(not isinstance(row, dict) or not isinstance(row.get("name"), str) for row in rows):
            raise ValueError(f"Mihomo 原始配置的 {key} 必须是含 name 的对象列表")
    rules = raw.get("rules", [])
    if not isinstance(rules, list) or any(not isinstance(rule, str) or not rule.strip() for rule in rules):
        raise ValueError("Mihomo 原始配置的 rules 必须是规则文本列表")
    if "proxy-providers" in raw and not isinstance(raw["proxy-providers"], dict):
        raise ValueError("Mihomo 原始配置的 proxy-providers 必须是键值表")
    return raw


def assignment(line):
    key, sep, _ = line.partition("=")
    return key.strip() if sep and not key.lstrip().startswith(("#", ";", "//")) else ""


def raw_policies(fragment, target):
    if target == "mihomo":
        config = mihomo_config(fragment)
        return [item["name"] for key in ("proxies", "proxy-groups") for item in config.get(key, [])]
    return [name for key, (_, lines) in surge_sections(fragment).items() if key in {"proxy", "proxy group"}
            for line in lines if (name := assignment(line))]


def merge_surge(base, extra, fallback):
    sections = surge_sections(base)
    for key, (header, lines) in surge_sections(extra).items():
        if key == "general":
            replaced = {item.casefold() for line in lines if (item := assignment(line))}
            general = sections[key][1]
            general[:] = [line for line in general if assignment(line).casefold() not in replaced]
        sections.setdefault(key, (header, []))[1].extend(lines)
    rules = sections["rule"][1]
    final = [line for line in rules if line.lstrip().partition(",")[0].strip().upper() == "FINAL"]
    rules[:] = [line for line in rules if line not in final]
    rules.append(final[-1] if final else f"FINAL,{fallback}")
    return "\n\n".join(
        "\n".join([f"[{header}]", *lines]).rstrip() for header, lines in sections.values()
    ) + "\n"


def merge_mihomo(base, extra, fallback):
    def merge(left, right):
        result = dict(left)
        for key, value in right.items():
            old = result.get(key)
            result[key] = merge(old, value) if isinstance(old, dict) and isinstance(value, dict) else value
        return result

    fragment = mihomo_config(extra)
    result = merge(base, {key: value for key, value in fragment.items() if key not in {"proxies", "proxy-groups", "rules"}})
    for key in ("proxies", "proxy-groups", "rules"):
        result[key] = base[key] + fragment.get(key, [])
    rules = result["rules"]
    terminal = [line for line in rules if line.lstrip().partition(",")[0].strip().upper() == "MATCH"]
    result["rules"] = [line for line in rules if line not in terminal] + (terminal[-1:] or [f"MATCH,{fallback}"])
    return result
