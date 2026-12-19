"""Ordering and duplicate handling for exported profile nodes."""

import json
import re
from collections import Counter

from .rename import rename_pattern


def field_value(value, path):
    for part in re.split(r"[.\[\]]+", path.rstrip("]")):
        if isinstance(value, dict):
            value = value.get(part)
        elif isinstance(value, list) and part.isascii() and part.isdecimal() and int(part) < len(value):
            value = value[int(part)]
        else:
            return None
    return value


def duplicate_key(name, proxy, fields):
    values = [name.casefold() if path == "name" else field_value(proxy, path) for path in fields]
    if any(value is None for value in values):
        return None
    return json.dumps(values, sort_keys=True, ensure_ascii=False)


def number_name(name, number, options):
    if options is None:
        return f"{name} ({number})"
    label = "".join(options.digits[int(digit)] for digit in str(number))
    if options.position == "prefix":
        return label + options.separator + name
    return name + options.separator + label


def finish_nodes(nodes, reserved, sort, patterns, options):
    compiled = [rename_pattern(pattern) for pattern in patterns]
    bases = {item["name"].casefold() for item in nodes} if options else set()
    occupied = set(reserved)
    counters, duplicates = Counter(), Counter()
    for item in nodes:
        name, key = item["name"], item.pop("duplicate_key", None)
        if key is not None:
            duplicates[key] += 1
            if duplicates[key] > 1 and options.action == "delete":
                item["removed"] = True
                continue
        if options and options.action == "delete" and name.casefold() in occupied and name.casefold() not in reserved:
            item["removed"] = True
            continue
        candidate = name
        counter_key = name.casefold()
        if name.casefold() in occupied or (key is not None and duplicates[key] > 1):
            number = max(2, counters[counter_key] + 1, duplicates[key])
            candidate = number_name(name, number, options)
            while candidate.casefold() in occupied or candidate.casefold() in bases:
                number += 1
                candidate = number_name(name, number, options)
            counters[counter_key] = number
        item["name"] = candidate
        occupied.add(candidate.casefold())
    result = [item for item in nodes if not item.get("removed")]
    if compiled or sort:
        def order(item):
            name = item["name"]
            priority = next((index for index, pattern in enumerate(compiled) if pattern.search(name)), len(compiled))
            return priority, name.casefold() if sort else ""

        result.sort(key=order)
    return result
