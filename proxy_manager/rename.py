import re
from functools import lru_cache

import re2

from .flags import FLAG_EMOJI, detect_region, region_flag

MAX_RENAMED_LENGTH = 300
CAPTURE = re.compile(r"\$(\$|[0-9]{1,2})")


@lru_cache(maxsize=256)
def rename_pattern(pattern):
    options = re2.Options()
    options.log_errors = False
    try:
        return re2.compile(pattern, options=options)
    except re2.error:
        raise ValueError("节点名称替换的正则表达式无效") from None


def replacement_text(template, match):
    def expand(reference):
        group = reference[1]
        return "$" if group == "$" else match[int(group)] or ""

    return CAPTURE.sub(expand, template)


def renamed_node(name, source, replacements):
    original = name
    if source.remove_flags:
        name = FLAG_EMOJI.sub("", name).strip()
    for pattern, replacement in replacements:
        name = pattern.sub(
            lambda match: replacement_text(replacement, match),
            name[:MAX_RENAMED_LENGTH],
        )[:MAX_RENAMED_LENGTH]
    display_name = source.filters.prefix + name + source.filters.suffix
    if source.add_flags and not FLAG_EMOJI.search(display_name):
        region = detect_region(FLAG_EMOJI.sub("", original).strip(), source.flag_overrides)
        if region:
            return f"{region_flag(region)} {display_name}"
        existing_flags = set(FLAG_EMOJI.findall(original))
        if len(existing_flags) == 1:
            return f"{existing_flags.pop()} {display_name}"
    return display_name
