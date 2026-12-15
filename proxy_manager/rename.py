import re
from functools import lru_cache

import re2

MAX_RENAMED_LENGTH = 300
FLAG_EMOJI = re.compile(
    r"[\U0001F1E6-\U0001F1FF]{2}|\U0001F3F4[\U000E0020-\U000E007E]+\U000E007F"
)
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
    if source.remove_flags:
        name = FLAG_EMOJI.sub("", name).strip()
    for pattern, replacement in replacements:
        name = pattern.sub(
            lambda match: replacement_text(replacement, match),
            name[:MAX_RENAMED_LENGTH],
        )[:MAX_RENAMED_LENGTH]
    return source.filters.prefix + name + source.filters.suffix
