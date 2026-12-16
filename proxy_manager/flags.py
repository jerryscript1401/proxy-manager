import re
from fnmatch import fnmatchcase
from functools import cache
from unicodedata import normalize

from babel import Locale
from babel.core import get_global

FLAG_EMOJI = re.compile(
    r"[\U0001F1E6-\U0001F1FF]{2}|\U0001F3F4[\U000E0020-\U000E007E]+\U000E007F"
)
REGION_CODE = re.compile(r"(?<![A-Za-z])([A-Za-z]{2,3})(?![A-Za-z])")
NODE_NUMBER = re.compile(r"[\s._-]*[0-9]")
LOWERCASE_WORDS = {"am", "an", "as", "at", "be", "by", "do", "in", "is", "it",
                   "me", "my", "no", "so", "to", "us", "can", "are"}
NODE_LABELS = {
    "HK": ("香港", "hong kong", "hongkong", "hong-kong", "hong_kong"),
    "MO": ("澳门", "澳門", "macao", "macau"),
    "TW": ("台湾", "台灣", "臺灣", "taiwan", "taipei", "台北", "臺北", "tpe"),
    "SG": ("新加坡", "狮城", "獅城", "singapore", "sin"),
    "JP": ("日本", "东京", "東京", "大阪", "tokyo", "osaka", "nrt", "kix"),
    "KR": ("韩国", "韓國", "首尔", "首爾", "south korea", "seoul", "icn"),
    "US": ("美国", "美國", "洛杉矶", "洛杉磯", "纽约", "紐約", "los angeles", "new york", "lax", "sfo", "jfk"),
    "GB": ("英国", "英國", "united kingdom", "london", "伦敦", "倫敦", "uk", "lhr"),
    "AE": ("阿联酋", "阿聯酋", "uae", "dubai"),
    "AU": ("悉尼", "雪梨", "墨尔本", "墨爾本", "sydney", "melbourne"),
    "CA": ("多伦多", "多倫多", "温哥华", "溫哥華", "toronto", "vancouver"),
    "DE": ("法兰克福", "法蘭克福", "frankfurt"),
    "FR": ("巴黎", "paris"),
    "MY": ("吉隆坡", "kuala lumpur"),
    "TH": ("曼谷", "bangkok"),
}


@cache
def flag_codes():
    # CLDR uses some two-letter codes for areas without an emoji flag.
    non_flags = {"CQ", "EZ", "QO", "XA", "XB", "ZZ"}
    return frozenset(
        code for code in Locale.parse("en").territories
        if re.fullmatch(r"[A-Z]{2}", code) and code not in non_flags
    )


@cache
def region_matchers():
    countries = flag_codes()
    names = {
        normalize("NFKC", label).casefold(): code
        for language in ("en", "zh_Hans", "zh_Hant")
        for code, label in Locale.parse(language).territories.items()
        if code in countries
    }
    codes = {code.lower(): code for code in countries}
    codes.update({
        alias.lower(): destinations[0]
        for alias, destinations in get_global("territory_aliases").items()
        if re.fullmatch(r"[A-Z]{3}", alias) and len(destinations) == 1 and destinations[0] in countries
    })
    for code, labels in NODE_LABELS.items():
        for label in labels:
            (codes if re.fullmatch(r"[a-z]{2,3}", label) else names)[label] = code
    terms = []
    for label in sorted(names, key=lambda name: (-len(name), name)):
        escaped = re.escape(label)
        terms.append(r"(?<![a-z])" + escaped + r"(?![a-z])" if re.search("[a-z]", label) else escaped)
    return re.compile("|".join(terms)), names, codes


def detect_region(name, overrides):
    text = normalize("NFKC", name)
    folded = text.casefold()
    for override in overrides:
        if fnmatchcase(folded, normalize("NFKC", override.pattern).casefold()):
            return override.region

    names_pattern, names, codes = region_matchers()
    if named := names_pattern.search(folded):
        return names[named[0]]

    for candidate in REGION_CODE.finditer(text):
        token = candidate[0]
        key = token.lower()
        if key in LOWERCASE_WORDS and not token.isupper() and not NODE_NUMBER.match(text, candidate.end()):
            continue
        if key in codes:
            return codes[key]
    return None


def region_flag(code):
    return "".join(chr(0x1F1E6 + ord(letter) - ord("A")) for letter in code)
