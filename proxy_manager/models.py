from ipaddress import ip_network
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator, model_validator

from .fetch import source_url
from .flags import flag_codes
from .raw import raw_policies
from .rename import CAPTURE, rename_pattern

Kind = Literal["source", "profile", "ruleset"]
Target = Literal["surge", "mihomo"]
Scope = Literal["common", "surge", "mihomo"]
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
ShortText = Annotated[str, StringConstraints(max_length=300)]
RuleText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1000)]
BUILTINS = {"DIRECT", "REJECT", "REJECT-DROP", "REJECT-TINYGIF", "REJECT-NO-DROP", "PASS", "COMPATIBLE"}
COMMON_TYPES = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6", "GEOIP", "PROCESS-NAME"}
REFERENCE_TYPES = {"RULE-SET", "DOMAIN-SET", "SUB-RULE"}


def line_safe(value):
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError("请输入单行文字")
    return value


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class NodeFilters(Model):
    include: list[ShortText] = Field(default_factory=list, max_length=50)
    exclude: list[ShortText] = Field(default_factory=list, max_length=50)
    prefix: ShortText = ""
    suffix: ShortText = ""

    @field_validator("prefix", "suffix")
    @classmethod
    def validate_text(cls, value):
        return line_safe(value)


class NameReplacement(Model):
    pattern: Annotated[str, StringConstraints(min_length=1, max_length=300)]
    replacement: ShortText = ""

    @model_validator(mode="after")
    def check_replacement(self):
        compiled = rename_pattern(line_safe(self.pattern))
        references = CAPTURE.findall(line_safe(self.replacement))
        if any(ref != "$" and int(ref) > compiled.groups for ref in references):
            raise ValueError("替换内容引用了不存在的捕获组")
        return self


class FlagOverride(Model):
    pattern: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)]
    region: str

    @field_validator("pattern")
    @classmethod
    def validate_pattern(cls, value):
        return line_safe(value)

    @field_validator("region")
    @classmethod
    def validate_region(cls, value):
        code = value.strip().upper()
        if code not in flag_codes():
            raise ValueError("请输入有效的两位国家或地区代码")
        return code


class Source(Model):
    name: Name
    url: str = Field(default="", max_length=4096)
    text: str = Field(default="", max_length=4 * 1024 * 1024)
    user_agent: ShortText = "proxy-manager/1.0"
    refresh_minutes: int = Field(default=60, ge=0, le=10080)
    filters: NodeFilters = Field(default_factory=NodeFilters)
    remove_flags: bool = False
    add_flags: bool = False
    flag_overrides: list[FlagOverride] = Field(default_factory=list, max_length=50)
    name_replacements: list[NameReplacement] = Field(default_factory=list, max_length=20)

    @model_validator(mode="after")
    def check_source(self):
        if bool(self.url) == bool(self.text.strip()):
            raise ValueError("请选择订阅地址或粘贴订阅内容")
        if "\0" in self.text:
            raise ValueError("订阅含有空字符")
        if self.url:
            source_url(self.url)
        if self.refresh_minutes and self.refresh_minutes < 5:
            raise ValueError("自动刷新间隔最短为 5 分钟，填 0 可关闭")
        if not line_safe(self.user_agent).isascii():
            raise ValueError("User-Agent 只能包含 ASCII 字符")
        return self


class Group(Model):
    name: Name
    mode: Literal["select", "url-test", "fallback", "load-balance", "smart", "relay"] = "select"
    sources: list[UUID] = Field(default_factory=list, max_length=100)
    include_nodes: bool = True
    member_groups: list[Name] = Field(default_factory=list, max_length=50)
    relay_group: Name | None = None
    filters: NodeFilters = Field(default_factory=NodeFilters)
    direct: bool = True
    reject: bool = False
    interval: int = Field(default=300, ge=30, le=86400)

    mihomo_provider: str = Field(default="", max_length=4096)
    surge_policy_path: str = Field(default="", max_length=4096)
    provider_interval: int = Field(default=3600, ge=60, le=604800)

    @model_validator(mode="after")
    def validate_members(self):
        if self.mode == "smart" and self.member_groups:
            raise ValueError("智能策略组只能使用代理节点，请先移除子策略组")
        if self.relay_group and (self.mode == "relay" or not self.include_nodes):
            raise ValueError("经由跳板仅适用于直接加入上游节点的落地策略组")
        return self

    @field_validator("mihomo_provider", "surge_policy_path")
    @classmethod
    def external_url(cls, value):
        value = value.strip()
        if value:
            source_url(value)
            if any(char in value for char in ',"'):
                raise ValueError("外部策略 URL 中的逗号和引号须使用百分号编码")
        return value

    @field_validator("name")
    @classmethod
    def group_name(cls, value):
        line_safe(value)
        if any(char in value for char in ",=[]:#|") or value.upper() in BUILTINS:
            raise ValueError("策略组名称含保留字符或与内建策略重名")
        return value


class Rule(Model):
    scope: Scope = "common"
    match: RuleText

    @field_validator("match")
    @classmethod
    def validate_match(cls, value):
        return line_safe(value)

    @model_validator(mode="after")
    def check_match(self):
        kind, comma, operand = self.match.partition(",")
        if not comma or not operand.strip() or not kind or not all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" for c in kind):
            raise ValueError("规则请填写“类型,匹配条件”")
        if kind in REFERENCE_TYPES or kind in {"FINAL", "MATCH"}:
            raise ValueError("通过规则集和兜底策略配置这类规则")
        if self.scope == "common":
            if kind not in COMMON_TYPES or "," in operand:
                raise ValueError("请选择通用规则类型，或切换至客户端专属规则")
            if kind in {"IP-CIDR", "IP-CIDR6"}:
                version = 4 if kind == "IP-CIDR" else 6
                if "/" not in operand or ip_network(operand, strict=False).version != version:
                    raise ValueError("请输入正确版本的 CIDR")
        return self


class Route(Model):
    rule: Rule | None = None
    ruleset: UUID | None = None
    policy: Name
    no_resolve: bool = False

    @model_validator(mode="after")
    def check_route(self):
        if (self.rule is None) == (self.ruleset is None):
            raise ValueError("请选择规则或引用规则集")
        return self


FIELD_PATH = r"[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+|\[[0-9]{1,5}\])*"


class DuplicateNodes(Model):
    action: Literal["rename", "delete"] = "rename"
    fields: list[Annotated[str, StringConstraints(pattern=f"^{FIELD_PATH}$", max_length=100)]] = Field(
        default_factory=lambda: ["name"], min_length=1, max_length=10)
    position: Literal["prefix", "suffix"] = "suffix"
    digits: list[Annotated[str, StringConstraints(min_length=1, max_length=8)]] = Field(
        default_factory=lambda: list("0123456789"), min_length=10, max_length=10)
    separator: str = Field(default="-", max_length=20)

    @model_validator(mode="after")
    def check_number(self):
        if len(set(self.digits)) != 10 or any(
            char.isspace() or char in ",=[]:#|" for digit in self.digits for char in line_safe(digit)
        ) or any(char in ",=[]:#|" for char in line_safe(self.separator)):
            raise ValueError("请输入 10 个不同的数字符号，并使用有效的编号分隔符")
        return self


class Profile(Model):
    name: Name
    sources: list[UUID] = Field(default_factory=list, max_length=100)
    groups: list[Group] = Field(default_factory=list, max_length=50)
    routes: list[Route] = Field(default_factory=list, max_length=1000)
    fallback: Name = "DIRECT"
    sort: bool = False
    sort_patterns: list[Annotated[str, StringConstraints(min_length=1, max_length=300)]] = Field(default_factory=list, max_length=30)
    duplicate_nodes: DuplicateNodes | None = None

    @field_validator("sort_patterns")
    @classmethod
    def check_sort_patterns(cls, patterns):
        for pattern in patterns:
            try:
                rename_pattern(line_safe(pattern))
            except ValueError:
                raise ValueError("节点排序的正则表达式无效") from None
        return patterns

    raw_surge: str = Field(default="", max_length=128 * 1024)
    raw_mihomo: str = Field(default="", max_length=128 * 1024)

    @field_validator("raw_surge", "raw_mihomo")
    @classmethod
    def validate_raw_data(cls, value):
        if "\0" in value:
            raise ValueError("原始配置含有空字符")
        return value

    def source_ids(self):
        source_ids = dict.fromkeys(self.sources)
        for group in self.groups:
            if group.include_nodes:
                source_ids.update(dict.fromkeys(group.sources))
        return list(source_ids)

    def extra_policies(self, target):
        return raw_policies(self.raw_surge if target == "surge" else self.raw_mihomo, target)

    @model_validator(mode="after")
    def check_profile(self):
        names = {group.name.casefold() for group in self.groups}
        if len(names) != len(self.groups):
            raise ValueError("策略组名称不能重复")
        reserved = names | {policy.casefold() for policy in BUILTINS}
        for target in ("surge", "mihomo"):
            policies = [name.casefold() for name in self.extra_policies(target)]
            if len(set(policies)) != len(policies) or set(policies) & reserved:
                raise ValueError("原始配置的策略名称重复，或与图形化策略组及内建策略重名")
        policies = {"DIRECT", "REJECT"} | {group.name for group in self.groups}
        if self.fallback not in policies or any(route.policy not in policies for route in self.routes):
            raise ValueError("规则使用了不存在的策略组")
        self.check_group_members()
        return self

    def check_group_members(self):
        by_name = {group.name: group for group in self.groups}
        dependencies = {}
        for group in self.groups:
            members = group.member_groups
            if len(set(members)) != len(members) or set(members) - by_name.keys():
                raise ValueError("子策略组不存在或重复")
            if group.relay_group:
                relay = by_name.get(group.relay_group)
                if not relay or relay.mode != "relay":
                    raise ValueError("第一跳必须选择一个中继跳板策略组")
            dependencies[group.name] = [*members, group.relay_group] if group.relay_group else members
        visiting, visited = set(), set()

        def visit(name):
            if name in visiting:
                raise ValueError("策略组不能循环引用")
            if name in visited:
                return
            visiting.add(name)
            for child in dependencies[name]:
                visit(child)
            visiting.remove(name)
            visited.add(name)

        for name in dependencies:
            visit(name)


class RuleReference(Model):
    mihomo_url: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=4096)]
    surge_url: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=4096)]
    behavior: Literal["classical", "domain", "ipcidr"] = "classical"
    format: Literal["yaml", "text", "mrs"] = "yaml"
    refresh_minutes: int = Field(default=1440, ge=5, le=10080)

    @field_validator("mihomo_url", "surge_url")
    @classmethod
    def reference_url(cls, value):
        source_url(line_safe(value))
        if "\\" in value:
            raise ValueError("规则集引用地址不能包含反斜线")
        return value

    @model_validator(mode="after")
    def check_reference(self):
        if any(char in self.surge_url for char in ',"'):
            raise ValueError("Surge 规则集引用地址中的逗号和引号须使用百分号编码")
        if self.format == "mrs" and self.behavior == "classical":
            raise ValueError("Mihomo 的 MRS 格式仅支持 domain 或 ipcidr")
        return self


class RuleSet(Model):
    name: Name
    rules: list[Rule] = Field(default_factory=list, max_length=2000)
    url: str = Field(default="", max_length=4096)
    behavior: Literal["classical", "domain", "ipcidr"] = "classical"
    import_format: Literal["auto", "mihomo", "surge"] | None = None
    refresh_minutes: int = Field(default=60, ge=0, le=10080)
    reference: RuleReference | None = Field(default=None, exclude_if=lambda value: value is None)
    auto_merge: bool = False
    paired_import: RuleReference | None = Field(default=None, exclude_if=lambda value: value is None)

    @model_validator(mode="after")
    def check_ruleset(self):
        if (self.reference and (self.paired_import or self.url or self.rules)
                or self.paired_import and (self.url or self.rules)):
            raise ValueError("规则集只能选择一种来源")
        if self.auto_merge and not self.paired_import:
            raise ValueError("自动合并需要规则集引用地址")
        if self.paired_import and self.paired_import.format == "mrs" and not self.auto_merge:
            raise ValueError("MRS 规则集请使用从 URL 引用")
        if self.url:
            source_url(self.url)
            if self.rules:
                raise ValueError("请选择规则集地址或手动规则")
            if self.refresh_minutes and self.refresh_minutes < 5:
                raise ValueError("自动刷新间隔最短为 5 分钟，填 0 可关闭")
        return self


MODELS = {"source": Source, "profile": Profile, "ruleset": RuleSet}
