from ipaddress import ip_network
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator, model_validator

from .fetch import source_url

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


class Source(Model):
    name: Name
    url: str = Field(default="", max_length=4096)
    text: str = Field(default="", max_length=4 * 1024 * 1024)
    user_agent: ShortText = "proxy-manager/1.0"
    refresh_minutes: int = Field(default=60, ge=0, le=10080)
    filters: NodeFilters = Field(default_factory=NodeFilters)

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
        line_safe(self.user_agent).encode("ascii")
        return self


class Group(Model):
    name: Name
    mode: Literal["select", "url-test", "fallback"] = "select"
    sources: list[UUID] = Field(default_factory=list, max_length=100)
    filters: NodeFilters = Field(default_factory=NodeFilters)
    direct: bool = True
    interval: int = Field(default=300, ge=30, le=86400)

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


class Profile(Model):
    name: Name
    sources: list[UUID] = Field(default_factory=list, max_length=100)
    groups: list[Group] = Field(default_factory=list, max_length=50)
    routes: list[Route] = Field(default_factory=list, max_length=1000)
    fallback: Name = "DIRECT"
    sort: bool = False

    @model_validator(mode="after")
    def check_profile(self):
        names = {group.name.casefold() for group in self.groups}
        if len(names) != len(self.groups):
            raise ValueError("策略组名称不能重复")
        policies = {"DIRECT", "REJECT"} | {group.name for group in self.groups}
        if self.fallback not in policies or any(route.policy not in policies for route in self.routes):
            raise ValueError("规则使用了不存在的策略组")
        if any(set(group.sources) - set(self.sources) for group in self.groups):
            raise ValueError("策略组只能使用已选的上游订阅")
        return self


class RuleSet(Model):
    name: Name
    rules: list[Rule] = Field(default_factory=list, max_length=2000)


MODELS = {"source": Source, "profile": Profile, "ruleset": RuleSet}
