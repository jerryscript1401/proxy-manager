import json
from typing import Literal
from uuid import UUID

from pydantic import AwareDatetime, Field, model_validator

from .models import Kind, MODELS, Model, Profile
from .nodes import plausible
from .render import MAX_NODES
from .rule_import import classical_rule, paired_snapshot, paired_surge_rule, parse_lines, surge_match

BACKUP_FORMAT = "proxy-manager-backup"
BACKUP_SCHEMA = 1
MAX_BACKUP = 64 * 1024 * 1024


class BackupDocument(Model):
    id: UUID
    kind: Kind
    spec: dict
    snapshot: list | dict[str, list] | None = None
    refreshed_at: AwareDatetime | None = None
    parser_version: int = Field(default=0, ge=0, le=2147483647)

    @model_validator(mode="after")
    def validate_document(self):
        self.spec = MODELS[self.kind].model_validate(self.spec).model_dump(mode="json")
        if (self.snapshot is None) != (self.refreshed_at is None):
            raise ValueError("snapshot and refresh timestamp must be present together")
        if self.snapshot is None:
            return self
        if self.kind == "source":
            if (not isinstance(self.snapshot, list) or not 0 < len(self.snapshot) <= MAX_NODES
                    or not all(valid_node(node) for node in self.snapshot)):
                raise ValueError("invalid node snapshot")
        elif self.kind == "ruleset" and self.spec.get("auto_merge"):
            if not isinstance(self.snapshot, dict) or not self.snapshot or self.snapshot.keys() - {"mihomo", "surge"}:
                raise ValueError("invalid automatic rule snapshot")
            if "mihomo" in self.snapshot:
                self.snapshot["mihomo"] = parse_lines(self.snapshot["mihomo"], classical_rule)
            if "surge" in self.snapshot:
                rules = parse_lines(self.snapshot["surge"], paired_surge_rule)
                self.snapshot["surge"] = [surge_match(rule) or rule for rule in rules]
        elif self.kind == "ruleset" and self.spec.get("paired_import"):
            if not isinstance(self.snapshot, dict) or self.snapshot.keys() != {"mihomo", "surge"}:
                raise ValueError("invalid paired rule snapshot")
            mihomo = parse_lines(self.snapshot["mihomo"], classical_rule)
            surge = parse_lines(self.snapshot["surge"], paired_surge_rule)
            self.snapshot = paired_snapshot(mihomo, surge)
        elif self.kind == "ruleset" and self.spec["url"] and isinstance(self.snapshot, list):
            parse_lines(self.snapshot, classical_rule)
        else:
            raise ValueError("unexpected snapshot")
        return self


def valid_node(node):
    if not isinstance(node, dict) or not isinstance(node.get("name"), str):
        return False
    surge, mihomo = node.get("surge"), node.get("mihomo")
    return (surge is not None or mihomo is not None) and (
        surge is None or isinstance(surge, str) and bool(surge) and "\r" not in surge and "\n" not in surge
    ) and (mihomo is None or plausible(mihomo))


class Backup(Model):
    format: Literal[BACKUP_FORMAT]
    version: Literal[BACKUP_SCHEMA]
    app_version: str = Field(max_length=50)
    documents: list[BackupDocument]

    @model_validator(mode="after")
    def validate_references(self):
        kinds = {doc.id: doc.kind for doc in self.documents}
        if len(kinds) != len(self.documents):
            raise ValueError("duplicate document IDs")
        for doc in self.documents:
            if doc.kind != "profile":
                continue
            profile = Profile.model_validate(doc.spec)
            sources = profile.source_ids()
            rulesets = (route.ruleset for route in profile.routes if route.ruleset is not None)
            if any(kinds.get(key) != "source" for key in sources) or any(kinds.get(key) != "ruleset" for key in rulesets):
                raise ValueError("missing referenced document")
        return self


def read_backup(data):
    try:
        backup = Backup.model_validate_json(data)
        payload = json.dumps(backup.model_dump(mode="json"), ensure_ascii=False, allow_nan=False)
        payload.encode("utf-8")
        if "\\u0000" in payload:
            raise ValueError("invalid null character")
    except (ValueError, UnicodeError, RecursionError):
        raise ValueError("备份格式无效、版本不受支持或缺少引用项目") from None
    return backup
