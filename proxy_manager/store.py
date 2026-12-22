from datetime import datetime, timezone
from uuid import uuid4

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .models import MODELS, Profile
from .nodes import PARSER_VERSION


class Store:
    def __init__(self, dsn):
        self.dsn = dsn

    def connection(self):
        return psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=5)

    def initialize(self):
        with self.connection() as conn:
            conn.execute("SELECT pg_advisory_xact_lock(318220321)")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS documents (
                    id uuid PRIMARY KEY,
                    kind text NOT NULL CHECK (kind IN ('source', 'profile', 'ruleset')),
                    spec jsonb NOT NULL,
                    revision integer NOT NULL DEFAULT 1,
                    share uuid UNIQUE,
                    nodes jsonb,
                    checked_at timestamptz,
                    refreshed_at timestamptz,
                    problem text
                )
            """)
            conn.execute("ALTER TABLE documents ADD COLUMN IF NOT EXISTS parser_version integer NOT NULL DEFAULT 0")
            conn.execute("ALTER TABLE documents ADD COLUMN IF NOT EXISTS rule_snapshot jsonb")

    def ready(self):
        with self.connection() as conn:
            conn.execute("SELECT 1 FROM documents LIMIT 1")

    def list(self):
        with self.connection() as conn:
            return conn.execute("""
                SELECT id, kind, spec, revision, share, checked_at, refreshed_at, problem,
                       coalesce(jsonb_array_length(nodes), 0) AS node_count,
                       CASE WHEN jsonb_typeof(rule_snapshot) = 'object' THEN greatest(
                           jsonb_array_length(rule_snapshot->'mihomo'), jsonb_array_length(rule_snapshot->'surge')
                       ) ELSE coalesce(jsonb_array_length(rule_snapshot), jsonb_array_length(spec->'rules'), 0)
                       END AS rule_count
                FROM documents ORDER BY lower(spec->>'name'), id
            """).fetchall()

    def backup_documents(self):
        with self.connection() as conn:
            return conn.execute("""
                SELECT id, kind, spec, coalesce(nodes, rule_snapshot) AS snapshot, refreshed_at, parser_version
                FROM documents ORDER BY id
            """).fetchall()

    def restore_backup(self, documents):
        with self.connection() as conn:
            conn.execute("SELECT pg_advisory_xact_lock(318220322)")
            existing = {row["id"]: row for row in conn.execute(
                "SELECT id, kind, spec FROM documents WHERE id = ANY(%s)", ([doc.id for doc in documents],)
            ).fetchall()}
            new = []
            for doc in documents:
                row = existing.get(doc.id)
                if row is None:
                    new.append(doc)
                elif (row["kind"] != doc.kind
                      or MODELS[doc.kind].model_validate(row["spec"]).model_dump(mode="json") != doc.spec):
                    raise ValueError("备份与现有项目发生冲突，未恢复任何项目")
            with conn.cursor() as cursor:
                cursor.executemany("""
                    INSERT INTO documents (id, kind, spec, nodes, rule_snapshot, refreshed_at, checked_at, parser_version)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """, [(
                    doc.id, doc.kind, Jsonb(doc.spec),
                    Jsonb(doc.snapshot) if doc.kind == "source" and doc.snapshot is not None else None,
                    Jsonb(doc.snapshot) if doc.kind == "ruleset" and doc.snapshot is not None else None,
                    doc.refreshed_at, doc.refreshed_at, doc.parser_version,
                ) for doc in new])
            return {"restored": len(new), "skipped": len(existing)}

    def save(self, kind, spec, document_id=None, revision=None, loader=None):
        # Network I/O happens before the write transaction, so failed fetches never create drafts.
        payload = spec.model_dump(mode="json")

        def input_signature(data):
            if kind == "ruleset":
                if pair := data.get("paired_import"):
                    return pair["mihomo_url"], pair["surge_url"], pair["behavior"], pair["format"], bool(data.get("auto_merge"))
                return data.get("url", ""), data.get("import_format") or data.get("behavior", "classical")
            return data["url"], data["text"], data["user_agent"] or "proxy-manager/1.0"

        snapshot = None
        problem = None
        if loader:
            current = None
            if document_id is not None:
                with self.connection() as conn:
                    current = conn.execute(
                        "SELECT spec, revision FROM documents WHERE id = %s AND kind = %s", (document_id, kind)
                    ).fetchone()
                if not current or current["revision"] != revision:
                    raise ValueError("此项已经修改或删除，请重新载入")
            if not current or input_signature(current["spec"]) != input_signature(payload):
                try:
                    snapshot = loader(payload)
                except ValueError as exc:
                    if not payload.get("auto_merge"):
                        raise
                    problem = str(exc)
        with self.connection() as conn:
            conn.execute("SELECT pg_advisory_xact_lock(318220322)")
            if kind == "profile":
                sources = set(spec.source_ids())
                rulesets = {route.ruleset for route in spec.routes if route.ruleset is not None}
                dependencies = conn.execute(
                    "SELECT id, kind FROM documents WHERE id = ANY(%s)", (list(sources | rulesets),)
                ).fetchall()
                if sources != {r["id"] for r in dependencies if r["kind"] == "source"} or rulesets != {
                    r["id"] for r in dependencies if r["kind"] == "ruleset"
                }:
                    raise ValueError("引用的订阅或规则集已不存在")
            data = Jsonb(payload)
            if document_id is None:
                document_id = uuid4()
                conn.execute("INSERT INTO documents (id, kind, spec) VALUES (%s, %s, %s)", (document_id, kind, data))
                if snapshot is not None:
                    self.save_snapshot(conn, document_id, kind, snapshot)
                elif problem:
                    self.note_fallback(conn, document_id, problem, 1)
                return document_id
            current = conn.execute(
                "SELECT spec, revision FROM documents WHERE id = %s AND kind = %s FOR UPDATE", (document_id, kind)
            ).fetchone()
            if not current or current["revision"] != revision:
                raise ValueError("此项已经修改或删除，请重新载入")
            if (kind in {"source", "ruleset"} and snapshot is None
                    and input_signature(current["spec"]) != input_signature(payload)):
                conn.execute("""
                    UPDATE documents SET nodes = NULL, rule_snapshot = NULL, checked_at = NULL,
                                         refreshed_at = NULL, problem = NULL, parser_version = 0
                    WHERE id = %s
                """, (document_id,))
            clear_share = kind == "ruleset" and bool(payload.get("reference") or current["spec"].get("reference"))
            conn.execute("""
                UPDATE documents SET spec = %s, revision = revision + 1,
                                     share = CASE WHEN %s THEN NULL ELSE share END
                WHERE id = %s
            """, (data, clear_share, document_id))
            if snapshot is not None:
                self.save_snapshot(conn, document_id, kind, snapshot)
            elif problem:
                self.note_fallback(conn, document_id, problem, revision + 1)
            return document_id

    @staticmethod
    def note_fallback(conn, document_id, problem, revision):
        return conn.execute("""
            UPDATE documents SET rule_snapshot = NULL, refreshed_at = NULL, checked_at = now(), problem = %s
            WHERE id = %s AND revision = %s
        """, (problem, document_id, revision))

    @staticmethod
    def save_snapshot(conn, document_id, kind, snapshot, revision=None):
        column = "nodes" if kind == "source" else "rule_snapshot"
        version = PARSER_VERSION if kind == "source" else 0
        return conn.execute(f"""
            UPDATE documents SET {column} = %s, checked_at = now(), refreshed_at = now(),
                                 problem = NULL, parser_version = %s
            WHERE id = %s AND (%s::integer IS NULL OR revision = %s)
        """, (Jsonb(snapshot), version, document_id, revision, revision))

    def delete(self, document_id, revision):
        with self.connection() as conn:
            conn.execute("SELECT pg_advisory_xact_lock(318220322)")
            row = conn.execute("SELECT kind, revision FROM documents WHERE id = %s", (document_id,)).fetchone()
            if not row or row["revision"] != revision:
                raise ValueError("此项已经修改或删除，请重新载入")
            if row["kind"] != "profile":
                profiles = conn.execute("SELECT spec FROM documents WHERE kind = 'profile'").fetchall()
                for record in profiles:
                    profile = Profile.model_validate(record["spec"])
                    if document_id in profile.source_ids() or any(route.ruleset == document_id for route in profile.routes):
                        raise ValueError(f"请先从配置「{profile.name}」中移除此项")
            conn.execute("DELETE FROM documents WHERE id = %s", (document_id,))

    def share(self, document_id, enabled):
        with self.connection() as conn:
            return conn.execute("""
                UPDATE documents SET share = %s
                WHERE id = %s AND (NOT %s OR kind <> 'ruleset' OR (spec->>'reference') IS NULL)
                RETURNING share
            """, (uuid4() if enabled else None, document_id, enabled)).fetchone()

    def export(self, document_id=None, share=None, *, prefer_rule_references=False):
        with self.connection() as conn:
            conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            if share is not None:
                row = conn.execute("SELECT * FROM documents WHERE share = %s", (share,)).fetchone()
            else:
                row = conn.execute("SELECT * FROM documents WHERE id = %s", (document_id,)).fetchone()
            if not row or row["kind"] != "profile":
                return row, {}
            profile = Profile.model_validate(row["spec"])
            ids = set(profile.source_ids()) | {route.ruleset for route in profile.routes if route.ruleset}
            records = conn.execute("""
                SELECT id, kind, spec, nodes,
                       CASE WHEN %s AND (spec->>'paired_import') IS NOT NULL
                            THEN NULL ELSE rule_snapshot END AS rule_snapshot
                FROM documents WHERE id = ANY(%s)
            """, (prefer_rule_references, list(ids))).fetchall()
            return row, {record["id"]: record for record in records}

    def due(self):
        with self.connection() as conn:
            return conn.execute("""
                SELECT id FROM documents
                WHERE (
                    kind = 'source' AND (spec->>'url' = '' OR (spec->>'refresh_minutes')::int > 0)
                    AND (
                        parser_version < %s OR checked_at IS NULL
                        OR (spec->>'url' <> '' AND checked_at + make_interval(mins => (spec->>'refresh_minutes')::int) <= now())
                    )
                ) OR (
                    kind = 'ruleset' AND (spec->>'url' <> '' OR spec->>'paired_import' IS NOT NULL)
                    AND coalesce((spec->'paired_import'->>'refresh_minutes')::int, (spec->>'refresh_minutes')::int) > 0
                    AND (checked_at IS NULL OR checked_at + make_interval(mins => coalesce(
                        (spec->'paired_import'->>'refresh_minutes')::int, (spec->>'refresh_minutes')::int
                    )) <= now())
                )
                ORDER BY checked_at NULLS FIRST LIMIT 12
            """, (PARSER_VERSION,)).fetchall()

    def refresh(self, document_id, load, scheduled=False, *, rule_loader=None):
        with self.connection() as conn:
            acquired = conn.execute(
                "SELECT pg_try_advisory_xact_lock(hashtextextended(%s, 2186)) AS acquired", (str(document_id),)
            ).fetchone()
            if not acquired["acquired"]:
                return "此项正在刷新"
            row = conn.execute("SELECT * FROM documents WHERE id = %s", (document_id,)).fetchone()
            if not row:
                return "订阅已删除"
            kind, spec = row["kind"], row["spec"]
            remote = bool(spec.get("url") or spec.get("paired_import"))
            if kind != "source" and (kind != "ruleset" or not remote or rule_loader is None):
                return "只有订阅和远程规则集可以刷新"
            version = PARSER_VERSION if kind == "source" else 0
            if scheduled:
                minutes = (spec.get("paired_import") or spec)["refresh_minutes"]
                if remote and not minutes:
                    return None
                if row["checked_at"] and row["parser_version"] >= version:
                    seconds = (datetime.now(timezone.utc) - row["checked_at"]).total_seconds()
                    if not remote or seconds < minutes * 60:
                        return None
            try:
                snapshot = (load if kind == "source" else rule_loader)(spec)
            except ValueError as exc:
                problem = str(exc)
                if spec.get("auto_merge"):
                    result = self.note_fallback(conn, document_id, problem, row["revision"])
                else:
                    result = conn.execute("""
                        UPDATE documents SET checked_at = now(), problem = %s, parser_version = %s
                        WHERE id = %s AND revision = %s
                    """, (problem, version, document_id, row["revision"]))
            else:
                problem = None
                result = self.save_snapshot(conn, document_id, kind, snapshot, row["revision"])
            if result.rowcount != 1:
                return ("刷新期间订阅已修改，请重新刷新" if kind == "source"
                        else "刷新期间规则集已修改，请重新刷新")
            return problem
