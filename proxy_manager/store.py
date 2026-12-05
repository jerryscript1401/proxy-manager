from datetime import datetime, timezone
from uuid import uuid4

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .models import Profile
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

    def ready(self):
        with self.connection() as conn:
            conn.execute("SELECT 1 FROM documents LIMIT 1")

    def list(self):
        with self.connection() as conn:
            return conn.execute("""
                SELECT id, kind, spec, revision, share, checked_at, refreshed_at, problem,
                       coalesce(jsonb_array_length(nodes), 0) AS node_count
                FROM documents ORDER BY lower(spec->>'name'), id
            """).fetchall()

    def save(self, kind, spec, document_id=None, revision=None, loader=None):
        # Network I/O happens before the write transaction, so failed fetches never create drafts.
        payload = spec.model_dump(mode="json")

        def input_signature(data):
            return data["url"], data["text"], data["user_agent"] or "proxy-manager/1.0"

        nodes = None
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
                nodes = loader(payload)
        with self.connection() as conn:
            conn.execute("SELECT pg_advisory_xact_lock(318220322)")
            if kind == "profile":
                sources = set(spec.sources)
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
                if nodes is not None:
                    self.save_snapshot(conn, document_id, nodes)
                return document_id
            current = conn.execute(
                "SELECT spec, revision FROM documents WHERE id = %s AND kind = %s FOR UPDATE", (document_id, kind)
            ).fetchone()
            if not current or current["revision"] != revision:
                raise ValueError("此项已经修改或删除，请重新载入")
            reset = kind == "source" and input_signature(current["spec"]) != input_signature(payload) and nodes is None
            if reset:
                conn.execute("""
                    UPDATE documents SET nodes = NULL, checked_at = NULL, refreshed_at = NULL, problem = NULL, parser_version = 0
                    WHERE id = %s
                """, (document_id,))
            conn.execute("UPDATE documents SET spec = %s, revision = revision + 1 WHERE id = %s", (data, document_id))
            if nodes is not None:
                self.save_snapshot(conn, document_id, nodes)
            return document_id

    @staticmethod
    def save_snapshot(conn, document_id, nodes):
        conn.execute("""
            UPDATE documents SET nodes = %s, checked_at = now(), refreshed_at = now(), problem = NULL, parser_version = %s
            WHERE id = %s
        """, (Jsonb(nodes), PARSER_VERSION, document_id))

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
                    if document_id in profile.sources or any(route.ruleset == document_id for route in profile.routes):
                        raise ValueError(f"请先从配置「{profile.name}」中移除此项")
            conn.execute("DELETE FROM documents WHERE id = %s", (document_id,))

    def share(self, document_id, enabled):
        with self.connection() as conn:
            return conn.execute(
                "UPDATE documents SET share = %s WHERE id = %s RETURNING share",
                (uuid4() if enabled else None, document_id)
            ).fetchone()

    def export(self, document_id=None, share=None):
        with self.connection() as conn:
            conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            if share is not None:
                row = conn.execute("SELECT * FROM documents WHERE share = %s", (share,)).fetchone()
            else:
                row = conn.execute("SELECT * FROM documents WHERE id = %s", (document_id,)).fetchone()
            if not row or row["kind"] != "profile":
                return row, {}
            profile = Profile.model_validate(row["spec"])
            ids = set(profile.sources) | {route.ruleset for route in profile.routes if route.ruleset}
            records = conn.execute("SELECT * FROM documents WHERE id = ANY(%s)", (list(ids),)).fetchall()
            return row, {record["id"]: record for record in records}

    def due(self):
        with self.connection() as conn:
            return conn.execute("""
                SELECT id FROM documents
                WHERE kind = 'source'
                    AND (spec->>'url' = '' OR (spec->>'refresh_minutes')::int > 0)
                    AND (
                        parser_version < %s OR checked_at IS NULL
                        OR (spec->>'url' <> '' AND checked_at + make_interval(mins => (spec->>'refresh_minutes')::int) <= now())
                    )
                ORDER BY checked_at NULLS FIRST LIMIT 12
            """, (PARSER_VERSION,)).fetchall()

    def refresh(self, document_id, load, scheduled=False):
        with self.connection() as conn:
            acquired = conn.execute(
                "SELECT pg_try_advisory_xact_lock(hashtextextended(%s, 2186)) AS acquired", (str(document_id),)
            ).fetchone()
            if not acquired["acquired"]:
                return "这项订阅正在刷新"
            row = conn.execute("SELECT * FROM documents WHERE id = %s AND kind = 'source'", (document_id,)).fetchone()
            if not row:
                return "订阅已删除"
            if scheduled:
                remote = bool(row["spec"]["url"])
                minutes = row["spec"]["refresh_minutes"]
                if remote and not minutes:
                    return None
                if row["checked_at"] and row["parser_version"] >= PARSER_VERSION:
                    seconds = (datetime.now(timezone.utc) - row["checked_at"]).total_seconds()
                    if not remote or seconds < minutes * 60:
                        return None
            try:
                nodes = load(row["spec"])
            except ValueError as exc:
                problem = str(exc)
                statement = """
                    UPDATE documents SET checked_at = now(), problem = %s, parser_version = %s
                    WHERE id = %s AND revision = %s
                """
                result = conn.execute(statement, (problem, PARSER_VERSION, document_id, row["revision"]))
            else:
                problem = None
                statement = """
                    UPDATE documents SET nodes = %s, checked_at = now(), refreshed_at = now(), problem = NULL, parser_version = %s
                    WHERE id = %s AND revision = %s
                """
                result = conn.execute(statement, (Jsonb(nodes), PARSER_VERSION, document_id, row["revision"]))
            if result.rowcount != 1:
                return "刷新期间订阅已修改，请重新刷新"
            return problem
