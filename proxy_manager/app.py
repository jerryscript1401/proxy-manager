import asyncio
import hashlib
import http.client
import json
import hmac
import logging
import os
import time
from collections import Counter
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from threading import Lock
from typing import Literal
from uuid import UUID

import psycopg
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.encoders import jsonable_encoder
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from itsdangerous import BadData, URLSafeTimedSerializer
from pydantic import ValidationError

from .backup import BACKUP_FORMAT, BACKUP_SCHEMA, MAX_BACKUP, read_backup
from .debug_export import debug_profile
from .fetch import download, source_url
from .models import Kind, MODELS, Profile, RuleReference, RuleSet, Target
from .nodes import parse_nodes
from .render import MAX_NODES, node_file, profile_file, rules_file, select_nodes
from .rule_import import materialize_rules
from .store import Store

STATIC = Path(__file__).with_name("static")
VERSION = Path(__file__).with_name("VERSION").read_text(encoding="utf-8").strip()
SESSION_SECONDS = 12 * 60 * 60
MAX_REQUEST = 10 * 1024 * 1024
COOKIE = "proxy_manager_session"
EXTENSIONS = {
    "source": {"surge": "surge.list", "mihomo": "mihomo.yaml"},
    "profile": {"surge": "surge.conf", "mihomo": "mihomo.yaml"},
    "ruleset": {"surge": "surge.list", "mihomo": "mihomo.yaml"},
}
LOG = logging.getLogger(__name__)


def materialize(spec):
    try:
        content = download(spec["url"], spec["user_agent"] or "proxy-manager/1.0") if spec["url"] else spec["text"]
    except (http.client.HTTPException, OSError, UnicodeError) as exc:
        raise ValueError("无法下载订阅，请检查地址、编码和服务器连通性") from exc
    nodes = parse_nodes(content)
    if not nodes:
        raise ValueError("订阅未包含可识别的代理节点")
    if len(nodes) > MAX_NODES:
        raise ValueError("订阅节点数量超过 10000")
    # Round-trip through JSON to reject non-JSON YAML scalars before writing to PostgreSQL.
    try:
        serialized = json.dumps(nodes, allow_nan=False, ensure_ascii=False)
        serialized.encode("utf-8")
        if "\\u0000" in serialized:
            raise ValueError
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise ValueError("节点包含不受支持的 YAML 值") from None
    if "\0" in content:
        raise ValueError("订阅含有空字符")
    return nodes


async def bounded_body(request, limit):
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > limit:
            raise HTTPException(413, "请求过大")
        body.extend(chunk)
    return bytes(body)


def create_app(store=None, password=None, session_key=None, secure_cookie=None, loader=materialize,
               rule_loader=materialize_rules):
    store = store or Store(os.environ["DATABASE_URL"])
    password = password if password is not None else os.environ["ADMIN_PASSWORD"]
    session_key = session_key if session_key is not None else os.environ["SESSION_KEY"]
    secure_cookie = secure_cookie if secure_cookie is not None else os.getenv("COOKIE_SECURE", "true").lower() == "true"
    if len(password) < 12 or len(session_key) < 32:
        raise RuntimeError("ADMIN_PASSWORD must have at least 12 characters and SESSION_KEY at least 32")
    password_digest = hashlib.sha256(password.encode()).digest()
    signer = URLSafeTimedSerializer(session_key, salt="proxy-manager/admin")
    session_value = hmac.new(session_key.encode(), password_digest, "sha256").hexdigest()
    attempts = {}
    attempt_lock = Lock()

    async def refresh_loop():
        while True:
            try:
                for row in await asyncio.to_thread(store.due):
                    await asyncio.to_thread(store.refresh, row["id"], loader, True, rule_loader=rule_loader)
            except psycopg.Error:
                LOG.warning("Could not refresh due subscriptions or rule sets")
            await asyncio.sleep(30)

    @asynccontextmanager
    async def lifespan(_app):
        await asyncio.to_thread(store.initialize)
        task = asyncio.create_task(refresh_loop())
        try:
            yield
        finally:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/assets", StaticFiles(directory=STATIC), name="assets")

    @app.middleware("http")
    async def security(request, call_next):
        if request.method in {"POST", "PUT", "DELETE"}:
            if request.headers.get("X-Proxy-Manager") != "1":
                return JSONResponse({"detail": "请求缺少管理操作标记"}, status_code=403)
            # Backup uploads are bounded after authentication in the endpoint.
            if (request.method, request.url.path) != ("POST", "/api/backup"):
                try:
                    request._body = await bounded_body(request, MAX_REQUEST)
                except HTTPException as exc:
                    return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
        response = await call_next(request)
        response.headers.update({
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
            "Cache-Control": "no-store",
        })
        return response

    @app.exception_handler(ValueError)
    async def invalid(_request, exc):
        message = "数据格式无效" if isinstance(exc, ValidationError) else str(exc)
        return JSONResponse({"detail": message}, status_code=422)

    @app.exception_handler(psycopg.Error)
    async def unavailable(_request, _exc):
        return JSONResponse({"detail": "PostgreSQL 暂时不可用"}, status_code=503)

    def admin(request: Request):
        try:
            value = signer.loads(request.cookies.get(COOKIE, ""), max_age=SESSION_SECONDS)
        except BadData:
            value = ""
        if not isinstance(value, str) or not hmac.compare_digest(value, session_value):
            raise HTTPException(401, "请先登录")

    protected = [Depends(admin)]

    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html")

    @app.get("/health")
    def health():
        store.ready()
        return {"status": "ok"}

    @app.get("/api/version")
    def version():
        return {"version": VERSION}

    @app.post("/api/login")
    async def login(request: Request):
        try:
            payload = await request.json()
        except ValueError:
            raise HTTPException(400, "请提供登录信息") from None
        supplied = payload.get("password") if isinstance(payload, dict) else None
        user = payload.get("username") if isinstance(payload, dict) else None
        correct = isinstance(supplied, str) and len(supplied) <= 2048 and hmac.compare_digest(
            hashlib.sha256(supplied.encode()).digest(), password_digest
        ) and user == "admin"
        address = request.client.host if request.client else ""
        now = time.monotonic()
        with attempt_lock:
            for key in [key for key, (_, expiry) in attempts.items() if expiry <= now]:
                del attempts[key]
            count, expiry = attempts.get(address, (0, now + 300))
            if count >= 10:
                raise HTTPException(429, "尝试次数过多，请稍后再试")
            if not correct:
                if len(attempts) >= 10000 and address not in attempts:
                    raise HTTPException(429, "请稍后再试")
                attempts[address] = count + 1, expiry
                raise HTTPException(401, "用户名或密码错误")
            attempts.pop(address, None)
        response = Response(status_code=204)
        response.set_cookie(COOKIE, signer.dumps(session_value), max_age=SESSION_SECONDS,
                            httponly=True, secure=secure_cookie, samesite="strict")
        return response

    @app.post("/api/logout", dependencies=protected)
    def logout():
        response = Response(status_code=204)
        response.delete_cookie(COOKIE, secure=secure_cookie, httponly=True, samesite="strict")
        return response

    @app.get("/api/documents", dependencies=protected)
    def documents():
        return store.list()

    @app.post("/api/rulesets/inline-check", dependencies=protected)
    async def inline_check(reference: RuleReference):
        try:
            await asyncio.to_thread(rule_loader, {"paired_import": reference.model_dump(mode="json")})
        except ValueError:
            return {"eligible": False}
        return {"eligible": True}

    @app.get("/api/backup", dependencies=protected)
    def export_backup():
        response = JSONResponse(jsonable_encoder({
            "format": BACKUP_FORMAT, "version": BACKUP_SCHEMA, "app_version": VERSION,
            "documents": store.backup_documents(),
        }), headers={"Content-Disposition": 'attachment; filename="proxy-manager-backup.json"'})
        if len(response.body) > MAX_BACKUP:
            raise HTTPException(413, "备份超过 64 MiB")
        return response

    @app.post("/api/backup", dependencies=protected)
    async def restore_backup(request: Request):
        data = await bounded_body(request, MAX_BACKUP)

        def restore():
            return store.restore_backup(read_backup(data).documents)

        return await asyncio.to_thread(restore)

    async def save(request, kind, document_id=None, revision=None):
        try:
            spec = MODELS[kind].model_validate_json(await request.body())
        except ValidationError as exc:
            error = exc.errors(include_url=False, include_input=False)[0]
            location = ".".join(map(str, error["loc"]))
            raise HTTPException(422, " · ".join(filter(None, [location, error["msg"]]))) from None
        fetch = loader if kind == "source" else rule_loader if kind == "ruleset" and (spec.url or spec.paired_import) else None
        document_id = await asyncio.to_thread(store.save, kind, spec, document_id, revision, fetch)
        return {"id": document_id, "problem": None}

    @app.post("/api/documents/{kind}", dependencies=protected, status_code=201)
    async def create_document(request: Request, kind: Kind):
        return await save(request, kind)

    @app.put("/api/documents/{kind}/{document_id}", dependencies=protected)
    async def update_document(request: Request, kind: Kind, document_id: UUID, revision: int):
        return await save(request, kind, document_id, revision)

    @app.delete("/api/documents/{document_id}", dependencies=protected, status_code=204)
    def delete_document(document_id: UUID, revision: int):
        store.delete(document_id, revision)

    @app.post("/api/documents/{document_id}/refresh", dependencies=protected)
    def refresh_document(document_id: UUID):
        return {"problem": store.refresh(document_id, loader, rule_loader=rule_loader)}

    @app.put("/api/documents/{document_id}/share/{action}", dependencies=protected)
    def set_share(document_id: UUID, action: str):
        if action not in {"rotate", "disable"}:
            raise HTTPException(404)
        result = store.share(document_id, action == "rotate")
        if result is None:
            raise HTTPException(404, "项目不存在")
        return result

    def generate(row, related, target, report=None, *, prefer_rule_references=False):
        if not row:
            raise HTTPException(404, "链接无效或已撤销")
        if row["kind"] == "ruleset":
            ruleset = RuleSet.model_validate(row["spec"])
            if ruleset.reference:
                raise HTTPException(404, "链接无效或已撤销")
            if ruleset.paired_import and not (row["rule_snapshot"] or {}).get(target):
                raise HTTPException(503, "规则集尚未成功刷新")
            return rules_file(ruleset, target, row["rule_snapshot"], report["skipped"] if report else None), None
        if row["kind"] == "source":
            if row["refreshed_at"] is None:
                raise HTTPException(503, "订阅尚未成功刷新")
            nodes, unsupported, reasons = select_nodes([row], target)
            return node_file(nodes, target), (len(nodes), unsupported, reasons)
        profile = Profile.model_validate(row["spec"])
        sources = [related[doc_id] for doc_id in profile.source_ids()]
        rulesets = {key: RuleSet.model_validate(record["spec"]) for key, record in related.items()
                    if record["kind"] == "ruleset"}
        reserved = [group.name for group in profile.groups] + profile.extra_policies(target)
        nodes, unsupported, reasons = select_nodes(
            sources, target, reserved, profile.sort, patterns=profile.sort_patterns, duplicates=profile.duplicate_nodes
        )
        snapshots = {key: related[key]["rule_snapshot"] for key, spec in rulesets.items() if spec.url or spec.paired_import}
        body = profile_file(profile, nodes, rulesets, target, snapshots=snapshots, report=report,
                            prefer_rule_references=prefer_rule_references)
        count = report["node_count"] if report is not None else len(nodes)
        return body, (count, unsupported, reasons)

    @app.get("/api/documents/{document_id}/preview/{target}", dependencies=protected)
    def preview(document_id: UUID, target: Target):
        report = {"skipped": Counter()}
        body, counts = generate(*store.export(document_id=document_id), target, report)
        return {
            "text": body,
            "nodes": counts[0] if counts else None,
            "unsupported": sum(counts[1].values()) if counts else None,
            "unsupported_protocols": dict(counts[1]) if counts else {},
            "unsupported_reasons": counts[2] if counts else {},
            "skipped_rules": [{"ruleset": name, "type": kind, "count": count}
                              for (name, kind), count in report["skipped"].items()],
            "rule_conflicts": report.get("conflicts"),
            "reference_fallbacks": sorted(report.get("reference_fallbacks", ())),
            "empty_smart_groups": report.get("empty_smart_groups", []),
        }

    @app.get("/api/documents/{document_id}/debug/{target}", dependencies=protected)
    def debug(document_id: UUID, target: Target, download: bool = False,
              rules: Literal["inline", "reference"] = "inline",
              include_rule_urls: bool = True, include_groups: bool = True,
              ruleset_selection: str | None = Query(default=None, pattern=r"^\d+:[01]{1,1000}$", max_length=1024)):
        prefer_rule_references = rules == "reference"
        row, related = store.export(document_id=document_id, prefer_rule_references=prefer_rule_references)
        if not row or row["kind"] != "profile":
            raise HTTPException(404, "配置不存在")
        if ruleset_selection is not None:
            revision, mask = ruleset_selection.split(":")
            routes = row["spec"].get("routes", [])
            ruleset_ids = dict.fromkeys(route["ruleset"] for route in routes if route.get("ruleset"))
            if revision != str(row["revision"]) or len(mask) != len(ruleset_ids):
                raise HTTPException(409, "配置已修改，请重新载入")
            selected = {key for key, bit in zip(ruleset_ids, mask) if bit == "1"}
            routes = [route for route in routes if not route.get("ruleset") or route["ruleset"] in selected]
            row = {**row, "spec": {**row["spec"], "routes": routes}}
        body, _ = generate(row, related, target, prefer_rule_references=prefer_rule_references)
        text = debug_profile(body, target, include_rule_urls=include_rule_urls, include_groups=include_groups)
        if download:
            prefix = "debug-reference" if prefer_rule_references else "debug"
            filename = f"{prefix}-{EXTENSIONS['profile'][target]}"
            return PlainTextResponse(text, headers={"Content-Disposition": f'attachment; filename="{filename}"'})
        return {"text": text}

    @app.get("/s/{token}/{filename}")
    def public_export(request: Request, token: UUID, filename: str):
        row, related = store.export(share=token)
        if not row or filename not in EXTENSIONS[row["kind"]].values():
            raise HTTPException(404, "链接无效或已撤销")
        target = filename.split(".")[0]
        body, _ = generate(row, related, target)
        managed_origin = request.query_params.get("managed")
        if row["kind"] == "profile" and target == "surge" and managed_origin is not None:
            origin = source_url(managed_origin)
            if (origin.path or origin.query or "\\" in managed_origin
                    or not (managed_origin.isascii() and managed_origin.isprintable())):
                raise ValueError("托管配置地址必须是 HTTP(S) 站点地址")
            address = request.url_for("public_export", token=token, filename=filename)
            address = address.replace(scheme=origin.scheme, netloc=origin.netloc).include_query_params(managed=origin.geturl())
            body = f"#!MANAGED-CONFIG {address} interval=3600 strict=false\n\n{body}"
        return PlainTextResponse(body, media_type="application/yaml" if target == "mihomo" else "text/plain")

    return app
