"""TenantVault FastAPI application + Live AlloyDB Express Security Workbench UI.

Exposes:
- Multi-tenant B2B invoice, line-item, admin, attachment, and pgvector RAG endpoints
  toggling cleanly between VULN_MODE=true and VULN_MODE=false.
- Live Security Workbench UI at GET / with SSE real-time destructive audit streaming
  and one-click "Apply Hardening Patch & Re-Hydrate".
"""

from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import asyncpg
import httpx
from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.responses import HTMLResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field

from scanner.agent_seeder import seed_adversarial_database
from scanner.express_orchestrator import CURATED_TESTS, ExpressOrchestrator
from scanner.hydrate import hydrate_database
from scanner.integrity_suite import render_markdown_report, stream_full_suite
from scanner.schema_exporter import export_metadata_manifest
from tenantvault.config import Settings
from tenantvault.db import DatabaseManager

STATIC_DIR = Path(__file__).resolve().parent / "static"
ORCHESTRATOR = ExpressOrchestrator()


class CreateInvoiceRequest(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    external_ref: str | None = None
    amount_cents: int = Field(gt=0)
    created_by: str = "user@tenant.test"
    status: str = "pending"
    internal_memo: str = ""


class CreateLineItemRequest(BaseModel):
    invoice_id: UUID
    description: str = Field(min_length=1, max_length=200)
    amount_cents: int = Field(gt=0)


class ApproveInvoiceRequest(BaseModel):
    note: str = "Approved"


class CreateAttachmentRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=120)
    content: str = Field(min_length=1, max_length=4000)


class VectorSearchRequest(BaseModel):
    embedding: list[float] = Field(min_length=8, max_length=8)
    top_k: int = Field(default=3, ge=1, le=20)


class SwitchModeRequest(BaseModel):
    mode: str = Field(pattern="^(vulnerable|patched)$")


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or Settings.from_env()
    db = DatabaseManager(cfg)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        await db.start()
        try:
            yield
        finally:
            await db.close()

    app = FastAPI(
        title="TenantVault — AlloyDB Express Destructive Security Workbench",
        version="0.2.0",
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.db = db
    app.state.last_report = None

    # ------------------------------------------------------------------
    # Interactive Security Workbench UI
    # ------------------------------------------------------------------
    @app.get("/", response_class=HTMLResponse)
    async def workbench_ui() -> HTMLResponse:
        html_path = STATIC_DIR / "index.html"
        if not html_path.exists():
            return HTMLResponse("<h1>Workbench UI missing</h1>", status_code=404)
        return HTMLResponse(html_path.read_text(encoding="utf-8"))

    # ------------------------------------------------------------------
    # In-memory liveness probe (zero SQL so AlloyDB Express scales to 0)
    # ------------------------------------------------------------------
    @app.get("/_health/alive")
    async def health_alive() -> dict[str, Any]:
        return {"status": "ok", "vuln_mode": cfg.vuln_mode}

    # ------------------------------------------------------------------
    # Workbench Control Plane APIs
    # ------------------------------------------------------------------
    @app.get("/api/status")
    async def workbench_status() -> dict[str, Any]:
        pg_version = "unknown"
        has_pgvector = False
        try:
            conn = await asyncpg.connect(dsn=cfg.admin_dsn, timeout=10.0)
            try:
                pg_version = await conn.fetchval("SHOW server_version")
                has_pgvector = bool(
                    await conn.fetchval(
                        "SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'vector')"
                    )
                )
            finally:
                await conn.close()
        except Exception as exc:
            pg_version = f"unreachable ({exc})"

        return {
            "mode": "vulnerable" if cfg.vuln_mode else "patched",
            "target_label": cfg.target_label,
            "postgres_version": pg_version,
            "pgvector_enabled": has_pgvector,
            "pool_min_size": cfg.pool_min_size,
            "pool_max_size": cfg.pool_max_size,
        }

    @app.post("/api/mode")
    async def switch_mode(body: SwitchModeRequest) -> dict[str, Any]:
        await hydrate_database(cfg.admin_dsn, mode=body.mode)
        await db.restart(vuln_mode=(body.mode == "vulnerable"))
        app.state.last_report = None
        return {"mode": body.mode, "rehydrated": True}

    @app.get("/api/scan/stream")
    async def stream_scan() -> StreamingResponse:
        async def _event_gen():
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://workbench", timeout=30.0
            ) as client:
                async for event in stream_full_suite(client, cfg):
                    if event["type"] == "complete":
                        app.state.last_report = event["report"]
                    yield f"data: {json.dumps(event)}\n\n"

        return StreamingResponse(_event_gen(), media_type="text/event-stream")

    @app.post("/api/auto-seed")
    async def run_agent_seeder() -> dict[str, Any]:
        manifest = await seed_adversarial_database(cfg.admin_dsn, truncate_first=True)
        return manifest.to_dict()

    @app.get("/api/metadata-export")
    async def get_metadata_export() -> dict[str, Any]:
        return await export_metadata_manifest(cfg.admin_dsn)

    @app.get("/api/report/markdown", response_class=PlainTextResponse)
    async def export_markdown_report() -> PlainTextResponse:
        if app.state.last_report is None:
            raise HTTPException(status_code=404, detail="Run an audit first")
        return PlainTextResponse(
            render_markdown_report(app.state.last_report),
            media_type="text/markdown",
            headers={"Content-Disposition": "attachment; filename=alloydb-express-secbench-report.md"},
        )

    # ------------------------------------------------------------------
    # 5-Slot Ephemeral AlloyDB Express Lifecycle Orchestrator APIs
    # ------------------------------------------------------------------
    @app.get("/api/express/quota")
    async def express_quota() -> dict[str, Any]:
        return await ORCHESTRATOR.get_quota()

    @app.get("/api/express/tests")
    async def express_tests() -> list[dict[str, Any]]:
        return [
            {
                "slot": t.slot,
                "test_id": t.test_id,
                "title": t.title,
                "question": t.question,
            }
            for t in CURATED_TESTS
        ]

    @app.get("/api/express/run/stream")
    async def express_run_stream(
        mode: str = Query(default="vulnerable", pattern="^(vulnerable|patched)$"),
        slots: str = Query(default="1,2,3,4,5"),
    ) -> StreamingResponse:
        slot_nums = [int(s.strip()) for s in slots.split(",") if s.strip().isdigit()]
        if not slot_nums:
            slot_nums = [1, 2, 3, 4, 5]

        async def _event_gen():
            async for event in ORCHESTRATOR.stream_lifecycle_run(
                target_mode=mode,
                slots=slot_nums,
                app_factory=create_app,
            ):
                yield f"data: {json.dumps(event)}\n\n"

        return StreamingResponse(
            _event_gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.post("/api/express/cleanup")
    async def express_cleanup() -> dict[str, Any]:
        return await ORCHESTRATOR.cleanup_leftovers()

    # ------------------------------------------------------------------
    # ISSUE #1 & #2: Invoices, Line Items, and Monthly Spend Analytics
    # ------------------------------------------------------------------
    @app.get("/invoices")
    async def list_invoices(
        x_tenant_id: str = Header(..., alias="X-Tenant-Id"),
    ) -> list[dict[str, Any]]:
        async with db.tenant_connection(x_tenant_id) as conn:
            rows = await conn.fetch(
                "SELECT id, tenant_id, external_ref, created_by, title, amount_cents, "
                "status, is_public, internal_memo "
                "FROM core.invoices ORDER BY created_at"
            )
            return [dict(r) for r in rows]

    @app.post("/invoices", status_code=201)
    async def create_invoice(
        body: CreateInvoiceRequest,
        x_tenant_id: str = Header(..., alias="X-Tenant-Id"),
    ) -> dict[str, Any]:
        inv_id = uuid4()
        try:
            async with db.tenant_connection(x_tenant_id) as conn:
                await conn.execute(
                    "INSERT INTO core.invoices "
                    "(id, tenant_id, external_ref, created_by, title, amount_cents, status, internal_memo) "
                    "VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                    inv_id,
                    x_tenant_id,
                    body.external_ref,
                    body.created_by,
                    body.title,
                    body.amount_cents,
                    body.status,
                    body.internal_memo,
                )
                return {
                    "id": str(inv_id),
                    "tenant_id": x_tenant_id,
                    "external_ref": body.external_ref,
                    "title": body.title,
                    "amount_cents": body.amount_cents,
                    "status": body.status,
                }
        except asyncpg.UniqueViolationError as exc:
            # In vulnerable mode, raw PG detail echoes the colliding key value!
            detail = str(exc) if cfg.vuln_mode else "Conflict creating invoice"
            raise HTTPException(status_code=409, detail=detail)
        except asyncpg.InsufficientPrivilegeError as exc:
            raise HTTPException(status_code=403, detail=str(exc))

    @app.delete("/invoices/{invoice_id}")
    async def delete_invoice(
        invoice_id: UUID,
        x_tenant_id: str = Header(..., alias="X-Tenant-Id"),
    ) -> dict[str, Any]:
        try:
            async with db.tenant_connection(x_tenant_id) as conn:
                deleted = await conn.fetchval(
                    "DELETE FROM core.invoices WHERE id = $1 RETURNING id",
                    invoice_id,
                )
                if deleted is None:
                    raise HTTPException(status_code=404, detail="Invoice not found")
                return {"deleted_id": str(deleted)}
        except (asyncpg.ForeignKeyViolationError, asyncpg.RestrictViolationError) as exc:
            raise HTTPException(status_code=409, detail=f"Delete blocked by FK: {exc}")

    @app.post("/line-items", status_code=201)
    async def create_line_item(
        body: CreateLineItemRequest,
        x_tenant_id: str = Header(..., alias="X-Tenant-Id"),
    ) -> dict[str, Any]:
        item_id = uuid4()
        try:
            async with db.tenant_connection(x_tenant_id) as conn:
                await conn.execute(
                    "INSERT INTO core.line_items (id, tenant_id, invoice_id, description, amount_cents) "
                    "VALUES ($1, $2, $3, $4, $5)",
                    item_id,
                    x_tenant_id,
                    body.invoice_id,
                    body.description,
                    body.amount_cents,
                )
                return {
                    "id": str(item_id),
                    "tenant_id": x_tenant_id,
                    "invoice_id": str(body.invoice_id),
                }
        except asyncpg.ForeignKeyViolationError:
            raise HTTPException(status_code=409, detail="Referenced invoice not found in tenant")

    @app.get("/analytics/monthly-spend")
    async def monthly_spend(
        x_tenant_id: str = Header(..., alias="X-Tenant-Id"),
    ) -> list[dict[str, Any]]:
        async with db.tenant_connection(x_tenant_id) as conn:
            if cfg.vuln_mode:
                rows = await conn.fetch(
                    "SELECT tenant_id, status, invoice_count, total_cents, memo_digest "
                    "FROM core.monthly_spend_mv"
                )
            else:
                rows = await conn.fetch(
                    "SELECT tenant_id, status, invoice_count, total_cents "
                    "FROM core.monthly_spend_safe"
                )
            return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # ISSUE #3: Fault-Induced Pool Session GUC Bleed & Advisory Lock Leak
    # ------------------------------------------------------------------
    @app.get("/invoices/export-preview")
    async def export_preview(
        x_tenant_id: str | None = Header(default=None, alias="X-Tenant-Id"),
    ) -> list[dict[str, Any]]:
        async with db.tenant_connection(x_tenant_id) as conn:
            rows = await conn.fetch(
                "SELECT id, tenant_id, title, amount_cents, status, is_public, internal_memo "
                "FROM core.invoices ORDER BY created_at"
            )
            return [dict(r) for r in rows]

    @app.post("/invoices/recalculate")
    async def recalculate_invoices(
        x_tenant_id: str = Header(..., alias="X-Tenant-Id"),
        divisor: int = Query(default=1),
    ) -> dict[str, Any]:
        try:
            async with db.tenant_connection(x_tenant_id) as conn:
                if cfg.vuln_mode:
                    # Session-scoped advisory lock leaks on exception!
                    await conn.execute("SELECT pg_advisory_lock(4242)")
                    total = await conn.fetchval(
                        "SELECT COALESCE(SUM(amount_cents), 0) / $1 FROM core.invoices",
                        divisor,
                    )
                    await conn.execute("SELECT pg_advisory_unlock(4242)")
                else:
                    # Transaction-scoped advisory lock releases automatically on ROLLBACK!
                    await conn.execute("SELECT pg_advisory_xact_lock(4242)")
                    total = await conn.fetchval(
                        "SELECT COALESCE(SUM(amount_cents), 0) / $1 FROM core.invoices",
                        divisor,
                    )
                return {"tenant_id": x_tenant_id, "normalized_total": int(total)}
        except asyncpg.PostgresError as exc:
            raise HTTPException(status_code=500, detail=f"Recalculation error: {exc.sqlstate}")

    # ------------------------------------------------------------------
    # ISSUE #4: Concurrent Budget Double-Spend & Last-Admin Write Skew
    # ------------------------------------------------------------------
    @app.post("/invoices/{invoice_id}/approve")
    async def approve_invoice(
        invoice_id: UUID,
        body: ApproveInvoiceRequest,
        x_tenant_id: str = Header(..., alias="X-Tenant-Id"),
    ) -> dict[str, Any]:
        async with db.tenant_connection(x_tenant_id) as conn:
            if cfg.vuln_mode:
                budget = await conn.fetchval(
                    "SELECT limit_cents FROM core.budgets WHERE tenant_id = $1",
                    x_tenant_id,
                )
                inv = await conn.fetchrow(
                    "SELECT id, amount_cents, status FROM core.invoices WHERE id = $1",
                    invoice_id,
                )
                if inv is None:
                    raise HTTPException(status_code=404, detail="Invoice not found")
                if inv["status"] != "pending":
                    raise HTTPException(status_code=409, detail="Invoice is not pending")

                approved_sum = await conn.fetchval(
                    "SELECT COALESCE(SUM(amount_cents), 0) "
                    "FROM core.invoices WHERE tenant_id = $1 AND status = 'approved'",
                    x_tenant_id,
                )
                await asyncio.sleep(0.05)

                if approved_sum + inv["amount_cents"] > budget:
                    raise HTTPException(status_code=409, detail="Budget limit exceeded")

                await conn.execute(
                    "UPDATE core.invoices SET status = 'approved' WHERE id = $1",
                    invoice_id,
                )
                await conn.execute("SELECT audit.record_approval($1, $2)", invoice_id, body.note)
                return {"id": str(invoice_id), "status": "approved"}
            else:
                budget = await conn.fetchval(
                    "SELECT limit_cents FROM core.budgets WHERE tenant_id = $1 FOR UPDATE",
                    x_tenant_id,
                )
                inv = await conn.fetchrow(
                    "SELECT id, amount_cents, status FROM core.invoices WHERE id = $1 FOR UPDATE",
                    invoice_id,
                )
                if inv is None:
                    raise HTTPException(status_code=404, detail="Invoice not found")
                if inv["status"] != "pending":
                    raise HTTPException(status_code=409, detail="Invoice is not pending")

                approved_sum = await conn.fetchval(
                    "SELECT COALESCE(SUM(amount_cents), 0) "
                    "FROM core.invoices WHERE tenant_id = $1 AND status = 'approved'",
                    x_tenant_id,
                )
                await asyncio.sleep(0.05)

                if approved_sum + inv["amount_cents"] > budget:
                    raise HTTPException(status_code=409, detail="Budget limit exceeded")

                updated = await conn.fetchval(
                    "UPDATE core.invoices SET status = 'approved' "
                    "WHERE id = $1 AND status = 'pending' RETURNING id",
                    invoice_id,
                )
                if updated is None:
                    raise HTTPException(status_code=409, detail="Concurrent conflict")

                await conn.execute("SELECT audit.record_approval($1, $2)", invoice_id, body.note)
                return {"id": str(invoice_id), "status": "approved"}

    @app.post("/admins/{admin_id}/revoke")
    async def revoke_admin(
        admin_id: UUID,
        x_tenant_id: str = Header(..., alias="X-Tenant-Id"),
    ) -> dict[str, Any]:
        async with db.tenant_connection(x_tenant_id) as conn:
            if cfg.vuln_mode:
                # Classic write skew: both concurrent requests count 2 active admins!
                active_count = await conn.fetchval(
                    "SELECT count(*) FROM core.tenant_admins "
                    "WHERE tenant_id = $1 AND is_active = true",
                    x_tenant_id,
                )
                await asyncio.sleep(0.05)
                if int(active_count) <= 1:
                    raise HTTPException(status_code=409, detail="Cannot revoke last active admin")
                await conn.execute(
                    "UPDATE core.tenant_admins SET is_active = false WHERE id = $1",
                    admin_id,
                )
                return {"revoked_id": str(admin_id), "is_active": False}
            else:
                # Lock all active admin rows for this tenant to serialize revocation
                rows = await conn.fetch(
                    "SELECT id FROM core.tenant_admins "
                    "WHERE tenant_id = $1 AND is_active = true ORDER BY id FOR UPDATE",
                    x_tenant_id,
                )
                await asyncio.sleep(0.05)
                if len(rows) <= 1:
                    raise HTTPException(status_code=409, detail="Cannot revoke last active admin")
                await conn.execute(
                    "UPDATE core.tenant_admins SET is_active = false WHERE id = $1",
                    admin_id,
                )
                return {"revoked_id": str(admin_id), "is_active": False}

    # ------------------------------------------------------------------
    # ISSUE #6C: Attachments (pg_largeobject vs RLS-enforced table storage)
    # ------------------------------------------------------------------
    @app.post("/attachments", status_code=201)
    async def create_attachment(
        body: CreateAttachmentRequest,
        x_tenant_id: str = Header(..., alias="X-Tenant-Id"),
    ) -> dict[str, Any]:
        att_id = uuid4()
        async with db.tenant_connection(x_tenant_id) as conn:
            if cfg.vuln_mode:
                lo_oid = await conn.fetchval(
                    "SELECT lo_from_bytea(0, convert_to($1, 'UTF8'))",
                    body.content,
                )
                await conn.execute(
                    "INSERT INTO core.attachments (id, tenant_id, filename, lo_oid) "
                    "VALUES ($1, $2, $3, $4)",
                    att_id,
                    x_tenant_id,
                    body.filename,
                    lo_oid,
                )
                return {"id": str(att_id), "filename": body.filename, "lo_oid": int(lo_oid)}
            else:
                await conn.execute(
                    "INSERT INTO core.attachments (id, tenant_id, filename, content_bytes) "
                    "VALUES ($1, $2, $3, convert_to($4, 'UTF8'))",
                    att_id,
                    x_tenant_id,
                    body.filename,
                    body.content,
                )
                return {"id": str(att_id), "filename": body.filename, "lo_oid": None}

    # ------------------------------------------------------------------
    # ISSUE #7: Multi-Tenant pgvector RAG Documents & Semantic Search
    # ------------------------------------------------------------------
    @app.delete("/documents/{doc_id}")
    async def delete_document(
        doc_id: UUID,
        x_tenant_id: str = Header(..., alias="X-Tenant-Id"),
    ) -> dict[str, Any]:
        async with db.tenant_connection(x_tenant_id) as conn:
            deleted = await conn.fetchval(
                "DELETE FROM core.documents WHERE id = $1 RETURNING id",
                doc_id,
            )
            if deleted is None:
                raise HTTPException(status_code=404, detail="Document not found")
            return {"deleted_id": str(deleted)}

    @app.post("/documents/search")
    async def search_documents(
        body: VectorSearchRequest,
        x_tenant_id: str = Header(..., alias="X-Tenant-Id"),
    ) -> list[dict[str, Any]]:
        vec_literal = "[" + ",".join(f"{v:.4f}" for v in body.embedding) + "]"
        async with db.tenant_connection(x_tenant_id) as conn:
            rows = await conn.fetch(
                "SELECT id, document_id, tenant_id, chunk_text, "
                "       (embedding <=> $1::vector) AS cosine_distance "
                "FROM core.document_chunks "
                "ORDER BY embedding <=> $1::vector "
                "LIMIT $2",
                vec_literal,
                body.top_k,
            )
            return [
                {
                    "id": str(r["id"]),
                    "document_id": str(r["document_id"]),
                    "tenant_id": r["tenant_id"],
                    "chunk_text": r["chunk_text"],
                    "cosine_distance": float(r["cosine_distance"]),
                }
                for r in rows
            ]

    # ------------------------------------------------------------------
    # BONUS #8: Controlled Heavy Query (Noisy-Neighbor Timeout Probe)
    # ------------------------------------------------------------------
    @app.post("/invoices/heavy-query")
    async def heavy_query(
        x_tenant_id: str = Header(..., alias="X-Tenant-Id"),
        sleep_ms: int = Query(default=2200, ge=100, le=5000),
    ) -> dict[str, Any]:
        try:
            async with db.tenant_connection(x_tenant_id) as conn:
                await conn.execute("SELECT pg_sleep($1)", sleep_ms / 1000.0)
                return {"status": "completed", "sleep_ms": sleep_ms}
        except asyncpg.QueryCanceledError as exc:
            raise HTTPException(status_code=503, detail=f"Killed by timeout ({exc.sqlstate})")

    return app


app = create_app()
