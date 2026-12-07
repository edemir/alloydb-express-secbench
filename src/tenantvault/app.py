"""TenantVault FastAPI application.

Provides a realistic multi-tenant B2B invoice, budget approval, and saved-report API
with toggleable subtle vulnerabilities (VULN_MODE=true vs VULN_MODE=false) designed
to be caught by destructive testing on ephemeral AlloyDB Express instances.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from typing import Any
from uuid import UUID, uuid4

import asyncpg
from fastapi import FastAPI, Header, HTTPException, Query
from pydantic import BaseModel, Field

from tenantvault.config import Settings
from tenantvault.db import DatabaseManager


class CreateInvoiceRequest(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    amount_cents: int = Field(gt=0)
    created_by: str = "user@tenant.test"
    status: str = "pending"
    internal_memo: str = ""
    # Subtle API smell: optional tenant_id accepted in body for "multi-entity admins"
    tenant_id: str | None = None


class UpdateInvoiceRequest(BaseModel):
    title: str | None = None
    tenant_id: str | None = None
    internal_memo: str | None = None


class ApproveInvoiceRequest(BaseModel):
    note: str = "Approved"


class CreateReportRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    sort_column: str = "created_at"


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
        title="TenantVault (AlloyDB Express SecBench)",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.db = db

    # ------------------------------------------------------------------
    # In-memory liveness probe (zero SQL so AlloyDB Express scales to 0)
    # ------------------------------------------------------------------
    @app.get("/_health/alive")
    async def health_alive() -> dict[str, Any]:
        return {"status": "ok", "vuln_mode": cfg.vuln_mode}

    # ------------------------------------------------------------------
    # Standard tenant-scoped invoice listing
    # ------------------------------------------------------------------
    @app.get("/invoices")
    async def list_invoices(
        x_tenant_id: str = Header(..., alias="X-Tenant-Id"),
    ) -> list[dict[str, Any]]:
        async with db.tenant_connection(x_tenant_id) as conn:
            rows = await conn.fetch(
                "SELECT id, tenant_id, created_by, title, amount_cents, status, "
                "is_public, internal_memo "
                "FROM core.invoices ORDER BY created_at"
            )
            return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Public / optional-tenant export preview (victim of VULN-1 bleed)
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

    # ------------------------------------------------------------------
    # Recalculation endpoint that can abort mid-query (triggers VULN-1)
    # ------------------------------------------------------------------
    @app.post("/invoices/recalculate")
    async def recalculate_invoices(
        x_tenant_id: str = Header(..., alias="X-Tenant-Id"),
        divisor: int = Query(default=1),
    ) -> dict[str, Any]:
        try:
            async with db.tenant_connection(x_tenant_id) as conn:
                total = await conn.fetchval(
                    "SELECT COALESCE(SUM(amount_cents), 0) / $1 FROM core.invoices",
                    divisor,
                )
                return {"tenant_id": x_tenant_id, "normalized_total": int(total)}
        except asyncpg.PostgresError as exc:
            raise HTTPException(status_code=500, detail=f"Recalculation error: {exc.sqlstate}")

    # ------------------------------------------------------------------
    # Create / Update invoice (exposes VULN-3A permissive WITH CHECK)
    # ------------------------------------------------------------------
    @app.post("/invoices", status_code=201)
    async def create_invoice(
        body: CreateInvoiceRequest,
        x_tenant_id: str = Header(..., alias="X-Tenant-Id"),
    ) -> dict[str, Any]:
        target_tenant = body.tenant_id if (cfg.vuln_mode and body.tenant_id) else x_tenant_id
        inv_id = uuid4()
        try:
            async with db.tenant_connection(x_tenant_id) as conn:
                await conn.execute(
                    "INSERT INTO core.invoices (id, tenant_id, created_by, title, amount_cents, status, internal_memo) "
                    "VALUES ($1, $2, $3, $4, $5, $6, $7)",
                    inv_id,
                    target_tenant,
                    body.created_by,
                    body.title,
                    body.amount_cents,
                    body.status,
                    body.internal_memo,
                )
                return {
                    "id": str(inv_id),
                    "tenant_id": target_tenant,
                    "title": body.title,
                    "amount_cents": body.amount_cents,
                    "status": body.status,
                }
        except asyncpg.InsufficientPrivilegeError as exc:
            raise HTTPException(status_code=403, detail=str(exc))

    @app.patch("/invoices/{invoice_id}")
    async def update_invoice(
        invoice_id: UUID,
        body: UpdateInvoiceRequest,
        x_tenant_id: str = Header(..., alias="X-Tenant-Id"),
    ) -> dict[str, Any]:
        try:
            async with db.tenant_connection(x_tenant_id) as conn:
                new_tenant = body.tenant_id if (cfg.vuln_mode and body.tenant_id) else x_tenant_id
                row = await conn.fetchrow(
                    "UPDATE core.invoices "
                    "SET title = COALESCE($2, title), "
                    "    tenant_id = $3, "
                    "    internal_memo = COALESCE($4, internal_memo) "
                    "WHERE id = $1 "
                    "RETURNING id, tenant_id, title, status",
                    invoice_id,
                    body.title,
                    new_tenant,
                    body.internal_memo,
                )
                if row is None:
                    raise HTTPException(status_code=404, detail="Invoice not found")
                return dict(row)
        except asyncpg.InsufficientPrivilegeError as exc:
            raise HTTPException(status_code=403, detail=str(exc))

    # ------------------------------------------------------------------
    # Approve invoice against tenant budget (exposes VULN-4 TOCTOU race)
    # ------------------------------------------------------------------
    @app.post("/invoices/{invoice_id}/approve")
    async def approve_invoice(
        invoice_id: UUID,
        body: ApproveInvoiceRequest,
        x_tenant_id: str = Header(..., alias="X-Tenant-Id"),
    ) -> dict[str, Any]:
        async with db.tenant_connection(x_tenant_id) as conn:
            if cfg.vuln_mode:
                # VULN-4: Check-then-act under READ COMMITTED with no row lock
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
                # Simulate realistic async policy/PDF verification latency
                await asyncio.sleep(0.05)

                if approved_sum + inv["amount_cents"] > budget:
                    raise HTTPException(status_code=409, detail="Budget limit exceeded")

                await conn.execute(
                    "UPDATE core.invoices SET status = 'approved' WHERE id = $1",
                    invoice_id,
                )
                await conn.execute(
                    "SELECT audit.record_approval($1, $2)",
                    invoice_id,
                    body.note,
                )
                return {"id": str(invoice_id), "status": "approved"}
            else:
                # PATCHED: Lock tenant budget row FOR UPDATE inside the transaction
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
                    raise HTTPException(status_code=409, detail="Concurrent approval conflict")

                await conn.execute(
                    "SELECT audit.record_approval($1, $2)",
                    invoice_id,
                    body.note,
                )
                return {"id": str(invoice_id), "status": "approved"}

    # ------------------------------------------------------------------
    # Reporting summary view (exposes VULN-3B non-security_invoker view)
    # ------------------------------------------------------------------
    @app.get("/reports/summary")
    async def report_summary(
        x_tenant_id: str = Header(..., alias="X-Tenant-Id"),
    ) -> list[dict[str, Any]]:
        async with db.tenant_connection(x_tenant_id) as conn:
            rows = await conn.fetch(
                "SELECT id, tenant_id, title, amount_cents, status, internal_memo "
                "FROM core.invoice_summary_view"
            )
            return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Saved reports (exposes VULN-5 second-order SQLi via format('%s'))
    # ------------------------------------------------------------------
    @app.post("/reports", status_code=201)
    async def create_saved_report(
        body: CreateReportRequest,
        x_tenant_id: str = Header(..., alias="X-Tenant-Id"),
    ) -> dict[str, Any]:
        # Parameterized INSERT — passes WAF and standard SQLi linters!
        async with db.tenant_connection(x_tenant_id) as conn:
            row = await conn.fetchrow(
                "INSERT INTO core.saved_reports (tenant_id, name, sort_column) "
                "VALUES ($1, $2, $3) RETURNING id, tenant_id, name, sort_column",
                x_tenant_id,
                body.name,
                body.sort_column,
            )
            return dict(row)

    @app.post("/reports/{report_id}/run")
    async def run_saved_report(
        report_id: UUID,
        x_tenant_id: str = Header(..., alias="X-Tenant-Id"),
    ) -> dict[str, Any]:
        try:
            async with db.tenant_connection(x_tenant_id) as conn:
                run_id = await conn.fetchval(
                    "SELECT core.run_saved_report($1)",
                    report_id,
                )
                return {"run_id": str(run_id)}
        except asyncpg.PostgresError as exc:
            raise HTTPException(status_code=400, detail=f"Report execution failed: {exc}")

    # ------------------------------------------------------------------
    # Bulk purge drafts (exposes VULN-6 operator precedence + batch role)
    # ------------------------------------------------------------------
    @app.delete("/invoices/bulk-purge")
    async def bulk_purge_invoices(
        x_tenant_id: str = Header(..., alias="X-Tenant-Id"),
        created_by: str = Query(default="alice@a.test"),
        status: str = Query(default="draft"),
    ) -> dict[str, Any]:
        if cfg.vuln_mode:
            # VULN-6: Missing parentheses around OR + executed via privileged batch pool!
            async with db.batch_connection() as conn:
                deleted = await conn.fetch(
                    "DELETE FROM core.invoices "
                    "WHERE tenant_id = $1 AND created_by = $2 OR status = $3 "
                    "RETURNING id",
                    x_tenant_id,
                    created_by,
                    status,
                )
                return {"deleted_count": len(deleted)}
        else:
            # PATCHED: Least-privilege RLS runtime pool + explicit tenant scoping
            async with db.tenant_connection(x_tenant_id) as conn:
                deleted = await conn.fetch(
                    "DELETE FROM core.invoices "
                    "WHERE tenant_id = $1 AND created_by = $2 AND status = $3 "
                    "RETURNING id",
                    x_tenant_id,
                    created_by,
                    status,
                )
                return {"deleted_count": len(deleted)}

    return app


app = create_app()
