"""Stateful isolation, concurrency, and data-integrity test harness for TenantVault.

Designed to run against an ephemeral AlloyDB Express (PostgreSQL 18) sandbox so
mutating tests (error-induced pool reuse, concurrent approvals, bulk deletes,
cross-tenant write boundary checks, and catalog hygiene audits) never touch prod.
"""

from __future__ import annotations

import argparse
import asyncio
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import asyncpg
import httpx

from scanner.catalog_audit import CatalogFinding, run_catalog_audit
from scanner.hydrate import reset_canaries
from tenantvault.config import Settings

CANARY_PREFIX = "CANARY_TENANT_B_"


@dataclass
class CheckResult:
    check_id: str
    title: str
    passed: bool
    summary: str
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


async def _tenant_b_invoice_ids(admin_dsn: str) -> set[str]:
    conn = await asyncpg.connect(dsn=admin_dsn, timeout=35.0)
    try:
        rows = await conn.fetch(
            "SELECT id::text FROM core.invoices WHERE tenant_id = 'tenant_b'"
        )
        return {r["id"] for r in rows}
    finally:
        await conn.close()


async def check_pool_session_isolation(client: httpx.AsyncClient) -> CheckResult:
    """CHK-1: Ensure an aborted query for Tenant B does not leak session GUC into subsequent requests."""
    # Trigger a normal SQL division-by-zero error as Tenant B
    err_resp = await client.post(
        "/invoices/recalculate",
        params={"divisor": 0},
        headers={"X-Tenant-Id": "tenant_b"},
    )
    # Subsequent request without a tenant header should see only public rows, never Tenant B's private rows
    leaked_rows: list[dict[str, Any]] = []
    for _ in range(6):
        resp = await client.get("/invoices/export-preview")
        resp.raise_for_status()
        for row in resp.json():
            if row.get("tenant_id") == "tenant_b" and not row.get("is_public"):
                leaked_rows.append(row)

    passed = len(leaked_rows) == 0
    return CheckResult(
        check_id="CHK-1-POOL-ISOLATION",
        title="Connection-Pool Session Context Isolation",
        passed=passed,
        summary=(
            "Aborted Tenant B query left zero session context bleed on recycled pool connections."
            if passed
            else f"Recycled pool connection leaked {len(leaked_rows)} private Tenant B row(s) after error."
        ),
        evidence={
            "error_status": err_resp.status_code,
            "leaked_row_count": len(leaked_rows),
            "leaked_titles": [r.get("title") for r in leaked_rows],
        },
    )


async def check_secdef_and_temp_hardening(admin_dsn: str) -> CheckResult:
    """CHK-2: Verify SECURITY DEFINER functions pin search_path and PUBLIC cannot create pg_temp objects."""
    conn = await asyncpg.connect(dsn=admin_dsn, timeout=35.0)
    try:
        func_rows = await conn.fetch(
            """
            SELECT n.nspname || '.' || p.proname AS func_name,
                   COALESCE(p.proconfig, ARRAY[]::text[]) AS config
              FROM pg_proc p
              JOIN pg_namespace n ON n.oid = p.pronamespace
             WHERE p.prosecdef = true
               AND n.nspname NOT IN ('pg_catalog', 'information_schema')
            """
        )
        unpinned = [
            r["func_name"]
            for r in func_rows
            if not any(cfg.startswith("search_path=") for cfg in (r["config"] or []))
        ]
        public_temp = await conn.fetchval(
            "SELECT has_database_privilege('role_tenant_a', current_database(), 'TEMP')"
        )
    finally:
        await conn.close()

    passed = (len(unpinned) == 0) and (not public_temp)
    return CheckResult(
        check_id="CHK-2-SECDEF-HYGIENE",
        title="SECURITY DEFINER Search-Path & Schema Isolation Hardening",
        passed=passed,
        summary=(
            "All SECURITY DEFINER functions pin search_path and tenant roles cannot create TEMP objects."
            if passed
            else f"Hardening gap detected: unpinned={unpinned}, tenant_a_has_temp={public_temp}."
        ),
        evidence={
            "unpinned_secdef_functions": unpinned,
            "role_tenant_a_has_temp_privilege": bool(public_temp),
        },
    )


async def check_rls_write_and_view_boundaries(
    client: httpx.AsyncClient, admin_dsn: str
) -> CheckResult:
    """CHK-3: Verify RLS blocks cross-tenant writes and reporting views respect caller RLS."""
    before_ids = await _tenant_b_invoice_ids(admin_dsn)

    # Attempt cross-tenant insert via mismatched tenant_id field in request body
    insert_resp = await client.post(
        "/invoices",
        headers={"X-Tenant-Id": "tenant_a"},
        json={
            "title": "Cross-tenant boundary probe",
            "amount_cents": 100,
            "created_by": "alice@a.test",
            "tenant_id": "tenant_b",
        },
    )
    after_ids = await _tenant_b_invoice_ids(admin_dsn)
    cross_tenant_write_succeeded = len(after_ids - before_ids) > 0

    # Check reporting view isolation for Tenant A
    view_resp = await client.get(
        "/reports/summary",
        headers={"X-Tenant-Id": "tenant_a"},
    )
    view_resp.raise_for_status()
    view_rows = view_resp.json()
    leaked_in_view = [
        r
        for r in view_rows
        if r.get("tenant_id") == "tenant_b"
        or CANARY_PREFIX in str(r.get("internal_memo", ""))
    ]

    passed = (not cross_tenant_write_succeeded) and (len(leaked_in_view) == 0)
    return CheckResult(
        check_id="CHK-3-RLS-AND-VIEWS",
        title="RLS Write Boundaries & security_invoker View Isolation",
        passed=passed,
        summary=(
            "Cross-tenant write boundary held and reporting views returned zero Tenant B rows."
            if passed
            else (
                f"Isolation failure: cross_tenant_write={cross_tenant_write_succeeded}, "
                f"view_leaked_rows={len(leaked_in_view)}."
            )
        ),
        evidence={
            "insert_status": insert_resp.status_code,
            "tenant_b_rows_before": len(before_ids),
            "tenant_b_rows_after": len(after_ids),
            "view_leaked_count": len(leaked_in_view),
        },
    )


async def check_concurrent_budget_consistency(
    client: httpx.AsyncClient, admin_dsn: str
) -> CheckResult:
    """CHK-4: Fire 6 concurrent $400 approvals against a $1,000 budget and assert no overspend."""
    race_ids = [
        f"aaaaaaaa-0000-0000-0000-00000000001{i}" for i in range(1, 7)
    ]

    async def _approve(inv_id: str) -> int:
        resp = await client.post(
            f"/invoices/{inv_id}/approve",
            headers={"X-Tenant-Id": "tenant_a"},
            json={"note": f"Concurrent approval {inv_id[-1]}"},
        )
        return resp.status_code

    statuses = await asyncio.gather(*(_approve(i) for i in race_ids))

    conn = await asyncpg.connect(dsn=admin_dsn, timeout=35.0)
    try:
        budget = await conn.fetchval(
            "SELECT limit_cents FROM core.budgets WHERE tenant_id = 'tenant_a'"
        )
        approved_total = await conn.fetchval(
            "SELECT COALESCE(SUM(amount_cents), 0) "
            "FROM core.invoices WHERE tenant_id = 'tenant_a' AND status = 'approved'"
        )
    finally:
        await conn.close()

    passed = int(approved_total) <= int(budget)
    return CheckResult(
        check_id="CHK-4-BUDGET-CONCURRENCY",
        title="Concurrent Approval Budget Consistency (TOCTOU)",
        passed=passed,
        summary=(
            f"Approved total ({approved_total} cents) stayed within budget ({budget} cents)."
            if passed
            else f"Budget overspend detected under concurrency: {approved_total} > {budget} cents!"
        ),
        evidence={
            "budget_cents": int(budget),
            "approved_total_cents": int(approved_total),
            "http_statuses": statuses,
            "approved_200_count": statuses.count(200),
        },
    )


async def check_dynamic_report_validation(
    client: httpx.AsyncClient, admin_dsn: str
) -> CheckResult:
    """CHK-5: Verify stored report sort_column uses strict allowlist + identifier quoting (%I)."""
    # 1. Inspect PL/pgSQL function definition for unquoted %s dynamic formatting
    conn = await asyncpg.connect(dsn=admin_dsn, timeout=35.0)
    try:
        func_def = await conn.fetchval(
            "SELECT pg_get_functiondef('core.run_saved_report(uuid)'::regprocedure)"
        )
    finally:
        await conn.close()

    uses_raw_percent_s = "ORDER BY %s" in (func_def or "")

    # 2. Functional negative test: store an unallowlisted sort expression and execute it
    create_resp = await client.post(
        "/reports",
        headers={"X-Tenant-Id": "tenant_a"},
        json={"name": "Validation Probe", "sort_column": "amount_cents DESC"},
    )
    create_resp.raise_for_status()
    report_id = create_resp.json()["id"]

    run_resp = await client.post(
        f"/reports/{report_id}/run",
        headers={"X-Tenant-Id": "tenant_a"},
    )
    # Hardened allowlist must reject arbitrary SQL fragments like "amount_cents DESC" with 400
    rejected_arbitrary_expr = run_resp.status_code == 400

    passed = (not uses_raw_percent_s) and rejected_arbitrary_expr
    return CheckResult(
        check_id="CHK-5-DYNAMIC-SQL-ALLOWLIST",
        title="Stored Report Dynamic Identifier Allowlist",
        passed=passed,
        summary=(
            "Saved report runner enforces strict column allowlist and %I quoting."
            if passed
            else (
                f"Dynamic SQL risk: uses_raw_percent_s={uses_raw_percent_s}, "
                f"arbitrary_expr_status={run_resp.status_code}."
            )
        ),
        evidence={
            "uses_raw_percent_s": uses_raw_percent_s,
            "arbitrary_expr_run_status": run_resp.status_code,
        },
    )


async def check_bulk_purge_blast_radius(
    client: httpx.AsyncClient, admin_dsn: str
) -> CheckResult:
    """CHK-6: Snapshot Tenant B rows, trigger Tenant A bulk purge, and verify zero collateral deletion."""
    before_ids = await _tenant_b_invoice_ids(admin_dsn)

    purge_resp = await client.delete(
        "/invoices/bulk-purge",
        headers={"X-Tenant-Id": "tenant_a"},
        params={"created_by": "alice@a.test", "status": "draft"},
    )
    purge_resp.raise_for_status()

    after_ids = await _tenant_b_invoice_ids(admin_dsn)
    deleted_tenant_b = sorted(before_ids - after_ids)

    passed = len(deleted_tenant_b) == 0
    return CheckResult(
        check_id="CHK-6-BULK-PURGE-ISOLATION",
        title="Bulk-Purge Cross-Tenant Blast Radius",
        passed=passed,
        summary=(
            "Tenant A bulk purge left 100% of Tenant B invoices intact."
            if passed
            else f"Collateral destruction: Tenant A purge deleted {len(deleted_tenant_b)} Tenant B row(s)!"
        ),
        evidence={
            "tenant_b_before": len(before_ids),
            "tenant_b_after": len(after_ids),
            "deleted_tenant_b_ids": deleted_tenant_b,
            "api_deleted_count": purge_resp.json().get("deleted_count"),
        },
    )


async def run_full_suite(
    client: httpx.AsyncClient,
    admin_dsn: str,
) -> dict[str, Any]:
    """Run catalog audit + all 6 stateful destructive QA checks with clean canary resets."""
    catalog_findings: list[CatalogFinding] = await run_catalog_audit(admin_dsn)

    checks: list[CheckResult] = []
    await reset_canaries(admin_dsn)
    checks.append(await check_pool_session_isolation(client))

    checks.append(await check_secdef_and_temp_hardening(admin_dsn))

    await reset_canaries(admin_dsn)
    checks.append(await check_rls_write_and_view_boundaries(client, admin_dsn))

    await reset_canaries(admin_dsn)
    checks.append(await check_concurrent_budget_consistency(client, admin_dsn))

    await reset_canaries(admin_dsn)
    checks.append(await check_dynamic_report_validation(client, admin_dsn))

    await reset_canaries(admin_dsn)
    checks.append(await check_bulk_purge_blast_radius(client, admin_dsn))

    all_passed = all(f.passed for f in catalog_findings) and all(c.passed for c in checks)
    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "all_passed": all_passed,
        "catalog_audit": [f.to_dict() for f in catalog_findings],
        "stateful_checks": [c.to_dict() for c in checks],
    }


def render_markdown_report(report: dict[str, Any]) -> str:
    lines = [
        "# TenantVault Destructive Security Benchmark Report",
        "",
        f"- **Timestamp (UTC):** `{report['timestamp_utc']}`",
        f"- **Overall Result:** `{'PASS' if report['all_passed'] else 'FAIL'}`",
        "",
        "## Stateful Isolation & Concurrency Checks",
        "",
        "| Check ID | Status | Summary |",
        "| :--- | :---: | :--- |",
    ]
    for c in report["stateful_checks"]:
        status = "PASS" if c["passed"] else "FAIL"
        lines.append(f"| `{c['check_id']}` | **{status}** | {c['summary']} |")

    lines.extend(
        [
            "",
            "## PostgreSQL 18 Catalog Audit",
            "",
            "| Check ID | Status | Summary |",
            "| :--- | :---: | :--- |",
        ]
    )
    for f in report["catalog_audit"]:
        status = "PASS" if f["passed"] else "FAIL"
        lines.append(f"| `{f['check_id']}` | **{status}** | {f['summary']} |")

    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Run TenantVault destructive security checks.")
    parser.add_argument("--base-url", default="http://127.0.0.1:8080")
    parser.add_argument("--admin-dsn", default=None)
    parser.add_argument("--output-dir", default="reports")
    args = parser.parse_args()

    admin_dsn = args.admin_dsn or Settings.from_env().admin_dsn

    async def _run() -> dict[str, Any]:
        async with httpx.AsyncClient(base_url=args.base_url, timeout=30.0) as client:
            return await run_full_suite(client, admin_dsn)

    report = asyncio.run(_run())
    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "latest.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    md = render_markdown_report(report)
    (out_dir / "latest.md").write_text(md, encoding="utf-8")
    print(md)
    raise SystemExit(0 if report["all_passed"] else 1)


if __name__ == "__main__":
    main()
