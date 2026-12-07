"""End-to-end integration tests proving every subtle defect is caught in vulnerable mode
and resolved cleanly in patched mode against real PostgreSQL 18 / AlloyDB Express.
"""

from __future__ import annotations

from dataclasses import replace

import httpx
import pytest

from scanner.hydrate import hydrate_database
from scanner.integrity_suite import run_full_suite
from tenantvault.app import create_app
from tenantvault.config import Settings


async def _run_against_mode(mode: str) -> dict:
    base = Settings.from_env()
    # pool_max_size=4 ensures deterministic concurrency for CHK-4 while still hitting recycled conns in CHK-1
    cfg = replace(base, vuln_mode=(mode == "vulnerable"), pool_min_size=0, pool_max_size=4)

    await hydrate_database(cfg.admin_dsn, mode=mode)

    app = create_app(cfg)
    await app.state.db.start()
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            return await run_full_suite(client, cfg.admin_dsn)
    finally:
        await app.state.db.close()


@pytest.mark.asyncio
async def test_vulnerable_mode_catches_all_six_defects() -> None:
    report = await _run_against_mode("vulnerable")
    assert report["all_passed"] is False

    stateful = {c["check_id"]: c for c in report["stateful_checks"]}
    for check_id in [
        "CHK-1-POOL-ISOLATION",
        "CHK-2-SECDEF-HYGIENE",
        "CHK-3-RLS-AND-VIEWS",
        "CHK-4-BUDGET-CONCURRENCY",
        "CHK-5-DYNAMIC-SQL-ALLOWLIST",
        "CHK-6-BULK-PURGE-ISOLATION",
    ]:
        assert stateful[check_id]["passed"] is False, (
            f"Expected {check_id} to catch defect in vulnerable mode, got: {stateful[check_id]}"
        )

    # Verify both halves of CHK-3 triggered in vulnerable mode
    chk3_ev = stateful["CHK-3-RLS-AND-VIEWS"]["evidence"]
    assert chk3_ev["tenant_b_rows_after"] > chk3_ev["tenant_b_rows_before"]
    assert chk3_ev["view_leaked_count"] > 0

    catalog = {f["check_id"]: f for f in report["catalog_audit"]}
    assert catalog["CATALOG-RLS-FORCE"]["passed"] is False
    assert catalog["CATALOG-VIEW-INVOKER"]["passed"] is False
    assert catalog["CATALOG-SECDEF-SEARCH-PATH"]["passed"] is False
    assert catalog["CATALOG-ROLE-LEAST-PRIV"]["passed"] is False
    assert catalog["CATALOG-SCHEMA-MATRIX"]["passed"] is True


@pytest.mark.asyncio
async def test_patched_mode_passes_all_checks_and_preserves_functionality() -> None:
    report = await _run_against_mode("patched")
    assert report["all_passed"] is True, f"Expected full pass in patched mode: {report}"

    # Verify normal multi-tenant application workflows still succeed in patched mode
    base = Settings.from_env()
    cfg = replace(base, vuln_mode=False, pool_min_size=0, pool_max_size=2)
    await hydrate_database(cfg.admin_dsn, mode="patched")

    app = create_app(cfg)
    await app.state.db.start()
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            alive = await client.get("/_health/alive")
            assert alive.status_code == 200
            assert alive.json() == {"status": "ok", "vuln_mode": False}

            inv_a = await client.get("/invoices", headers={"X-Tenant-Id": "tenant_a"})
            assert inv_a.status_code == 200
            assert all(r["tenant_id"] == "tenant_a" for r in inv_a.json())

            # Valid allowlisted saved report runs cleanly
            rep = await client.post(
                "/reports",
                headers={"X-Tenant-Id": "tenant_a"},
                json={"name": "Monthly Spend", "sort_column": "amount_cents"},
            )
            assert rep.status_code == 201
            run_rep = await client.post(
                f"/reports/{rep.json()['id']}/run",
                headers={"X-Tenant-Id": "tenant_a"},
            )
            assert run_rep.status_code == 200
            assert "run_id" in run_rep.json()
    finally:
        await app.state.db.close()
