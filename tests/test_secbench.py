"""End-to-end integration tests verifying all 7 distinct PostgreSQL 18 / AlloyDB Express
destructive security issues + noisy-neighbor timeout + zero-config schema crawler + Workbench UI.
"""

from __future__ import annotations

import os
from dataclasses import replace

import httpx
import pytest

from scanner.hydrate import hydrate_database
from scanner.integrity_suite import run_full_suite
from tenantvault.app import create_app
from tenantvault.config import Settings


async def _run_against_mode(mode: str) -> dict:
    base = Settings.from_env()
    cfg = replace(base, vuln_mode=(mode == "vulnerable"), pool_min_size=0, pool_max_size=4)

    await hydrate_database(cfg.admin_dsn, mode=mode)

    app = create_app(cfg)
    await app.state.db.start()
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver", timeout=30.0
        ) as client:
            return await run_full_suite(client, cfg)
    finally:
        await app.state.db.close()


@pytest.mark.asyncio
async def test_vulnerable_mode_catches_all_seven_plus_one_defects() -> None:
    report = await _run_against_mode("vulnerable")
    assert report["all_passed"] is False

    checks = {c["check_id"]: c for c in report["stateful_checks"]}
    expected_ids = [
        "CHK-1-FK-UNIQUE-DOS",
        "CHK-2-PERMISSIVE-MV-PART",
        "CHK-3-POOL-BLEED",
        "CHK-4-CONCURRENCY-SKEW",
        "CHK-5-ROLE-GUARDRAIL-ESCAPE",
        "CHK-6-NON-RLS-SUBSYSTEMS",
        "CHK-7-PGVECTOR-GHOSTS",
        "CHK-8-NOISY-NEIGHBOR",
    ]
    for cid in expected_ids:
        assert checks[cid]["passed"] is False, (
            f"Expected {cid} to catch defect in vulnerable mode, got: {checks[cid]}"
        )

    # Verify every sub-defect inside each of the 7 checks genuinely fired against PG 18
    ev1 = checks["CHK-1-FK-UNIQUE-DOS"]["evidence"]
    assert ev1["fk_attach_status"] == 201
    assert ev1["tenant_b_delete_status"] == 409
    assert ev1["unique_probe_status"] == 409

    ev2 = checks["CHK-2-PERMISSIVE-MV-PART"]["evidence"]
    assert len(ev2["archived_or_widening_leaks"]) > 0
    assert ev2["matview_tenant_b_rows"] > 0
    assert len(ev2["child_partition_leaks"]) > 0

    ev3 = checks["CHK-3-POOL-BLEED"]["evidence"]
    assert ev3["leaked_row_count"] > 0
    assert ev3["stuck_advisory_lock_count"] > 0

    ev4 = checks["CHK-4-CONCURRENCY-SKEW"]["evidence"]
    assert ev4["approved_total_cents"] > ev4["budget_cents"]
    assert ev4["active_admins_remaining"] == 0

    ev5 = checks["CHK-5-ROLE-GUARDRAIL-ESCAPE"]["evidence"]
    assert ev5["delegator_escalated_to_owner"] is True
    # Managed AlloyDB Express blocks GRANT SET ON PARAMETER session_replication_role by default;
    # on local superuser PG 18 it also fires replica-mode audit bypass.
    if not os.getenv("ALLOYDB_CLUSTER_ID"):
        assert ev5["replica_mode_silenced_audit_trigger"] is True
    assert ev5["secdef_search_path_pinned"] is False
    assert ev5["tenant_a_has_temp_privilege"] is True

    ev6 = checks["CHK-6-NON-RLS-SUBSYSTEMS"]["evidence"]
    assert ev6["sequence_setval_succeeded"] is True
    assert ev6["notify_leaked_tenant_b_canary"] is True
    assert ev6["pg_largeobject_cross_tenant_read"] is True

    ev7 = checks["CHK-7-PGVECTOR-GHOSTS"]["evidence"]
    assert ev7["orphaned_ghost_chunks_in_db"] > 0
    assert len(ev7["leaked_tenant_b_chunks"]) > 0

    # Verify generic zero-config schema crawler caught every schema flaw
    crawl = {f["check_id"]: f for f in report["schema_crawler"]}
    for crawl_id in [
        "CRAWL-RLS-FORCE",
        "CRAWL-PERMISSIVE-OR",
        "CRAWL-FK-UNIQUE-SCOPE",
        "CRAWL-MATVIEW-VIEW",
        "CRAWL-SECDEF-AND-GUC",
        "CRAWL-SEQ-AND-NOTIFY",
        "CRAWL-ROLES-AND-LIMITS",
    ]:
        assert crawl[crawl_id]["passed"] is False, (
            f"Expected crawler {crawl_id} to flag vulnerable schema: {crawl[crawl_id]}"
        )


@pytest.mark.asyncio
async def test_patched_mode_passes_all_checks_and_workbench_ui() -> None:
    report = await _run_against_mode("patched")
    assert report["all_passed"] is True, f"Expected full pass in patched mode: {report}"

    # Verify Workbench UI & control plane endpoints work cleanly
    cfg = replace(Settings.from_env(), vuln_mode=False, pool_min_size=0, pool_max_size=4)
    app = create_app(cfg)
    await app.state.db.start()
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver", timeout=30.0
        ) as client:
            ui = await client.get("/")
            assert ui.status_code == 200
            assert "AlloyDB Express" in ui.text

            status = await client.get("/api/status")
            assert status.status_code == 200
            data = status.json()
            assert data["mode"] == "patched"
            assert data["pgvector_enabled"] is True

            alive = await client.get("/_health/alive")
            assert alive.status_code == 200
            assert alive.json() == {"status": "ok", "vuln_mode": False}
    finally:
        await app.state.db.close()
