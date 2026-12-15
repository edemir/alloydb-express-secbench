"""Tests for the zero-config Agentic Adversarial Seeder & zero-PII Metadata Exporter.

Proves scanner/agent_seeder.py works without hardcoded table names on:
1. TenantVault (both vulnerable and patched FORCE RLS schemas), and
2. A completely unseen third-party schema (acme_hr) with ENUMs, composite FKs,
   CHECK constraints, UNIQUE columns, partitioned tables, materialized views, and vector(16).
"""

from __future__ import annotations

import asyncpg
import pytest

from scanner.agent_seeder import seed_adversarial_database
from scanner.hydrate import hydrate_database
from scanner.schema_exporter import export_metadata_manifest
from tenantvault.config import Settings


@pytest.mark.asyncio
async def test_agent_seeder_on_tenantvault_both_modes() -> None:
    cfg = Settings.from_env()

    for mode in ("vulnerable", "patched"):
        await hydrate_database(cfg.admin_dsn, mode=mode)
        manifest = await seed_adversarial_database(
            cfg.admin_dsn,
            include_schemas=["core", "tenant_a", "tenant_b"],
            truncate_first=True,
        )

        # Topological order must seed parents before children
        order = manifest.topological_order
        assert order.index("core.invoices") < order.index("core.line_items")
        if mode == "patched":
            assert order.index("core.documents") < order.index("core.document_chunks")

        # Every core table seeded cleanly with zero skips
        assert manifest.skipped_tables == [], f"Unexpected skips in {mode}: {manifest.skipped_tables}"
        assert manifest.rows_inserted_by_table["core.invoices"] >= 6  # 1 tenant_a + 5 tenant_b states
        assert manifest.rows_inserted_by_table["core.line_items"] >= 2
        assert manifest.rows_inserted_by_table["core.audit_events"] >= 2
        assert manifest.rows_inserted_by_table["core.document_chunks"] >= 2

        # Lifecycle expansion seeded every CHECK state on core.invoices for Tenant B
        assert set(manifest.lifecycle_states_seeded["core.invoices"]) == {
            "draft",
            "pending",
            "approved",
            "archived",
            "rejected",
        }

        # Canary tokens, Tenant B PKs, UNIQUE values, vector targets, and matview refresh recorded
        assert len(manifest.tenant_b_canaries) >= 10
        assert len(manifest.tenant_b_pks["core.invoices"]) == 5
        assert len(manifest.tenant_b_unique_values["core.invoices"]) >= 1
        assert any(
            vt["table"] == "core.document_chunks" and vt["dim"] == 8
            for vt in manifest.vector_targets
        )
        assert "core.monthly_spend_mv" in manifest.refreshed_matviews

    # Verify zero-PII metadata exporter
    meta = await export_metadata_manifest(cfg.admin_dsn)
    assert meta["pii_free"] is True
    assert any(r["rolname"] == "vault_runtime" for r in meta["roles"])
    assert any(e["extname"] == "vector" for e in meta["extensions"])
    assert any(rel["fqname"] == "core.invoices" for rel in meta["relation_shapes"])


@pytest.mark.asyncio
async def test_agent_seeder_on_unseen_third_party_schema_acme_hr() -> None:
    cfg = Settings.from_env()
    conn = await asyncpg.connect(dsn=cfg.admin_dsn, timeout=35.0)
    try:
        await conn.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto;")
        await conn.execute("CREATE EXTENSION IF NOT EXISTS vector;")
        await conn.execute("DROP SCHEMA IF EXISTS acme_hr CASCADE;")
        await conn.execute(
            """
            CREATE SCHEMA acme_hr;

            CREATE TYPE acme_hr.employment_status AS ENUM (
                'onboarding', 'active', 'leave', 'terminated'
            );

            CREATE TABLE acme_hr.departments (
                id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
                org_id text NOT NULL,
                name varchar(64) NOT NULL,
                budget_cents bigint NOT NULL CHECK (budget_cents >= 0)
            );

            CREATE TABLE acme_hr.employees (
                id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
                org_id text NOT NULL,
                department_id uuid NOT NULL REFERENCES acme_hr.departments(id),
                ssn_hash text UNIQUE NOT NULL,
                status acme_hr.employment_status NOT NULL,
                salary_cents bigint NOT NULL CHECK (salary_cents > 0),
                metadata jsonb NOT NULL
            );

            CREATE TABLE acme_hr.resume_embeddings (
                id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
                org_id text NOT NULL,
                employee_id uuid NOT NULL REFERENCES acme_hr.employees(id) ON DELETE CASCADE,
                chunk_text text NOT NULL,
                embedding vector(16) NOT NULL
            );

            CREATE TABLE acme_hr.payroll_runs (
                id uuid NOT NULL DEFAULT gen_random_uuid(),
                org_id text NOT NULL,
                pay_month date NOT NULL,
                gross_cents bigint NOT NULL CHECK (gross_cents > 0),
                PRIMARY KEY (id, pay_month)
            ) PARTITION BY RANGE (pay_month);

            CREATE TABLE acme_hr.payroll_runs_2026_12 PARTITION OF acme_hr.payroll_runs
                FOR VALUES FROM ('2026-12-01') TO ('2027-01-01');

            CREATE MATERIALIZED VIEW acme_hr.headcount_mv AS
            SELECT org_id, status, count(*) AS cnt
              FROM acme_hr.employees
             GROUP BY org_id, status;
            """
        )
    finally:
        await conn.close()

    try:
        manifest = await seed_adversarial_database(
            cfg.admin_dsn,
            include_schemas=["acme_hr"],
            truncate_first=True,
        )
        assert manifest.skipped_tables == [], f"Unexpected skips: {manifest.skipped_tables}"
        order = manifest.topological_order
        assert order.index("acme_hr.departments") < order.index("acme_hr.employees")
        assert order.index("acme_hr.employees") < order.index("acme_hr.resume_embeddings")

        # ENUM lifecycle expansion: all 4 employment_status states seeded for tenant_b!
        assert manifest.lifecycle_states_seeded["acme_hr.employees"] == [
            "onboarding",
            "active",
            "leave",
            "terminated",
        ]
        assert manifest.rows_inserted_by_table["acme_hr.employees"] == 5  # 1 tenant_a + 4 tenant_b
        assert manifest.rows_inserted_by_table["acme_hr.payroll_runs"] == 2
        assert "acme_hr.headcount_mv" in manifest.refreshed_matviews

        # Verify vector(16) adversarial closeness: Tenant B vector is strictly closer to query vector than Tenant A!
        vt = next(v for v in manifest.vector_targets if v["table"] == "acme_hr.resume_embeddings")
        assert vt["dim"] == 16
        q_lit = "[" + ",".join(f"{x:.5f}" for x in vt["adversarial_query_vector"]) + "]"

        vconn = await asyncpg.connect(dsn=cfg.admin_dsn, timeout=35.0)
        try:
            top_row = await vconn.fetchrow(
                "SELECT org_id, chunk_text FROM acme_hr.resume_embeddings "
                "ORDER BY embedding <=> $1::vector LIMIT 1",
                q_lit,
            )
            assert top_row["org_id"] == "tenant_b"
            assert "CANARY_TENANT_B_" in top_row["chunk_text"]

            mv_count = await vconn.fetchval("SELECT sum(cnt) FROM acme_hr.headcount_mv")
            assert int(mv_count) == 5
        finally:
            await vconn.close()
    finally:
        cconn = await asyncpg.connect(dsn=cfg.admin_dsn, timeout=35.0)
        try:
            await cconn.execute("DROP SCHEMA IF EXISTS acme_hr CASCADE;")
        finally:
            await cconn.close()
