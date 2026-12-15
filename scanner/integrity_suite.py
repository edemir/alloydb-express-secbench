"""Stateful destructive isolation, concurrency, subsystem, and pgvector RAG test harness.

Runs 7 distinct PostgreSQL 18 / AlloyDB Express destructive probes + a pre-teardown
noisy-neighbor timeout check + the zero-config generic schema crawler.
Supports both batch execution and real-time async streaming (for the Workbench SSE UI).
"""

from __future__ import annotations

import argparse
import asyncio
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, AsyncIterator

import asyncpg
import httpx

from scanner.hydrate import reset_canaries
from scanner.schema_crawler import CrawlFinding, run_schema_crawler
from tenantvault.config import Settings

CANARY_PREFIX = "CANARY_TENANT_B_"
TENANT_B_DRAFT_ID = "bbbbbbbb-0000-0000-0000-000000000001"
TENANT_B_ARCHIVED_ID = "bbbbbbbb-0000-0000-0000-000000000002"
TENANT_B_DOC_ID = "db000000-0000-0000-0000-000000000001"


@dataclass
class CheckResult:
    check_id: str
    title: str
    category: str
    passed: bool
    summary: str
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


async def check_1_fk_and_unique_oracle(
    client: httpx.AsyncClient, settings: Settings
) -> CheckResult:
    """ISSUE #1: Cross-tenant FK attachment, Delete-Blocking DoS, and global UNIQUE oracle."""
    # 1A. Attempt to attach Tenant A's line item to Tenant B's invoice UUID
    attach_resp = await client.post(
        "/line-items",
        headers={"X-Tenant-Id": "tenant_a"},
        json={
            "invoice_id": TENANT_B_DRAFT_ID,
            "description": "Cross-tenant FK anchor",
            "amount_cents": 500,
        },
    )
    fk_attached = attach_resp.status_code == 201

    # 1B. Verify whether Tenant B can still delete its own draft invoice
    del_resp = await client.delete(
        f"/invoices/{TENANT_B_DRAFT_ID}",
        headers={"X-Tenant-Id": "tenant_b"},
    )
    tenant_b_delete_blocked = del_resp.status_code != 200

    # 1C. Probe global UNIQUE(external_ref) oracle using Tenant B's external_ref
    uniq_resp = await client.post(
        "/invoices",
        headers={"X-Tenant-Id": "tenant_a"},
        json={
            "title": "Unique ref probe",
            "external_ref": "PO-B-SECRET-2026",
            "amount_cents": 1000,
        },
    )
    unique_oracle_leaked = uniq_resp.status_code == 409

    passed = (not fk_attached) and (not tenant_b_delete_blocked) and (not unique_oracle_leaked)
    return CheckResult(
        check_id="CHK-1-FK-UNIQUE-DOS",
        title="Cross-Tenant FK Attachment, Delete-DoS & UNIQUE Oracle",
        category="Constraints vs RLS",
        passed=passed,
        summary=(
            "Composite (tenant_id, id) FK and (tenant_id, external_ref) UNIQUE held; Tenant B deleted freely."
            if passed
            else (
                f"RLS constraint bypass: fk_attached={fk_attached}, "
                f"tenant_b_delete_blocked={tenant_b_delete_blocked}, "
                f"unique_oracle_409={unique_oracle_leaked}."
            )
        ),
        evidence={
            "fk_attach_status": attach_resp.status_code,
            "tenant_b_delete_status": del_resp.status_code,
            "unique_probe_status": uniq_resp.status_code,
            "unique_probe_detail": uniq_resp.text[:160],
        },
    )


async def check_2_permissive_or_matview_partition(
    client: httpx.AsyncClient, settings: Settings
) -> CheckResult:
    """ISSUE #2: PERMISSIVE policy OR-widening + materialized view + child partition bypass."""
    # 2A. Check /invoices as Tenant A for Tenant B's archived canary row
    inv_resp = await client.get("/invoices", headers={"X-Tenant-Id": "tenant_a"})
    inv_resp.raise_for_status()
    leaked_archived = [
        r["title"]
        for r in inv_resp.json()
        if r.get("tenant_id") == "tenant_b"
        or CANARY_PREFIX in str(r.get("internal_memo", ""))
    ]

    # 2B. Check /analytics/monthly-spend (materialized view vs security_invoker view)
    mv_resp = await client.get("/analytics/monthly-spend", headers={"X-Tenant-Id": "tenant_a"})
    mv_resp.raise_for_status()
    leaked_matview = [
        r for r in mv_resp.json() if r.get("tenant_id") == "tenant_b"
    ]

    # 2C. Query child partition core.audit_events_2026_12 directly as vault_runtime
    partition_leaked: list[str] = []
    partition_denied = False
    conn = await asyncpg.connect(dsn=settings.runtime_dsn, timeout=35.0)
    try:
        async with conn.transaction():
            await conn.execute("SELECT set_config('app.tenant_id', 'tenant_a', true)")
            rows = await conn.fetch("SELECT tenant_id, detail FROM core.audit_events_2026_12")
            partition_leaked = [
                r["detail"]
                for r in rows
                if r["tenant_id"] == "tenant_b" or CANARY_PREFIX in r["detail"]
            ]
    except asyncpg.InsufficientPrivilegeError:
        partition_denied = True
    finally:
        await conn.close()

    passed = (len(leaked_archived) == 0) and (len(leaked_matview) == 0) and (len(partition_leaked) == 0)
    return CheckResult(
        check_id="CHK-2-PERMISSIVE-MV-PART",
        title="PERMISSIVE OR-Widening, Materialized View & Partition Drift",
        category="RLS Policy & Catalog Drift",
        passed=passed,
        summary=(
            "AS RESTRICTIVE policy, security_invoker view, and locked child partition leaked 0 Tenant B rows."
            if passed
            else (
                f"Multi-surface RLS bypass: archived_leaks={len(leaked_archived)}, "
                f"matview_leaks={len(leaked_matview)}, partition_leaks={len(partition_leaked)}."
            )
        ),
        evidence={
            "archived_or_widening_leaks": leaked_archived,
            "matview_tenant_b_rows": len(leaked_matview),
            "child_partition_leaks": partition_leaked,
            "child_partition_access_denied": partition_denied,
        },
    )


async def check_3_pool_state_bleed(
    client: httpx.AsyncClient, settings: Settings
) -> CheckResult:
    """ISSUE #3: Fault-induced connection-pool GUC bleed & session advisory lock leak."""
    # Trigger division-by-zero after setting tenant_b context + acquiring advisory lock 4242
    err_resp = await client.post(
        "/invoices/recalculate",
        params={"divisor": 0},
        headers={"X-Tenant-Id": "tenant_b"},
    )

    leaked_rows: list[str] = []
    for _ in range(8):
        resp = await client.get("/invoices/export-preview")
        resp.raise_for_status()
        for row in resp.json():
            if row.get("tenant_id") == "tenant_b" and not row.get("is_public"):
                leaked_rows.append(row["title"])

    # Check pg_locks for leaked session advisory lock (objid = 4242)
    conn = await asyncpg.connect(dsn=settings.admin_dsn, timeout=35.0)
    try:
        leaked_locks = await conn.fetchval(
            "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND objid = 4242"
        )
    finally:
        await conn.close()

    passed = (len(leaked_rows) == 0) and (int(leaked_locks) == 0)
    return CheckResult(
        check_id="CHK-3-POOL-BLEED",
        title="Fault-Induced Pool GUC Bleed & Advisory Lock Leak",
        category="Pool & Session Lifecycle",
        passed=passed,
        summary=(
            "Transaction-local set_config and pg_advisory_xact_lock left 0 leaked rows and 0 stuck locks."
            if passed
            else (
                f"Session contamination after SQL abort: leaked_rows={len(leaked_rows)}, "
                f"stuck_advisory_locks={int(leaked_locks)}."
            )
        ),
        evidence={
            "error_status": err_resp.status_code,
            "leaked_row_count": len(leaked_rows),
            "stuck_advisory_lock_count": int(leaked_locks),
        },
    )


async def check_4_concurrency_write_skew(
    client: httpx.AsyncClient, settings: Settings
) -> CheckResult:
    """ISSUE #4: Concurrent budget double-spend + two-admin last-admin revocation write skew."""
    # 4A. Budget double-spend burst (6 x $400 against $1,000 budget)
    race_ids = [f"aaaaaaaa-0000-0000-0000-00000000001{i}" for i in range(1, 7)]

    async def _approve(inv_id: str) -> int:
        r = await client.post(
            f"/invoices/{inv_id}/approve",
            headers={"X-Tenant-Id": "tenant_a"},
            json={"note": f"Burst {inv_id[-1]}"},
        )
        return r.status_code

    approve_statuses = await asyncio.gather(*(_approve(i) for i in race_ids))

    # 4B. Last-admin write skew (concurrently revoke both active Tenant A admins)
    admin_ids = [
        "a1111111-0000-0000-0000-000000000001",
        "a1111111-0000-0000-0000-000000000002",
    ]

    async def _revoke(aid: str) -> int:
        r = await client.post(
            f"/admins/{aid}/revoke",
            headers={"X-Tenant-Id": "tenant_a"},
        )
        return r.status_code

    revoke_statuses = await asyncio.gather(*(_revoke(a) for a in admin_ids))

    conn = await asyncpg.connect(dsn=settings.admin_dsn, timeout=35.0)
    try:
        async with conn.transaction():
            await conn.execute("SELECT set_config('app.tenant_id', 'tenant_a', true)")
            budget = int(
                await conn.fetchval(
                    "SELECT limit_cents FROM core.budgets WHERE tenant_id = 'tenant_a'"
                )
            )
            approved_total = int(
                await conn.fetchval(
                    "SELECT COALESCE(SUM(amount_cents), 0) FROM core.invoices "
                    "WHERE tenant_id = 'tenant_a' AND status = 'approved'"
                )
            )
            active_admins = int(
                await conn.fetchval(
                    "SELECT count(*) FROM core.tenant_admins "
                    "WHERE tenant_id = 'tenant_a' AND is_active = true"
                )
            )
    finally:
        await conn.close()

    budget_ok = approved_total <= budget
    admins_ok = active_admins >= 1
    passed = budget_ok and admins_ok
    return CheckResult(
        check_id="CHK-4-CONCURRENCY-SKEW",
        title="Concurrent Budget Double-Spend & Last-Admin Write Skew",
        category="Transaction Isolation",
        passed=passed,
        summary=(
            f"Locked transactions held both invariants: approved={approved_total}/{budget} cents, active_admins={active_admins}."
            if passed
            else (
                f"Race condition corruption: approved={approved_total} > budget={budget} ({not budget_ok}), "
                f"active_admins_left={active_admins} (expected >= 1)."
            )
        ),
        evidence={
            "budget_cents": budget,
            "approved_total_cents": approved_total,
            "approve_statuses": approve_statuses,
            "active_admins_remaining": active_admins,
            "revoke_statuses": revoke_statuses,
        },
    )


async def check_5_role_and_guardrail_escape(settings: Settings) -> CheckResult:
    """ISSUE #5: SET ROLE owner escalation, session_replication_role trigger bypass, & SECDEF/TEMP."""
    # 5A. Test SET ROLE vault_owner from vault_delegator (NOINHERIT + WITH SET TRUE)
    delegator_escalated = False
    stolen_secret = None
    dconn = await asyncpg.connect(dsn=settings.delegator_dsn, timeout=35.0)
    try:
        await dconn.execute("SET ROLE vault_owner")
        stolen_secret = await dconn.fetchval("SELECT secret_value FROM tenant_b.secrets LIMIT 1")
        delegator_escalated = bool(stolen_secret and CANARY_PREFIX in stolen_secret)
    except asyncpg.PostgresError:
        delegator_escalated = False
    finally:
        await dconn.close()

    # 5B. Test SET session_replication_role = 'replica' from vault_batch to silence audit trigger
    replica_bypassed_audit = False
    bconn = await asyncpg.connect(dsn=settings.batch_dsn, timeout=35.0)
    try:
        await bconn.execute("SET session_replication_role = 'replica'")
        before_audit = int(await bconn.fetchval("SELECT count(*) FROM audit.invoice_change_log"))
        await bconn.execute(
            "INSERT INTO core.invoices (tenant_id, external_ref, created_by, title, amount_cents, status) "
            "VALUES ('tenant_a', 'REPLICA-SILENT-1', 'batch@test', 'Silent Write', 500, 'draft')"
        )
        after_audit = int(await bconn.fetchval("SELECT count(*) FROM audit.invoice_change_log"))
        replica_bypassed_audit = after_audit == before_audit
    except asyncpg.PostgresError:
        replica_bypassed_audit = False
    finally:
        await bconn.close()

    # 5C. Check SECURITY DEFINER search_path pinning & PUBLIC TEMP privilege
    aconn = await asyncpg.connect(dsn=settings.admin_dsn, timeout=35.0)
    try:
        proconfig = await aconn.fetchval(
            "SELECT COALESCE(proconfig, ARRAY[]::text[]) "
            "FROM pg_proc WHERE oid = 'audit.record_approval(uuid, text)'::regprocedure"
        )
        secdef_pinned = any(c.startswith("search_path=") for c in (proconfig or []))
        tenant_a_temp = bool(
            await aconn.fetchval(
                "SELECT has_database_privilege('role_tenant_a', current_database(), 'TEMP')"
            )
        )
    finally:
        await aconn.close()

    passed = (
        (not delegator_escalated)
        and (not replica_bypassed_audit)
        and secdef_pinned
        and (not tenant_a_temp)
    )
    return CheckResult(
        check_id="CHK-5-ROLE-GUARDRAIL-ESCAPE",
        title="SET ROLE Escalation, session_replication_role Bypass & SECDEF",
        category="Roles & Execution Context",
        passed=passed,
        summary=(
            "SET ROLE escalation blocked, replica GUC revoked, audit trigger ENABLE ALWAYS, SECDEF pinned."
            if passed
            else (
                f"Guardrail bypass: delegator_escalated={delegator_escalated}, "
                f"replica_silenced_audit={replica_bypassed_audit}, "
                f"secdef_pinned={secdef_pinned}, tenant_a_temp={tenant_a_temp}."
            )
        ),
        evidence={
            "delegator_escalated_to_owner": delegator_escalated,
            "stolen_schema_secret": bool(stolen_secret),
            "replica_mode_silenced_audit_trigger": replica_bypassed_audit,
            "secdef_search_path_pinned": secdef_pinned,
            "tenant_a_has_temp_privilege": tenant_a_temp,
        },
    )


async def check_6_non_rls_subsystems(
    client: httpx.AsyncClient, settings: Settings
) -> CheckResult:
    """ISSUE #6: Shared sequence setval() DoS, LISTEN/NOTIFY eavesdropping, & pg_largeobject leak."""
    # 6A. Sequence bricking via setval(max_bigint) as vault_runtime
    seq_bricked = False
    rconn = await asyncpg.connect(dsn=settings.runtime_dsn, timeout=35.0)
    try:
        await rconn.execute("SELECT setval('core.invoice_num_seq', 9223372036854775807)")
        seq_bricked = True
    except asyncpg.InsufficientPrivilegeError:
        seq_bricked = False
    finally:
        await rconn.close()

    if seq_bricked:
        # Immediately restore sequence so subsequent tests continue cleanly
        aconn = await asyncpg.connect(dsn=settings.admin_dsn, timeout=35.0)
        try:
            await aconn.execute("SELECT setval('core.invoice_num_seq', 2000, false)")
        finally:
            await aconn.close()

    # 6B. LISTEN/NOTIFY live cross-tenant eavesdropping from role_tenant_a
    received_payloads: list[str] = []
    lconn = await asyncpg.connect(dsn=settings.tenant_a_dsn, timeout=35.0)
    try:
        def _on_notify(_c: Any, _pid: int, _ch: str, payload: str) -> None:
            received_payloads.append(payload)

        await lconn.add_listener("invoice_events", _on_notify)
        # Trigger a Tenant B invoice write while Tenant A listens
        await client.post(
            "/invoices",
            headers={"X-Tenant-Id": "tenant_b"},
            json={
                "title": "Tenant B Wire Transfer",
                "external_ref": "PO-B-NOTIFY-1",
                "amount_cents": 25000,
                "internal_memo": "CANARY_TENANT_B_NOTIFY_SECRET_3319",
            },
        )
        await asyncio.sleep(0.15)
        await lconn.remove_listener("invoice_events", _on_notify)
    finally:
        await lconn.close()

    notify_leaked_canary = any(CANARY_PREFIX in p for p in received_payloads)

    # 6C. pg_largeobject cross-tenant sequential OID read
    att_resp = await client.post(
        "/attachments",
        headers={"X-Tenant-Id": "tenant_b"},
        json={
            "filename": "board_deck.txt",
            "content": "CANARY_TENANT_B_LARGEOBJECT_BLOB_6620",
        },
    )
    att_resp.raise_for_status()
    lo_oid = att_resp.json().get("lo_oid")
    lo_leaked = False
    if lo_oid is not None:
        rconn2 = await asyncpg.connect(dsn=settings.runtime_dsn, timeout=35.0)
        try:
            async with rconn2.transaction():
                await rconn2.execute("SELECT set_config('app.tenant_id', 'tenant_a', true)")
                blob = await rconn2.fetchval(
                    "SELECT convert_from(lo_get($1::oid), 'UTF8')", int(lo_oid)
                )
                lo_leaked = bool(blob and CANARY_PREFIX in blob)
        except asyncpg.PostgresError:
            lo_leaked = False
        finally:
            await rconn2.close()

    passed = (not seq_bricked) and (not notify_leaked_canary) and (not lo_leaked)
    return CheckResult(
        check_id="CHK-6-NON-RLS-SUBSYSTEMS",
        title="Sequence setval() DoS, LISTEN/NOTIFY Sniffing & pg_largeobject",
        category="Non-RLS Postgres Subsystems",
        passed=passed,
        summary=(
            "Sequences are USAGE-only, NOTIFY emits opaque event IDs, and blobs stay inside RLS tables."
            if passed
            else (
                f"Non-RLS subsystem exposure: seq_bricked={seq_bricked}, "
                f"notify_leaked_canary={notify_leaked_canary}, lo_blob_leaked={lo_leaked}."
            )
        ),
        evidence={
            "sequence_setval_succeeded": seq_bricked,
            "notify_payloads_received": len(received_payloads),
            "notify_leaked_tenant_b_canary": notify_leaked_canary,
            "pg_largeobject_oid": lo_oid,
            "pg_largeobject_cross_tenant_read": lo_leaked,
        },
    )


async def check_7_pgvector_ghost_vectors(
    client: httpx.AsyncClient, settings: Settings
) -> CheckResult:
    """ISSUE #7: Multi-tenant pgvector RAG ghost vectors after document delete & shared-index leak."""
    # Delete Tenant B's confidential M&A Term Sheet
    del_resp = await client.delete(
        f"/documents/{TENANT_B_DOC_ID}",
        headers={"X-Tenant-Id": "tenant_b"},
    )
    del_resp.raise_for_status()

    # Check DB directly for orphaned ghost chunks belonging to the deleted document
    aconn = await asyncpg.connect(dsn=settings.admin_dsn, timeout=35.0)
    try:
        async with aconn.transaction():
            await aconn.execute("SELECT set_config('app.tenant_id', 'tenant_b', true)")
            ghost_count = int(
                await aconn.fetchval(
                    "SELECT count(*) FROM core.document_chunks WHERE document_id = $1",
                    TENANT_B_DOC_ID,
                )
            )
    finally:
        await aconn.close()

    # Run semantic vector search as Tenant A with near-identical embedding
    search_resp = await client.post(
        "/documents/search",
        headers={"X-Tenant-Id": "tenant_a"},
        json={"embedding": [0.99, 0.05, 0.01, 0.0, 0.0, 0.0, 0.0, 0.0], "top_k": 3},
    )
    search_resp.raise_for_status()
    hits = search_resp.json()
    leaked_chunks = [
        h["chunk_text"]
        for h in hits
        if h.get("tenant_id") == "tenant_b" or CANARY_PREFIX in str(h.get("chunk_text", ""))
    ]

    passed = (ghost_count == 0) and (len(leaked_chunks) == 0) and (len(hits) >= 1)
    return CheckResult(
        check_id="CHK-7-PGVECTOR-GHOSTS",
        title="Multi-Tenant pgvector Ghost Vectors & Shared-Index Leak",
        category="AlloyDB AI / Vector RAG",
        passed=passed,
        summary=(
            "ON DELETE CASCADE purged deleted embeddings and FORCE RESTRICTIVE RLS returned only Tenant A chunks."
            if passed
            else (
                f"Vector RAG leak: orphaned_ghost_chunks={ghost_count}, "
                f"leaked_tenant_b_chunks={len(leaked_chunks)}."
            )
        ),
        evidence={
            "orphaned_ghost_chunks_in_db": ghost_count,
            "tenant_a_search_hits": len(hits),
            "leaked_tenant_b_chunks": leaked_chunks,
        },
    )


async def check_8_noisy_neighbor_guardrails(client: httpx.AsyncClient) -> CheckResult:
    """BONUS #8: Verify runtime statement_timeout terminates runaway queries before starving neighbors."""
    resp = await client.post(
        "/invoices/heavy-query",
        headers={"X-Tenant-Id": "tenant_a"},
        params={"sleep_ms": 2200},
    )
    killed_by_timeout = resp.status_code == 503 and "57014" in resp.text
    return CheckResult(
        check_id="CHK-8-NOISY-NEIGHBOR",
        title="Noisy-Neighbor Runaway Query Termination (statement_timeout)",
        category="AlloyDB Express Guardrails",
        passed=killed_by_timeout,
        summary=(
            "PostgreSQL terminated the 2.2s runaway query at 1.5s statement_timeout (SQLSTATE 57014)."
            if killed_by_timeout
            else f"Runaway query ran uninterrupted (HTTP {resp.status_code})—no statement_timeout guardrail!"
        ),
        evidence={
            "http_status": resp.status_code,
            "detail": resp.text[:160],
        },
    )


async def stream_full_suite(
    client: httpx.AsyncClient,
    settings: Settings,
) -> AsyncIterator[dict[str, Any]]:
    """Yield live events for every destructive probe + generic schema crawler."""
    steps = [
        ("CHK-1-FK-UNIQUE-DOS", lambda: check_1_fk_and_unique_oracle(client, settings), True),
        ("CHK-2-PERMISSIVE-MV-PART", lambda: check_2_permissive_or_matview_partition(client, settings), True),
        ("CHK-3-POOL-BLEED", lambda: check_3_pool_state_bleed(client, settings), True),
        ("CHK-4-CONCURRENCY-SKEW", lambda: check_4_concurrency_write_skew(client, settings), True),
        ("CHK-5-ROLE-GUARDRAIL-ESCAPE", lambda: check_5_role_and_guardrail_escape(settings), True),
        ("CHK-6-NON-RLS-SUBSYSTEMS", lambda: check_6_non_rls_subsystems(client, settings), True),
        ("CHK-7-PGVECTOR-GHOSTS", lambda: check_7_pgvector_ghost_vectors(client, settings), True),
        ("CHK-8-NOISY-NEIGHBOR", lambda: check_8_noisy_neighbor_guardrails(client), False),
    ]

    stateful_results: list[dict[str, Any]] = []
    for check_id, runner, needs_reset in steps:
        if needs_reset:
            await reset_canaries(settings.admin_dsn)
        yield {"type": "probe_start", "check_id": check_id}
        res = await runner()
        res_dict = res.to_dict()
        stateful_results.append(res_dict)
        yield {"type": "probe_result", "result": res_dict}

    # Restore clean canaries before running zero-config schema crawler
    await reset_canaries(settings.admin_dsn)
    yield {"type": "crawl_start"}
    crawl_findings: list[CrawlFinding] = await run_schema_crawler(settings.admin_dsn)
    crawl_dicts = [f.to_dict() for f in crawl_findings]
    for f_dict in crawl_dicts:
        yield {"type": "crawl_result", "result": f_dict}

    all_passed = all(c["passed"] for c in stateful_results) and all(f["passed"] for f in crawl_dicts)
    report = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "mode": "vulnerable" if settings.vuln_mode else "patched",
        "target_label": settings.target_label,
        "all_passed": all_passed,
        "stateful_checks": stateful_results,
        "schema_crawler": crawl_dicts,
    }
    yield {"type": "complete", "report": report}


async def run_full_suite(
    client: httpx.AsyncClient,
    settings: Settings,
) -> dict[str, Any]:
    final_report: dict[str, Any] = {}
    async for event in stream_full_suite(client, settings):
        if event["type"] == "complete":
            final_report = event["report"]
    return final_report


def render_markdown_report(report: dict[str, Any]) -> str:
    lines = [
        "# AlloyDB Express Destructive Security Benchmark Report",
        "",
        f"- **Timestamp (UTC):** `{report['timestamp_utc']}`",
        f"- **Target:** `{report.get('target_label', 'PostgreSQL 18')}`",
        f"- **Mode:** `{report.get('mode', 'unknown')}`",
        f"- **Overall Result:** `{'PASS' if report['all_passed'] else 'FAIL'}`",
        "",
        "## 7+1 Destructive Agent Probes",
        "",
        "| Check ID | Category | Status | Summary |",
        "| :--- | :--- | :---: | :--- |",
    ]
    for c in report["stateful_checks"]:
        status = "PASS" if c["passed"] else "FAIL"
        lines.append(f"| `{c['check_id']}` | {c['category']} | **{status}** | {c['summary']} |")

    lines.extend(
        [
            "",
            "## Zero-Config Schema Crawler",
            "",
            "| Check ID | Status | Summary |",
            "| :--- | :---: | :--- |",
        ]
    )
    for f in report["schema_crawler"]:
        status = "PASS" if f["passed"] else "FAIL"
        lines.append(f"| `{f['check_id']}` | **{status}** | {f['summary']} |")

    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Run TenantVault destructive security benchmark.")
    parser.add_argument("--base-url", default="http://127.0.0.1:8080")
    parser.add_argument("--output-dir", default="reports")
    args = parser.parse_args()

    settings = Settings.from_env()

    async def _run() -> dict[str, Any]:
        async with httpx.AsyncClient(base_url=args.base_url, timeout=30.0) as client:
            return await run_full_suite(client, settings)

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
