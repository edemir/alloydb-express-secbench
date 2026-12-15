"""Zero-config generic PostgreSQL 18 / AlloyDB Express schema security crawler.

Dynamically inspects pg_class, pg_policies, pg_constraint, pg_proc, pg_parameter_acl,
pg_sequences, and pg_auth_members across any hydrated user schema—no hardcoded table names.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

import asyncpg

SYSTEM_SCHEMAS = ("pg_catalog", "information_schema", "pg_toast")


@dataclass
class CrawlFinding:
    check_id: str
    title: str
    passed: bool
    summary: str
    details: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


async def run_schema_crawler(
    admin_dsn: str,
    runtime_role: str = "vault_runtime",
) -> list[CrawlFinding]:
    conn = await asyncpg.connect(dsn=admin_dsn, timeout=35.0)
    findings: list[CrawlFinding] = []
    try:
        # 1. Tables & child partitions with tenant_id missing ENABLE + FORCE RLS
        rls_rows = await conn.fetch(
            """
            SELECT n.nspname || '.' || c.relname AS fqname,
                   c.relkind::text AS relkind,
                   c.relispartition AS is_partition,
                   c.relrowsecurity AS rls_enabled,
                   c.relforcerowsecurity AS rls_forced
              FROM pg_class c
              JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast', 'audit')
               AND c.relkind IN ('r', 'p')
               AND EXISTS (
                   SELECT 1 FROM pg_attribute a
                    WHERE a.attrelid = c.oid
                      AND a.attname = 'tenant_id'
                      AND NOT a.attisdropped
               )
             ORDER BY 1
            """
        )
        missing_rls = [
            f"{r['fqname']}{' (partition)' if r['is_partition'] else ''}"
            for r in rls_rows
            if not (r["rls_enabled"] and r["rls_forced"])
        ]
        findings.append(
            CrawlFinding(
                check_id="CRAWL-RLS-FORCE",
                title="Multi-Tenant Table & Partition FORCE RLS Coverage",
                passed=len(missing_rls) == 0,
                summary=(
                    f"All {len(rls_rows)} tenant-scoped tables and partitions enforce FORCE RLS."
                    if not missing_rls
                    else f"{len(missing_rls)} table(s)/partition(s) lack FORCE RLS: {', '.join(missing_rls)}"
                ),
                details={"missing_force_rls": missing_rls},
            )
        )

        # 2. Tables with multiple PERMISSIVE SELECT policies and zero RESTRICTIVE guard
        perm_rows = await conn.fetch(
            """
            SELECT schemaname || '.' || tablename AS fqname,
                   COUNT(*) FILTER (WHERE permissive = 'PERMISSIVE' AND cmd IN ('SELECT', 'ALL')) AS perm_selects,
                   COUNT(*) FILTER (WHERE permissive = 'RESTRICTIVE' AND cmd IN ('SELECT', 'ALL')) AS rest_selects
              FROM pg_policies
             WHERE schemaname NOT IN ('pg_catalog', 'information_schema')
             GROUP BY 1
             ORDER BY 1
            """
        )
        or_widening_risks = [
            r["fqname"]
            for r in perm_rows
            if r["perm_selects"] > 1 and r["rest_selects"] == 0
        ]
        findings.append(
            CrawlFinding(
                check_id="CRAWL-PERMISSIVE-OR",
                title="PERMISSIVE Policy OR-Widening Risk",
                passed=len(or_widening_risks) == 0,
                summary=(
                    "No table relies on multiple PERMISSIVE SELECT policies without an AS RESTRICTIVE boundary."
                    if not or_widening_risks
                    else f"OR-widening risk (multiple PERMISSIVE, 0 RESTRICTIVE): {', '.join(or_widening_risks)}"
                ),
                details={"at_risk_tables": or_widening_risks},
            )
        )

        # 3. Single-column UNIQUE / FK constraints missing tenant_id + PG 18 NOT ENFORCED FKs
        con_rows = await conn.fetch(
            """
            SELECT n.nspname || '.' || c.relname AS fqname,
                   con.conname,
                   con.contype::text AS contype,
                   con.conenforced AS enforced,
                   ARRAY(
                       SELECT a.attname
                         FROM unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord)
                         JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = u.attnum
                        ORDER BY u.ord
                   ) AS cols
              FROM pg_constraint con
              JOIN pg_class c ON c.oid = con.conrelid
              JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE con.contype IN ('u', 'f')
               AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
               AND EXISTS (
                   SELECT 1 FROM pg_attribute a
                    WHERE a.attrelid = c.oid
                      AND a.attname = 'tenant_id'
                      AND NOT a.attisdropped
               )
             ORDER BY 1, 2
            """
        )
        unscoped_constraints = [
            f"{r['fqname']}.{r['conname']} ({'FK' if r['contype'] == 'f' else 'UNIQUE'} on {r['cols']})"
            for r in con_rows
            if ("tenant_id" not in (r["cols"] or [])) or (not r["enforced"])
        ]
        findings.append(
            CrawlFinding(
                check_id="CRAWL-FK-UNIQUE-SCOPE",
                title="Tenant-Scoped UNIQUE & FOREIGN KEY Constraints (PG 18)",
                passed=len(unscoped_constraints) == 0,
                summary=(
                    "All UNIQUE and FOREIGN KEY constraints on tenant tables are enforced and include tenant_id."
                    if not unscoped_constraints
                    else f"RLS-bypassing unscoped/unenforced constraints: {'; '.join(unscoped_constraints)}"
                ),
                details={"unscoped_constraints": unscoped_constraints},
            )
        )

        # 4. Exposed Materialized Views & Views missing security_invoker=true
        # Exclude PostgreSQL extension-owned views (e.g., AlloyDB columnar/advisor/ai/google_ml views)
        mv_view_rows = await conn.fetch(
            """
            SELECT n.nspname || '.' || c.relname AS fqname,
                   c.relkind::text AS relkind,
                   COALESCE(c.reloptions, ARRAY[]::text[]) AS options,
                   has_table_privilege($1, c.oid, 'SELECT') AS runtime_can_select
              FROM pg_class c
              JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast', 'ai', 'google_ml')
               AND c.relkind IN ('v', 'm')
               AND NOT EXISTS (
                   SELECT 1 FROM pg_depend d
                    WHERE d.objid = c.oid AND d.deptype = 'e'
               )
             ORDER BY 1
            """,
            runtime_role,
        )
        unsafe_views_or_mvs = [
            f"{r['fqname']} ({'MATERIALIZED VIEW' if r['relkind'] == 'm' else 'VIEW w/o security_invoker'})"
            for r in mv_view_rows
            if (r["relkind"] == "m" and r["runtime_can_select"])
            or (r["relkind"] == "v" and "security_invoker=true" not in (r["options"] or []))
        ]
        findings.append(
            CrawlFinding(
                check_id="CRAWL-MATVIEW-VIEW",
                title="Materialized View & security_invoker View Exposure",
                passed=len(unsafe_views_or_mvs) == 0,
                summary=(
                    "No non-RLS materialized views exposed to runtime; all user views enforce security_invoker=true."
                    if not unsafe_views_or_mvs
                    else f"Unsafe views/matviews: {', '.join(unsafe_views_or_mvs)}"
                ),
                details={"unsafe_relations": unsafe_views_or_mvs},
            )
        )

        # 5. SECURITY DEFINER functions without pinned search_path + sensitive parameter ACLs
        secdef_rows = await conn.fetch(
            """
            SELECT n.nspname || '.' || p.proname AS func_name,
                   COALESCE(p.proconfig, ARRAY[]::text[]) AS config
              FROM pg_proc p
              JOIN pg_namespace n ON n.oid = p.pronamespace
             WHERE p.prosecdef = true
               AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'ai', 'google_ml')
               AND NOT EXISTS (
                   SELECT 1 FROM pg_depend d
                    WHERE d.objid = p.oid AND d.deptype = 'e'
               )
             ORDER BY 1
            """
        )
        unpinned_secdef = [
            r["func_name"]
            for r in secdef_rows
            if not any(cfg.startswith("search_path=") for cfg in (r["config"] or []))
        ]
        param_acl_rows = await conn.fetch(
            """
            SELECT parname, paracl::text AS acl
              FROM pg_parameter_acl
             WHERE parname IN ('session_replication_role', 'row_security')
               AND paracl IS NOT NULL
               AND array_length(paracl, 1) > 0
            """
        )
        risky_params = [f"{r['parname']}={r['acl']}" for r in param_acl_rows]
        findings.append(
            CrawlFinding(
                check_id="CRAWL-SECDEF-AND-GUC",
                title="SECURITY DEFINER search_path & Sensitive Parameter ACLs",
                passed=(len(unpinned_secdef) == 0 and len(risky_params) == 0),
                summary=(
                    "All SECURITY DEFINER functions pin search_path and no role holds sensitive parameter ACLs."
                    if (not unpinned_secdef and not risky_params)
                    else f"Unpinned SECDEF={unpinned_secdef}, risky parameter ACLs={risky_params}"
                ),
                details={
                    "unpinned_secdef": unpinned_secdef,
                    "risky_parameter_acls": risky_params,
                },
            )
        )

        # 6. Sequences granting UPDATE (setval) to runtime + triggers emitting row JSON to pg_notify
        seq_rows = await conn.fetch(
            """
            SELECT schemaname || '.' || sequencename AS fqname,
                   has_sequence_privilege($1, schemaname || '.' || sequencename, 'UPDATE') AS can_setval
              FROM pg_sequences
             WHERE schemaname NOT IN ('pg_catalog', 'information_schema', 'ai', 'google_ml')
             ORDER BY 1
            """,
            runtime_role,
        )
        setval_risks = [r["fqname"] for r in seq_rows if r["can_setval"]]

        notify_rows = await conn.fetch(
            """
            SELECT n.nspname || '.' || p.proname AS func_name,
                   pg_get_functiondef(p.oid) AS def
              FROM pg_proc p
              JOIN pg_namespace n ON n.oid = p.pronamespace
             WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'ai', 'google_ml')
               AND p.prokind = 'f'
               AND NOT EXISTS (
                   SELECT 1 FROM pg_depend d
                    WHERE d.objid = p.oid AND d.deptype = 'e'
               )
               AND pg_get_functiondef(p.oid) ILIKE '%pg_notify%'
            """
        )
        leaky_notifiers = [
            r["func_name"]
            for r in notify_rows
            if "row_to_json" in r["def"].lower() or "to_jsonb(new)" in r["def"].lower()
        ]
        findings.append(
            CrawlFinding(
                check_id="CRAWL-SEQ-AND-NOTIFY",
                title="Shared Sequence setval() & NOTIFY Payload Hygiene",
                passed=(len(setval_risks) == 0 and len(leaky_notifiers) == 0),
                summary=(
                    "Runtime role holds USAGE-only on sequences and NOTIFY triggers emit zero row data."
                    if (not setval_risks and not leaky_notifiers)
                    else f"setval-writable sequences={setval_risks}, leaky NOTIFY triggers={leaky_notifiers}"
                ),
                details={
                    "setval_writable_sequences": setval_risks,
                    "leaky_notify_functions": leaky_notifiers,
                },
            )
        )

        # 7. Role escalation graph (SET ROLE to owner) & noisy-neighbor timeout guardrails
        role_cfg = await conn.fetchval(
            "SELECT COALESCE(rolconfig, ARRAY[]::text[]) FROM pg_roles WHERE rolname = $1",
            runtime_role,
        )
        cfg_keys = {entry.split("=", 1)[0] for entry in (role_cfg or [])}
        required_guardrails = {
            "statement_timeout",
            "lock_timeout",
            "idle_in_transaction_session_timeout",
        }
        missing_guardrails = sorted(required_guardrails - cfg_keys)

        esc_rows = await conn.fetch(
            """
            WITH table_owners AS (
                SELECT DISTINCT c.relowner
                  FROM pg_class c
                  JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast', 'ai', 'google_ml')
                   AND c.relkind IN ('r', 'p')
                   AND NOT EXISTS (
                       SELECT 1 FROM pg_depend d WHERE d.objid = c.oid AND d.deptype = 'e'
                   )
            )
            SELECT m_role.rolname AS member_role,
                   r_role.rolname AS target_role,
                   am.inherit_option,
                   am.set_option
              FROM pg_auth_members am
              JOIN pg_roles m_role ON m_role.oid = am.member
              JOIN pg_roles r_role ON r_role.oid = am.roleid
             WHERE r_role.oid IN (SELECT relowner FROM table_owners)
               AND m_role.rolcanlogin = true
               AND NOT m_role.rolsuper
               AND m_role.rolname NOT IN ('postgres', 'alloydbadmin', 'alloydbimportexport')
               AND m_role.rolname NOT LIKE 'pg_%'
               AND m_role.rolname NOT LIKE 'alloydb%'
             ORDER BY 1, 2
            """
        )
        esc_paths = [
            f"{r['member_role']} -> {r['target_role']} (inherit={r['inherit_option']}, set={r['set_option']})"
            for r in esc_rows
        ]
        findings.append(
            CrawlFinding(
                check_id="CRAWL-ROLES-AND-LIMITS",
                title="Role Escalation Graph & Noisy-Neighbor Resource Guardrails",
                passed=(len(missing_guardrails) == 0 and len(esc_paths) == 0),
                summary=(
                    "Zero owner-escalation paths and all 3 runtime timeout guardrails configured."
                    if (not missing_guardrails and not esc_paths)
                    else f"Escalation paths={esc_paths}; missing runtime limits={missing_guardrails}"
                ),
                details={
                    "owner_escalation_paths": esc_paths,
                    "missing_runtime_guardrails": missing_guardrails,
                },
            )
        )
    finally:
        await conn.close()

    return findings
