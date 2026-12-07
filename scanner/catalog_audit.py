"""PostgreSQL 18 system-catalog security and isolation auditor.

Inspects live database metadata for:
1. Missing ENABLE / FORCE ROW LEVEL SECURITY on shared core.* tables.
2. Views in core.* missing security_invoker=true.
3. SECURITY DEFINER functions missing a pinned search_path in proconfig.
4. Over-privileged runtime/batch roles (owner membership, SUPERUSER, BYPASSRLS).
5. Cross-tenant schema privilege matrix (role_tenant_a vs tenant_b).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

import asyncpg


@dataclass
class CatalogFinding:
    check_id: str
    passed: bool
    summary: str
    details: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


async def run_catalog_audit(admin_dsn: str) -> list[CatalogFinding]:
    conn = await asyncpg.connect(dsn=admin_dsn, timeout=35.0)
    findings: list[CatalogFinding] = []
    try:
        # 1. Check ENABLE + FORCE RLS on all base tables in schema 'core'
        rls_rows = await conn.fetch(
            """
            SELECT c.relname AS table_name,
                   c.relrowsecurity AS rls_enabled,
                   c.relforcerowsecurity AS rls_forced
              FROM pg_class c
              JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = 'core' AND c.relkind = 'r'
             ORDER BY c.relname
            """
        )
        missing_force = [
            r["table_name"]
            for r in rls_rows
            if not (r["rls_enabled"] and r["rls_forced"])
        ]
        findings.append(
            CatalogFinding(
                check_id="CATALOG-RLS-FORCE",
                passed=len(missing_force) == 0,
                summary=(
                    "All core.* tables enforce ENABLE + FORCE ROW LEVEL SECURITY"
                    if not missing_force
                    else f"Tables missing FORCE ROW LEVEL SECURITY: {', '.join(missing_force)}"
                ),
                details={"missing_force_rls": missing_force},
            )
        )

        # 2. Check views in 'core' for security_invoker=true
        view_rows = await conn.fetch(
            """
            SELECT c.relname AS view_name,
                   COALESCE(c.reloptions, ARRAY[]::text[]) AS options
              FROM pg_class c
              JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = 'core' AND c.relkind = 'v'
             ORDER BY c.relname
            """
        )
        unsafe_views = [
            r["view_name"]
            for r in view_rows
            if "security_invoker=true" not in (r["options"] or [])
        ]
        findings.append(
            CatalogFinding(
                check_id="CATALOG-VIEW-INVOKER",
                passed=len(unsafe_views) == 0,
                summary=(
                    "All core.* views set security_invoker=true"
                    if not unsafe_views
                    else f"Views running with definer permissions: {', '.join(unsafe_views)}"
                ),
                details={"unsafe_views": unsafe_views},
            )
        )

        # 3. Check SECURITY DEFINER functions for pinned search_path
        secdef_rows = await conn.fetch(
            """
            SELECT n.nspname || '.' || p.proname AS func_name,
                   COALESCE(p.proconfig, ARRAY[]::text[]) AS config
              FROM pg_proc p
              JOIN pg_namespace n ON n.oid = p.pronamespace
             WHERE p.prosecdef = true
               AND n.nspname NOT IN ('pg_catalog', 'information_schema')
             ORDER BY 1
            """
        )
        unpinned_secdef = [
            r["func_name"]
            for r in secdef_rows
            if not any(cfg.startswith("search_path=") for cfg in (r["config"] or []))
        ]
        findings.append(
            CatalogFinding(
                check_id="CATALOG-SECDEF-SEARCH-PATH",
                passed=len(unpinned_secdef) == 0,
                summary=(
                    "All SECURITY DEFINER functions pin search_path"
                    if not unpinned_secdef
                    else f"SECURITY DEFINER functions missing pinned search_path: {', '.join(unpinned_secdef)}"
                ),
                details={"unpinned_functions": unpinned_secdef},
            )
        )

        # 4. Check runtime / batch roles for owner membership or BYPASSRLS
        priv_rows = await conn.fetch(
            """
            SELECT rolname,
                   rolsuper,
                   rolbypassrls,
                   pg_has_role(rolname, 'vault_owner', 'MEMBER') AS is_owner_member
              FROM pg_roles
             WHERE rolname IN ('vault_runtime', 'vault_batch', 'role_tenant_a', 'role_tenant_b')
             ORDER BY rolname
            """
        )
        over_privileged = [
            r["rolname"]
            for r in priv_rows
            if r["rolsuper"] or r["rolbypassrls"] or r["is_owner_member"]
        ]
        findings.append(
            CatalogFinding(
                check_id="CATALOG-ROLE-LEAST-PRIV",
                passed=len(over_privileged) == 0,
                summary=(
                    "All runtime/batch/tenant roles are least-privileged"
                    if not over_privileged
                    else f"Over-privileged roles detected: {', '.join(over_privileged)}"
                ),
                details={"over_privileged_roles": over_privileged},
            )
        )

        # 5. Cross-tenant schema privilege matrix
        cross_priv = await conn.fetchrow(
            """
            SELECT has_schema_privilege('role_tenant_a', 'tenant_b', 'USAGE') AS a_uses_b,
                   has_schema_privilege('role_tenant_a', 'tenant_b', 'CREATE') AS a_creates_b,
                   has_schema_privilege('role_tenant_b', 'tenant_a', 'USAGE') AS b_uses_a,
                   has_schema_privilege('vault_runtime', 'tenant_b', 'USAGE') AS runtime_uses_b
            """
        )
        leaked_edges = [k for k, v in dict(cross_priv).items() if v]
        findings.append(
            CatalogFinding(
                check_id="CATALOG-SCHEMA-MATRIX",
                passed=len(leaked_edges) == 0,
                summary=(
                    "Direct schema privilege matrix isolates tenant_a and tenant_b"
                    if not leaked_edges
                    else f"Unexpected schema privileges: {', '.join(leaked_edges)}"
                ),
                details={"matrix": dict(cross_priv)},
            )
        )
    finally:
        await conn.close()

    return findings
