"""Zero-PII Production Metadata Exporter (Roles, Grants, Extensions & Flags).

Connects to a production read pool (never primary, never reads user tables) to capture
the cluster-level metadata that `pg_dump --schema-only` omits—enabling faithful
hydration of a disposable AlloyDB Express security sandbox without touching prod data.
"""

from __future__ import annotations

import argparse
import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import asyncpg

from tenantvault.config import Settings


async def export_metadata_manifest(source_dsn: str) -> dict[str, Any]:
    conn = await asyncpg.connect(dsn=source_dsn, timeout=35.0)
    try:
        server_version = await conn.fetchval("SHOW server_version")

        # Non-system roles & attributes (no password hashes ever exported!)
        roles = [
            dict(r)
            for r in await conn.fetch(
                """
                SELECT rolname,
                       rolcanlogin,
                       rolsuper,
                       rolinherit,
                       rolcreaterole,
                       rolcreatedb,
                       rolbypassrls,
                       rolconnlimit,
                       COALESCE(rolconfig, ARRAY[]::text[]) AS rolconfig
                  FROM pg_roles
                 WHERE rolname NOT LIKE 'pg_%'
                   AND rolname NOT LIKE 'alloydb%'
                   AND rolname NOT LIKE 'cloudsql%'
                 ORDER BY rolname
                """
            )
        ]

        # Role membership graph (PG 16-18 inherit_option / set_option)
        memberships = [
            dict(r)
            for r in await conn.fetch(
                """
                SELECT m.rolname AS member,
                       g.rolname AS granted_role,
                       am.inherit_option,
                       am.set_option,
                       am.admin_option
                  FROM pg_auth_members am
                  JOIN pg_roles m ON m.oid = am.member
                  JOIN pg_roles g ON g.oid = am.roleid
                 WHERE m.rolname NOT LIKE 'pg_%'
                   AND m.rolname NOT LIKE 'alloydb%'
                   AND g.rolname NOT LIKE 'pg_%'
                   AND g.rolname NOT LIKE 'alloydb%'
                 ORDER BY 1, 2
                """
            )
        ]

        # Installed user extensions
        extensions = [
            dict(r)
            for r in await conn.fetch(
                """
                SELECT e.extname, e.extversion, n.nspname AS schema
                  FROM pg_extension e
                  JOIN pg_namespace n ON n.oid = e.extnamespace
                 WHERE e.extname <> 'plpgsql'
                 ORDER BY e.extname
                """
            )
        ]

        # Non-default database flags relevant to security/isolation
        flags = [
            dict(r)
            for r in await conn.fetch(
                """
                SELECT name, setting, source
                  FROM pg_settings
                 WHERE source <> 'default'
                   AND name IN (
                       'statement_timeout',
                       'lock_timeout',
                       'idle_in_transaction_session_timeout',
                       'temp_file_limit',
                       'row_security',
                       'search_path',
                       'alloydb.iam_authentication',
                       'pgaudit.log'
                   )
                 ORDER BY name
                """
            )
        ]

        # User schemas & row-count shape (reltuples only — zero data values!)
        table_shapes = [
            dict(r)
            for r in await conn.fetch(
                """
                SELECT n.nspname || '.' || c.relname AS fqname,
                       c.relkind::text AS relkind,
                       GREATEST(c.reltuples::bigint, 0) AS approx_rows,
                       c.relrowsecurity AS rls_enabled,
                       c.relforcerowsecurity AS rls_forced
                  FROM pg_class c
                  JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast', 'ai', 'google_ml')
                   AND c.relkind IN ('r', 'p', 'm', 'v')
                   AND NOT EXISTS (
                       SELECT 1 FROM pg_depend d WHERE d.objid = c.oid AND d.deptype = 'e'
                   )
                 ORDER BY 1
                """
            )
        ]

        return {
            "exported_at_utc": datetime.now(timezone.utc).isoformat(),
            "pii_free": True,
            "server_version": server_version,
            "roles": roles,
            "memberships": memberships,
            "extensions": extensions,
            "security_flags": flags,
            "relation_shapes": table_shapes,
            "recommended_schema_dump_cmd": (
                "pg_dump --schema-only --no-owner --format=custom "
                "--file=prod_schema.dmp \"$PROD_READ_POOL_DSN\""
            ),
        }
    finally:
        await conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Export zero-PII production metadata manifest for AlloyDB Express hydration."
    )
    parser.add_argument("--source-dsn", default=None, help="Read-only prod read pool DSN.")
    parser.add_argument("--output", default=None, help="Optional JSON output file path.")
    args = parser.parse_args()
    dsn = args.source_dsn or Settings.from_env().admin_dsn
    manifest = asyncio.run(export_metadata_manifest(dsn))
    payload = json.dumps(manifest, indent=2, default=str)
    if args.output:
        Path(args.output).write_text(payload, encoding="utf-8")
        print(f"Wrote zero-PII metadata manifest to {args.output} ({len(payload)} bytes).")
    else:
        print(payload)


if __name__ == "__main__":
    main()
