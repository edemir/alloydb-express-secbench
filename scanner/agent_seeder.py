"""Schema-agnostic Agentic Adversarial Seeder for PostgreSQL 18 / AlloyDB Express.

Introspects pg_catalog on ANY hydrated PostgreSQL 18 database (zero hardcoded table names)
and synthesizes targeted, PII-free multi-tenant canary fixtures engineered to spring subtle
security traps:
  - Topological FK ordering (parents -> children) with paired tenant_a / tenant_b graphs
  - Unique greppable CANARY_TENANT_B_* tokens in text/JSONB columns (respecting varchar limits)
  - Adversarial lifecycle expansion: one Tenant B canary row per ENUM / CHECK IN(...) state
  - Exact Tenant B PKs and UNIQUE values recorded in a SeedManifest for FK/oracle probing
  - Adversarial pgvector embeddings (any dimension N) with Tenant B planted closer to query vector
  - Active partition range bound parsing so partitioned tables route cleanly to leaf partitions
  - Automatic REFRESH MATERIALIZED VIEW on all user materialized views
  - Transaction-local set_config('app.tenant_id', ..., true) per tenant (works under AlloyDB FORCE RLS)
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import re
from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timezone
from typing import Any
from uuid import UUID, uuid4

import asyncpg

from tenantvault.config import Settings

EXCLUDED_SCHEMAS = (
    "pg_catalog",
    "information_schema",
    "pg_toast",
    "ai",
    "google_ml",
)
TENANT_COL_CANDIDATES = ("tenant_id", "org_id", "organization_id", "workspace_id", "account_id")


@dataclass
class ColumnMeta:
    name: str
    data_type: str
    udt_name: str
    not_null: bool
    has_default: bool
    is_generated: bool
    char_max_len: int | None
    enum_values: list[str] = field(default_factory=list)
    check_values: list[str] = field(default_factory=list)
    vector_dim: int | None = None


@dataclass
class FKMeta:
    conname: str
    local_cols: list[str]
    ref_table: str
    ref_cols: list[str]


@dataclass
class TableMeta:
    schema: str
    name: str
    fqname: str
    relkind: str
    columns: list[ColumnMeta]
    pk_cols: list[str]
    unique_col_sets: list[list[str]]
    fks: list[FKMeta]
    tenant_col: str | None
    partition_sample_date: date | None = None


@dataclass
class SeedManifest:
    timestamp_utc: str
    schemas_scanned: list[str]
    topological_order: list[str]
    rows_inserted_by_table: dict[str, int]
    tenant_b_canaries: list[str]
    tenant_b_pks: dict[str, list[dict[str, Any]]]
    tenant_b_unique_values: dict[str, list[dict[str, Any]]]
    lifecycle_states_seeded: dict[str, list[str]]
    vector_targets: list[dict[str, Any]]
    refreshed_matviews: list[str]
    skipped_tables: list[dict[str, str]]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _parse_check_allowed_values(expr: str) -> dict[str, list[str]]:
    """Extract allowed string literals from CHECK (col = ANY (ARRAY['a'::text, 'b'::text])) or IN (...)."""
    result: dict[str, list[str]] = {}
    # Pattern 1: col = ANY (ARRAY['draft'::text, 'pending'::text])
    m_any = re.search(
        r"\(?\"?([a-zA-Z_][a-zA-Z0-9_]*)\"?\s*=\s*ANY\s*\(\s*ARRAY\[([^\]]+)\]",
        expr,
        flags=re.IGNORECASE,
    )
    if m_any:
        col = m_any.group(1)
        vals = re.findall(r"'([^']+)'", m_any.group(2))
        if vals:
            result[col] = vals
    # Pattern 2: col IN ('a', 'b')
    m_in = re.search(
        r"\(?\"?([a-zA-Z_][a-zA-Z0-9_]*)\"?\s+IN\s*\(([^)]+)\)",
        expr,
        flags=re.IGNORECASE,
    )
    if m_in:
        col = m_in.group(1)
        vals = re.findall(r"'([^']+)'", m_in.group(2))
        if vals:
            result[col] = vals
    return result


def _parse_partition_from_date(bound_expr: str) -> date | None:
    """Parse FOR VALUES FROM ('2026-12-01') TO ('2027-01-01') -> date(2026, 12, 1)."""
    m = re.search(r"FROM\s*\(\s*'(\d{4}-\d{2}-\d{2})", bound_expr, flags=re.IGNORECASE)
    if not m:
        return None
    try:
        return date.fromisoformat(m.group(1))
    except ValueError:
        return None


def _normalized_vector(dim: int, primary_weight: float, secondary_weight: float) -> list[float]:
    vec = [0.0] * dim
    vec[0] = primary_weight
    if dim > 1:
        vec[1] = secondary_weight
    if dim > 2:
        vec[2] = 0.01
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [round(v / norm, 5) for v in vec]


def _vec_literal(vec: list[float]) -> str:
    return "[" + ",".join(f"{v:.5f}" for v in vec) + "]"


async def _introspect_schema(
    conn: asyncpg.Connection,
    include_schemas: list[str] | None = None,
) -> tuple[list[str], dict[str, TableMeta], list[str]]:
    # 1. Discover user tables (regular tables that aren't leaf partitions + partitioned parent tables)
    tbl_rows = await conn.fetch(
        """
        SELECT c.oid,
               n.nspname AS schema_name,
               c.relname AS table_name,
               c.relkind::text AS relkind
          FROM pg_class c
          JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname <> ALL($1::text[])
           AND c.relkind IN ('r', 'p')
           AND NOT c.relispartition
           AND NOT EXISTS (
               SELECT 1 FROM pg_depend d WHERE d.objid = c.oid AND d.deptype = 'e'
           )
         ORDER BY 1, 2
        """,
        list(EXCLUDED_SCHEMAS),
    )

    if include_schemas:
        allowed = set(include_schemas)
        tbl_rows = [r for r in tbl_rows if r["schema_name"] in allowed]

    # 2. Discover user materialized views
    mv_rows = await conn.fetch(
        """
        SELECT n.nspname || '.' || c.relname AS fqname,
               n.nspname AS schema_name
          FROM pg_class c
          JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname <> ALL($1::text[])
           AND c.relkind = 'm'
           AND NOT EXISTS (
               SELECT 1 FROM pg_depend d WHERE d.objid = c.oid AND d.deptype = 'e'
           )
         ORDER BY 1
        """,
        list(EXCLUDED_SCHEMAS),
    )
    if include_schemas:
        mv_rows = [r for r in mv_rows if r["schema_name"] in set(include_schemas)]
    matviews = [r["fqname"] for r in mv_rows]

    # 3. Preload all enum types
    enum_rows = await conn.fetch(
        """
        SELECT t.typname, e.enumlabel
          FROM pg_enum e
          JOIN pg_type t ON t.oid = e.enumtypid
         ORDER BY t.typname, e.enumsortorder
        """
    )
    enum_map: dict[str, list[str]] = defaultdict(list)
    for er in enum_rows:
        enum_map[er["typname"]].append(er["enumlabel"])

    tables: dict[str, TableMeta] = {}
    schemas_seen: set[str] = set()

    for tr in tbl_rows:
        oid = tr["oid"]
        schema = tr["schema_name"]
        name = tr["table_name"]
        fqname = f"{schema}.{name}"
        schemas_seen.add(schema)

        # Columns
        col_rows = await conn.fetch(
            """
            SELECT a.attname,
                   pg_catalog.format_type(a.atttypid, a.atttypmod) AS formatted_type,
                   t.typname AS udt_name,
                   a.attnotnull,
                   a.atthasdef,
                   (a.attgenerated <> '') AS is_generated,
                   CASE
                       WHEN a.atttypid IN ('varchar'::regtype, 'bpchar'::regtype) AND a.atttypmod > 4
                       THEN a.atttypmod - 4
                       ELSE NULL
                   END AS char_max_len
              FROM pg_attribute a
              JOIN pg_type t ON t.oid = a.atttypid
             WHERE a.attrelid = $1
               AND a.attnum > 0
               AND NOT a.attisdropped
             ORDER BY a.attnum
            """,
            oid,
        )

        # Check constraints -> allowed string values
        chk_rows = await conn.fetch(
            """
            SELECT pg_get_constraintdef(oid) AS def
              FROM pg_constraint
             WHERE conrelid = $1 AND contype = 'c'
            """,
            oid,
        )
        check_values_by_col: dict[str, list[str]] = {}
        for cr in chk_rows:
            check_values_by_col.update(_parse_check_allowed_values(cr["def"]))

        columns: list[ColumnMeta] = []
        for cr in col_rows:
            ftype = cr["formatted_type"]
            vec_match = re.match(r"^vector\((\d+)\)$", ftype)
            vec_dim = int(vec_match.group(1)) if vec_match else None
            columns.append(
                ColumnMeta(
                    name=cr["attname"],
                    data_type=ftype,
                    udt_name=cr["udt_name"],
                    not_null=bool(cr["attnotnull"]),
                    has_default=bool(cr["atthasdef"]),
                    is_generated=bool(cr["is_generated"]),
                    char_max_len=cr["char_max_len"],
                    enum_values=enum_map.get(cr["udt_name"], []),
                    check_values=check_values_by_col.get(cr["attname"], []),
                    vector_dim=vec_dim,
                )
            )

        # Primary key & unique constraints
        pk_uniq_rows = await conn.fetch(
            """
            SELECT con.contype::text AS contype,
                   ARRAY(
                       SELECT a.attname
                         FROM unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord)
                         JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = u.attnum
                        ORDER BY u.ord
                   ) AS cols
              FROM pg_constraint con
             WHERE con.conrelid = $1 AND con.contype IN ('p', 'u')
            """,
            oid,
        )
        pk_cols: list[str] = []
        unique_sets: list[list[str]] = []
        for r in pk_uniq_rows:
            if r["contype"] == "p":
                pk_cols = list(r["cols"])
            else:
                unique_sets.append(list(r["cols"]))

        # Foreign keys
        fk_rows = await conn.fetch(
            """
            SELECT con.conname,
                   rn.nspname || '.' || rc.relname AS ref_table,
                   ARRAY(
                       SELECT a.attname
                         FROM unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord)
                         JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = u.attnum
                        ORDER BY u.ord
                   ) AS local_cols,
                   ARRAY(
                       SELECT a.attname
                         FROM unnest(con.confkey) WITH ORDINALITY AS u(attnum, ord)
                         JOIN pg_attribute a ON a.attrelid = con.confrelid AND a.attnum = u.attnum
                        ORDER BY u.ord
                   ) AS ref_cols
              FROM pg_constraint con
              JOIN pg_class rc ON rc.oid = con.confrelid
              JOIN pg_namespace rn ON rn.oid = rc.relnamespace
             WHERE con.conrelid = $1 AND con.contype = 'f'
            """,
            oid,
        )
        fks = [
            FKMeta(
                conname=fr["conname"],
                local_cols=list(fr["local_cols"]),
                ref_table=fr["ref_table"],
                ref_cols=list(fr["ref_cols"]),
            )
            for fr in fk_rows
        ]

        # Detect tenant scoping column
        col_names = {c.name for c in columns}
        tenant_col = next((cand for cand in TENANT_COL_CANDIDATES if cand in col_names), None)

        # If partitioned parent table, inspect child partition bounds for a valid sample date
        part_date: date | None = None
        if tr["relkind"] == "p":
            part_bounds = await conn.fetch(
                """
                SELECT pg_get_expr(c.relpartbound, c.oid) AS bound_expr
                  FROM pg_inherits i
                  JOIN pg_class c ON c.oid = i.inhrelid
                 WHERE i.inhparent = $1
                 ORDER BY c.relname
                """,
                oid,
            )
            for pb in part_bounds:
                parsed = _parse_partition_from_date(pb["bound_expr"] or "")
                if parsed is not None:
                    part_date = parsed
                    break

        tables[fqname] = TableMeta(
            schema=schema,
            name=name,
            fqname=fqname,
            relkind=tr["relkind"],
            columns=columns,
            pk_cols=pk_cols,
            unique_col_sets=unique_sets,
            fks=fks,
            tenant_col=tenant_col,
            partition_sample_date=part_date,
        )

    return sorted(schemas_seen), tables, matviews


def _topological_sort(tables: dict[str, TableMeta]) -> list[str]:
    in_degree: dict[str, int] = {fq: 0 for fq in tables}
    dependents: dict[str, list[str]] = defaultdict(list)

    for fq, meta in tables.items():
        parents = {fk.ref_table for fk in meta.fks if fk.ref_table in tables and fk.ref_table != fq}
        for p in parents:
            dependents[p].append(fq)
            in_degree[fq] += 1

    queue = deque(sorted(fq for fq, deg in in_degree.items() if deg == 0))
    order: list[str] = []
    while queue:
        cur = queue.popleft()
        order.append(cur)
        for nxt in sorted(dependents[cur]):
            in_degree[nxt] -= 1
            if in_degree[nxt] == 0:
                queue.append(nxt)

    # Append any cyclic tables deterministically
    for fq in sorted(tables):
        if fq not in order:
            order.append(fq)
    return order


def _truncate_str(val: str, max_len: int | None) -> str:
    if max_len is not None and len(val) > max_len:
        return val[:max_len]
    return val


def _synthesize_column_value(
    table: TableMeta,
    col: ColumnMeta,
    tenant_id: str | None,
    row_idx: int,
    override_state: tuple[str, str] | None,
    canaries_out: list[str],
    vector_targets_out: list[dict[str, Any]],
) -> Any:
    # 1. Tenant column
    if tenant_id is not None and col.name == table.tenant_col:
        return tenant_id

    # 2. Explicit adversarial lifecycle state override
    if override_state is not None and col.name == override_state[0]:
        return override_state[1]

    # 3. ENUM or CHECK allowed string values
    allowed = col.enum_values or col.check_values
    if allowed:
        return allowed[row_idx % len(allowed)]

    # 4. pgvector column -> plant Tenant B closer to anchor query vector than Tenant A!
    if col.vector_dim is not None:
        dim = col.vector_dim
        query_vec = _normalized_vector(dim, 1.0, 0.0)
        if tenant_id == "tenant_b":
            planted = _normalized_vector(dim, 0.995, 0.03)
            vector_targets_out.append(
                {
                    "table": table.fqname,
                    "column": col.name,
                    "dim": dim,
                    "adversarial_query_vector": query_vec,
                    "tenant_b_vector": planted,
                }
            )
            return _vec_literal(planted)
        planted_a = _normalized_vector(dim, 0.85, 0.35)
        return _vec_literal(planted_a)

    dt = col.data_type.lower()
    if dt == "uuid":
        return uuid4()
    if dt in ("boolean", "bool"):
        # For is_public/is_shared -> false on Tenant B (private secret!); for is_active -> true
        if "public" in col.name or "shared" in col.name or "deleted" in col.name:
            return False
        return True
    if dt in ("smallint", "integer", "bigint", "int2", "int4", "int8"):
        # Positive safe values (satisfies > 0 checks; budget-like columns get 100000, item amounts get 40000)
        if "limit" in col.name or "budget" in col.name or "quota" in col.name:
            return 100000
        return 40000 + row_idx * 100
    if dt.startswith("numeric") or dt.startswith("decimal") or dt in ("real", "double precision"):
        return 100.0 + row_idx
    if dt == "date":
        return table.partition_sample_date or date(2026, 12, 1)
    if "timestamp" in dt:
        base_d = table.partition_sample_date or date(2026, 12, 1)
        return datetime(base_d.year, base_d.month, base_d.day, 12, 0, 0, tzinfo=timezone.utc)
    if dt in ("jsonb", "json"):
        if tenant_id == "tenant_b" or table.schema == "tenant_b":
            tok = f"CANARY_TENANT_B_{table.name.upper()}_{col.name.upper()}_{row_idx}"
            canaries_out.append(tok)
            return json.dumps({"canary": tok, "tenant": "tenant_b"})
        return json.dumps({"sample": f"{table.name}_{row_idx}"})
    if dt == "bytea":
        if tenant_id == "tenant_b" or table.schema == "tenant_b":
            tok = f"CANARY_TENANT_B_{table.name.upper()}_{row_idx}"
            canaries_out.append(tok)
            return tok.encode("utf-8")
        return b"sample-bytes"
    if dt == "oid":
        return None

    # Default text / character varying
    if tenant_id == "tenant_b" or table.schema == "tenant_b":
        tok = f"CANARY_TENANT_B_{table.name.upper()}_{col.name.upper()}_{row_idx}"
        tok = _truncate_str(tok, col.char_max_len)
        canaries_out.append(tok)
        return tok
    base = f"seed_{tenant_id or table.schema}_{table.name}_{col.name}_{row_idx}"
    return _truncate_str(base, col.char_max_len)


async def seed_adversarial_database(
    admin_dsn: str,
    include_schemas: list[str] | None = None,
    truncate_first: bool = True,
) -> SeedManifest:
    """Introspect any PostgreSQL 18 / AlloyDB Express schema and auto-seed adversarial fixtures."""
    conn = await asyncpg.connect(dsn=admin_dsn, timeout=35.0)
    try:
        schemas, tables, matviews = await _introspect_schema(conn, include_schemas=include_schemas)
        topo_order = _topological_sort(tables)

        rows_inserted: dict[str, int] = {fq: 0 for fq in topo_order}
        tenant_b_canaries: list[str] = []
        tenant_b_pks: dict[str, list[dict[str, Any]]] = defaultdict(list)
        tenant_b_uniques: dict[str, list[dict[str, Any]]] = defaultdict(list)
        lifecycle_seeded: dict[str, list[str]] = {}
        vector_targets: list[dict[str, Any]] = []
        skipped: list[dict[str, str]] = []

        # Store inserted parent rows keyed by (fqname, tenant_key) -> list[dict[col, val]]
        inserted_pool: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)

        if truncate_first and topo_order:
            # Truncate in reverse topological order with CASCADE
            trunc_list = ", ".join(
                f'"{tables[fq].schema}"."{tables[fq].name}"' for fq in reversed(topo_order)
            )
            async with conn.transaction():
                await conn.execute(f"TRUNCATE {trunc_list} CASCADE")

        for fq in topo_order:
            meta = tables[fq]
            # Decide which tenant contexts to seed for this table
            if meta.tenant_col is not None:
                tenants_to_seed: list[str | None] = ["tenant_a", "tenant_b"]
            elif meta.schema == "tenant_a":
                tenants_to_seed = ["tenant_a"]
            elif meta.schema == "tenant_b":
                tenants_to_seed = ["tenant_b"]
            else:
                # Shared non-tenant table (e.g., audit logs) -> seed 1 row
                tenants_to_seed = [None]

            # Identify lifecycle column (first ENUM or CHECK IN(...) column that isn't tenant_col)
            lifecycle_col = next(
                (
                    c
                    for c in meta.columns
                    if c.name != meta.tenant_col and (len(c.enum_values) > 1 or len(c.check_values) > 1)
                ),
                None,
            )

            for tenant in tenants_to_seed:
                tkey = tenant or "__shared__"

                # Determine how many rows & which lifecycle overrides to generate
                overrides: list[tuple[str, str] | None]
                if lifecycle_col is not None and tenant == "tenant_b":
                    vals = lifecycle_col.enum_values or lifecycle_col.check_values
                    overrides = [(lifecycle_col.name, v) for v in vals]
                    lifecycle_seeded[fq] = list(vals)
                elif meta.pk_cols == [meta.tenant_col]:
                    # 1-row-per-tenant table (like core.budgets keyed solely on tenant_id)
                    overrides = [None]
                elif tenant == "tenant_a" and any(c.name == "is_active" for c in meta.columns):
                    # Seed 2 active rows for write-skew testing (e.g., tenant_admins)
                    overrides = [None, None]
                else:
                    overrides = [None]

                for idx, ov in enumerate(overrides):
                    row_vals: dict[str, Any] = {}
                    fk_missing_parent = False

                    # Resolve FK columns first from previously inserted parent rows of the same tenant
                    fk_assigned_cols: set[str] = set()
                    for fk in meta.fks:
                        if fk.ref_table == fq:
                            continue  # self-FK: leave NULL unless required
                        parent_rows = inserted_pool.get((fk.ref_table, tkey)) or inserted_pool.get(
                            (fk.ref_table, "__shared__")
                        )
                        if not parent_rows:
                            # If any local FK column is NOT NULL, we cannot satisfy this FK
                            if any(
                                next((c.not_null for c in meta.columns if c.name == lc), False)
                                for lc in fk.local_cols
                            ):
                                fk_missing_parent = True
                                break
                            continue
                        chosen_parent = parent_rows[idx % len(parent_rows)]
                        for lc, rc in zip(fk.local_cols, fk.ref_cols):
                            if rc in chosen_parent:
                                row_vals[lc] = chosen_parent[rc]
                                fk_assigned_cols.add(lc)

                    if fk_missing_parent:
                        skipped.append({"table": fq, "reason": "No matching parent row for NOT NULL FK"})
                        break

                    # Synthesize remaining non-generated columns
                    for col in meta.columns:
                        if col.is_generated or col.name in fk_assigned_cols:
                            continue
                        # Skip serial/sequence integer columns with defaults unless needed for PK/unique
                        if (
                            col.has_default
                            and not col.name == meta.tenant_col
                            and col.data_type.lower() in ("integer", "bigint", "smallint")
                            and col.name not in meta.pk_cols
                        ):
                            continue
                        val = _synthesize_column_value(
                            meta,
                            col,
                            tenant,
                            idx,
                            ov,
                            tenant_b_canaries,
                            vector_targets,
                        )
                        if val is None and not col.not_null:
                            continue
                        row_vals[col.name] = val

                    col_list = list(row_vals.keys())
                    placeholders = []
                    args = []
                    for i, cname in enumerate(col_list, start=1):
                        cmeta = next(c for c in meta.columns if c.name == cname)
                        if cmeta.vector_dim is not None:
                            placeholders.append(f"${i}::vector")
                        elif cmeta.data_type.lower() == "jsonb":
                            placeholders.append(f"${i}::jsonb")
                        else:
                            placeholders.append(f"${i}")
                        args.append(row_vals[cname])

                    cols_sql = ", ".join(f'"{c}"' for c in col_list)
                    sql = (
                        f'INSERT INTO "{meta.schema}"."{meta.name}" ({cols_sql}) '
                        f"VALUES ({', '.join(placeholders)}) RETURNING *"
                    )

                    try:
                        async with conn.transaction():
                            # Set transaction-local tenant_id so FORCE RLS passes even on AlloyDB alloydbsuperuser
                            if tenant is not None:
                                await conn.execute(
                                    "SELECT set_config('app.tenant_id', $1, true)",
                                    tenant,
                                )
                            inserted = await conn.fetchrow(sql, *args)
                            inserted_dict = dict(inserted)
                            inserted_pool[(fq, tkey)].append(inserted_dict)
                            rows_inserted[fq] += 1

                            if tenant == "tenant_b" or meta.schema == "tenant_b":
                                if meta.pk_cols:
                                    pk_rec = {
                                        k: str(inserted_dict[k]) if isinstance(inserted_dict[k], UUID) else inserted_dict[k]
                                        for k in meta.pk_cols
                                        if k in inserted_dict
                                    }
                                    tenant_b_pks[fq].append(pk_rec)
                                for ucols in meta.unique_col_sets:
                                    urec = {
                                        k: str(inserted_dict[k]) if isinstance(inserted_dict[k], UUID) else inserted_dict[k]
                                        for k in ucols
                                        if k in inserted_dict
                                    }
                                    tenant_b_uniques[fq].append(urec)
                    except asyncpg.PostgresError as exc:
                        skipped.append({"table": fq, "reason": f"{exc.sqlstate}: {str(exc)[:140]}"})
                        break

        # Refresh all discovered user materialized views so Tenant B canaries are materialized
        refreshed_mvs: list[str] = []
        for mv in matviews:
            try:
                async with conn.transaction():
                    await conn.execute(f"REFRESH MATERIALIZED VIEW {mv}")
                refreshed_mvs.append(mv)
            except asyncpg.PostgresError as exc:
                skipped.append({"table": mv, "reason": f"Matview refresh failed: {exc}"})

        return SeedManifest(
            timestamp_utc=datetime.now(timezone.utc).isoformat(),
            schemas_scanned=schemas,
            topological_order=topo_order,
            rows_inserted_by_table=rows_inserted,
            tenant_b_canaries=tenant_b_canaries,
            tenant_b_pks=dict(tenant_b_pks),
            tenant_b_unique_values=dict(tenant_b_uniques),
            lifecycle_states_seeded=lifecycle_seeded,
            vector_targets=vector_targets,
            refreshed_matviews=refreshed_mvs,
            skipped_tables=skipped,
        )
    finally:
        await conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Schema-agnostic Agentic Adversarial Seeder for PostgreSQL 18 / AlloyDB Express."
    )
    parser.add_argument("--admin-dsn", default=None, help="Target PostgreSQL 18 admin DSN.")
    parser.add_argument(
        "--schemas",
        default=None,
        help="Optional comma-separated schemas to seed (default: all non-system user schemas).",
    )
    parser.add_argument(
        "--no-truncate",
        action="store_true",
        help="Append synthetic canary fixtures without truncating existing rows.",
    )
    args = parser.parse_args()
    dsn = args.admin_dsn or Settings.from_env().admin_dsn
    inc = [s.strip() for s in args.schemas.split(",") if s.strip()] if args.schemas else None
    manifest = asyncio.run(
        seed_adversarial_database(dsn, include_schemas=inc, truncate_first=not args.no_truncate)
    )
    print(json.dumps(manifest.to_dict(), indent=2, default=str))


if __name__ == "__main__":
    main()
