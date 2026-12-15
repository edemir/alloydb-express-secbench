# TenantVault — AlloyDB Express Destructive Security Workbench

**TenantVault** is an interactive, disposable-database security benchmark built for **Google Cloud AlloyDB Express (PostgreSQL 18 + `pgvector`)**. It demonstrates **7 distinct, subtle PostgreSQL security defects + a noisy-neighbor guardrail probe** that pass SAST, code review, and read-only production checks—and can only be verified safely by an autonomous agent hammering a throwaway database and disposing of it.

```mermaid
flowchart LR
    Prod["Prod Read Pool\n(Schema Only, Zero PII)"] -->|pg_dump --schema-only| Hydrate["Hydrator +\nCanary Seeder"]
    Hydrate --> Express["Disposable AlloyDB Express\n(PG 18 + pgvector, 1 vCPU)"]
    Agent["Destructive Security Agent\n(7+1 Probes + Schema Crawler)"] -->|Hammer & Mutate| Express
    Express -->|Live SSE Evidence| UI["Security Workbench UI\n& Markdown/JSON Report"]
    Express -->|EXIT trap| Dispose["Delete Cluster\n($0 Idle / Zero Prod Blast Radius)"]
```

---

## The 7+1 Distinct Destructive Checks

| Check ID | Category | Subtle PostgreSQL 18 / AlloyDB Defect | Hardening Fix (`003_schema_patched.sql`) |
| :--- | :--- | :--- | :--- |
| `CHK-1-FK-UNIQUE-DOS` | Constraints vs RLS | Single-column FK bypasses RLS—Tenant A attaches a child row to Tenant B's invoice and **blocks Tenant B's `DELETE` (`409`)**, plus global `UNIQUE(external_ref)` leaks existence. | Composite `(tenant_id, id)` FK & composite `UNIQUE(tenant_id, external_ref)`. |
| `CHK-2-PERMISSIVE-MV-PART` | RLS Policy & Catalog Drift | Second `PERMISSIVE` policy (`status = 'archived'`) `OR`-widens RLS; `MATERIALIZED VIEW` has zero RLS; child partition `audit_events_2026_12` bypasses parent RLS. | `AS RESTRICTIVE` tenant policy; revoke matview + `security_invoker` view; lock & `FORCE RLS` child partitions. |
| `CHK-3-POOL-BLEED` | Pool & Session Lifecycle | Session `set_config(..., false)` + session `pg_advisory_lock` + no-op pool reset leak Tenant B rows and hang locks after a mid-query SQL error. | Transaction-local `set_config(..., true)` + `pg_advisory_xact_lock` + full pool reset. |
| `CHK-4-CONCURRENCY-SKEW` | Transaction Isolation | Parallel burst approvals double-spend a `\$1,000` budget; concurrent admin revokes leave **0 active admins** (write skew). | `SELECT ... FOR UPDATE` row locking on `core.budgets` and `core.tenant_admins`. |
| `CHK-5-ROLE-GUARDRAIL-ESCAPE` | Roles & Execution Context | `NOINHERIT` + `WITH SET TRUE` lets `vault_delegator` run `SET ROLE vault_owner`; PG 15–18 `GRANT SET ON PARAMETER session_replication_role` silences audit triggers; unpinned `SECURITY DEFINER` + `PUBLIC TEMP`. | Revoke owner membership & parameter ACL; `ENABLE ALWAYS TRIGGER`; pin `search_path = pg_catalog, audit, pg_temp`; `REVOKE TEMP FROM PUBLIC`. |
| `CHK-6-NON-RLS-SUBSYSTEMS` | Non-RLS Postgres Subsystems | `GRANT ALL ON SEQUENCE` lets `vault_runtime` call `setval(max_bigint)` to brick writes globally; `LISTEN invoice_events` sniffs Tenant B JSON payloads; shared-role `pg_largeobject` OIDs leak blobs across tenants. | `USAGE`-only sequence grant; opaque event-ID `NOTIFY` payload; RLS-enforced attachment storage + `REVOKE EXECUTE` on `lo_*`. |
| `CHK-7-PGVECTOR-GHOSTS` | AlloyDB AI / Vector RAG | Deleting Tenant B's contract leaves **orphaned `pgvector` ghost chunks** (no `ON DELETE CASCADE`) and unfiltered shared-index search returns Tenant B's deleted secret to Tenant A. | Composite `(tenant_id, document_id)` FK `ON DELETE CASCADE` + `FORCE` `AS RESTRICTIVE` RLS on `core.document_chunks`. |
| `CHK-8-NOISY-NEIGHBOR` | AlloyDB Express Guardrails | Missing `statement_timeout`, `lock_timeout`, `idle_in_transaction_session_timeout`, and `temp_file_limit` allow runaway queries to starve neighbors on 1–2 vCPU / 200-conn Express instances. | Role-scoped timeouts (`1500ms` statement, `500ms` lock, `3000ms` idle-in-tx, `64MB` temp_file_limit). |

Plus two **schema-agnostic (zero hardcoded table names)** production tools:
- **Zero-PII Prod Metadata Exporter** ([`scanner/schema_exporter.py`](scanner/schema_exporter.py)) — connects to a prod read pool (never reads user rows) and exports roles, PG 16–18 `pg_auth_members` (`inherit_option`/`set_option`), extensions, security flags, and table shapes (`< 10 KB`).
- **Agentic Adversarial Seeder** ([`scanner/agent_seeder.py`](scanner/agent_seeder.py)) — introspects `pg_catalog` on *any* hydrated PostgreSQL 18 / AlloyDB Express schema, topologically sorts FKs, seeds paired `tenant_a`/`tenant_b` canaries, expands every `ENUM` and `CHECK IN (...)` lifecycle state for Tenant B, plants adversarially close `pgvector` embeddings (any dimension `N`), routes partitioned tables via child bounds, refreshes all materialized views, and outputs a JSON `SeedManifest` (also triggerable live via **⚡ Agent Auto-Seed** in the Workbench UI).
- **Zero-Config Generic Schema Crawler** ([`scanner/schema_crawler.py`](scanner/schema_crawler.py)) — dynamically audits *any* hydrated PostgreSQL 18 schema (`pg_class`, `pg_policies`, PG 18 `pg_constraint.conenforced`, `pg_parameter_acl`, `pg_sequences`, `pg_auth_members`) while automatically filtering extension-owned AlloyDB views (`pg_depend`).

```bash
# Export zero-PII prod metadata manifest (roles, grants, flags, shapes)
python -m scanner.schema_exporter --source-dsn "$PROD_READ_POOL_DSN" --output metadata.json

# Auto-seed ANY hydrated AlloyDB Express schema with adversarial multi-tenant canaries
python -m scanner.agent_seeder --admin-dsn "$EXPRESS_ADMIN_DSN"
```

---

## Quickstart (Local PostgreSQL 18 + `pgvector`)

```bash
# 1. Start PostgreSQL 18 with pgvector
docker compose up -d

# 2. Install Python dependencies
uv venv .venv && source .venv/bin/activate
uv pip install -e ".[dev]"

# 3. Verify all 7+1 probes & 7 schema crawler checks (both vulnerable and patched modes)
pytest -v

# 4. Launch the Interactive Security Workbench UI
python -m scanner.hydrate --mode vulnerable
VULN_MODE=true uvicorn tenantvault.app:app --host 127.0.0.1 --port 8080
```

Then open **`http://127.0.0.1:8080`** to stream the destructive hammer live, toggle to hardened mode in one click, and export the Markdown report. See [`DEMO.md`](DEMO.md) for the 3-minute live demo script.

---

## Ephemeral AlloyDB Express CI Workflow (GCP Sandbox Project)

Always run against a **dedicated security-sandbox GCP project** (never production):

```bash
export PROJECT_ID="your-security-sandbox-project"
export REGION="us-west1"

# Provision Express (PG 18, PSC, IAM) -> Hydrate -> Run 7+1 Suite -> Guaranteed Teardown
MODE=patched ./deploy/alloydb-express/run_ci_scan.sh
```
