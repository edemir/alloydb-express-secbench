# TenantVault — AlloyDB Express Destructive Security Benchmark

**TenantVault** is a multi-tenant B2B invoice, budget-approval, and reporting portal built specifically to demonstrate **destructive, stateful security and isolation verification on ephemeral AlloyDB Express (PostgreSQL 18) clusters**.

It ships with two toggleable modes — **`vulnerable`** and **`patched`** — plus an automated catalog auditor and stateful QA harness that proves all 6 subtle defects are caught on the vulnerable build and eliminated on the patched build.

---

## Why AlloyDB Express for Destructive Security Checks?

- **Zero blast radius on production:** Tests deliberately abort queries mid-flight, hammer concurrent approvals, write cross-tenant boundary probes, and trigger bulk deletes.
- **Real PostgreSQL 18 engine fidelity:** Validates actual RLS policies, `FORCE ROW LEVEL SECURITY`, `security_invoker` views, `SECURITY DEFINER` search paths, `FOR UPDATE` locking, and connection-pool GUC lifetimes.
- **Throwaway economics:** Fast provisioning, PSC + IAM authentication, and scale-to-zero compute (`min_size=0` pooling + in-memory `/_health/alive` probe).
- **Logical, PII-free hydration:** Because AlloyDB Express does not support native backup/PITR restores from Standard AlloyDB (and caps storage at 20 GB), the hydrator applies declarative roles + schema + deterministic `CANARY_TENANT_B_*` fixtures instead of copying raw production PII.

---

## The 6 Subtle Defects Modeled

| Check ID | Defect | Why SAST / Read-Only Scans Miss It | How the Destructive Harness Catches It |
| :--- | :--- | :--- | :--- |
| `CHK-1-POOL-ISOLATION` | **Pool session bleed:** `set_config('app.tenant_id', $1, false)` (session-scoped) with cleanup skipped on SQL error. | Single-tenant and sequential happy-path tests pass cleanly. | Triggers a division-by-zero error as Tenant B on a bounded pool, then queries `/invoices/export-preview` with no tenant header and checks for private Tenant B rows. |
| `CHK-2-SECDEF-HYGIENE` | **`SECURITY DEFINER` search-path & `TEMP` gap:** `audit.record_approval` omits `SET search_path` while `PUBLIC` retains `TEMP` privilege. | Function body looks benign; static linters miss PostgreSQL's `pg_temp` resolution order. | Audits `pg_proc.proconfig` and `has_database_privilege(..., 'TEMP')` against the live PostgreSQL 18 catalog. |
| `CHK-3-RLS-AND-VIEWS` | **Permissive `WITH CHECK (true)` + definer view:** Base `SELECT` RLS works, but `INSERT`/`UPDATE` lacks `WITH CHECK` and `core.invoice_summary_view` lacks `security_invoker = true`. | Read-only `SELECT` checks on `core.invoices` pass. | Sends a cross-tenant write boundary probe (`tenant_id="tenant_b"`) as Tenant A and inspects `/reports/summary` for Tenant B canary memos. |
| `CHK-4-BUDGET-CONCURRENCY` | **Budget TOCTOU double-spend:** Check-then-act approval under `READ COMMITTED` without `SELECT ... FOR UPDATE`. | Single-threaded tests and static analysis pass. | Fires 6 concurrent `$400` approvals against a `$1,000` budget and asserts `SUM(approved) <= budget`. |
| `CHK-5-DYNAMIC-SQL-ALLOWLIST` | **Second-order dynamic SQL formatting:** Parameterized `INSERT` stores `sort_column`, then `core.run_saved_report` interpolates it with `format('... ORDER BY %s')`. | Write endpoint is fully parameterized; read endpoint takes no raw SQL. | Inspects `pg_get_functiondef` for raw `ORDER BY %s` and verifies unallowlisted sort expressions are rejected with HTTP `400`. |
| `CHK-6-BULK-PURGE-ISOLATION` | **Bulk-delete precedence + over-privileged batch role:** `WHERE tenant_id = $1 AND created_by = $2 OR status = $3` executed via `vault_batch` (member of `vault_owner` on a table without `FORCE RLS`). | Fully parameterized SQL; single-tenant tests pass. | Snapshots Tenant B invoice IDs, triggers Tenant A's `DELETE /invoices/bulk-purge?status=draft`, and asserts zero Tenant B rows were deleted. |

---

## Project Layout

```text
alloydb-express-secbench/
├── docker-compose.yml                      # Local PostgreSQL 18 parity container
├── pyproject.toml                          # FastAPI, asyncpg, httpx, pytest
├── sql/
│   ├── 001_roles.sql                       # vault_owner, vault_runtime, vault_batch, tenant roles
│   ├── 002_schema_vulnerable.sql           # Multi-tenant schema with subtle DB defects
│   ├── 003_schema_patched.sql              # Hardening patch (FORCE RLS, security_invoker, etc.)
│   └── 004_seed_canaries.sql               # Deterministic Tenant A/B fixtures + canary tokens
├── src/tenantvault/
│   ├── config.py                           # Env config + AlloyDB Express pool defaults
│   ├── db.py                               # Bounded asyncpg pools + VULN-1 toggle
│   └── app.py                              # Multi-tenant FastAPI invoice/approval/report portal
├── scanner/
│   ├── hydrate.py                          # Ephemeral DB hydrator (roles + schema + canaries)
│   ├── catalog_audit.py                    # PostgreSQL 18 catalog & schema privilege auditor
│   └── integrity_suite.py                  # Stateful destructive QA suite + JSON/MD reports
├── deploy/alloydb-express/
│   ├── provision_ephemeral.sh              # Provision ephemeral AlloyDB Express (PG 18, PSC, IAM)
│   ├── teardown_ephemeral.sh               # Delete ephemeral cluster + primary instance
│   └── run_ci_scan.sh                      # Full CI pipeline with trap-guaranteed teardown
└── tests/
    └── test_secbench.py                    # Proves vulnerable mode fails all 6 & patched passes all
```

---

## Quickstart (Local PostgreSQL 18)

```bash
# 1. Start local PostgreSQL 18
docker compose up -d

# 2. Install Python dependencies
uv venv && source .venv/bin/activate
uv pip install -e ".[dev]"

# 3. Run full integration suite (validates both vulnerable and patched modes)
pytest -v
```

### Run Standalone Report Against a Running Server

```bash
# Hydrate in vulnerable mode (or --mode patched)
python -m scanner.hydrate --mode vulnerable

# Start the app (VULN_MODE=true for vulnerable, false for patched)
VULN_MODE=true uvicorn tenantvault.app:app --host 127.0.0.1 --port 8080 &

# Execute the destructive suite and write reports/latest.{json,md}
python -m scanner.integrity_suite --base-url http://127.0.0.1:8080 --output-dir reports
```

---

## Running on Ephemeral AlloyDB Express (GCP Sandbox Project)

Always target a **dedicated security-sandbox GCP project** (never your production project):

```bash
export PROJECT_ID="your-security-sandbox-project"
export REGION="us-west1"

# Provision -> Hydrate -> Run Destructive Suite -> Guaranteed Teardown
MODE=patched ./deploy/alloydb-express/run_ci_scan.sh
```
