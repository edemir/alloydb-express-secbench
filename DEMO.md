# 3-Minute Demo Storyboard — AlloyDB Express Destructive Security Workbench

**Core Narrative:**
> *"Every team runs SAST and read-only checks. Almost nobody tests what actually breaks multi-tenant PostgreSQL in production—because you cannot brick sequences, corrupt budgets, poison connection pools, or delete contracts to hunt for ghost vectors against a live prod database. With **AlloyDB Express**, an autonomous security agent spins up a disposable PostgreSQL 18 + `pgvector` clone in seconds, hammers it with 7+1 destructive probes, captures live proof, and throws the cluster away for pennies."*

---

## Pre-Demo Setup (30 Seconds)

**Local PostgreSQL 18 + `pgvector` parity:**
```bash
docker compose up -d
source .venv/bin/activate
python -m scanner.hydrate --mode vulnerable
VULN_MODE=true uvicorn tenantvault.app:app --host 127.0.0.1 --port 8080
```
Open `http://127.0.0.1:8080` in the browser.

*(Or run end-to-end against a real ephemeral AlloyDB Express cluster in a dedicated GCP sandbox project via `./deploy/alloydb-express/run_ci_scan.sh`.)*

---

## Live Demo Flow (3 Minutes)

### 0:00 – 0:30 · The Problem
* Point to the header badges: **PostgreSQL 18 + `pgvector`**, **`MODE: VULNERABLE`**, **0% Prod Blast Radius**.
* Explain **TenantVault**: a realistic multi-tenant B2B invoice & RAG portal that already has `ENABLE ROW LEVEL SECURITY` on its tables, parameterized SQL, and separate tenant schemas. Static linters think it looks clean.

### 0:30 – 1:45 · Click **▶ Run Agent Destructive Hammer** (Watch All 8 Cards Turn RED Live)
Highlight 3–4 of the most surprising live evidence payloads as they stream in via SSE:
1. **`CHK-1-FK-UNIQUE-DOS` (Constraints Bypass RLS):** Tenant A attached a line item to Tenant B's invoice UUID despite `FORCE RLS` on `line_items`—and **blocked Tenant B from deleting its own invoice (`HTTP 409`)**.
2. **`CHK-2-PERMISSIVE-MV-PART` (`OR`-Widening + Matview + Partition):** One `PERMISSIVE` policy (`status = 'archived'`) widened RLS via `OR`, leaking Tenant B's archived canary—plus the materialized view and `2026_12` child partition bypassed RLS completely.
3. **`CHK-4-CONCURRENCY-SKEW` (Double-Spend & Write Skew):** 6 parallel approvals spent `\$1,700+` on a `\$1,000` budget, and two parallel admin revokes left **0 active admins**.
4. **`CHK-6-NON-RLS-SUBSYSTEMS` & `CHK-7-PGVECTOR-GHOSTS`:** `setval()` bricked the shared sequence globally, `LISTEN invoice_events` sniffed Tenant B's raw canary secret live over Postgres pub/sub, and deleting Tenant B's M&A contract left **orphaned `pgvector` ghost chunks** that surfaced in Tenant A's semantic search.

Scroll briefly to the **Zero-Config Schema Crawler** below: point out that all 7 `pg_catalog` checks inspect *any* hydrated prod schema with zero hardcoded table names (including PG 18 `conenforced` FKs and `pg_parameter_acl` for `session_replication_role`).

### 1:45 – 2:45 · Click **✓ Apply Hardening Patch & Re-Hydrate** → Re-Run Hammer (Watch Everything Turn GREEN)
* Click **Apply Hardening Patch & Re-Hydrate** (applies `sql/003_schema_patched.sql` + switches runtime pools to transaction-local `set_config(..., true)`, `FOR UPDATE` locking, `AS RESTRICTIVE` policies, composite `(tenant_id, id)` FKs, `ON DELETE CASCADE` on `pgvector` chunks, opaque `NOTIFY` IDs, `USAGE`-only sequences, and `1500ms` `statement_timeout`).
* Click **▶ Run Agent Destructive Hammer** again — watch **8 / 8 Destructive Probes** and **7 / 7 Schema Crawler Checks** flip to **ALL GREEN** live!

### 2:45 – 3:00 · Export & Dispose
* Click **⬇ Export Markdown Report** to show the CI-ready audit artifact.
* Close with the AlloyDB Express punchline: *"Spin up an ephemeral Express cluster in a sandbox project, hydrate schema + zero-PII canaries, let the agent hammer it destructively in CI, and delete the cluster (or let it auto-pause at `\$0` compute)."*
