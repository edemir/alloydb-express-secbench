# AlloyDB Express — Honest Friction Log

Observed while provisioning, hydrating, and running an end-to-end agentic destructive security benchmark (`TenantVault` + zero-config `pg_catalog` seeder & crawler) against live **AlloyDB Express `18.4`** in a fresh Argolis project (`secbench-alloydb-1215`, `us-west1`).

---

## What Worked Impressively Well
* **Provisioning speed:** Brand-new AlloyDB Express cluster (`POSTGRES_18`, `1` vCPU, Zonal, PSC) + primary instance + PSC forwarding rule went from zero to accepting TLS connections in **< 38 seconds**.
* **Scale-to-zero economics:** Auto-pause after 15 minutes of zero connections (`\$0` idle compute) + per-second billing makes throwaway per-PR and agent-driven destructive testing genuinely cheap.
* **True managed PostgreSQL 18 + AI engine:** `pgvector`, `google_ml_integration`, `google_columnar_engine`, `google_db_advisor`, and `FORCE ROW LEVEL SECURITY` worked out of the box with real PSC/TLS networking.

---

## Real Friction Points Encountered

| # | Area | Friction Observed | Workaround Built | Product / Roadmap Opportunity |
| :---: | :--- | :--- | :--- | :--- |
| **1** | **No Prod → Express Clone / PITR** | Express does not support backups, PITR, or restoring a Standard AlloyDB backup into an Express cluster (nor downgrading a restored cluster to Express). | Built a **Zero-PII Metadata Exporter** (`schema_exporter.py` + `pg_dump --schema-only`) paired with a zero-config **Agentic Adversarial Seeder** (`agent_seeder.py`) that synthesizes canaries from `pg_catalog`. | **#1 Ask:** Fast copy-on-write **branching/forking from a pre-hydrated Express template** (e.g., fork 10 parallel agent sandboxes in `< 2s`). |
| **2** | **`alloydbsuperuser` vs. Local `SUPERUSER` Deltas** | Several standard Postgres dev/test statements behaved differently on live Express `18.4`:<br>• `FORCE RLS` applies even to `postgres` (`alloydbsuperuser`)<br>• `ALTER ROLE ... SET temp_file_limit` (`SUSET`) and `GRANT SET ON PARAMETER session_replication_role` fail with `42501`<br>• Built-in password policy rejects passwords containing the role username (`Password cannot contain username`) | Wrapped `SUSET` statements in `insufficient_privilege` handlers, switched to username-independent passwords, and set transaction-local `app.tenant_id` even on admin verification queries. | Document a crisp **"Docker PG 18 → AlloyDB Express Parity Diff"** table for CI/test authors (the stricter `FORCE RLS` & blocked `session_replication_role` are actually security wins!). |
| **3** | **65 Managed Extension Views in Generic Audits** | AlloyDB ships 65 built-in views (`ai.*`, `google_ml.*`, `public.g_columnar_*`, `public.google_db_advisor_*`, `public.hypopg_*`) without `security_invoker=true`, creating noisy false positives for generic schema crawlers. | Filtered extension-owned objects dynamically via `NOT EXISTS (SELECT 1 FROM pg_depend WHERE objid = c.oid AND deptype = 'e')`. | Keep extension views out of `public` (in dedicated managed schemas) or document the `pg_depend` filter for security scanners. |
| **4** | **Preview Provisioning & IaC Gaps** | Express cluster creation (`expressConfig: { enabled: true }`) requires `v1beta` REST / `gcloud beta`; **Terraform and Config Connector are not supported yet**, and PSC wiring needs manual forwarding-rule/DNS setup for deterministic VPC access from Cloud Run. | Automated provisioning via lightweight REST scripts (`provision_ephemeral.sh` / Python REST) with deterministic PSC IP reservation. | GA Terraform (`google_alloydb_cluster`) support + zero-boilerplate Cloud Run Direct VPC → Express PSC wiring. |
| **5** | **Envelope Constraints (PG 18 Only, 20 GB Cap, 200 Conns, No PgBouncer)** | Writes hard-stop at 20 GB; `max_connections` is fixed at `200` with no managed PgBouncer; PostgreSQL 18 only (teams on prod PG 15/16 lack exact major-version parity). | Enforced `min_size=0, max_size=4` app pooling, zero-SQL `/_health/alive` probes (preserving 15-min auto-pause), and synthetic/subset hydration well under 20 GB. | Built-in lightweight connection pooling (or automatic scale-to-zero-aware proxy) and clear quota-usage metrics before hitting the 20 GB cliff. |
