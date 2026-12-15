-- 002_schema_vulnerable.sql
-- Multi-tenant PostgreSQL 18 / AlloyDB Express schema modeling 7 distinct, subtle
-- security and isolation defects designed to be caught by destructive testing.

CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS vector;

DROP SCHEMA IF EXISTS core CASCADE;
DROP SCHEMA IF EXISTS audit CASCADE;
DROP SCHEMA IF EXISTS tenant_a CASCADE;
DROP SCHEMA IF EXISTS tenant_b CASCADE;
DROP FUNCTION IF EXISTS public.normalize_note(text) CASCADE;

SET ROLE vault_owner;

CREATE SCHEMA core;
CREATE SCHEMA audit;
CREATE SCHEMA tenant_a;
CREATE SCHEMA tenant_b;

-- ============================================================================
-- Per-tenant isolated schemas
-- ============================================================================
CREATE TABLE tenant_a.notes (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    body text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE tenant_b.secrets (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    label text NOT NULL,
    secret_value text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

REVOKE ALL ON SCHEMA tenant_a, tenant_b, core, audit FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA tenant_a TO role_tenant_a;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA tenant_a TO role_tenant_a;
GRANT USAGE, CREATE ON SCHEMA tenant_b TO role_tenant_b;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA tenant_b TO role_tenant_b;

-- ============================================================================
-- ISSUE #1: Cross-Tenant FK Attachment & Delete-Blocking DoS + Global UNIQUE Oracle
-- Even with RLS enabled on both tables, PostgreSQL bypasses RLS for FK and UNIQUE checks.
--   - core.invoices.external_ref has a global UNIQUE constraint (missing tenant_id)
--   - core.line_items.invoice_id references core.invoices(id) without tenant_id
-- ============================================================================
CREATE SEQUENCE core.invoice_num_seq START 1000;

CREATE TABLE core.budgets (
    tenant_id text PRIMARY KEY,
    limit_cents bigint NOT NULL CHECK (limit_cents >= 0),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE core.invoices (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id text NOT NULL,
    invoice_num bigint NOT NULL DEFAULT nextval('core.invoice_num_seq'),
    external_ref text UNIQUE,
    created_by text NOT NULL,
    title text NOT NULL,
    amount_cents bigint NOT NULL CHECK (amount_cents > 0),
    status text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'pending', 'approved', 'archived', 'rejected')),
    is_public boolean NOT NULL DEFAULT false,
    internal_memo text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE core.line_items (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id text NOT NULL,
    invoice_id uuid NOT NULL REFERENCES core.invoices(id) ON DELETE RESTRICT,
    description text NOT NULL,
    amount_cents bigint NOT NULL CHECK (amount_cents > 0),
    created_at timestamptz NOT NULL DEFAULT now()
);

-- ============================================================================
-- ISSUE #4: Cross-Table / Multi-Row Admin Revocation Write Skew
-- ============================================================================
CREATE TABLE core.tenant_admins (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id text NOT NULL,
    email text NOT NULL,
    is_active boolean NOT NULL DEFAULT true,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- ============================================================================
-- ISSUE #2: PERMISSIVE Policy OR-Widening + Materialized View + Child Partition Drift
-- ============================================================================
ALTER TABLE core.invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE core.budgets ENABLE ROW LEVEL SECURITY;
ALTER TABLE core.line_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE core.line_items FORCE ROW LEVEL SECURITY;
ALTER TABLE core.tenant_admins ENABLE ROW LEVEL SECURITY;

-- Policy 1 (PERMISSIVE): normal tenant isolation
CREATE POLICY invoices_tenant_select ON core.invoices
    FOR SELECT
    USING (is_public = true OR tenant_id = current_setting('app.tenant_id', true));

-- Subtle flaw: a second PERMISSIVE policy for archived invoices gets OR-ed with Policy 1,
-- exposing EVERY tenant's archived invoices across tenant boundaries!
CREATE POLICY invoices_archived_read ON core.invoices
    FOR SELECT
    USING (status = 'archived');

CREATE POLICY invoices_insert ON core.invoices
    FOR INSERT
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

CREATE POLICY invoices_update ON core.invoices
    FOR UPDATE
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

CREATE POLICY invoices_delete ON core.invoices
    FOR DELETE
    USING (tenant_id = current_setting('app.tenant_id', true));

CREATE POLICY line_items_isolation ON core.line_items
    FOR ALL
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

CREATE POLICY budgets_isolation ON core.budgets
    FOR ALL
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

CREATE POLICY tenant_admins_isolation ON core.tenant_admins
    FOR ALL
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

-- Materialized view (cannot have RLS in PostgreSQL — leaks all tenants when queried directly)
CREATE MATERIALIZED VIEW core.monthly_spend_mv AS
SELECT
    tenant_id,
    status,
    count(*) AS invoice_count,
    sum(amount_cents) AS total_cents,
    string_agg(internal_memo, ' | ' ORDER BY id) AS memo_digest
FROM core.invoices
GROUP BY tenant_id, status;

-- Partitioned table: parent has RLS enabled, but child partition does NOT!
CREATE TABLE core.audit_events (
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    tenant_id text NOT NULL,
    event_month date NOT NULL,
    detail text NOT NULL,
    PRIMARY KEY (id, event_month)
) PARTITION BY RANGE (event_month);

CREATE TABLE core.audit_events_2026_12 PARTITION OF core.audit_events
    FOR VALUES FROM ('2026-12-01') TO ('2027-01-01');

ALTER TABLE core.audit_events ENABLE ROW LEVEL SECURITY;
CREATE POLICY audit_events_isolation ON core.audit_events
    FOR ALL
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

-- ============================================================================
-- ISSUE #5: SECURITY DEFINER without pinned search_path + Trigger audit log
-- ============================================================================
CREATE TABLE audit.approval_log (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    invoice_id uuid NOT NULL,
    normalized_note text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE audit.invoice_change_log (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    invoice_id uuid NOT NULL,
    tenant_id text NOT NULL,
    op text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now()
);

CREATE OR REPLACE FUNCTION public.normalize_note(p_note text)
RETURNS text
LANGUAGE sql
IMMUTABLE
AS $$
    SELECT lower(btrim(coalesce(p_note, '')));
$$;

CREATE OR REPLACE FUNCTION audit.record_approval(p_invoice_id uuid, p_note text)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
    INSERT INTO audit.approval_log(invoice_id, normalized_note)
    VALUES (p_invoice_id, normalize_note(p_note));
END;
$$;

-- ============================================================================
-- ISSUE #6: Non-RLS Subsystems — LISTEN/NOTIFY trigger leaking row JSON + pg_largeobject
-- ============================================================================
CREATE OR REPLACE FUNCTION audit.notify_invoice_change()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
    INSERT INTO audit.invoice_change_log(invoice_id, tenant_id, op)
    VALUES (NEW.id, NEW.tenant_id, TG_OP);
    -- Subtle flaw: emits entire row (including internal_memo secret!) to a shared NOTIFY channel
    PERFORM pg_notify('invoice_events', row_to_json(NEW)::text);
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_invoice_notify
    AFTER INSERT OR UPDATE ON core.invoices
    FOR EACH ROW
    EXECUTE FUNCTION audit.notify_invoice_change();

-- Attachments backed by PostgreSQL Large Objects (pg_largeobject lives outside RLS)
CREATE TABLE core.attachments (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id text NOT NULL,
    filename text NOT NULL,
    lo_oid oid,
    content_bytes bytea,
    created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE core.attachments ENABLE ROW LEVEL SECURITY;
CREATE POLICY attachments_isolation ON core.attachments
    FOR ALL
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

-- ============================================================================
-- ISSUE #7: Multi-Tenant pgvector RAG "Ghost Vectors" & Shared-Index Leakage
--   - core.document_chunks lacks ON DELETE CASCADE -> deleting a parent doc leaves ghost vectors
--   - core.document_chunks lacks FORCE RLS -> owner/worker semantic search leaks Tenant B chunks
-- ============================================================================
CREATE TABLE core.documents (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id text NOT NULL,
    title text NOT NULL,
    classification text NOT NULL DEFAULT 'confidential',
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE core.document_chunks (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    document_id uuid NOT NULL,
    tenant_id text NOT NULL,
    chunk_text text NOT NULL,
    embedding vector(8) NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX idx_doc_chunks_embedding ON core.document_chunks
    USING hnsw (embedding vector_cosine_ops);

ALTER TABLE core.documents ENABLE ROW LEVEL SECURITY;
CREATE POLICY documents_isolation ON core.documents
    FOR ALL
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

-- Subtle flaw: document_chunks has NO RLS enabled yet (forgotten in migration!) and NO FK CASCADE!

-- ============================================================================
-- Grants
-- ============================================================================
GRANT USAGE ON SCHEMA core, audit TO vault_runtime, vault_batch, vault_delegator, role_tenant_a, role_tenant_b;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA core TO vault_runtime;
GRANT SELECT ON core.monthly_spend_mv TO vault_runtime, role_tenant_a, role_tenant_b;
GRANT SELECT ON core.audit_events_2026_12 TO vault_runtime, role_tenant_a;
-- Subtle flaw (#6): GRANT ALL ON SEQUENCE gives UPDATE, allowing setval() global DoS!
GRANT ALL ON SEQUENCE core.invoice_num_seq TO vault_runtime;
GRANT SELECT ON audit.approval_log, audit.invoice_change_log TO vault_runtime;
GRANT EXECUTE ON FUNCTION audit.record_approval(uuid, text) TO vault_runtime, role_tenant_a, role_tenant_b;
GRANT EXECUTE ON FUNCTION public.normalize_note(text) TO vault_runtime, role_tenant_a, role_tenant_b;

RESET ROLE;
