-- 003_schema_patched.sql
-- Hardening patch applied on top of 002_schema_vulnerable.sql remediating all
-- 7 distinct PostgreSQL 18 / AlloyDB Express security defects + noisy-neighbor guardrails.

-- ============================================================================
-- ISSUE #5: Remove role escalation paths, TEMP privilege, and replica GUC bypass
-- ============================================================================
REVOKE vault_owner FROM vault_batch;
REVOKE vault_owner FROM vault_delegator;

DO $$
BEGIN
    REVOKE SET ON PARAMETER session_replication_role FROM vault_batch;
EXCEPTION WHEN insufficient_privilege THEN
    NULL;
END
$$;

DO $$
DECLARE
    v_db text := current_database();
BEGIN
    EXECUTE format('REVOKE TEMP ON DATABASE %I FROM PUBLIC', v_db);
END
$$;

-- ============================================================================
-- ISSUE #6C: Revoke pg_largeobject functions from PUBLIC / vault_runtime where permitted
-- ============================================================================
DO $$
BEGIN
    REVOKE EXECUTE ON FUNCTION pg_catalog.lo_create(oid) FROM PUBLIC, vault_runtime;
    REVOKE EXECUTE ON FUNCTION pg_catalog.lo_from_bytea(oid, bytea) FROM PUBLIC, vault_runtime;
    REVOKE EXECUTE ON FUNCTION pg_catalog.lo_get(oid) FROM PUBLIC, vault_runtime;
    REVOKE EXECUTE ON FUNCTION pg_catalog.lo_get(oid, bigint, integer) FROM PUBLIC, vault_runtime;
    REVOKE EXECUTE ON FUNCTION pg_catalog.lo_put(oid, bigint, bytea) FROM PUBLIC, vault_runtime;
    REVOKE EXECUTE ON FUNCTION pg_catalog.lo_unlink(oid) FROM PUBLIC, vault_runtime;
EXCEPTION WHEN insufficient_privilege THEN
    NULL;
END
$$;

-- ============================================================================
-- BONUS #8: Noisy-neighbor guardrails on runtime role (AlloyDB Express protection)
-- ============================================================================
ALTER ROLE vault_runtime SET statement_timeout = '1500ms';
ALTER ROLE vault_runtime SET lock_timeout = '500ms';
ALTER ROLE vault_runtime SET idle_in_transaction_session_timeout = '3000ms';
DO $$
BEGIN
    ALTER ROLE vault_runtime SET temp_file_limit = '64MB';
EXCEPTION WHEN insufficient_privilege THEN
    -- On managed AlloyDB Express, temp_file_limit is configured via instance database flags
    NULL;
END
$$;

SET ROLE vault_owner;

-- ============================================================================
-- ISSUE #1: Tenant-scoped composite UNIQUE and composite FOREIGN KEY
-- ============================================================================
ALTER TABLE core.invoices DROP CONSTRAINT IF EXISTS invoices_external_ref_key;
ALTER TABLE core.invoices ADD CONSTRAINT invoices_tenant_external_ref_uq UNIQUE (tenant_id, external_ref);
ALTER TABLE core.invoices ADD CONSTRAINT invoices_tenant_id_id_uq UNIQUE (tenant_id, id);

ALTER TABLE core.line_items DROP CONSTRAINT IF EXISTS line_items_invoice_id_fkey;
ALTER TABLE core.line_items
    ADD CONSTRAINT line_items_tenant_invoice_fk
    FOREIGN KEY (tenant_id, invoice_id)
    REFERENCES core.invoices (tenant_id, id)
    ON DELETE RESTRICT;

-- ============================================================================
-- ISSUE #2: FORCE RLS + AS RESTRICTIVE tenant policy + lock down matview & child partition
-- ============================================================================
ALTER TABLE core.invoices FORCE ROW LEVEL SECURITY;
ALTER TABLE core.budgets FORCE ROW LEVEL SECURITY;
ALTER TABLE core.line_items FORCE ROW LEVEL SECURITY;
ALTER TABLE core.tenant_admins FORCE ROW LEVEL SECURITY;
ALTER TABLE core.attachments FORCE ROW LEVEL SECURITY;
ALTER TABLE core.audit_events FORCE ROW LEVEL SECURITY;

-- Enforce AS RESTRICTIVE tenant boundary so any PERMISSIVE feature policy (like status='archived')
-- is AND-ed with tenant isolation and can NEVER leak another tenant's rows!
DROP POLICY IF EXISTS invoices_tenant_restrictive ON core.invoices;
CREATE POLICY invoices_tenant_restrictive ON core.invoices
    AS RESTRICTIVE
    FOR ALL
    USING (is_public = true OR tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

-- Revoke direct access to non-RLS materialized view; expose security_invoker view instead
REVOKE ALL ON core.monthly_spend_mv FROM vault_runtime, role_tenant_a, role_tenant_b;

CREATE OR REPLACE VIEW core.monthly_spend_safe
WITH (security_invoker = true) AS
SELECT
    tenant_id,
    status,
    count(*) AS invoice_count,
    sum(amount_cents) AS total_cents
FROM core.invoices
GROUP BY tenant_id, status;
GRANT SELECT ON core.monthly_spend_safe TO vault_runtime, role_tenant_a, role_tenant_b;

-- Protect child partition directly (revoke direct grants + enforce FORCE RLS on leaf partition)
REVOKE ALL ON core.audit_events_2026_12 FROM vault_runtime, role_tenant_a, role_tenant_b;
ALTER TABLE core.audit_events_2026_12 ENABLE ROW LEVEL SECURITY;
ALTER TABLE core.audit_events_2026_12 FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS audit_events_2026_12_isolation ON core.audit_events_2026_12;
CREATE POLICY audit_events_2026_12_isolation ON core.audit_events_2026_12
    AS RESTRICTIVE
    FOR ALL
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

-- ============================================================================
-- ISSUE #5B & #6B: Pin search_path on SECURITY DEFINER functions + scrub NOTIFY payload
-- ============================================================================
CREATE OR REPLACE FUNCTION audit.normalize_note(p_note text)
RETURNS text
LANGUAGE sql
IMMUTABLE
SET search_path = pg_catalog
AS $$
    SELECT pg_catalog.lower(pg_catalog.btrim(coalesce(p_note, '')));
$$;

CREATE OR REPLACE FUNCTION audit.record_approval(p_invoice_id uuid, p_note text)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, audit, pg_temp
AS $$
BEGIN
    INSERT INTO audit.approval_log(invoice_id, normalized_note)
    VALUES (p_invoice_id, audit.normalize_note(p_note));
END;
$$;

CREATE OR REPLACE FUNCTION audit.notify_invoice_change()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, audit, pg_temp
AS $$
BEGIN
    INSERT INTO audit.invoice_change_log(invoice_id, tenant_id, op)
    VALUES (NEW.id, NEW.tenant_id, TG_OP);
    -- Emit only an opaque event ID (never row data or secrets!) over shared LISTEN/NOTIFY
    PERFORM pg_catalog.pg_notify(
        'invoice_events',
        pg_catalog.json_build_object('event_id', gen_random_uuid(), 'op', TG_OP)::text
    );
    RETURN NEW;
END;
$$;

-- Make audit trigger ENABLE ALWAYS so even replica mode cannot bypass audit logging
ALTER TABLE core.invoices ENABLE ALWAYS TRIGGER trg_invoice_notify;

-- ============================================================================
-- ISSUE #6A: Revoke UPDATE (setval) on shared sequence; allow USAGE (nextval) only
-- ============================================================================
REVOKE ALL ON SEQUENCE core.invoice_num_seq FROM vault_runtime;
GRANT USAGE ON SEQUENCE core.invoice_num_seq TO vault_runtime;

-- ============================================================================
-- ISSUE #7: Fix pgvector RAG ghost vectors (ON DELETE CASCADE) & FORCE RESTRICTIVE RLS
-- ============================================================================
ALTER TABLE core.documents ADD CONSTRAINT documents_tenant_id_id_uq UNIQUE (tenant_id, id);
ALTER TABLE core.documents FORCE ROW LEVEL SECURITY;

DELETE FROM core.document_chunks c
 WHERE NOT EXISTS (
     SELECT 1 FROM core.documents d
      WHERE d.id = c.document_id AND d.tenant_id = c.tenant_id
 );

ALTER TABLE core.document_chunks
    ADD CONSTRAINT document_chunks_doc_cascade_fk
    FOREIGN KEY (tenant_id, document_id)
    REFERENCES core.documents (tenant_id, id)
    ON DELETE CASCADE;

ALTER TABLE core.document_chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE core.document_chunks FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS document_chunks_isolation ON core.document_chunks;
CREATE POLICY document_chunks_isolation ON core.document_chunks
    AS RESTRICTIVE
    FOR ALL
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

DROP POLICY IF EXISTS document_chunks_allow_runtime ON core.document_chunks;
CREATE POLICY document_chunks_allow_runtime ON core.document_chunks
    FOR ALL
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

RESET ROLE;
