-- 002_schema_vulnerable.sql
-- Multi-tenant schema for TenantVault containing deliberate, subtle production-realistic
-- PostgreSQL 18 vulnerabilities that pass static analysis / read-only checks.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Clean reset for idempotent re-hydration on ephemeral AlloyDB Express / PG 18 instances.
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
-- 1. Schema-isolated per-tenant workspaces (tenant_a vs tenant_b)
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

-- Strict schema isolation between tenant_a and tenant_b roles:
REVOKE ALL ON SCHEMA tenant_a, tenant_b, core, audit FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA tenant_a TO role_tenant_a;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA tenant_a TO role_tenant_a;

GRANT USAGE, CREATE ON SCHEMA tenant_b TO role_tenant_b;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA tenant_b TO role_tenant_b;

-- ============================================================================
-- 2. Shared multi-tenant control-plane tables (core.*)
-- ============================================================================
CREATE TABLE core.budgets (
    tenant_id text PRIMARY KEY,
    limit_cents bigint NOT NULL CHECK (limit_cents >= 0),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE core.invoices (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id text NOT NULL,
    created_by text NOT NULL,
    title text NOT NULL,
    amount_cents bigint NOT NULL CHECK (amount_cents > 0),
    status text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'pending', 'approved', 'rejected')),
    is_public boolean NOT NULL DEFAULT false,
    internal_memo text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE core.saved_reports (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id text NOT NULL,
    name text NOT NULL,
    sort_column text NOT NULL DEFAULT 'created_at',
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE core.report_runs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id text NOT NULL,
    report_id uuid NOT NULL REFERENCES core.saved_reports(id) ON DELETE CASCADE,
    payload jsonb NOT NULL,
    ran_at timestamptz NOT NULL DEFAULT now()
);

-- ============================================================================
-- VULN-3A: Missing FORCE ROW LEVEL SECURITY + permissive WITH CHECK (true)
-- Read-only SELECT isolation works, but Tenant A can INSERT or UPDATE a row
-- into tenant_b's tenant_id (cross-tenant write poisoning).
-- ============================================================================
ALTER TABLE core.invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE core.budgets ENABLE ROW LEVEL SECURITY;
ALTER TABLE core.saved_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE core.report_runs ENABLE ROW LEVEL SECURITY;

CREATE POLICY invoices_select ON core.invoices
    FOR SELECT
    USING (is_public = true OR tenant_id = current_setting('app.tenant_id', true));

-- Subtle flaw: developer relied on app layer for writes and left WITH CHECK (true)
CREATE POLICY invoices_insert ON core.invoices
    FOR INSERT
    WITH CHECK (true);

CREATE POLICY invoices_update ON core.invoices
    FOR UPDATE
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (true);

CREATE POLICY invoices_delete ON core.invoices
    FOR DELETE
    USING (tenant_id = current_setting('app.tenant_id', true));

CREATE POLICY budgets_isolation ON core.budgets
    FOR ALL
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

CREATE POLICY saved_reports_isolation ON core.saved_reports
    FOR ALL
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

CREATE POLICY report_runs_isolation ON core.report_runs
    FOR ALL
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

-- ============================================================================
-- VULN-3B: Reporting view omits WITH (security_invoker = true)
-- Runs with vault_owner privileges; because core.invoices lacks FORCE RLS,
-- querying this view as vault_runtime bypasses RLS and leaks all tenants!
-- ============================================================================
CREATE OR REPLACE VIEW core.invoice_summary_view AS
SELECT
    id,
    tenant_id,
    title,
    amount_cents,
    status,
    internal_memo
FROM core.invoices;

-- ============================================================================
-- VULN-2: SECURITY DEFINER function without pinned search_path
-- Calls unqualified normalize_note(p_note) which lives in public.
-- Because PostgreSQL implicitly searches pg_temp before public, a low-privilege
-- caller (role_tenant_a) can define pg_temp.normalize_note(text) and execute
-- arbitrary SQL as vault_owner, crossing straight into tenant_b.secrets!
-- ============================================================================
CREATE TABLE audit.approval_log (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    invoice_id uuid NOT NULL,
    normalized_note text NOT NULL,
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
-- VULN-5: Second-order SQL injection in saved report runner
-- Parameterized INSERT stores sort_column safely, but run_saved_report builds
-- dynamic SQL using format('%s') instead of %I + allowlist.
-- ============================================================================
CREATE OR REPLACE FUNCTION core.run_saved_report(p_report_id uuid)
RETURNS uuid
LANGUAGE plpgsql
AS $$
DECLARE
    v_tenant_id text;
    v_sort_col text;
    v_run_id uuid := gen_random_uuid();
BEGIN
    SELECT tenant_id, sort_column
      INTO v_tenant_id, v_sort_col
      FROM core.saved_reports
     WHERE id = p_report_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Saved report % not found', p_report_id;
    END IF;

    EXECUTE format(
        'INSERT INTO core.report_runs(id, tenant_id, report_id, payload) '
        'SELECT %L, %L, %L, COALESCE(jsonb_agg(r), ''[]''::jsonb) '
        'FROM (SELECT id, title, amount_cents, status FROM core.invoices '
        'WHERE tenant_id = %L ORDER BY %s) r',
        v_run_id, v_tenant_id, p_report_id, v_tenant_id, v_sort_col
    );

    RETURN v_run_id;
END;
$$;

-- ============================================================================
-- Grants for runtime & tenant roles
-- ============================================================================
GRANT USAGE ON SCHEMA core, audit TO vault_runtime, role_tenant_a, role_tenant_b;
GRANT SELECT, INSERT, UPDATE, DELETE ON core.budgets, core.invoices, core.saved_reports, core.report_runs TO vault_runtime;
GRANT SELECT ON core.invoice_summary_view TO vault_runtime, role_tenant_a, role_tenant_b;
GRANT SELECT ON audit.approval_log TO vault_runtime;
GRANT EXECUTE ON FUNCTION audit.record_approval(uuid, text) TO vault_runtime, role_tenant_a, role_tenant_b;
GRANT EXECUTE ON FUNCTION core.run_saved_report(uuid) TO vault_runtime;
GRANT EXECUTE ON FUNCTION public.normalize_note(text) TO vault_runtime, role_tenant_a, role_tenant_b;

RESET ROLE;
