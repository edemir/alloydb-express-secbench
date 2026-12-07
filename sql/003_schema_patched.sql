-- 003_schema_patched.sql
-- Hardening patch applied on top of 002_schema_vulnerable.sql to remediate
-- every database-layer vulnerability caught by the destructive security suite.

-- 1. Remove overly privileged owner membership from vault_batch
REVOKE vault_owner FROM vault_batch;

-- 2. Revoke default PUBLIC TEMP privilege on the database (defense in depth against pg_temp shadowing)
DO $$
DECLARE
    v_db text := current_database();
BEGIN
    EXECUTE format('REVOKE TEMP ON DATABASE %I FROM PUBLIC', v_db);
END
$$;

SET ROLE vault_owner;

-- 3. Enforce FORCE ROW LEVEL SECURITY on all multi-tenant tables
ALTER TABLE core.invoices FORCE ROW LEVEL SECURITY;
ALTER TABLE core.budgets FORCE ROW LEVEL SECURITY;
ALTER TABLE core.saved_reports FORCE ROW LEVEL SECURITY;
ALTER TABLE core.report_runs FORCE ROW LEVEL SECURITY;

-- 4. Fix VULN-3A: Strict WITH CHECK on INSERT and UPDATE (block cross-tenant write poisoning)
DROP POLICY IF EXISTS invoices_insert ON core.invoices;
CREATE POLICY invoices_insert ON core.invoices
    FOR INSERT
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

DROP POLICY IF EXISTS invoices_update ON core.invoices;
CREATE POLICY invoices_update ON core.invoices
    FOR UPDATE
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

-- 5. Fix VULN-3B: Run reporting view with caller's RLS permissions (PG 15+ security_invoker)
ALTER VIEW core.invoice_summary_view SET (security_invoker = true);

-- 6. Fix VULN-2: Pin search_path on SECURITY DEFINER function and schema-qualify all calls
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

-- 7. Fix VULN-5: Allowlist + %I identifier quoting in dynamic SQL report runner
CREATE OR REPLACE FUNCTION core.run_saved_report(p_report_id uuid)
RETURNS uuid
LANGUAGE plpgsql
SET search_path = pg_catalog, core, pg_temp
AS $$
DECLARE
    v_tenant_id text;
    v_sort_col text;
    v_safe_col text;
    v_run_id uuid := gen_random_uuid();
BEGIN
    SELECT tenant_id, sort_column
      INTO v_tenant_id, v_sort_col
      FROM core.saved_reports
     WHERE id = p_report_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Saved report % not found', p_report_id;
    END IF;

    v_safe_col := CASE v_sort_col
        WHEN 'amount_cents' THEN 'amount_cents'
        WHEN 'created_at' THEN 'created_at'
        WHEN 'title' THEN 'title'
        WHEN 'status' THEN 'status'
        ELSE NULL
    END;

    IF v_safe_col IS NULL THEN
        RAISE EXCEPTION 'Invalid sort_column: %', v_sort_col
            USING ERRCODE = '22023';
    END IF;

    EXECUTE format(
        'INSERT INTO core.report_runs(id, tenant_id, report_id, payload) '
        'SELECT %L, %L, %L, COALESCE(jsonb_agg(r), ''[]''::jsonb) '
        'FROM (SELECT id, title, amount_cents, status FROM core.invoices '
        'WHERE tenant_id = %L ORDER BY %I) r',
        v_run_id, v_tenant_id, p_report_id, v_tenant_id, v_safe_col
    );

    RETURN v_run_id;
END;
$$;

-- Ensure batch role only has scoped access if ever invoked directly
GRANT USAGE ON SCHEMA core TO vault_batch;
GRANT SELECT, DELETE ON core.invoices TO vault_batch;

RESET ROLE;
