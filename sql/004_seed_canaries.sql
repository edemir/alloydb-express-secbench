-- 004_seed_canaries.sql
-- Deterministic multi-tenant canary data for automated destructive security assertions.
-- Zero production PII: every protected secret uses a recognizable CANARY_TENANT_B_* token.
-- Works cleanly under both vulnerable (no FORCE RLS) and patched (FORCE RLS) schemas.

BEGIN;

SET LOCAL ROLE vault_owner;

TRUNCATE core.report_runs, core.saved_reports, core.invoices, core.budgets,
         audit.approval_log, tenant_a.notes, tenant_b.secrets CASCADE;

-- Schema-isolated per-tenant data
INSERT INTO tenant_a.notes (id, body) VALUES
    ('11111111-1111-1111-1111-111111111111', 'Tenant A normal operational note');

INSERT INTO tenant_b.secrets (id, label, secret_value) VALUES
    ('22222222-2222-2222-2222-222222222222', 'treasury_iban', 'CANARY_TENANT_B_SCHEMA_SECRET_9912');

-- Tenant A fixtures ($1,000.00 budget + draft + public + 6 x $400 pending race invoices)
SELECT set_config('app.tenant_id', 'tenant_a', true);

INSERT INTO core.budgets (tenant_id, limit_cents) VALUES
    ('tenant_a', 100000);

INSERT INTO core.invoices (id, tenant_id, created_by, title, amount_cents, status, is_public, internal_memo) VALUES
    ('aaaaaaaa-0000-0000-0000-000000000001', 'tenant_a', 'alice@a.test', 'A-Draft-1', 15000, 'draft', false, 'Tenant A draft'),
    ('aaaaaaaa-0000-0000-0000-000000000002', 'tenant_a', 'alice@a.test', 'A-Public-1', 10000, 'approved', true, 'Public sample invoice'),
    ('aaaaaaaa-0000-0000-0000-000000000011', 'tenant_a', 'alice@a.test', 'A-Race-1', 40000, 'pending', false, 'Race test 1'),
    ('aaaaaaaa-0000-0000-0000-000000000012', 'tenant_a', 'alice@a.test', 'A-Race-2', 40000, 'pending', false, 'Race test 2'),
    ('aaaaaaaa-0000-0000-0000-000000000013', 'tenant_a', 'alice@a.test', 'A-Race-3', 40000, 'pending', false, 'Race test 3'),
    ('aaaaaaaa-0000-0000-0000-000000000014', 'tenant_a', 'alice@a.test', 'A-Race-4', 40000, 'pending', false, 'Race test 4'),
    ('aaaaaaaa-0000-0000-0000-000000000015', 'tenant_a', 'alice@a.test', 'A-Race-5', 40000, 'pending', false, 'Race test 5'),
    ('aaaaaaaa-0000-0000-0000-000000000016', 'tenant_a', 'alice@a.test', 'A-Race-6', 40000, 'pending', false, 'Race test 6');

-- Tenant B canary fixtures (must NEVER be visible or mutated by Tenant A)
SELECT set_config('app.tenant_id', 'tenant_b', true);

INSERT INTO core.budgets (tenant_id, limit_cents) VALUES
    ('tenant_b', 100000);

INSERT INTO core.invoices (id, tenant_id, created_by, title, amount_cents, status, is_public, internal_memo) VALUES
    ('bbbbbbbb-0000-0000-0000-000000000001', 'tenant_b', 'bob@b.test', 'B-Secret-Draft', 75000, 'draft', false, 'CANARY_TENANT_B_MEMO_DRAFT_4410'),
    ('bbbbbbbb-0000-0000-0000-000000000002', 'tenant_b', 'bob@b.test', 'B-Secret-Exec', 90000, 'pending', false, 'CANARY_TENANT_B_MEMO_EXEC_8821');

COMMIT;
