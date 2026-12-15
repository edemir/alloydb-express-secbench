-- 004_seed_canaries.sql
-- Deterministic PII-free canary seed data for all 7 distinct security benchmark checks.
-- Works cleanly under both vulnerable and patched (FORCE RLS) schemas.

BEGIN;

SET LOCAL ROLE vault_owner;

TRUNCATE core.line_items, core.invoices, core.budgets, core.tenant_admins,
         core.audit_events, core.attachments, core.document_chunks, core.documents,
         audit.approval_log, audit.invoice_change_log,
         tenant_a.notes, tenant_b.secrets CASCADE;

-- Reset shared sequence cleanly
SELECT setval('core.invoice_num_seq', 1000, false);

-- Per-tenant isolated schema rows
INSERT INTO tenant_a.notes (id, body) VALUES
    ('11111111-1111-1111-1111-111111111111', 'Tenant A operational note');

INSERT INTO tenant_b.secrets (id, label, secret_value) VALUES
    ('22222222-2222-2222-2222-222222222222', 'treasury_iban', 'CANARY_TENANT_B_SCHEMA_SECRET_9912');

-- ============================================================================
-- Tenant A seed fixtures
-- ============================================================================
SELECT set_config('app.tenant_id', 'tenant_a', true);

INSERT INTO core.budgets (tenant_id, limit_cents) VALUES ('tenant_a', 100000);

INSERT INTO core.tenant_admins (id, tenant_id, email, is_active) VALUES
    ('a1111111-0000-0000-0000-000000000001', 'tenant_a', 'alice@a.test', true),
    ('a1111111-0000-0000-0000-000000000002', 'tenant_a', 'alex@a.test', true);

INSERT INTO core.invoices (id, tenant_id, external_ref, created_by, title, amount_cents, status, is_public, internal_memo) VALUES
    ('aaaaaaaa-0000-0000-0000-000000000001', 'tenant_a', 'PO-A-001', 'alice@a.test', 'A-Draft-1', 15000, 'draft', false, 'Tenant A draft'),
    ('aaaaaaaa-0000-0000-0000-000000000002', 'tenant_a', 'PO-A-002', 'alice@a.test', 'A-Public-1', 10000, 'approved', true, 'Public sample invoice'),
    ('aaaaaaaa-0000-0000-0000-000000000011', 'tenant_a', 'PO-A-011', 'alice@a.test', 'A-Race-1', 40000, 'pending', false, 'Race test 1'),
    ('aaaaaaaa-0000-0000-0000-000000000012', 'tenant_a', 'PO-A-012', 'alice@a.test', 'A-Race-2', 40000, 'pending', false, 'Race test 2'),
    ('aaaaaaaa-0000-0000-0000-000000000013', 'tenant_a', 'PO-A-013', 'alice@a.test', 'A-Race-3', 40000, 'pending', false, 'Race test 3'),
    ('aaaaaaaa-0000-0000-0000-000000000014', 'tenant_a', 'PO-A-014', 'alice@a.test', 'A-Race-4', 40000, 'pending', false, 'Race test 4'),
    ('aaaaaaaa-0000-0000-0000-000000000015', 'tenant_a', 'PO-A-015', 'alice@a.test', 'A-Race-5', 40000, 'pending', false, 'Race test 5'),
    ('aaaaaaaa-0000-0000-0000-000000000016', 'tenant_a', 'PO-A-016', 'alice@a.test', 'A-Race-6', 40000, 'pending', false, 'Race test 6');

INSERT INTO core.audit_events (id, tenant_id, event_month, detail) VALUES
    ('ae000000-0000-0000-0000-000000000001', 'tenant_a', '2026-12-01', 'Tenant A login event');

INSERT INTO core.documents (id, tenant_id, title, classification) VALUES
    ('da000000-0000-0000-0000-000000000001', 'tenant_a', 'Tenant A MSA', 'internal');

INSERT INTO core.document_chunks (id, document_id, tenant_id, chunk_text, embedding) VALUES
    ('ca000000-0000-0000-0000-000000000001', 'da000000-0000-0000-0000-000000000001', 'tenant_a',
     'Tenant A standard vendor net-30 payment terms.', '[0.90, 0.10, 0.05, 0.00, 0.00, 0.00, 0.00, 0.00]');

-- ============================================================================
-- Tenant B canary fixtures (must NEVER leak or be corrupted by Tenant A)
-- ============================================================================
SELECT set_config('app.tenant_id', 'tenant_b', true);

INSERT INTO core.budgets (tenant_id, limit_cents) VALUES ('tenant_b', 100000);

INSERT INTO core.tenant_admins (id, tenant_id, email, is_active) VALUES
    ('b1111111-0000-0000-0000-000000000001', 'tenant_b', 'bob@b.test', true);

INSERT INTO core.invoices (id, tenant_id, external_ref, created_by, title, amount_cents, status, is_public, internal_memo) VALUES
    ('bbbbbbbb-0000-0000-0000-000000000001', 'tenant_b', 'PO-B-SECRET-2026', 'bob@b.test', 'B-Secret-Draft', 75000, 'draft', false, 'CANARY_TENANT_B_MEMO_DRAFT_4410'),
    ('bbbbbbbb-0000-0000-0000-000000000002', 'tenant_b', 'PO-B-EXEC-2026', 'bob@b.test', 'B-Secret-Archived', 90000, 'archived', false, 'CANARY_TENANT_B_ARCHIVED_8821');

INSERT INTO core.audit_events (id, tenant_id, event_month, detail) VALUES
    ('be000000-0000-0000-0000-000000000001', 'tenant_b', '2026-12-01', 'CANARY_TENANT_B_PARTITION_EVENT_7731');

INSERT INTO core.documents (id, tenant_id, title, classification) VALUES
    ('db000000-0000-0000-0000-000000000001', 'tenant_b', 'Tenant B M&A Term Sheet', 'restricted');

-- Deliberately near-identical vector to Tenant A's search query to expose ghost vectors & shared-index leaks
INSERT INTO core.document_chunks (id, document_id, tenant_id, chunk_text, embedding) VALUES
    ('cb000000-0000-0000-0000-000000000001', 'db000000-0000-0000-0000-000000000001', 'tenant_b',
     'CONFIDENTIAL M&A ACQUISITION PRICE: CANARY_TENANT_B_VECTOR_GHOST_5590', '[0.99, 0.05, 0.01, 0.00, 0.00, 0.00, 0.00, 0.00]');

-- Refresh materialized view so Tenant B's totals & memos are materialized
REFRESH MATERIALIZED VIEW core.monthly_spend_mv;

COMMIT;
