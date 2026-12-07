-- 001_roles.sql
-- Role hierarchy modeling a realistic multi-tenant AlloyDB Express / PostgreSQL 18 deployment:
--   vault_owner   : schema/migration owner (owns core, audit, tenant_a, tenant_b)
--   vault_runtime : least-privilege application pool role (subject to RLS)
--   vault_batch   : privileged background worker role (used by vulnerable bulk purge)
--   role_tenant_a : scoped DB role for Tenant A analytics / direct queries
--   role_tenant_b : scoped DB role for Tenant B analytics / direct queries
--
-- Note: On AlloyDB Express with IAM auth, map IAM users via:
--   GRANT vault_runtime TO "<runtime-sa>@<project>.iam";
-- Passwords here are strictly for local Docker PostgreSQL 18 testing.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vault_owner') THEN
        CREATE ROLE vault_owner LOGIN PASSWORD 'vault_owner_pw';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vault_runtime') THEN
        CREATE ROLE vault_runtime LOGIN PASSWORD 'vault_runtime_pw' CONNECTION LIMIT 120;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vault_batch') THEN
        CREATE ROLE vault_batch LOGIN PASSWORD 'vault_batch_pw' CONNECTION LIMIT 20;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_tenant_a') THEN
        CREATE ROLE role_tenant_a LOGIN PASSWORD 'tenant_a_pw' CONNECTION LIMIT 20;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_tenant_b') THEN
        CREATE ROLE role_tenant_b LOGIN PASSWORD 'tenant_b_pw' CONNECTION LIMIT 20;
    END IF;
END
$$;

-- Allow vault_owner to create schemas and objects in the current database.
DO $$
DECLARE
    v_db text := current_database();
BEGIN
    EXECUTE format('GRANT CREATE, CONNECT ON DATABASE %I TO vault_owner', v_db);
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO vault_runtime, vault_batch, role_tenant_a, role_tenant_b', v_db);
    -- Restore PostgreSQL default TEMP privilege on PUBLIC so re-hydrating vulnerable mode is idempotent
    EXECUTE format('GRANT TEMP ON DATABASE %I TO PUBLIC', v_db);
END
$$;

GRANT USAGE, CREATE ON SCHEMA public TO vault_owner;

-- Deliberate subtle misconfiguration in the vulnerable baseline:
-- vault_batch is made a member of vault_owner ("so batch jobs don't hit permission errors").
-- Because core.invoices lacks FORCE ROW LEVEL SECURITY in vulnerable mode,
-- vault_batch implicitly bypasses RLS!
GRANT vault_owner TO vault_batch;

-- Allow current admin (postgres / alloydb superuser) to SET ROLE vault_owner during DDL.
GRANT vault_owner TO CURRENT_USER;
