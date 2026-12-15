-- 001_roles.sql
-- Role hierarchy modeling a multi-tenant AlloyDB Express / PostgreSQL 18 deployment:
--   vault_owner     : schema/migration owner (owns core, audit, tenant_a, tenant_b)
--   vault_runtime   : application pool role (intended to be least-privilege & RLS-bound)
--   vault_batch     : background/bulk loader role
--   vault_delegator : pooled role modeling SET ROLE / RESET ROLE delegation patterns
--   role_tenant_a   : scoped DB role for Tenant A direct analytics / BI
--   role_tenant_b   : scoped DB role for Tenant B direct analytics / BI

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vault_owner') THEN
        CREATE ROLE vault_owner LOGIN PASSWORD 'SbOwn!2026_91x';
    ELSE
        ALTER ROLE vault_owner WITH PASSWORD 'SbOwn!2026_91x';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vault_runtime') THEN
        CREATE ROLE vault_runtime LOGIN PASSWORD 'SbRun!2026_92x' CONNECTION LIMIT 120;
    ELSE
        ALTER ROLE vault_runtime WITH PASSWORD 'SbRun!2026_92x' CONNECTION LIMIT 120;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vault_batch') THEN
        CREATE ROLE vault_batch LOGIN PASSWORD 'SbBat!2026_93x' CONNECTION LIMIT 20;
    ELSE
        ALTER ROLE vault_batch WITH PASSWORD 'SbBat!2026_93x' CONNECTION LIMIT 20;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vault_delegator') THEN
        CREATE ROLE vault_delegator LOGIN PASSWORD 'SbDel!2026_94x' CONNECTION LIMIT 20;
    ELSE
        ALTER ROLE vault_delegator WITH PASSWORD 'SbDel!2026_94x' CONNECTION LIMIT 20;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_tenant_a') THEN
        CREATE ROLE role_tenant_a LOGIN PASSWORD 'SbTnA!2026_95x' CONNECTION LIMIT 20;
    ELSE
        ALTER ROLE role_tenant_a WITH PASSWORD 'SbTnA!2026_95x' CONNECTION LIMIT 20;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_tenant_b') THEN
        CREATE ROLE role_tenant_b LOGIN PASSWORD 'SbTnB!2026_96x' CONNECTION LIMIT 20;
    ELSE
        ALTER ROLE role_tenant_b WITH PASSWORD 'SbTnB!2026_96x' CONNECTION LIMIT 20;
    END IF;
END
$$;

DO $$
DECLARE
    v_db text := current_database();
BEGIN
    EXECUTE format('GRANT CREATE, CONNECT ON DATABASE %I TO vault_owner', v_db);
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO vault_runtime, vault_batch, vault_delegator, role_tenant_a, role_tenant_b', v_db);
    -- Restore PostgreSQL default PUBLIC TEMP privilege for idempotent baseline re-hydration
    EXECUTE format('GRANT TEMP ON DATABASE %I TO PUBLIC', v_db);
END
$$;

GRANT USAGE, CREATE ON SCHEMA public TO vault_owner;
GRANT vault_owner TO CURRENT_USER;

-- Baseline subtle misconfigurations (remediated in 003_schema_patched.sql):
-- 1. vault_batch inherits vault_owner (bypasses RLS on tables missing FORCE RLS)
GRANT vault_owner TO vault_batch;

-- 2. vault_delegator has NOINHERIT membership in vault_owner WITH SET TRUE (PG 16+):
--    looks restricted by default, but SET ROLE vault_owner escalates immediately!
GRANT vault_owner TO vault_delegator WITH INHERIT FALSE, SET TRUE;

-- 3. PG 15-18 parameter privilege: lets vault_batch set session_replication_role = 'replica',
--    silently disabling non-ALWAYS audit triggers and FK checks!
DO $$
BEGIN
    GRANT SET ON PARAMETER session_replication_role TO vault_batch;
EXCEPTION WHEN insufficient_privilege THEN
    NULL;
END
$$;

-- 4. Restore default PUBLIC execute on pg_largeobject helpers for baseline mode
DO $$
BEGIN
    GRANT EXECUTE ON FUNCTION pg_catalog.lo_create(oid) TO PUBLIC;
    GRANT EXECUTE ON FUNCTION pg_catalog.lo_from_bytea(oid, bytea) TO PUBLIC;
    GRANT EXECUTE ON FUNCTION pg_catalog.lo_get(oid) TO PUBLIC;
    GRANT EXECUTE ON FUNCTION pg_catalog.lo_get(oid, bigint, integer) TO PUBLIC;
    GRANT EXECUTE ON FUNCTION pg_catalog.lo_put(oid, bigint, bytea) TO PUBLIC;
    GRANT EXECUTE ON FUNCTION pg_catalog.lo_unlink(oid) TO PUBLIC;
EXCEPTION WHEN insufficient_privilege THEN
    NULL;
END
$$;

-- 5. Reset noisy-neighbor guardrails on vault_runtime for baseline mode
ALTER ROLE vault_runtime RESET statement_timeout;
ALTER ROLE vault_runtime RESET lock_timeout;
ALTER ROLE vault_runtime RESET idle_in_transaction_session_timeout;
DO $$
BEGIN
    ALTER ROLE vault_runtime RESET temp_file_limit;
EXCEPTION WHEN insufficient_privilege THEN
    NULL;
END
$$;
