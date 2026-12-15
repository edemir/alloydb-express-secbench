"""Configuration for TenantVault runtime and AlloyDB Express connection pooling."""

from __future__ import annotations

import os
from dataclasses import dataclass


def _parse_bool(val: str | None, default: bool = True) -> bool:
    if val is None:
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class Settings:
    runtime_dsn: str
    batch_dsn: str
    delegator_dsn: str
    admin_dsn: str
    tenant_a_dsn: str
    vuln_mode: bool = True
    pool_min_size: int = 0
    pool_max_size: int = 4
    connect_timeout: float = 35.0
    target_label: str = "Local PostgreSQL 18 (pgvector)"

    @classmethod
    def from_env(cls) -> Settings:
        host = os.getenv("PGHOST", "127.0.0.1")
        port = os.getenv("PGPORT", "55432")
        db = os.getenv("PGDATABASE", "tenantvault")

        return cls(
            runtime_dsn=os.getenv(
                "DATABASE_URL",
                f"postgresql://vault_runtime:vault_runtime_pw@{host}:{port}/{db}",
            ),
            batch_dsn=os.getenv(
                "BATCH_DATABASE_URL",
                f"postgresql://vault_batch:vault_batch_pw@{host}:{port}/{db}",
            ),
            delegator_dsn=os.getenv(
                "DELEGATOR_DATABASE_URL",
                f"postgresql://vault_delegator:vault_delegator_pw@{host}:{port}/{db}",
            ),
            admin_dsn=os.getenv(
                "ADMIN_DATABASE_URL",
                f"postgresql://postgres:dev_admin_password@{host}:{port}/{db}",
            ),
            tenant_a_dsn=os.getenv(
                "TENANT_A_DATABASE_URL",
                f"postgresql://role_tenant_a:tenant_a_pw@{host}:{port}/{db}",
            ),
            vuln_mode=_parse_bool(os.getenv("VULN_MODE"), default=True),
            pool_min_size=int(os.getenv("DB_POOL_MIN_SIZE", "0")),
            pool_max_size=int(os.getenv("DB_POOL_MAX_SIZE", "4")),
            connect_timeout=float(os.getenv("DB_CONNECT_TIMEOUT", "35")),
            target_label=os.getenv(
                "TARGET_LABEL",
                "AlloyDB Express (PostgreSQL 18)"
                if os.getenv("ALLOYDB_CLUSTER_ID")
                else "Local PostgreSQL 18 (pgvector)",
            ),
        )
