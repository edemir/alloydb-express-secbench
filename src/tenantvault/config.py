"""Configuration for TenantVault runtime and AlloyDB Express connection pooling."""

from __future__ import annotations

import os
from dataclasses import dataclass
from urllib.parse import quote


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
        admin_pw = os.getenv("PGADMIN_PASSWORD", "dev_admin_password")
        sslmode = os.getenv("PGSSLMODE", "").strip()
        qs = f"?sslmode={sslmode}" if sslmode else ""

        return cls(
            runtime_dsn=os.getenv(
                "DATABASE_URL",
                f"postgresql://vault_runtime:SbRun!2026_92x@{host}:{port}/{db}{qs}",
            ),
            batch_dsn=os.getenv(
                "BATCH_DATABASE_URL",
                f"postgresql://vault_batch:SbBat!2026_93x@{host}:{port}/{db}{qs}",
            ),
            delegator_dsn=os.getenv(
                "DELEGATOR_DATABASE_URL",
                f"postgresql://vault_delegator:SbDel!2026_94x@{host}:{port}/{db}{qs}",
            ),
            admin_dsn=os.getenv(
                "ADMIN_DATABASE_URL",
                f"postgresql://postgres:{quote(admin_pw, safe='')}@{host}:{port}/{db}{qs}",
            ),
            tenant_a_dsn=os.getenv(
                "TENANT_A_DATABASE_URL",
                f"postgresql://role_tenant_a:SbTnA!2026_95x@{host}:{port}/{db}{qs}",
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

    @classmethod
    def for_target(
        cls,
        *,
        host: str,
        port: int | str,
        db: str,
        admin_password: str,
        sslmode: str = "",
        vuln_mode: bool = True,
        target_label: str = "AlloyDB Express (PostgreSQL 18)",
        pool_max_size: int = 4,
    ) -> Settings:
        qs = f"?sslmode={sslmode}" if sslmode else ""
        return cls(
            runtime_dsn=f"postgresql://vault_runtime:SbRun!2026_92x@{host}:{port}/{db}{qs}",
            batch_dsn=f"postgresql://vault_batch:SbBat!2026_93x@{host}:{port}/{db}{qs}",
            delegator_dsn=f"postgresql://vault_delegator:SbDel!2026_94x@{host}:{port}/{db}{qs}",
            admin_dsn=f"postgresql://postgres:{quote(admin_password, safe='')}@{host}:{port}/{db}{qs}",
            tenant_a_dsn=f"postgresql://role_tenant_a:SbTnA!2026_95x@{host}:{port}/{db}{qs}",
            vuln_mode=vuln_mode,
            pool_min_size=0,
            pool_max_size=pool_max_size,
            connect_timeout=35.0,
            target_label=target_label,
        )

