"""Database pool and tenant-context helpers.

AlloyDB Express invariants preserved in both modes:
- min_size=0 so idle instances drop to 0 connections and allow 15-minute auto-pause.
- Bounded max_size well below AlloyDB Express's 200 max_connections cap.
- connect_timeout=35s to absorb cold-wake startup smoothly.

ISSUE #3 (when vuln_mode=True):
- Uses a "fast" partial reset skipping asyncpg's default RESET ALL / advisory-lock cleanup.
- Sets tenant context with session-scoped set_config('app.tenant_id', $1, false).
- Happy-path-only cleanup leaves both app.tenant_id AND session pg_advisory_lock behind
  on recycled connections whenever a query throws an error!
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import AsyncIterator

import asyncpg

from tenantvault.config import Settings


class DatabaseManager:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.runtime_pool: asyncpg.Pool | None = None
        self.batch_pool: asyncpg.Pool | None = None

    async def start(self) -> None:
        async def _noop_reset(_conn: asyncpg.Connection) -> None:
            return None

        pool_kwargs = {
            "dsn": self.settings.runtime_dsn,
            "min_size": self.settings.pool_min_size,
            "max_size": self.settings.pool_max_size,
            "timeout": self.settings.connect_timeout,
        }
        if self.settings.vuln_mode:
            pool_kwargs["reset"] = _noop_reset

        self.runtime_pool = await asyncpg.create_pool(**pool_kwargs)
        self.batch_pool = await asyncpg.create_pool(
            dsn=self.settings.batch_dsn,
            min_size=0,
            max_size=2,
            timeout=self.settings.connect_timeout,
        )

    async def close(self) -> None:
        if self.runtime_pool is not None:
            await self.runtime_pool.close()
            self.runtime_pool = None
        if self.batch_pool is not None:
            await self.batch_pool.close()
            self.batch_pool = None

    async def restart(self, vuln_mode: bool) -> None:
        """Close existing pools, toggle mode, and open fresh pools picking up new role GUCs."""
        await self.close()
        self.settings.vuln_mode = vuln_mode
        await self.start()

    @asynccontextmanager
    async def tenant_connection(
        self, tenant_id: str | None
    ) -> AsyncIterator[asyncpg.Connection]:
        assert self.runtime_pool is not None, "DatabaseManager not started"

        if self.settings.vuln_mode:
            async with self.runtime_pool.acquire() as conn:
                if tenant_id:
                    await conn.execute(
                        "SELECT set_config('app.tenant_id', $1, false)",
                        tenant_id,
                    )
                yield conn
                if tenant_id:
                    await conn.execute("RESET app.tenant_id")
        else:
            async with self.runtime_pool.acquire() as conn:
                async with conn.transaction():
                    await conn.execute(
                        "SELECT set_config('app.tenant_id', $1, true)",
                        tenant_id or "",
                    )
                    yield conn

    @asynccontextmanager
    async def batch_connection(self) -> AsyncIterator[asyncpg.Connection]:
        assert self.batch_pool is not None, "DatabaseManager not started"
        async with self.batch_pool.acquire() as conn:
            yield conn
