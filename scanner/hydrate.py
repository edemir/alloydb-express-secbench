"""Database hydrator for ephemeral AlloyDB Express / PostgreSQL 18 test sandboxes.

Applies declarative roles, schema (baseline or hardened), and deterministic canary
seed data without moving any real production PII.
"""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path

import asyncpg

from tenantvault.config import Settings

REPO_ROOT = Path(__file__).resolve().parent.parent
SQL_DIR = REPO_ROOT / "sql"


async def hydrate_database(admin_dsn: str, mode: str = "vulnerable") -> None:
    if mode not in {"vulnerable", "patched"}:
        raise ValueError(f"Unsupported mode: {mode!r} (expected 'vulnerable' or 'patched')")

    files = [
        SQL_DIR / "001_roles.sql",
        SQL_DIR / "002_schema_vulnerable.sql",
    ]
    if mode == "patched":
        files.append(SQL_DIR / "003_schema_patched.sql")
    files.append(SQL_DIR / "004_seed_canaries.sql")

    conn = await asyncpg.connect(dsn=admin_dsn, timeout=35.0)
    try:
        for sql_file in files:
            sql_text = sql_file.read_text(encoding="utf-8")
            await conn.execute(sql_text)
    finally:
        await conn.close()


async def reset_canaries(admin_dsn: str) -> None:
    conn = await asyncpg.connect(dsn=admin_dsn, timeout=35.0)
    try:
        await conn.execute((SQL_DIR / "004_seed_canaries.sql").read_text(encoding="utf-8"))
    finally:
        await conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Hydrate an AlloyDB Express / PG 18 test sandbox.")
    parser.add_argument(
        "--mode",
        choices=["vulnerable", "patched"],
        default="vulnerable",
        help="Schema mode to hydrate (default: vulnerable).",
    )
    parser.add_argument(
        "--admin-dsn",
        default=None,
        help="Admin PostgreSQL DSN (defaults to ADMIN_DATABASE_URL / env settings).",
    )
    args = parser.parse_args()
    dsn = args.admin_dsn or Settings.from_env().admin_dsn
    asyncio.run(hydrate_database(dsn, mode=args.mode))
    print(f"Hydrated database successfully in '{args.mode}' mode.")


if __name__ == "__main__":
    main()
