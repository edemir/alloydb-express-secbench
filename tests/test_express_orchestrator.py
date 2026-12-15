"""End-to-end tests for the 5-slot AlloyDB Express per-test lifecycle orchestrator."""

from __future__ import annotations

import pytest

from scanner.express_orchestrator import CURATED_TESTS, ExpressOrchestrator, QUOTA_LIMIT
from tenantvault.app import create_app


@pytest.mark.asyncio
async def test_five_slot_ephemeral_lifecycle_vulnerable_and_patched() -> None:
    orch = ExpressOrchestrator()
    assert orch.mode == "local"

    q0 = await orch.get_quota()
    assert q0["limit"] == QUOTA_LIMIT == 5
    assert q0["available"] == 5

    # 1. Run all 5 tests on Vulnerable App (each gets its own fresh database & drops it)
    vuln_events = []
    async for ev in orch.stream_lifecycle_run(
        target_mode="vulnerable",
        slots=[t.slot for t in CURATED_TESTS],
        app_factory=create_app,
    ):
        vuln_events.append(ev)

    vuln_done = [e for e in vuln_events if e["type"] == "run_complete"][-1]
    assert vuln_done["created_count"] == 5
    assert vuln_done["deleted_count"] == 5
    assert vuln_done["flaw_count"] == 5
    assert vuln_done["passed_count"] == 0
    assert vuln_done["error_count"] == 0
    assert vuln_done["quota"]["available"] == 5

    # 2. Run all 5 tests on Hardened App (each gets its own fresh database & drops it)
    patched_events = []
    async for ev in orch.stream_lifecycle_run(
        target_mode="patched",
        slots=[t.slot for t in CURATED_TESTS],
        app_factory=create_app,
    ):
        patched_events.append(ev)

    patched_done = [e for e in patched_events if e["type"] == "run_complete"][-1]
    assert patched_done["created_count"] == 5
    assert patched_done["deleted_count"] == 5
    assert patched_done["passed_count"] == 5
    assert patched_done["flaw_count"] == 0
    assert patched_done["error_count"] == 0
    assert patched_done["quota"]["available"] == 5
