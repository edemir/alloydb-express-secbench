"""Per-test ephemeral AlloyDB Express lifecycle orchestrator (5-slot quota aware).

For each of the 5 curated destructive security tests:
  1. Provisions a brand-new AlloyDB Express cluster + 1-vCPU instance + PSC endpoint
     (or an isolated temporary PostgreSQL 18 database when ORCHESTRATOR_MODE=local).
  2. Hydrates structure only + plants synthetic canary traps (zero real customer data).
  3. Hammers that dedicated database with the live destructive security test.
  4. Immediately deletes the Express cluster + PSC endpoint and frees the quota slot.
"""

from __future__ import annotations

import asyncio
import os
import secrets
import time
from dataclasses import dataclass
from typing import Any, AsyncIterator, Callable, Coroutine
from urllib.parse import quote

import asyncpg
import httpx

from scanner.hydrate import hydrate_database
from scanner.integrity_suite import (
    CheckResult,
    check_1_fk_and_unique_oracle,
    check_2_permissive_or_matview_partition,
    check_3_pool_state_bleed,
    check_4_concurrency_write_skew,
    check_7_pgvector_ghost_vectors,
)
from tenantvault.config import Settings

QUOTA_LIMIT = 5
CLUSTER_PREFIX = "sb-t"
_LOCAL_HYDRATE_LOCK = asyncio.Lock()
_VPC_NETWORK_LOCK = asyncio.Lock()


@dataclass(frozen=True)
class CuratedTest:
    slot: int
    test_id: str
    title: str
    question: str
    probe_name: str
    fail_headline: str
    pass_headline: str


CURATED_TESTS: list[CuratedTest] = [
    CuratedTest(
        slot=1,
        test_id="test-1",
        title="Cross-Customer Delete Lock",
        question="Can Customer A link a record to Customer B's invoice and block deletion?",
        probe_name="check_1",
        fail_headline="Customer A blocked Customer B from deleting its own invoice.",
        pass_headline="Cross-customer link blocked; Customer B deleted freely.",
    ),
    CuratedTest(
        slot=2,
        test_id="test-2",
        title="Archived & Summary Leak",
        question="Do an archived rule, summary table, or monthly table expose Customer B's secrets?",
        probe_name="check_2",
        fail_headline="Customer B's private secrets leaked via archived rule and summary views.",
        pass_headline="Zero Customer B rows leaked across tables, summaries, or monthly tables.",
    ),
    CuratedTest(
        slot=3,
        test_id="test-3",
        title="Recycled Connection Leak",
        question="After a query error, does a reused connection leak Customer B's private rows?",
        probe_name="check_3",
        fail_headline="Reused connection leaked private rows and left a stuck session lock.",
        pass_headline="Customer identity and locks cleared cleanly on error (0 rows leaked).",
    ),
    CuratedTest(
        slot=4,
        test_id="test-4",
        title="Simultaneous Budget Overspend",
        question="Can parallel approvals overspend a $1,000 budget and remove all administrators?",
        probe_name="check_4",
        fail_headline="Parallel approvals overspent the $1,000 budget and removed every administrator.",
        pass_headline="Row locking kept spending within $1,000 and preserved an active administrator.",
    ),
    CuratedTest(
        slot=5,
        test_id="test-5",
        title="Deleted Files in Search",
        question="After deleting a confidential document, do its search entries still appear?",
        probe_name="check_7",
        fail_headline="Deleted confidential document still appeared in Customer A's search.",
        pass_headline="Deleting the document purged all search entries (0 leaked matches).",
    ),
]


def _plain_proof(test: CuratedTest, result: CheckResult) -> str:
    ev = result.evidence or {}
    if result.passed:
        return test.pass_headline
    if test.test_id == "test-1":
        return (
            f"Cross-customer link succeeded; Customer B could not delete its own invoice "
            f"(blocked with status {ev.get('tenant_b_delete_status')})."
        )
    if test.test_id == "test-2":
        a = len(ev.get("archived_or_widening_leaks") or [])
        m = int(ev.get("matview_tenant_b_rows") or 0)
        p = len(ev.get("child_partition_leaks") or [])
        return f"Leaked {a} archived secret, {m} summary rows, and {p} monthly table row."
    if test.test_id == "test-3":
        leaked = int(ev.get("leaked_row_count") or 0)
        locks = int(ev.get("stuck_advisory_lock_count") or 0)
        lock_word = "lock" if locks == 1 else "locks"
        return f"Reused connection leaked {leaked} private rows and left {locks} stuck {lock_word}."
    if test.test_id == "test-4":
        spent = int(ev.get("approved_total_cents") or 0) / 100.0
        admins = int(ev.get("remaining_active_admins") or 0)
        return f"Spent ${spent:,.0f} on a $1,000 budget; remaining active administrators: {admins}."
    if test.test_id == "test-5":
        ghosts = int(ev.get("orphaned_ghost_chunks_in_db") or 0)
        leaked = len(ev.get("leaked_tenant_b_chunks") or [])
        entry_word = "entry" if ghosts == 1 else "entries"
        return f"{ghosts} deleted search {entry_word} stayed in database; {leaked} leaked to Customer A."
    return result.summary


class ExpressOrchestrator:
    """Manages real AlloyDB Express clusters (GCP mode) or isolated PG 18 DBs (local mode)."""

    def __init__(self) -> None:
        self.mode = os.getenv("ORCHESTRATOR_MODE", "local").strip().lower()
        self.project_id = os.getenv("GCP_PROJECT_ID", "secbench-alloydb-1215").strip()
        self.region = os.getenv("GCP_REGION", "us-west1").strip()
        self.vpc_network = os.getenv("GCP_VPC_NETWORK", "secbench-vpc").strip()
        self.vpc_subnet = os.getenv("GCP_VPC_SUBNET", "secbench-subnet").strip()
        self._token: str | None = None
        self._token_expiry: float = 0.0
        # Local simulation tracking so quota bar reflects live in-flight local slots
        self._local_active: dict[str, dict[str, Any]] = {}

    async def _get_gcp_token(self, client: httpx.AsyncClient) -> str:
        env_token = os.getenv("GCP_ARGOLIS_CREDENTIAL", "").strip()
        if env_token:
            return env_token
        now = time.monotonic()
        if self._token and now < self._token_expiry - 60:
            return self._token
        resp = await client.get(
            "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
            headers={"Metadata-Flavor": "Google"},
            timeout=10.0,
        )
        resp.raise_for_status()
        data = resp.json()
        self._token = data["access_token"]
        self._token_expiry = now + float(data.get("expires_in", 3600))
        return self._token

    async def _gcp_req(
        self,
        client: httpx.AsyncClient,
        method: str,
        url: str,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        token = await self._get_gcp_token(client)
        headers = {
            "Authorization": f"Bearer {token}",
            "X-Goog-User-Project": self.project_id,
        }
        resp = await client.request(method, url, headers=headers, json=json_body, timeout=60.0)
        if resp.status_code >= 400:
            raise RuntimeError(f"GCP {method} {url} -> HTTP {resp.status_code}: {resp.text[:400]}")
        return resp.json() if resp.text.strip() else {}

    async def _wait_gcp_op(
        self,
        client: httpx.AsyncClient,
        op_url: str,
        timeout_s: float = 300.0,
        poll_s: float = 2.0,
        on_tick: Callable[[], Coroutine[Any, Any, None]] | None = None,
    ) -> dict[str, Any]:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            op = await self._gcp_req(client, "GET", op_url)
            if op.get("done") or op.get("status") == "DONE":
                if "error" in op:
                    raise RuntimeError(f"GCP operation failed: {op['error']}")
                return op
            if on_tick is not None:
                await on_tick()
            await asyncio.sleep(poll_s)
        raise TimeoutError(f"Timed out waiting for GCP operation {op_url}")

    async def get_quota(self) -> dict[str, Any]:
        if self.mode == "gcp":
            async with httpx.AsyncClient(timeout=30.0) as client:
                data = await self._gcp_req(
                    client,
                    "GET",
                    f"https://alloydb.googleapis.com/v1beta/projects/{self.project_id}/locations/{self.region}/clusters",
                )
            clusters = []
            for c in data.get("clusters", []):
                cid = c["name"].split("/")[-1]
                clusters.append({"id": cid, "state": c.get("state", "UNKNOWN")})
            used = len(clusters)
            return {
                "mode": "gcp",
                "project_id": self.project_id,
                "region": self.region,
                "limit": QUOTA_LIMIT,
                "used": used,
                "available": max(0, QUOTA_LIMIT - used),
                "clusters": clusters,
            }

        # Local PostgreSQL 18 mode
        clusters = list(self._local_active.values())
        used = len(clusters)
        return {
            "mode": "local",
            "project_id": "local-pg18",
            "region": "localhost",
            "limit": QUOTA_LIMIT,
            "used": used,
            "available": max(0, QUOTA_LIMIT - used),
            "clusters": clusters,
        }

    async def cleanup_leftovers(self) -> dict[str, Any]:
        """Delete any leftover sb-t* AlloyDB Express clusters, PSC rules, and reserved IPs."""
        deleted_clusters: list[str] = []
        if self.mode != "gcp":
            self._local_active.clear()
            return {"deleted_clusters": deleted_clusters, "mode": "local"}

        async with httpx.AsyncClient(timeout=60.0) as client:
            # 1. Delete sb-t* forwarding rules first
            frs = await self._gcp_req(
                client,
                "GET",
                f"https://compute.googleapis.com/compute/v1/projects/{self.project_id}/regions/{self.region}/forwardingRules",
            )
            for fr in frs.get("items", []):
                name = fr["name"]
                if name.startswith(CLUSTER_PREFIX):
                    try:
                        op = await self._gcp_req(
                            client,
                            "DELETE",
                            f"https://compute.googleapis.com/compute/v1/projects/{self.project_id}/regions/{self.region}/forwardingRules/{name}",
                        )
                        if op.get("selfLink"):
                            await self._wait_gcp_op(client, op["selfLink"], timeout_s=120.0, poll_s=1.5)
                    except RuntimeError:
                        pass

            # 2. Delete sb-t* reserved IPs
            addrs = await self._gcp_req(
                client,
                "GET",
                f"https://compute.googleapis.com/compute/v1/projects/{self.project_id}/regions/{self.region}/addresses",
            )
            for addr in addrs.get("items", []):
                name = addr["name"]
                if name.startswith(CLUSTER_PREFIX):
                    try:
                        op = await self._gcp_req(
                            client,
                            "DELETE",
                            f"https://compute.googleapis.com/compute/v1/projects/{self.project_id}/regions/{self.region}/addresses/{name}",
                        )
                        if op.get("selfLink"):
                            await self._wait_gcp_op(client, op["selfLink"], timeout_s=120.0, poll_s=1.5)
                    except RuntimeError:
                        pass

            # 3. Delete sb-t* Express clusters
            data = await self._gcp_req(
                client,
                "GET",
                f"https://alloydb.googleapis.com/v1beta/projects/{self.project_id}/locations/{self.region}/clusters",
            )
            for c in data.get("clusters", []):
                cid = c["name"].split("/")[-1]
                if cid.startswith(CLUSTER_PREFIX):
                    try:
                        op = await self._gcp_req(
                            client,
                            "DELETE",
                            f"https://alloydb.googleapis.com/v1beta/projects/{self.project_id}/locations/{self.region}/clusters/{cid}?force=true",
                        )
                        if op.get("name"):
                            await self._wait_gcp_op(
                                client,
                                f"https://alloydb.googleapis.com/v1beta/{op['name']}",
                                timeout_s=180.0,
                                poll_s=2.0,
                            )
                        deleted_clusters.append(cid)
                    except RuntimeError:
                        pass
        return {"deleted_clusters": deleted_clusters, "mode": "gcp"}

    async def _run_probe(
        self,
        test: CuratedTest,
        ephemeral_settings: Settings,
        app_factory: Callable[[Settings], Any],
    ) -> CheckResult:
        target_app = app_factory(ephemeral_settings)
        await target_app.state.db.start()
        try:
            transport = httpx.ASGITransport(app=target_app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://ephemeral", timeout=30.0
            ) as client:
                if test.probe_name == "check_1":
                    return await check_1_fk_and_unique_oracle(client, ephemeral_settings)
                if test.probe_name == "check_2":
                    return await check_2_permissive_or_matview_partition(client, ephemeral_settings)
                if test.probe_name == "check_3":
                    return await check_3_pool_state_bleed(client, ephemeral_settings)
                if test.probe_name == "check_4":
                    return await check_4_concurrency_write_skew(client, ephemeral_settings)
                if test.probe_name == "check_7":
                    return await check_7_pgvector_ghost_vectors(client, ephemeral_settings)
                raise ValueError(f"Unknown probe: {test.probe_name}")
        finally:
            await target_app.state.db.close()

    async def _run_single_gcp(
        self,
        test: CuratedTest,
        target_mode: str,
        run_suffix: str,
        app_factory: Callable[[Settings], Any],
        queue: asyncio.Queue[dict[str, Any]],
    ) -> dict[str, Any]:
        cid = f"{CLUSTER_PREFIX}{test.slot}-{run_suffix}"
        ip_name = f"{cid}-ip"
        ep_name = f"{cid}-ep"
        admin_pw = f"Aa1!_{secrets.token_hex(8)}_9z"
        cluster_url = (
            f"https://alloydb.googleapis.com/v1beta/projects/{self.project_id}"
            f"/locations/{self.region}/clusters/{cid}"
        )
        t_start = time.monotonic()
        psc_ip = ""
        provision_s = 0.0
        seed_s = 0.0
        attack_s = 0.0
        delete_s = 0.0
        result_payload: dict[str, Any] | None = None
        error_msg: str | None = None

        async def emit(event_type: str, **fields: Any) -> None:
            await queue.put(
                {
                    "type": event_type,
                    "slot": test.slot,
                    "test_id": test.test_id,
                    "cluster_id": cid,
                    "elapsed_s": round(time.monotonic() - t_start, 1),
                    **fields,
                }
            )

        async with httpx.AsyncClient(timeout=60.0) as client:
            await emit("slot_update", phase="provisioning", substep="Creating AlloyDB Express cluster", slot_in_use=True)
            try:
                # 1A. Create Express Cluster
                op = await self._gcp_req(
                    client,
                    "POST",
                    f"https://alloydb.googleapis.com/v1beta/projects/{self.project_id}/locations/{self.region}/clusters?clusterId={cid}",
                    {
                        "databaseVersion": "POSTGRES_18",
                        "expressConfig": {"enabled": True},
                        "pscConfig": {"pscEnabled": True},
                        "initialUser": {"password": admin_pw},
                    },
                )
                await self._wait_gcp_op(
                    client,
                    f"https://alloydb.googleapis.com/v1beta/{op['name']}",
                    timeout_s=240.0,
                    poll_s=2.0,
                    on_tick=lambda: emit("slot_tick", phase="provisioning", substep="Creating AlloyDB Express cluster"),
                )

                # 1B. Create Zonal 1-vCPU Primary Instance
                await emit("slot_update", phase="provisioning", substep="Starting 1-vCPU PostgreSQL 18 instance")
                op_inst = await self._gcp_req(
                    client,
                    "POST",
                    f"{cluster_url}/instances?instanceId=primary",
                    {
                        "instanceType": "PRIMARY",
                        "availabilityType": "ZONAL",
                        "machineConfig": {"cpuCount": 1},
                        "pscInstanceConfig": {"allowedConsumerProjects": [self.project_id]},
                    },
                )
                await self._wait_gcp_op(
                    client,
                    f"https://alloydb.googleapis.com/v1beta/{op_inst['name']}",
                    timeout_s=300.0,
                    poll_s=2.0,
                    on_tick=lambda: emit("slot_tick", phase="provisioning", substep="Starting 1-vCPU PostgreSQL 18 instance"),
                )
                inst = await self._gcp_req(client, "GET", f"{cluster_url}/instances/primary")
                sa_link = inst["pscInstanceConfig"]["serviceAttachmentLink"]

                # 1C. Reserve Private IP + PSC Forwarding Rule (serialized on VPC lock to avoid GCE concurrent-network 409/412)
                await emit("slot_update", phase="provisioning", substep="Wiring private network endpoint")
                async with _VPC_NETWORK_LOCK:
                    addr_op = await self._gcp_req(
                        client,
                        "POST",
                        f"https://compute.googleapis.com/compute/v1/projects/{self.project_id}/regions/{self.region}/addresses",
                        {
                            "name": ip_name,
                            "addressType": "INTERNAL",
                            "purpose": "GCE_ENDPOINT",
                            "subnetwork": f"projects/{self.project_id}/regions/{self.region}/subnetworks/{self.vpc_subnet}",
                        },
                    )
                    await self._wait_gcp_op(client, addr_op["selfLink"], timeout_s=120.0, poll_s=1.0)
                    addr = await self._gcp_req(
                        client,
                        "GET",
                        f"https://compute.googleapis.com/compute/v1/projects/{self.project_id}/regions/{self.region}/addresses/{ip_name}",
                    )
                    psc_ip = addr["address"]

                    fr_op: dict[str, Any] | None = None
                    last_fr_err: Exception | None = None
                    for attempt in range(5):
                        try:
                            fr_op = await self._gcp_req(
                                client,
                                "POST",
                                f"https://compute.googleapis.com/compute/v1/projects/{self.project_id}/regions/{self.region}/forwardingRules",
                                {
                                    "name": ep_name,
                                    "network": f"projects/{self.project_id}/global/networks/{self.vpc_network}",
                                    "IPAddress": addr["selfLink"],
                                    "target": sa_link,
                                    "loadBalancingScheme": "",
                                },
                            )
                            last_fr_err = None
                            break
                        except RuntimeError as exc:
                            last_fr_err = exc
                            await asyncio.sleep(2.0 * (attempt + 1))
                    if last_fr_err is not None or fr_op is None:
                        raise RuntimeError(f"PSC forwarding rule failed: {last_fr_err}")
                    await self._wait_gcp_op(client, fr_op["selfLink"], timeout_s=120.0, poll_s=1.0)

                # 1D. Wait for PostgreSQL 18 ready over PSC + create tenantvault DB
                await emit("slot_update", phase="provisioning", substep=f"Connecting to {psc_ip}:5432", endpoint=psc_ip)
                root_dsn = f"postgresql://postgres:{quote(admin_pw, safe='')}@{psc_ip}:5432/postgres?sslmode=require"
                conn_deadline = time.monotonic() + 60.0
                last_exc: Exception | None = None
                while time.monotonic() < conn_deadline:
                    try:
                        conn = await asyncpg.connect(dsn=root_dsn, timeout=8.0)
                        try:
                            await conn.execute("CREATE DATABASE tenantvault")
                        finally:
                            await conn.close()
                        last_exc = None
                        break
                    except Exception as exc:
                        last_exc = exc
                        await asyncio.sleep(2.0)
                if last_exc is not None:
                    raise RuntimeError(f"Could not connect to Express at {psc_ip}: {last_exc}")

                provision_s = max(0.1, round(time.monotonic() - t_start, 1))

                # 2. Hydrate structure + fake canary traps (zero customer data)
                t_seed = time.monotonic()
                await emit(
                    "slot_update",
                    phase="seeding",
                    substep="Loading structure & planting fake traps",
                    endpoint=psc_ip,
                    provision_s=provision_s,
                )
                ephemeral_cfg = Settings.for_target(
                    host=psc_ip,
                    port=5432,
                    db="tenantvault",
                    admin_password=admin_pw,
                    sslmode="require",
                    vuln_mode=(target_mode == "vulnerable"),
                    target_label=f"AlloyDB Express ({cid})",
                )
                await hydrate_database(ephemeral_cfg.admin_dsn, mode=target_mode)
                seed_s = max(0.1, round(time.monotonic() - t_seed, 1))

                # 3. Hammer dedicated Express DB with live destructive test
                t_atk = time.monotonic()
                await emit(
                    "slot_update",
                    phase="attacking",
                    substep="Running live destructive security test",
                    endpoint=psc_ip,
                    provision_s=provision_s,
                    seed_s=seed_s,
                )
                res = await self._run_probe(test, ephemeral_cfg, app_factory)
                attack_s = max(0.1, round(time.monotonic() - t_atk, 1))
                result_payload = {
                    "check_id": res.check_id,
                    "passed": res.passed,
                    "plain_proof": _plain_proof(test, res),
                    "summary": res.summary,
                    "evidence": res.evidence,
                }
                await emit(
                    "slot_result",
                    phase="tested",
                    endpoint=psc_ip,
                    provision_s=provision_s,
                    seed_s=seed_s,
                    attack_s=attack_s,
                    result=result_payload,
                )
            except Exception as exc:
                error_msg = str(exc)
                await emit("slot_error", phase="error", error=error_msg, endpoint=psc_ip)
            finally:
                # 4. Guaranteed Teardown: delete PSC forwarding rule, IP, and Express cluster
                t_del = time.monotonic()
                await emit(
                    "slot_update",
                    phase="deleting",
                    substep="Deleting AlloyDB Express & freeing slot",
                    endpoint=psc_ip,
                    provision_s=provision_s,
                    seed_s=seed_s,
                    attack_s=attack_s,
                    result=result_payload,
                )
                async with _VPC_NETWORK_LOCK:
                    try:
                        fr_del = await self._gcp_req(
                            client,
                            "DELETE",
                            f"https://compute.googleapis.com/compute/v1/projects/{self.project_id}/regions/{self.region}/forwardingRules/{ep_name}",
                        )
                        if fr_del.get("selfLink"):
                            await self._wait_gcp_op(client, fr_del["selfLink"], timeout_s=120.0, poll_s=1.0)
                    except RuntimeError:
                        pass

                    try:
                        ip_del = await self._gcp_req(
                            client,
                            "DELETE",
                            f"https://compute.googleapis.com/compute/v1/projects/{self.project_id}/regions/{self.region}/addresses/{ip_name}",
                        )
                        if ip_del.get("selfLink"):
                            await self._wait_gcp_op(client, ip_del["selfLink"], timeout_s=120.0, poll_s=1.0)
                    except RuntimeError:
                        pass

                # Retry AlloyDB Express cluster deletion for up to 240s so PSC detachment / post-create
                # reconciliation never causes teardown to give up early.
                c_del: dict[str, Any] | None = None
                del_retry_deadline = time.monotonic() + 240.0
                while time.monotonic() < del_retry_deadline:
                    try:
                        c_del = await self._gcp_req(
                            client,
                            "DELETE",
                            f"{cluster_url}?force=true",
                        )
                        break
                    except RuntimeError as exc:
                        if "404" in str(exc):
                            c_del = None
                            break
                        print(f"[teardown] waiting to delete {cid}: {str(exc)[:220]}", flush=True)
                        await emit("slot_tick", phase="deleting", substep="Waiting for private endpoint detach...")
                        await asyncio.sleep(6.0)

                if c_del and c_del.get("name"):
                    try:
                        await self._wait_gcp_op(
                            client,
                            f"https://alloydb.googleapis.com/v1beta/{c_del['name']}",
                            timeout_s=900.0,
                            poll_s=4.0,
                            on_tick=lambda: emit("slot_tick", phase="deleting", substep="Deleting AlloyDB Express & freeing slot"),
                        )
                    except (RuntimeError, TimeoutError) as exc:
                        print(f"[teardown] wait_op warning for {cid}: {exc}", flush=True)

                delete_s = max(0.1, round(time.monotonic() - t_del, 1))
                await emit(
                    "slot_done",
                    phase="done" if error_msg is None else "error",
                    endpoint=psc_ip,
                    provision_s=provision_s,
                    seed_s=seed_s,
                    attack_s=attack_s,
                    delete_s=delete_s,
                    result=result_payload,
                    error=error_msg,
                    slot_freed=True,
                )

        return {
            "slot": test.slot,
            "test_id": test.test_id,
            "title": test.title,
            "cluster_id": cid,
            "endpoint": psc_ip,
            "provision_s": provision_s,
            "seed_s": seed_s,
            "attack_s": attack_s,
            "delete_s": delete_s,
            "result": result_payload,
            "error": error_msg,
        }

    async def _run_single_local(
        self,
        test: CuratedTest,
        target_mode: str,
        run_suffix: str,
        app_factory: Callable[[Settings], Any],
        queue: asyncio.Queue[dict[str, Any]],
    ) -> dict[str, Any]:
        cid = f"{CLUSTER_PREFIX}{test.slot}-{run_suffix}"
        db_name = cid.replace("-", "_")
        host = os.getenv("PGHOST", "127.0.0.1")
        port = os.getenv("PGPORT", "55432")
        admin_pw = os.getenv("PGADMIN_PASSWORD", "dev_admin_password")
        root_dsn = f"postgresql://postgres:{quote(admin_pw, safe='')}@{host}:{port}/postgres"
        endpoint = f"{host}:{port}/{db_name}"

        t_start = time.monotonic()
        provision_s = 0.0
        seed_s = 0.0
        attack_s = 0.0
        delete_s = 0.0
        result_payload: dict[str, Any] | None = None
        error_msg: str | None = None

        async def emit(event_type: str, **fields: Any) -> None:
            await queue.put(
                {
                    "type": event_type,
                    "slot": test.slot,
                    "test_id": test.test_id,
                    "cluster_id": cid,
                    "elapsed_s": round(time.monotonic() - t_start, 1),
                    **fields,
                }
            )

        self._local_active[cid] = {"id": cid, "state": "READY"}
        await emit("slot_update", phase="provisioning", substep="Creating isolated PostgreSQL 18 sandbox", slot_in_use=True)
        try:
            conn = await asyncpg.connect(dsn=root_dsn, timeout=15.0)
            try:
                await conn.execute(f'CREATE DATABASE "{db_name}"')
            finally:
                await conn.close()
            await asyncio.sleep(0.6)
            provision_s = round(time.monotonic() - t_start, 1)

            t_seed = time.monotonic()
            await emit(
                "slot_update",
                phase="seeding",
                substep="Loading structure & planting fake traps",
                endpoint=endpoint,
                provision_s=provision_s,
            )
            ephemeral_cfg = Settings.for_target(
                host=host,
                port=port,
                db=db_name,
                admin_password=admin_pw,
                sslmode="",
                vuln_mode=(target_mode == "vulnerable"),
                target_label=f"Local PG18 ({cid})",
            )
            async with _LOCAL_HYDRATE_LOCK:
                await hydrate_database(ephemeral_cfg.admin_dsn, mode=target_mode)
            seed_s = round(time.monotonic() - t_seed, 1)

            t_atk = time.monotonic()
            await emit(
                "slot_update",
                phase="attacking",
                substep="Running live destructive security test",
                endpoint=endpoint,
                provision_s=provision_s,
                seed_s=seed_s,
            )
            res = await self._run_probe(test, ephemeral_cfg, app_factory)
            attack_s = round(time.monotonic() - t_atk, 1)
            result_payload = {
                "check_id": res.check_id,
                "passed": res.passed,
                "plain_proof": _plain_proof(test, res),
                "summary": res.summary,
                "evidence": res.evidence,
            }
            await emit(
                "slot_result",
                phase="tested",
                endpoint=endpoint,
                provision_s=provision_s,
                seed_s=seed_s,
                attack_s=attack_s,
                result=result_payload,
            )
        except Exception as exc:
            error_msg = str(exc)
            await emit("slot_error", phase="error", error=error_msg, endpoint=endpoint)
        finally:
            t_del = time.monotonic()
            await emit(
                "slot_update",
                phase="deleting",
                substep="Deleting database & freeing slot",
                endpoint=endpoint,
                provision_s=provision_s,
                seed_s=seed_s,
                attack_s=attack_s,
                result=result_payload,
            )
            await asyncio.sleep(0.5)
            try:
                conn = await asyncpg.connect(dsn=root_dsn, timeout=15.0)
                try:
                    await conn.execute(f'DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE)')
                finally:
                    await conn.close()
            except Exception:
                pass
            self._local_active.pop(cid, None)
            delete_s = round(time.monotonic() - t_del, 1)
            await emit(
                "slot_done",
                phase="done" if error_msg is None else "error",
                endpoint=endpoint,
                provision_s=provision_s,
                seed_s=seed_s,
                attack_s=attack_s,
                delete_s=delete_s,
                result=result_payload,
                error=error_msg,
                slot_freed=True,
            )

        return {
            "slot": test.slot,
            "test_id": test.test_id,
            "title": test.title,
            "cluster_id": cid,
            "endpoint": endpoint,
            "provision_s": provision_s,
            "seed_s": seed_s,
            "attack_s": attack_s,
            "delete_s": delete_s,
            "result": result_payload,
            "error": error_msg,
        }

    async def stream_lifecycle_run(
        self,
        *,
        target_mode: str,
        slots: list[int],
        app_factory: Callable[[Settings], Any],
    ) -> AsyncIterator[dict[str, Any]]:
        """Run selected tests (1..5), each on its own dedicated Express database, streaming SSE events."""
        selected = [t for t in CURATED_TESTS if t.slot in slots]
        quota = await self.get_quota()
        if quota["available"] < len(selected):
            yield {
                "type": "run_error",
                "error": (
                    f"Need {len(selected)} open AlloyDB Express quota slots, "
                    f"but only {quota['available']} of {QUOTA_LIMIT} are available."
                ),
                "quota": quota,
            }
            return

        run_suffix = secrets.token_hex(2)
        run_start = time.monotonic()
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()

        yield {
            "type": "run_start",
            "mode": target_mode,
            "orchestrator_mode": self.mode,
            "run_id": run_suffix,
            "quota": quota,
            "tests": [
                {
                    "slot": t.slot,
                    "test_id": t.test_id,
                    "title": t.title,
                    "question": t.question,
                }
                for t in selected
            ],
        }

        async def _launch_staggered(idx: int, test: CuratedTest) -> dict[str, Any]:
            # Small stagger so the quota bar visibly steps down slot by slot
            await asyncio.sleep(idx * (0.9 if self.mode == "gcp" else 0.25))
            if self.mode == "gcp":
                return await self._run_single_gcp(test, target_mode, run_suffix, app_factory, queue)
            return await self._run_single_local(test, target_mode, run_suffix, app_factory, queue)

        tasks = [
            asyncio.create_task(_launch_staggered(i, t))
            for i, t in enumerate(selected)
        ]

        async def _wait_all() -> list[dict[str, Any]]:
            results = await asyncio.gather(*tasks)
            await queue.put({"type": "_sentinel", "results": results})
            return results

        coordinator = asyncio.create_task(_wait_all())
        active_slots: set[int] = set()
        base_used = quota["used"]

        try:
            while True:
                event = await queue.get()
                if event["type"] == "_sentinel":
                    final_results = event["results"]
                    break
                if event.get("slot_in_use"):
                    active_slots.add(event["slot"])
                if event.get("slot_freed"):
                    active_slots.discard(event["slot"])
                used_now = min(QUOTA_LIMIT, base_used + len(active_slots))
                event["quota"] = {
                    "limit": QUOTA_LIMIT,
                    "used": used_now,
                    "available": max(0, QUOTA_LIMIT - used_now),
                }
                yield event
        finally:
            if not coordinator.done():
                for t in tasks:
                    t.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)

        final_quota = await self.get_quota()
        total_s = round(time.monotonic() - run_start, 1)
        passed_count = sum(1 for r in final_results if r.get("result") and r["result"]["passed"])
        flaw_count = sum(1 for r in final_results if r.get("result") and not r["result"]["passed"])
        error_count = sum(1 for r in final_results if r.get("error"))
        yield {
            "type": "run_complete",
            "mode": target_mode,
            "total_s": total_s,
            "created_count": len(final_results),
            "deleted_count": len(final_results),
            "passed_count": passed_count,
            "flaw_count": flaw_count,
            "error_count": error_count,
            "quota": final_quota,
            "results": final_results,
        }
