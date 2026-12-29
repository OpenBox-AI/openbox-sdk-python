"""REQUIRE_APPROVAL exactly as Core sends it — no ``approval_id``.

Core never assigns ``approval_id`` on an evaluate response; the approval poll is
keyed by (workflow_id, run_id, activity_id). So an approved request must run
once, and a rejected or expired one must not run, without any ``approval_id``.
"""

import dataclasses
import json
import sys
from pathlib import Path

import httpx
import pytest

from openbox_core.adapters.base import CoreAdapter
from openbox_core.approvals import ApprovalPoller
from openbox_core.client import EvaluationClient
from openbox_core.config import OpenBoxConfig
from openbox_core.conformance.fake_core import FakeCore
from openbox_core.conformance.hook_preflight import (
    CONFORMANCE_CONTEXT,
    RecordingHookAdapter,
    build_conformance_runtime,
)
from openbox_core.context import ContextStore
from openbox_core.contracts.events import activity_started
from openbox_core.contracts.otel_spans import HookType
from openbox_core.contracts.results import EvaluationResult, Verdict
from openbox_core.errors import (
    ApprovalExpiredError,
    ApprovalRejectedError,
    GovernanceBlockedError,
)
from openbox_core.hooks.preflight import HookRuntime
from openbox_core.runtime import OpenBoxRuntime

sys.path.insert(0, str(Path(__file__).parent.parent / "wire"))
from span_fixtures import FakeSpan  # noqa: E402

# What Core's public verdict response serialises for REQUIRE_APPROVAL.
CORE_REQUIRE_APPROVAL = {
    "governance_event_id": "8d2c7a0e-0000-4000-8000-000000000001",
    "verdict": "require_approval",
    "action": "require_approval",
    "risk_score": 0.5,
    "fallback_used": False,
    "reason": "needs a human",
    "approval_expiration_time": "2099-01-01T00:00:00Z",
}
EVENT = dict(
    workflow_id="wf-1", run_id="run-1", workflow_type="W",
    activity_id="act-1", activity_type="charge_card",
)


class Core:
    """Mock Core: Core-shaped REQUIRE_APPROVAL, then the given approval decision."""

    def __init__(self, decision):
        self.decision = decision
        self.polls: list[dict] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/governance/approval"):
            self.polls.append(json.loads(request.content))
            return httpx.Response(200, json=self.decision)
        return httpx.Response(200, json=CORE_REQUIRE_APPROVAL)


def _runtime(core: Core) -> OpenBoxRuntime:
    t = httpx.MockTransport(core)
    client = EvaluationClient("https://core.test", "obx_test_x", transport=t, async_transport=t)
    adapter = CoreAdapter(approval_poller=ApprovalPoller(client, poll_interval_seconds=0.001))
    config = OpenBoxConfig(api_url="https://core.test", api_key="obx_test_x")
    return OpenBoxRuntime(config, adapter, client=client)


async def _governed_tool(runtime: OpenBoxRuntime, runs: list[str]) -> None:
    await runtime.aevaluate_lifecycle(activity_started(**EVENT))
    runs.append("ran")


class TestAsyncLifecycle:
    async def test_approved_runs_exactly_once(self):
        core, runs = Core({"action": "allow"}), []
        await _governed_tool(_runtime(core), runs)
        assert runs == ["ran"]
        assert len(core.polls) == 1
        poll = core.polls[0]
        assert (poll["workflow_id"], poll["run_id"], poll["activity_id"]) == (
            "wf-1", "run-1", "act-1",
        )

    async def test_allow_that_arrives_expired_is_still_approved(self):
        core, runs = Core({"action": "allow", "expired": True}), []
        await _governed_tool(_runtime(core), runs)
        assert runs == ["ran"]

    async def test_rejected_never_runs(self):
        core, runs = Core({"action": "block", "reason": "human said no"}), []
        with pytest.raises(ApprovalRejectedError, match="human said no"):
            await _governed_tool(_runtime(core), runs)
        assert runs == []

    async def test_expired_never_runs(self):
        core, runs = Core({"expired": True, "reason": "window closed"}), []
        with pytest.raises(ApprovalExpiredError):
            await _governed_tool(_runtime(core), runs)
        assert runs == []


class TestCoreAdapterStillFailsSafe:
    async def test_no_activity_id_rejects_without_polling(self):
        core = Core({"action": "allow"})
        t = httpx.MockTransport(core)
        client = EvaluationClient("https://core.test", "obx_test_x", async_transport=t)
        adapter = CoreAdapter(approval_poller=ApprovalPoller(client, poll_interval_seconds=0.001))
        with pytest.raises(ApprovalRejectedError, match="failing safe"):
            await adapter.handle_approval(EvaluationResult(verdict=Verdict.REQUIRE_APPROVAL))
        assert core.polls == []

    @pytest.mark.parametrize("value", [None, ""])
    @pytest.mark.parametrize("missing", ["workflow_id", "run_id", "activity_id"])
    async def test_incomplete_ids_reject_without_polling(self, missing, value):
        core = Core({"action": "allow"})
        adapter = _runtime(core).adapter
        context = dataclasses.replace(CONFORMANCE_CONTEXT, **{missing: value})
        with pytest.raises(ApprovalRejectedError, match=missing):
            await adapter.handle_approval(
                EvaluationResult(verdict=Verdict.REQUIRE_APPROVAL), context=context
            )
        assert core.polls == []

    async def test_no_poller_rejects(self):
        with pytest.raises(ApprovalRejectedError, match="failing safe"):
            await CoreAdapter().handle_approval(
                EvaluationResult(verdict=Verdict.REQUIRE_APPROVAL),
                context=CONFORMANCE_CONTEXT,
            )


class TestSyncHookPreflight:
    def _preflight(self, decision, *, context=CONFORMANCE_CONTEXT, fake=None):
        store, adapter = ContextStore(), RecordingHookAdapter()
        fake = fake or FakeCore(dict(CORE_REQUIRE_APPROVAL), decision)
        runtime = build_conformance_runtime(fake, adapter, store)
        runtime.config.hitl.poll_interval_ms = 0
        hooks, runs = HookRuntime(runtime), []
        token = store.bind(context)
        try:
            if hooks.preflight(FakeSpan(), hook_type=HookType.HTTP_REQUEST):
                runs.append("ran")
        finally:
            store.reset(token)
        return runs, fake

    def test_approved_runs_exactly_once(self):
        runs, fake = self._preflight({"action": "allow"})
        assert runs == ["ran"]
        assert len(fake.approval_requests) == 1

    def test_rejected_never_runs(self):
        with pytest.raises(GovernanceBlockedError):
            self._preflight({"action": "block", "reason": "no"})

    @pytest.mark.parametrize("value", [None, ""])
    @pytest.mark.parametrize("missing", ["workflow_id", "run_id"])
    def test_incomplete_ids_block_without_polling(self, missing, value):
        decision = {"action": "allow"}
        fake = FakeCore(dict(CORE_REQUIRE_APPROVAL), decision)
        context = dataclasses.replace(CONFORMANCE_CONTEXT, **{missing: value})
        with pytest.raises(GovernanceBlockedError, match="needs a human"):
            self._preflight(decision, context=context, fake=fake)
        assert len(fake.payloads) == 1  # Core was asked; only the poll is skipped
        assert fake.approval_requests == []

    @pytest.mark.parametrize("value", [None, ""])
    def test_no_activity_id_blocks_without_polling(self, value):
        """Called directly: a preflight without an activity id is not a
        governed activity, so it never gets as far as an approval."""
        store, fake = ContextStore(), FakeCore({"action": "allow"})
        hooks = HookRuntime(build_conformance_runtime(fake, RecordingHookAdapter(), store))
        token = store.bind(dataclasses.replace(CONFORMANCE_CONTEXT, activity_id=value))
        try:
            with pytest.raises(GovernanceBlockedError):
                hooks._sync_approval(
                    EvaluationResult(verdict=Verdict.REQUIRE_APPROVAL), FakeSpan()
                )
        finally:
            store.reset(token)
        assert fake.approval_requests == []
